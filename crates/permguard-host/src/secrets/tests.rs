// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::{Secret, SecretError};

use super::*;
use permguard_host_core::storage::volume::Volume;

/// The file backends pass their contracts' suites, each case on a volume of its own.
#[test]
fn the_file_backends_keep_their_contracts() {
    let made = std::sync::atomic::AtomicUsize::new(0);
    let volumes = Mutex::new(Vec::new());
    let volume = |kind: &str| {
        let case = made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Volume::claim(
            &scratch(&format!("suite-{kind}-{case}")),
            AssuranceProfile::Development,
        )
        .expect("claimed")
    };
    suite::run_witnesses(&|| {
        let volume = volume("witness");
        let store = Arc::new(files::FileWitnesses::open(&volume).expect("the witnesses open"));
        volumes.lock().expect("lock").push(volume);
        store
    });
    suite::run_space_secrets(&|| {
        let volume = volume("space");
        let store =
            Arc::new(files::FileSpaceSecrets::open(&volume, SPACE).expect("the secrets open"));
        volumes.lock().expect("lock").push(volume);
        store
    });
}

/// The space the tests keep secrets in.
const SPACE: permguard_host_core::ids::PlaneId = permguard_host_core::ids::PlaneId::from_bytes([
    0x01, 0x98, 0xf2, 0xaa, 0, 0, 0x70, 0, 0x80, 0, 0, 0, 0, 0, 0, 0x02,
]);

/// The tenant the tests' zones belong to.
const TENANT: Tenant = Tenant::Platform;

/// A coordinator whose every tenant's root is `material`, at v1.
fn known(material: u8) -> Coordinator {
    Coordinator::of_root(
        Root::from_material(&[material; 32], v(1)).expect("a root"),
        HostId::from_bytes([1; 16]),
    )
}

fn scratch(tag: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-host-secrets-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    path
}

/// A store over a map, its material replaceable between resolutions.
#[derive(Default)]
struct Store(Mutex<BTreeMap<String, Vec<u8>>>);

impl Store {
    fn with(name: &str, material: &[u8]) -> Self {
        let store = Self::default();
        store.set(name, material);
        store
    }

    fn set(&self, name: &str, material: &[u8]) {
        self.0
            .lock()
            .expect("the map")
            .insert(name.to_owned(), material.to_vec());
    }
}

impl SecretStore for Store {
    fn name(&self) -> &'static str {
        "map"
    }

    fn resolve(&self, reference: &SecretRef) -> Result<Secret, SecretError> {
        self.0
            .lock()
            .expect("the map")
            .get(reference.name())
            .map(|material| Secret::new(material.clone()))
            .ok_or_else(|| SecretError::NotFound {
                reference: reference.name().to_owned(),
            })
    }
}

fn v(n: u64) -> KeyVersion {
    KeyVersion::new(n).expect("a version")
}

#[test]
fn a_key_version_is_v_and_an_integer_of_at_least_one() {
    assert_eq!("v1".parse::<KeyVersion>().expect("v1").get(), 1);
    assert_eq!("v42".parse::<KeyVersion>().expect("v42").to_string(), "v42");
    for refused in [
        "1",
        "v0",
        "v01",
        "v",
        "V1",
        "v1a",
        "2024a",
        "v-1",
        "v9223372036854775808",
    ] {
        assert!(refused.parse::<KeyVersion>().is_err(), "`{refused}`");
    }
}

#[test]
fn a_root_is_at_least_256_bits_and_its_material_is_witnessed_per_version() {
    let root = scratch("witness");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let witnesses = Witnesses::open(&volume).expect("the witnesses");
    let reference = SecretRef::new("audit-pseudonym");

    let short = Store::with("audit-pseudonym", &[7; 31]);
    assert!(matches!(
        resolve(&short, &witnesses, &reference, v(1), "audit-pseudonym"),
        Err(SecretsError::TooShort { length: 31, .. })
    ));

    let store = Store::with("audit-pseudonym", &[7; 32]);
    resolve(&store, &witnesses, &reference, v(1), "audit-pseudonym").expect("first seen");
    resolve(&store, &witnesses, &reference, v(1), "audit-pseudonym")
        .expect("the same material again");
    assert!(
        root.join("host/state/witness/audit-pseudonym/v1").exists(),
        "the witness sits at host/state/witness/<reference>/<version>"
    );

    // Another key under the same version: refused. Under a new version: accepted.
    store.set("audit-pseudonym", &[8; 32]);
    assert!(matches!(
        resolve(&store, &witnesses, &reference, v(1), "audit-pseudonym"),
        Err(SecretsError::Changed { .. })
    ));
    resolve(&store, &witnesses, &reference, v(2), "audit-pseudonym").expect("a new version");

    // The witness discloses nothing of the material.
    let held = std::fs::read(root.join("host/state/witness/audit-pseudonym/v2")).expect("read");
    assert_eq!(held, witness_of(&[8; 32]));
    assert!(!held.windows(8).any(|window| window == [8; 8]));
}

#[test]
fn a_reference_that_is_no_plain_name_is_witnessed_under_its_digest() {
    let root = scratch("witness-names");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let witnesses = Witnesses::open(&volume).expect("the witnesses");
    let store = Store::with("../../etc/passwd", &[1; 32]);
    resolve(
        &store,
        &witnesses,
        &SecretRef::new("../../etc/passwd"),
        v(1),
        "audit-pseudonym",
    )
    .expect("resolved");
    let names: Vec<String> = std::fs::read_dir(root.join("host/state/witness"))
        .expect("listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .into_string()
                .expect("text")
        })
        .filter(|name| name != BY_ROLE)
        .collect();
    assert_eq!(names.len(), 1);
    assert!(names[0].starts_with("sha256-"), "{names:?}");
}

#[test]
fn host_local_keys_differ_by_purpose_resource_version_and_owner() {
    let local = |owner: u8, version: u64| {
        HostLocal::new(
            Root::from_material(&[5; 32], v(version)).expect("a root"),
            HostId::from_bytes([owner; 16]),
        )
    };
    let a = local(1, 1);
    let key =
        |host: &HostLocal, purpose, resource: &str| *host.key(purpose, resource).expect("derived");
    let base = key(&a, HostPurpose::AuditPseudonym, "host");
    assert_eq!(
        base,
        key(&a, HostPurpose::AuditPseudonym, "host"),
        "deterministic"
    );
    for other in [
        key(&a, HostPurpose::StreamCursor, "host"),
        key(&a, HostPurpose::AuditPseudonym, "realm/acme"),
        key(&local(1, 2), HostPurpose::AuditPseudonym, "host"),
        key(&local(2, 1), HostPurpose::AuditPseudonym, "host"),
    ] {
        assert_ne!(base, other);
    }
    // Exactly the blueprint's derivation, owner as salt and as authority.
    let expected = permguard_objects::crypto::kdf::derive_host_local(
        &[5; 32],
        &HostId::from_bytes([1; 16]),
        permguard_core::domains::kdf::AUDIT_PSEUDONYM,
        &HostId::from_bytes([1; 16]),
        "host",
        1,
    )
    .expect("derived");
    assert_eq!(base, *expected);
    assert!(Root::from_material(&[5; 31], v(1)).is_err());
}

#[test]
fn a_host_pseudonym_separates_the_type_from_the_identifier_and_names_its_version() {
    let key = [3u8; 32];
    let one = host_pseudonym(&key, v(1), "principal", "alice").expect("a pseudonym");
    assert!(one.starts_with("v1:") && one.len() == 3 + 32, "{one}");
    assert_eq!(
        one,
        host_pseudonym(&key, v(1), "principal", "  alice ").expect("a pseudonym"),
        "surrounding white space is not part of the identifier"
    );
    assert_ne!(
        one,
        host_pseudonym(&key, v(1), "subject", "alice").expect("p")
    );
    assert_ne!(
        host_pseudonym(&key, v(1), "a", "bc").expect("p"),
        host_pseudonym(&key, v(1), "ab", "c").expect("p"),
        "the type and the identifier never run into each other"
    );
    assert!(
        host_pseudonym(&key, v(2), "principal", "alice")
            .expect("p")
            .starts_with("v2:")
    );
}

#[test]
fn a_delivered_key_is_stored_once_witnessed_and_read_back() {
    let root = scratch("delivered");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let keys = ZoneKeys::open(&volume, SPACE).expect("the zone keys");
    let coordinator = known(9);
    let (zone, ledger) = ([2u8; 16], [3u8; 16]);
    let tuple = coordinator
        .deliver(
            &keys,
            TENANT,
            ZonePurpose::DecisionCommitment,
            &ZoneId::from_bytes(zone),
            &Uuid::from_bytes(ledger),
        )
        .expect("delivered");
    coordinator
        .deliver(
            &keys,
            TENANT,
            ZonePurpose::DecisionCommitment,
            &ZoneId::from_bytes(zone),
            &Uuid::from_bytes(ledger),
        )
        .expect("delivered again, the same key");
    let held = keys.load(&tuple).expect("readable").expect("delivered");
    assert_eq!(
        *held,
        *coordinator
            .distributed(
                TENANT,
                ZonePurpose::DecisionCommitment,
                &ZoneId::from_bytes(zone),
                &Uuid::from_bytes(ledger)
            )
            .expect("derived")
    );
    let path = root.join(format!(
        "spaces/{SPACE}/secrets/tenants/{TENANT}/{ZONE_USE}/{}/{}/{}/{}/v1",
        Uuid::from_bytes([1; 16]),
        Uuid::from_bytes(zone),
        ZonePurpose::DecisionCommitment.as_str(),
        Uuid::from_bytes(ledger)
    ));
    assert!(path.exists(), "{}", path.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o077, 0, "owner only: {mode:o}");
    }
    // Another key under the same tuple is refused.
    assert!(matches!(
        keys.store(&tuple, &[0; 32]),
        Err(SecretsError::Changed { .. })
    ));
    // The witness lost, another key under the tuple is still refused by the key on disk.
    let witness = root.join(format!(
        "host/state/witness/{ZONE_USE}/{TENANT}/{}/{}/{}/{}/v1",
        Uuid::from_bytes([1; 16]),
        Uuid::from_bytes(zone),
        ZonePurpose::DecisionCommitment.as_str(),
        Uuid::from_bytes(ledger)
    ));
    std::fs::remove_file(&witness).expect("the witness removed");
    assert!(matches!(
        keys.store(&tuple, &[0; 32]),
        Err(SecretsError::Changed { .. })
    ));
    assert!(!witness.exists(), "a refused key leaves no witness behind");
    keys.store(&tuple, &held)
        .expect("the same key is witnessed again");
    assert!(witness.exists());
    // A key swapped on disk is refused by its witness.
    std::fs::write(&path, [0u8; 32]).expect("swapped");
    assert!(matches!(
        keys.load(&tuple),
        Err(SecretsError::Changed { .. })
    ));
    // A tuple never delivered is no key.
    let other = ZoneTuple {
        scope: Uuid::from_bytes([4; 16]),
        ..tuple
    };
    assert!(keys.load(&other).expect("readable").is_none());
}

#[test]
fn a_zone_handle_answers_no_mac_for_a_tuple_it_holds_no_key_for() {
    let root = scratch("handle");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let keys = ZoneKeys::open(&volume, SPACE).expect("the zone keys");
    known(9)
        .deliver(
            &keys,
            TENANT,
            ZonePurpose::DecisionCommitment,
            &ZoneId::from_bytes([2; 16]),
            &Uuid::from_bytes([3; 16]),
        )
        .expect("delivered");
    let handle = ZoneHandle::delivered(
        ZonePurpose::DecisionCommitment,
        &HostId::from_bytes([1; 16]),
        v(1),
        &keys,
    )
    .expect("read");
    assert!(
        handle
            .mac(
                TENANT,
                &ZoneId::from_bytes([2; 16]),
                &Uuid::from_bytes([3; 16]),
                &[b"x"]
            )
            .is_some()
    );
    assert!(
        handle
            .mac(
                TENANT,
                &ZoneId::from_bytes([2; 16]),
                &Uuid::from_bytes([4; 16]),
                &[b"x"]
            )
            .is_none(),
        "another ledger"
    );
    assert!(
        handle
            .mac(
                TENANT,
                &ZoneId::from_bytes([5; 16]),
                &Uuid::from_bytes([3; 16]),
                &[b"x"]
            )
            .is_none(),
        "another zone"
    );
    assert!(
        handle
            .mac(
                Tenant::parse("2000000000000099").expect("a tenant"),
                &ZoneId::from_bytes([2; 16]),
                &Uuid::from_bytes([3; 16]),
                &[b"x"]
            )
            .is_none(),
        "another tenant"
    );
    let at_two = ZoneHandle::delivered(
        ZonePurpose::DecisionCommitment,
        &HostId::from_bytes([1; 16]),
        v(2),
        &keys,
    )
    .expect("read");
    assert!(
        at_two
            .mac(
                TENANT,
                &ZoneId::from_bytes([2; 16]),
                &Uuid::from_bytes([3; 16]),
                &[b"x"]
            )
            .is_none(),
        "another version"
    );
    let pseudonyms = ZoneHandle::delivered(
        ZonePurpose::AuditPseudonym,
        &HostId::from_bytes([1; 16]),
        v(1),
        &keys,
    )
    .expect("read");
    assert!(
        pseudonyms
            .mac(
                TENANT,
                &ZoneId::from_bytes([2; 16]),
                &Uuid::from_bytes([3; 16]),
                &[b"x"]
            )
            .is_none(),
        "another purpose"
    );
    assert_eq!(
        format!("{handle:?}"),
        "ZoneHandle(decision.commitment, v1, redacted)"
    );
}

#[test]
fn a_role_keeps_its_version_honest_whatever_reference_names_it() {
    let root = scratch("by-role");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let witnesses = Witnesses::open(&volume).expect("the witnesses");
    let store = Store::with("coordinator-a", &[1; 32]);
    store.set("coordinator-b", &[2; 32]);
    resolve(
        &store,
        &witnesses,
        &SecretRef::new("coordinator-a"),
        v(1),
        "coordinator",
    )
    .expect("first seen");
    // Another reference, other material, the same role and version: refused.
    assert!(matches!(
        resolve(
            &store,
            &witnesses,
            &SecretRef::new("coordinator-b"),
            v(1),
            "coordinator"
        ),
        Err(SecretsError::Changed { .. })
    ));
    resolve(
        &store,
        &witnesses,
        &SecretRef::new("coordinator-b"),
        v(2),
        "coordinator",
    )
    .expect("a new version");
    // Names the directory uses itself are hashed, never taken as they are.
    for reserved in [ZONE_USE, BY_ROLE, "sha256-abc"] {
        let store = Store::with(reserved, &[3; 32]);
        resolve(
            &store,
            &witnesses,
            &SecretRef::new(reserved),
            v(1),
            reserved,
        )
        .expect("resolved");
        assert!(component(reserved).starts_with("sha256-") && component(reserved) != reserved);
    }
}

#[test]
fn the_zones_shared_pseudonyms_take_the_zone_as_their_only_scope() {
    let coordinator = known(9);
    let (zone, ledger) = ([2u8; 16], [3u8; 16]);
    assert!(
        coordinator
            .distributed(
                TENANT,
                ZonePurpose::AuditPseudonym,
                &ZoneId::from_bytes(zone),
                &Uuid::from_bytes(zone)
            )
            .is_ok()
    );
    assert!(matches!(
        coordinator.distributed(
            TENANT,
            ZonePurpose::AuditPseudonym,
            &ZoneId::from_bytes(zone),
            &Uuid::from_bytes(ledger)
        ),
        Err(SecretsError::Scope)
    ));
    let handle = ZoneHandle::coordinated(ZonePurpose::AuditPseudonym, coordinator.clone());
    assert!(
        handle
            .mac(
                TENANT,
                &ZoneId::from_bytes(zone),
                &Uuid::from_bytes(zone),
                &[b"x"]
            )
            .is_some()
    );
    assert!(
        handle
            .mac(
                TENANT,
                &ZoneId::from_bytes(zone),
                &Uuid::from_bytes(ledger),
                &[b"x"]
            )
            .is_none()
    );
    let root = scratch("scope");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let keys = ZoneKeys::open(&volume, SPACE).expect("the zone keys");
    assert!(matches!(
        coordinator.deliver(
            &keys,
            TENANT,
            ZonePurpose::AuditPseudonym,
            &ZoneId::from_bytes(zone),
            &Uuid::from_bytes(ledger)
        ),
        Err(SecretsError::Scope)
    ));
    assert_eq!(
        format!("{handle:?}"),
        "ZoneHandle(audit.pseudonym, v1, redacted)",
        "Debug names the purpose and version, never a key"
    );
}

/// BUG-0344: a zone key is named by its fingerprint: two Hosts keying with the same root write the
/// same, another root under the same version writes another, and the fingerprint is neither the
/// key nor a pseudonym made under it.
#[test]
fn a_zone_key_is_named_by_a_fingerprint_that_does_not_reveal_it() {
    let zone = ZoneId::from_bytes([2u8; 16]);
    let handle =
        |material: u8| ZoneHandle::coordinated(ZonePurpose::AuditPseudonym, known(material));
    let first = handle(9)
        .fingerprint(TENANT, &zone, &zone.uuid())
        .expect("a fingerprint");
    assert_eq!(first.len(), 32);
    assert!(first.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(
        handle(9)
            .fingerprint(TENANT, &zone, &zone.uuid())
            .as_deref(),
        Some(first.as_str()),
        "the same key, the same fingerprint"
    );
    assert_ne!(
        handle(8)
            .fingerprint(TENANT, &zone, &zone.uuid())
            .as_deref(),
        Some(first.as_str()),
        "another key under the same version, another fingerprint"
    );
    assert_ne!(
        handle(9)
            .fingerprint(
                TENANT,
                &ZoneId::from_bytes([4u8; 16]),
                &Uuid::from_bytes([4u8; 16])
            )
            .as_deref(),
        Some(first.as_str()),
        "another zone's key, another fingerprint"
    );
    let pseudonym = handle(9)
        .pseudonym(TENANT, &zone, "user", "alice")
        .expect("a pseudonym");
    assert!(!pseudonym.contains(&first));
    assert!(
        handle(9)
            .fingerprint(TENANT, &zone, &Uuid::from_bytes([3u8; 16]))
            .is_none(),
        "no key, no fingerprint"
    );
}

/// SEC-023, the tenant part (`req1-iam-community.md` Tenants on the volume; Files on the volume,
/// Secrets): a Control Plane's space mints one zone root per tenant, kept in that tenant's secrets
/// alone, so a tenant's keys derive from its own bytes and open no other tenant's directory; the
/// root is kept once and read again, a new version mints another beside it, and removing a tenant
/// removes its root and none of another's.
#[test]
fn sec_023_each_tenant_keys_its_zones_under_a_root_of_its_own_kept_in_its_own_secrets() {
    let root = scratch("sec-023-roots");
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    let secrets = |version| {
        Coordinator::new(
            Arc::new(files::FileSpaceSecrets::open(&volume, SPACE).expect("the secrets open")),
            HostId::from_bytes([1; 16]),
            v(version),
        )
    };
    let other = Tenant::parse("2000000000000099").expect("a tenant");
    let (zone, ledger) = ([2u8; 16], [3u8; 16]);
    let at = |tenant: Tenant, version: &str| {
        root.join(format!(
            "spaces/{SPACE}/secrets/tenants/{tenant}/{ZONE_ROOT}/{version}"
        ))
    };
    let coordinator = secrets(1);
    let mine = coordinator
        .distributed(
            TENANT,
            ZonePurpose::DecisionCommitment,
            &ZoneId::from_bytes(zone),
            &Uuid::from_bytes(ledger),
        )
        .expect("derived");
    assert!(at(TENANT, "v1").is_file(), "minted at its first use");
    assert!(
        !root
            .join(format!("spaces/{SPACE}/secrets/tenants/{other}"))
            .exists(),
        "no other tenant's secrets are opened or made"
    );
    let held = std::fs::read(at(TENANT, "v1")).expect("read");
    assert_eq!(held.len(), 32);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(at(TENANT, "v1"))
            .expect("stat")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "owner only: {mode:o}");
    }
    // The vectors' derivation, over the tenant's own root.
    let zone_root = permguard_objects::crypto::kdf::derive_zone_root(
        &held,
        &HostId::from_bytes([1; 16]),
        &ZoneId::from_bytes(zone),
        1,
    )
    .expect("root");
    assert_eq!(
        *mine,
        *permguard_objects::crypto::kdf::derive_distributed_key(
            &zone_root[..],
            &HostId::from_bytes([1; 16]),
            ZonePurpose::DecisionCommitment.as_str(),
            &ZoneId::from_bytes(zone),
            &Uuid::from_bytes(ledger),
            1
        )
        .expect("derived")
    );
    // Kept once: the same key again, from another opening of the same space.
    assert_eq!(
        *mine,
        *secrets(1)
            .distributed(
                TENANT,
                ZonePurpose::DecisionCommitment,
                &ZoneId::from_bytes(zone),
                &Uuid::from_bytes(ledger)
            )
            .expect("derived again")
    );
    // Another tenant: another root, in its own directory, another key for the same coordinates.
    let theirs = coordinator
        .distributed(
            other,
            ZonePurpose::DecisionCommitment,
            &ZoneId::from_bytes(zone),
            &Uuid::from_bytes(ledger),
        )
        .expect("derived");
    assert!(at(other, "v1").is_file());
    assert_ne!(*mine, *theirs);
    assert_ne!(std::fs::read(at(other, "v1")).expect("read"), held);
    // A new version mints another root beside the one before.
    let next = secrets(2)
        .distributed(
            TENANT,
            ZonePurpose::DecisionCommitment,
            &ZoneId::from_bytes(zone),
            &Uuid::from_bytes(ledger),
        )
        .expect("derived at v2");
    assert_ne!(*mine, *next);
    assert!(at(TENANT, "v1").is_file() && at(TENANT, "v2").is_file());
    // Removing a tenant removes its secrets whole, and none of another's.
    assert!(
        files::FileSpaceSecrets::open(&volume, SPACE)
            .expect("opened")
            .remove_tenant(other)
            .expect("removed")
    );
    assert!(!at(other, "v1").exists());
    assert_eq!(std::fs::read(at(TENANT, "v1")).expect("kept"), held);
}
