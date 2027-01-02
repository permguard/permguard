// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The import of a volume's memberships and of its spaces' secrets into PostgreSQL: each reads back
//! through the store of this backend as it read on files.
//!
//! The tests need a server, as `permguard_host_postgres::testing` says, and are skipped without one.

#![allow(clippy::expect_used)]

use permguard_core::assurance::AssuranceProfile;
use permguard_core::identifier::{HostId, Uuid, ZoneId};
use permguard_host::membership::files::FileMembers;
use permguard_host::membership::store::{Doc, Listing, MemberStore};
use permguard_host::membership::zone::Receipt;
use permguard_host::secrets::files::FileSpaceSecrets;
use permguard_host::secrets::{KeyVersion, SpaceSecrets, ZonePurpose, ZoneTuple};
use permguard_host_core::storage::volume::Volume;
use permguard_host_postgres::testing::{Cases, server};
use permguard_membership_postgres::SCHEMA;
use permguard_membership_postgres::members::PostgresMembers;
use permguard_membership_postgres::space_secrets::PostgresSpaceSecrets;
use permguard_objects::cbor::{self, Value};

/// A volume of its own below the temporary directory, claimed, and its root.
fn claimed(name: &str) -> (std::path::PathBuf, Volume) {
    let root = std::env::temp_dir().join(format!(
        "permguard-import-memberships-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
    (root, volume)
}

fn item(text: &str, n: i64) -> Vec<u8> {
    cbor::encode(&Value::Array(vec![
        Value::Int(n),
        Value::Text(text.to_owned()),
    ]))
    .expect("an item encodes")
}

/// The memberships, every kind of document among them, read back on PostgreSQL as the file
/// backend held them.
#[test]
fn the_memberships_are_imported_as_they_were() {
    let Some(server) = server("the_memberships_are_imported_as_they_were") else {
        return;
    };
    let (root, volume) = claimed("members");
    let files = FileMembers::open(&volume, permguard_host::membership::sides::testing::SPACE)
        .expect("opens");
    const M: [u8; 16] = [0x21; 16];
    const OP: [u8; 16] = [0x31; 16];
    let task = "events.ship";
    let receipt = Receipt {
        epoch: 1,
        confirmed_at: 2,
        transcript_digest: [3; 32],
        tuples: Vec::new(),
        resource: "plane/control/tenant/platform/profile/native/zone/z1".to_owned(),
    }
    .encode()
    .expect("encodes");
    for seq in 1..=2 {
        files
            .append(seq, &item("entry", i64::try_from(seq).expect("small")))
            .expect("kept");
    }
    files.replace_summary(b"summary").expect("kept");
    files
        .keep_manifest(&M, 1, "d1", b"manifest 1")
        .expect("kept");
    files
        .keep_manifest(&M, 2, "d2", b"manifest 2")
        .expect("kept");
    let docs: Vec<(Doc<'_>, Vec<u8>)> = vec![
        (
            Doc::Lease {
                membership: &M,
                task,
            },
            b"lease".to_vec(),
        ),
        (
            Doc::Progress {
                membership: &M,
                task,
            },
            b"progress".to_vec(),
        ),
        (
            Doc::Session {
                membership: &M,
                task,
            },
            b"session".to_vec(),
        ),
        (
            Doc::ZoneReceipt {
                membership: &M,
                task,
                resource: "plane/control/tenant/platform/profile/native/zone/z1",
            },
            receipt.clone(),
        ),
        (
            Doc::ReplaySlot {
                membership: &M,
                task,
                slot: 7,
            },
            b"slot".to_vec(),
        ),
        (
            Doc::Verification { membership: &M },
            b"verification".to_vec(),
        ),
        (
            Doc::VerificationResult { operation: &OP },
            b"result".to_vec(),
        ),
    ];
    for (doc, bytes) in &docs {
        files.keep(doc, bytes).expect("kept");
    }

    let cases = Cases::with(server, &[SCHEMA]);
    let target = PostgresMembers::new(
        cases.next(),
        permguard_host::membership::sides::testing::SPACE,
    );
    let carried = files.copy_into(&target).expect("imported");
    // Two entries, the summary, two manifests, the documents.
    assert_eq!(carried, 2 + 1 + 2 + docs.len());
    assert_eq!(
        target.entries().expect("read"),
        files.entries().expect("read")
    );
    for (doc, bytes) in &docs {
        assert_eq!(target.doc(doc).expect("read").as_deref(), Some(&bytes[..]));
    }
    let receipts = target
        .list(&Listing::ZoneReceipts {
            membership: &M,
            task,
        })
        .expect("listed");
    assert_eq!(receipts.len(), 1);
    assert_eq!(receipts[0].bytes.as_deref().ok(), Some(&receipt[..]));
    // The next entry follows the last one carried.
    target.append(3, &item("entry", 3)).expect("follows");
    let _ = std::fs::remove_dir_all(root);
}

/// A space's secrets, by tenant, read back on PostgreSQL as the file backend held them.
#[test]
fn the_secrets_of_a_space_are_imported_as_they_were_on_postgresql() {
    let Some(server) = server("the_secrets_of_a_space_are_imported_as_they_were_on_postgresql")
    else {
        return;
    };
    let (root, volume) = claimed("secrets");
    let cases = Cases::with(server, &[SCHEMA]);
    let database = cases.next();

    // A space's secrets, by tenant: a zone root and a delivered key, sealed there for this Host.
    let space = permguard_host_core::ids::PlaneId::from_bytes([0xc1; 16]);
    let secrets = FileSpaceSecrets::open(&volume, space).expect("opens");
    let tenant = permguard_core::identifier::Tenant::Platform;
    let tuple = ZoneTuple {
        tenant,
        authority: HostId::from_bytes([1; 16]),
        zone: ZoneId::from_bytes([2; 16]),
        purpose: ZonePurpose::AuditPseudonym,
        scope: Uuid::from_bytes([2; 16]),
        version: KeyVersion::new(2).expect("a version"),
    };
    secrets.keep(&tuple, &[5; 32]).expect("kept");
    secrets
        .keep_root(tenant, KeyVersion::new(2).expect("a version"), &[6; 32])
        .expect("kept");
    let target =
        PostgresSpaceSecrets::new(database, permguard_host_postgres::testing::sealer(), space);
    for (tuple, key) in secrets.export_delivered().expect("exported") {
        target.keep(&tuple, &key).expect("kept");
    }
    for (tenant, version, root) in secrets.export_roots().expect("exported") {
        target.keep_root(tenant, version, &root).expect("kept");
    }
    assert_eq!(target.key(&tuple).expect("read").as_deref(), Some(&[5; 32]));
    assert_eq!(
        target
            .root(tenant, KeyVersion::new(2).expect("a version"))
            .expect("read")
            .as_deref(),
        Some(&[6; 32])
    );
    let _ = std::fs::remove_dir_all(root);
}
