// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The import of a volume into PostgreSQL and S3 (iteration 03, WP-27.6): a ledger and the
//! archives of a zone, written as a volume kept them, read back through the stores
//! of this backend as they read on files.
//!
//! The tests need both servers, as `control_plane.rs` says, and are skipped without them.

#![allow(clippy::expect_used)]

use permguard_control_plane::catalog::archives::{ArchiveStore, FileArchives, Keeping, Requested};
use permguard_control_plane::catalog::imports::{ArchiveRecord, ArchivedLedger};
use permguard_control_plane::store::{FileObjectStore, LedgerStore, Ledgers as _, copy_objects};
use permguard_control_plane_postgres_s3::{PostgresArchives, PostgresLedgers};
use permguard_core::identifier::{HostId, LedgerId, ZoneId};
use permguard_host::operations::mutation::Applying;
use permguard_host_postgres::testing::{Cases, server};
use permguard_objects::object::Blob;
use permguard_s3::testing::scratch;

const ZONE: ZoneId = ZoneId::from_bytes([0xa1; 16]);
const LEDGER: LedgerId = LedgerId::from_bytes([0xb1; 16]);

fn temporary(name: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!(
        "permguard-control-import-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch");
    root
}

fn blob(text: &str) -> Vec<u8> {
    Blob {
        media_type: permguard_core::domains::media::POLICY_CEDAR.to_owned(),
        data: text.as_bytes().to_vec(),
    }
    .encode()
    .expect("a blob")
}

/// A ledger with objects, refs, one written before the transaction, statements, a root and a
/// transfer session: read back on PostgreSQL and S3 as the file backend held it.
#[test]
fn a_ledger_is_imported_as_it_was() {
    let test = "a_ledger_is_imported_as_it_was";
    let (Some(server), Some(bucket)) = (server(test), scratch(test)) else {
        return;
    };
    let root = temporary("ledger");
    let mutations =
        permguard_control_plane::store::testing::offline_ref_mutations(&root.join("volume"))
            .expect("the engine opens");
    let operate = |work: &mut dyn FnMut(&Applying<'_>)| {
        permguard_control_plane::store::testing::operation(&mutations, work);
    };
    let files = FileObjectStore::new(root.join("ledger"));
    let digests: Vec<_> = ["one", "two", "three"]
        .iter()
        .map(|text| files.put_object(&blob(text)).expect("landed").0)
        .collect();
    operate(&mut |applying| {
        files
            .update_ref(applying, "main", None, &digests[0])
            .expect("created");
    });
    let first = files.read_ref("main").expect("read").expect("held");
    let expected = permguard_notp::ExpectedRef {
        counter: first.counter,
        digest: permguard_control_plane::store::ref_digest(&first).expect("a digest"),
    };
    operate(&mut |applying| {
        files
            .update_ref(applying, "main", Some(&expected), &digests[1])
            .expect("moved");
    });
    files.write_signature("main", b"a statement").expect("kept");
    files.keep_roots(&[digests[2].clone()]).expect("kept");
    // A ref a build before the transaction wrote, and a transfer session, as files hold them.
    std::fs::write(
        root.join("ledger/refs/legacy"),
        format!(
            "{{\"version\":1,\"head\":\"{}\",\"counter\":4}}\n",
            digests[2]
        ),
    )
    .expect("written");
    std::fs::create_dir_all(root.join("ledger/transfers")).expect("a directory");
    std::fs::write(
        root.join("ledger/transfers")
            .join(format!("{}.cbor", "07".repeat(16))),
        b"a session",
    )
    .expect("written");

    let cases = Cases::with(server, &[permguard_control_plane::database::SCHEMA]);
    let ledgers = PostgresLedgers::new(
        cases.next(),
        bucket,
        permguard_host_core::ids::PlaneId::from_bytes([0x5c; 16]),
    );
    let target = ledgers.ledger(permguard_core::identifier::Tenant::Platform, ZONE, LEDGER);
    assert_eq!(copy_objects(&files, target.as_ref()).expect("copied"), 3);
    ledgers
        .import(
            permguard_core::identifier::Tenant::Platform,
            ZONE,
            LEDGER,
            &files.export().expect("exported"),
        )
        .expect("imported");
    for digest in &digests {
        assert_eq!(
            target.get_object(digest).expect("read"),
            files.get_object(digest).expect("read")
        );
    }
    assert_eq!(
        target.list_refs().expect("read"),
        files.list_refs().expect("read")
    );
    assert_eq!(target.list_refs().expect("read").len(), 2);
    for name in ["main", "legacy"] {
        assert_eq!(
            target.ref_operation(name).expect("read"),
            files.ref_operation(name).expect("read")
        );
    }
    assert_eq!(target.ref_operation("legacy").expect("read"), None);
    assert_eq!(
        target.read_signature("main").expect("read"),
        Some(b"a statement".to_vec())
    );
    assert_eq!(target.roots().expect("read"), files.roots().expect("read"));
    let sessions: Vec<(Vec<u8>, Vec<u8>)> = cases
        .current()
        .write(|unit| {
            Ok(unit
                .query(
                    "SELECT transfer_id, record FROM permguard_ledger_transfers",
                    &[],
                )?
                .into_iter()
                .map(|row| (row.get(0), row.get(1)))
                .collect())
        })
        .expect("read");
    assert_eq!(sessions, vec![(vec![7; 16], b"a session".to_vec())]);
    assert_eq!(target.verify_at_load().expect("verified"), 2);
    // The ref moves on from where it was: the counter follows the one carried.
    let held = target.read_ref("main").expect("read").expect("held");
    let expected = permguard_notp::ExpectedRef {
        counter: held.counter,
        digest: permguard_control_plane::store::ref_digest(&held).expect("a digest"),
    };
    cases.operate(
        permguard_control_plane::store::REFS_DOMAIN,
        &mut |applying| {
            target
                .update_ref(applying, "main", Some(&expected), &digests[2])
                .expect("moved");
        },
    );
    assert_eq!(
        target
            .read_ref("main")
            .expect("read")
            .expect("held")
            .counter,
        held.counter + 1
    );
    let _ = std::fs::remove_dir_all(root);
}

/// The archives of a zone, read back on PostgreSQL and S3 as the file backend held them.
#[test]
fn the_archives_of_a_zone_are_imported_as_they_were() {
    let test = "the_archives_of_a_zone_are_imported_as_they_were";
    let (Some(server), Some(bucket)) = (server(test), scratch(test)) else {
        return;
    };
    let root = temporary("archives");
    let files = FileArchives::new(&root);
    let record = |n: usize, name: &str| ArchiveRecord {
        id: format!("01c00000-0000-7000-8000-{n:012x}"),
        name: name.to_owned(),
        imported_at: 1_800_000_000,
        manifest_digest: format!("sha256:{}", "ab".repeat(32)),
        source_host_id: HostId::from_bytes([0x11; 16]),
        source_zone_id: ZoneId::parse("01d00000-0000-7000-8000-00000000000a").expect("a zone's id"),
        source_zone_name: "delivery".to_owned(),
        ledgers: vec![ArchivedLedger {
            id: LedgerId::parse("01d00000-0000-7000-8000-00000000000b").expect("a ledger's id"),
            name: "policies".to_owned(),
            refs: 1,
            objects: 2,
            statements: 1,
        }],
    };
    for (n, name) in [(1, "first"), (2, "second")] {
        let record = record(n, name);
        let asked = Requested {
            request_id: format!("request-{n}"),
            name: record.name.clone(),
            manifest_digest: record.manifest_digest.clone(),
        };
        assert_eq!(
            files
                .keep(
                    permguard_core::identifier::Tenant::Platform,
                    ZONE,
                    format!("archive {n}").as_bytes(),
                    &asked,
                    &record
                )
                .expect("kept"),
            Keeping::Kept
        );
    }
    let cases = Cases::with(server, &[permguard_control_plane::database::SCHEMA]);
    let target = PostgresArchives::new(
        cases.next(),
        bucket.clone(),
        permguard_host_core::ids::PlaneId::from_bytes([0x5c; 16]),
    );
    for (record, asked, archive) in files
        .export(permguard_core::identifier::Tenant::Platform, ZONE)
        .expect("exported")
    {
        assert_eq!(
            target
                .keep(
                    permguard_core::identifier::Tenant::Platform,
                    ZONE,
                    &archive,
                    &asked,
                    &record
                )
                .expect("kept"),
            Keeping::Kept
        );
        assert_eq!(
            bucket
                .get(
                    &format!(
                        "{}/tenants/platform/zones/{ZONE}/archives/{}",
                        permguard_host_core::ids::PlaneId::from_bytes([0x5c; 16]),
                        record.id
                    ),
                    1024
                )
                .expect("read"),
            Some(archive)
        );
    }
    let mut held = target
        .archived(permguard_core::identifier::Tenant::Platform, ZONE)
        .expect("read");
    held.sort_by(|left, right| left.id.cmp(&right.id));
    let mut kept = files
        .archived(permguard_core::identifier::Tenant::Platform, ZONE)
        .expect("read");
    kept.sort_by(|left, right| left.id.cmp(&right.id));
    assert_eq!(held, kept);
    assert_eq!(
        target
            .kept_by(
                permguard_core::identifier::Tenant::Platform,
                ZONE,
                "request-2"
            )
            .expect("read"),
        files
            .kept_by(
                permguard_core::identifier::Tenant::Platform,
                ZONE,
                "request-2"
            )
            .expect("read")
    );
    let _ = std::fs::remove_dir_all(root);
}
