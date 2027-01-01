// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! SEC-048 and ARCH-010 on `postgresql-s3` (`req1-iam-community.md` Resource profile; Release
//! gate): a resource the shared backend keeps, in a row or in an object, keeps the canonical
//! `profile/native` segment as any other part of it, and no table, column, key or prefix is a
//! profile. The same on a volume: `permguard-host` `holds::tests`.
//!
//! The tests need both servers, as `permguard_host_postgres::testing` and `permguard_s3::testing`
//! say, and are skipped without them.

#![allow(clippy::expect_used)]

use permguard_authority_plane::tokens::postgres::PostgresTokens;
use permguard_authority_plane::tokens::{TokenDraft, TokenStore as _};
use permguard_core::authz::{AuthorizationDetail, Selector};
use permguard_core::identifier::HostId;
use permguard_host::holds::{self, Deadline, HoldError, NewHold};
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::MutationError;
use permguard_host_core::ids::PlaneId;
use permguard_host_postgres::holds::PostgresHolds;
use permguard_host_postgres::testing::{engine, scratch_for, server};
use permguard_stream::engine::consumer::store::Runs as _;
use permguard_stream_postgres_s3::PostgresRuns;

const NOW: u64 = 1_800_000_000;
const ZONE: &str = "01a00000-0000-7000-8000-00000000000a";
const LEDGER: &str = "01a00000-0000-7000-8000-00000000000b";
/// The Control Plane's space whose runs and trails these are.
const SPACE: PlaneId = PlaneId::from_bytes([0x5c; 16]);
/// The Authority Plane's space whose tokens these are.
const AUTHORITY: PlaneId = PlaneId::from_bytes([0x4a; 16]);

fn ledger() -> String {
    format!("plane/control/tenant/platform/profile/native/zone/{ZONE}/ledger/{LEDGER}")
}

fn hold(resource: String) -> NewHold {
    NewHold {
        resource,
        owner: "legal@acme".to_owned(),
        reason: "litigation 2026-17".to_owned(),
        deadline: Deadline::Expires(NOW + 3_600),
    }
}

/// How many rows of `table` hold, in `column`, text that matches the regular expression `pattern`.
fn matching(
    database: &permguard_postgres::Database,
    table: &str,
    column: &str,
    pattern: &str,
) -> i64 {
    let statement = format!("SELECT count(*) FROM {table} WHERE {column}::text ~ $1");
    database
        .write(|unit| Ok(unit.query_one(statement.as_str(), &[&pattern])?.get(0)))
        .expect("read")
}

#[test]
fn sec_048_arch_010_every_persisted_resource_keeps_profile_native_on_postgresql_and_s3() {
    let test =
        "sec_048_arch_010_every_persisted_resource_keeps_profile_native_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), permguard_s3::testing::scratch(test)) else {
        return;
    };
    let scratch = scratch_for(
        &server,
        8,
        &permguard_cli::backend::OWNERS
            .iter()
            .map(|owner| owner.schema)
            .collect::<Vec<_>>(),
    );
    let database = (*scratch.database).clone();
    database
        .write(|unit| {
            unit.execute(
                "INSERT INTO permguard_spaces (plane_id, kind, identifier) VALUES ($1, $2, $3)",
                &[
                    &SPACE.as_bytes().as_slice(),
                    &"control-plane",
                    &"permguard://acme.com/global/eu-west-1/platform/control-plane/billing",
                ],
            )
        })
        .expect("a space");

    // A hold of the ledger, with its operation and its audit record in the Control Plane's trail.
    let mutations = engine(database.clone());
    let holds = PostgresHolds::new(database.clone());
    let added = holds::add(
        &mutations,
        &holds,
        Initiator::System("cli".to_owned()),
        hold(ledger()),
        NOW,
    )
    .expect("added");
    assert_eq!(added.resource, ledger());

    // A token whose element names the zone, as `/token` signs it.
    permguard_authority_plane::state::postgres::open_space(&database, &AUTHORITY)
        .expect("the space's rows");
    let selector = format!("plane/data/tenant/platform/profile/native/zone/{ZONE}/*");
    PostgresTokens::new(database.clone(), AUTHORITY)
        .issue(
            TokenDraft {
                subject: permguard_core::identifier::PermguardId::parse(
                    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders",
                )
                .expect("an identifier"),
                audience: permguard_core::identifier::PermguardId::parse(
                    "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
                )
                .expect("an identifier"),
                details: vec![AuthorizationDetail {
                    actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                    selector: Selector::parse(&selector).expect("a selector"),
                }],
                identity_source: Some("administration/acme-ca".to_owned()),
                anchor: Some("ab".repeat(32)),
                certificate: Some("x5t".to_owned()),
                key: Some("jkt".to_owned()),
                serial: None,
                source_subject: None,
                expires_at: NOW + 600,
                spent: None,
                seen: None,
            },
            NOW,
        )
        .expect("issued");

    // A consumer's run of the ledger: its rows by the tenant, its batch in the bucket.
    let runs = PostgresRuns::new(database.clone(), bucket.clone(), SPACE, "decisions/1");
    let component = format!(
        "tenants/platform/{}",
        permguard_host_core::x509::sha256_hex(ledger().as_bytes())
    );
    let mut run = runs
        .open(
            &component,
            HostId::from_bytes([0xb2; 16]),
            &"c3".repeat(16),
            true,
        )
        .expect("opened")
        .expect("created");
    run.append(1, b"a frame").expect("appended");
    run.publish("batches", "1-1.jws", b"a batch").expect("kept");

    // Every text the schema keeps: none names a zone without its profile, and each kept resource
    // and selector keeps `profile/native` whole.
    let columns: Vec<(String, String)> = database
        .write(|unit| {
            Ok(unit
                .query(
                    "SELECT table_name, column_name FROM information_schema.columns
                     WHERE table_schema = current_schema() AND table_name LIKE 'permguard_%'
                       AND data_type IN ('text', 'ARRAY', 'character varying')",
                    &[],
                )?
                .iter()
                .map(|row| (row.get(0), row.get(1)))
                .collect())
        })
        .expect("read");
    assert!(
        !columns.is_empty(),
        "the schema was read where the backend keeps it"
    );
    let mut native = std::collections::BTreeSet::new();
    for (table, column) in &columns {
        assert_eq!(
            matching(
                &database,
                table,
                column,
                "plane/(control|data)/tenant/[^/]+/zone/"
            ),
            0,
            "{table}.{column} keeps a zone without its profile"
        );
        assert_eq!(
            matching(&database, table, column, "/profile/(?!native/)"),
            0,
            "{table}.{column} keeps another profile"
        );
        if matching(&database, table, column, "/profile/native/zone/") > 0 {
            native.insert(format!("{table}.{column}"));
        }
    }
    for kept in [
        "permguard_holds.resource",
        "permguard_mutations.target",
        "permguard_authority_token_details.selector",
    ] {
        assert!(native.contains(kept), "{kept} keeps it whole: {native:?}");
    }
    // The audit records, canonical bytes: the hold's records name the ledger whole, and no
    // record names a zone without its profile.
    let recorded = |text: String| -> i64 {
        database
            .write(|unit| {
                Ok(unit
                    .query_one(
                        "SELECT count(*) FROM permguard_audit_records
                         WHERE position(convert_to($1, 'UTF8') IN record) > 0",
                        &[&text],
                    )?
                    .get(0))
            })
            .expect("read")
    };
    assert!(
        recorded(ledger()) > 0,
        "the hold's audit record keeps it whole"
    );
    assert_eq!(recorded(format!("tenant/platform/zone/{ZONE}")), 0);

    // No table, column, key or prefix is a profile.
    assert!(
        columns
            .iter()
            .all(|(table, column)| !table.contains("profile") && !column.contains("profile")),
        "{columns:?}"
    );
    let keys: Vec<String> = bucket
        .list("")
        .expect("listed")
        .into_iter()
        .map(|object| object.key)
        .collect();
    assert!(!keys.is_empty(), "the run's batch is in the bucket");
    for key in &keys {
        assert!(
            key.split('/')
                .all(|part| part != "profile" && part != "native"),
            "a profile prefix: {key}"
        );
    }

    // No profile where a zone follows, another profile, or `profile/*`: refused before any row.
    let held: i64 = database
        .write(|unit| {
            Ok(unit
                .query_one("SELECT count(*) FROM permguard_holds", &[])?
                .get(0))
        })
        .expect("read");
    for refused in [
        format!("plane/control/tenant/platform/zone/{ZONE}/ledger/{LEDGER}"),
        format!("plane/control/tenant/platform/profile/iam/zone/{ZONE}/ledger/{LEDGER}"),
        "plane/control/tenant/platform/profile/*".to_owned(),
    ] {
        let answer = holds::add(
            &mutations,
            &holds,
            Initiator::System("cli".to_owned()),
            hold(refused.clone()),
            NOW,
        );
        assert!(
            matches!(answer, Err(MutationError::Refused(HoldError::Invalid(_)))),
            "{refused}: {answer:?}"
        );
    }
    let after: i64 = database
        .write(|unit| {
            Ok(unit
                .query_one("SELECT count(*) FROM permguard_holds", &[])?
                .get(0))
        })
        .expect("read");
    assert_eq!(after, held, "a refused hold writes no row");
}

/// ARCH-010 on this backend: the resource profile is a namespace, never a storage dimension: no
/// table and no column of any owner's tables, the Host's and every Plane's, names a profile. That
/// the rows and objects which keep a selector or a resource keep it whole, `profile/native` inside
/// it, is asserted above.
#[test]
fn arch_010_no_table_or_column_is_a_profile_on_postgresql() {
    let Some(server) = server("arch_010_no_table_or_column_is_a_profile_on_postgresql") else {
        return;
    };
    let scratch = scratch_for(
        &server,
        8,
        &permguard_cli::backend::OWNERS
            .iter()
            .map(|owner| owner.schema)
            .collect::<Vec<_>>(),
    );
    let named: Vec<String> = scratch
        .database
        .write(|transaction| {
            Ok(transaction
                .query(
                    "SELECT table_name || '.' || column_name FROM information_schema.columns
                     WHERE table_schema = current_schema()
                       AND (table_name ILIKE '%profile%' OR column_name ILIKE '%profile%')",
                    &[],
                )?
                .iter()
                .map(|row| row.get(0))
                .collect())
        })
        .expect("read");
    assert!(named.is_empty(), "a profile dimension: {named:?}");
    let tables: i64 = scratch
        .database
        .write(|transaction| {
            Ok(transaction
                .query_one(
                    "SELECT count(*) FROM information_schema.tables
                     WHERE table_schema = current_schema() AND table_name LIKE 'permguard_%'",
                    &[],
                )?
                .get(0))
        })
        .expect("read");
    assert!(tables > 0, "the schema was read where the backend keeps it");
}
