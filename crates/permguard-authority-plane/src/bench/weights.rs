// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a tenant's Identity Sources weigh together, at the bounds of each: a change past what the
//! store takes at once is refused for what it is, and nothing of it is written; an export its own
//! `apply` would not write is refused (`req1-iam-community.md` Register the CA as an Identity
//! Source, Bounds).

#![allow(clippy::expect_used, clippy::panic)]

use super::*;
use crate::identity_sources::settings::MAX_CRLS;

/// Sources of `platform` as heavy as one may be, every CRL it may hold near its bound: three of
/// them pass what one change of a volume takes.
const HEAVY: usize = 3;

/// Trusts [`HEAVY`] sources, `heavy-0` and on, each written in a change of its own.
fn trust_heavy(bench: &Bench) {
    let crl = bench.ca.crl_pem_listing(12_400);
    let crls: Vec<_> = vec![serde_json::json!({ "pem": crl }); MAX_CRLS];
    for at in 0..HEAVY {
        let mut source = x509_source(Tenant::Platform, &format!("heavy-{at}"), &bench.ca);
        source
            .settings
            .insert("crl".to_owned(), crls.clone().into());
        bench.trust(&source);
    }
}

fn exported(bench: &Bench) -> Result<IdentitySourcesDocument, Refusal> {
    bench
        .authority
        .export_identity_sources(&operator(), "platform", Some("administration"))
}

/// How many records the changes of the sources of `platform` of type `administration` left.
fn recorded(bench: &Bench) -> usize {
    bench
        .recorded(
            "plane/authority",
            crate::identity_sources::actions::RECORDED,
        )
        .len()
}

/// The states of the heavy sources, in order.
fn states(bench: &Bench) -> Vec<SourceState> {
    bench
        .authority
        .identity_sources()
        .of_tenant(Tenant::Platform)
        .expect("read")
        .into_iter()
        .filter(|source| source.name.starts_with("heavy-"))
        .map(|source| source.state)
        .collect()
}

/// D-050: a document without the heavy sources, applied with `prune`, retires them in one change,
/// past what one change of a volume takes. It is refused for what it is, `invalid_argument` and
/// never `unavailable`, with what it weighs, the bound and the way out, its dry run alike;
/// nothing is written, no record nor revision; in two, as the refusal says, it is made.
#[test]
fn a_prune_past_what_one_change_takes_is_refused_and_writes_nothing() {
    let bench = bench("heavy-prune");
    let mut kept = exported(&bench).expect("exported");
    kept.revision = None;
    trust_heavy(&bench);
    let sources = bench.authority.identity_sources();
    let revision = sources.revision().expect("read");
    let records = recorded(&bench);
    let prune = |document: &IdentitySourcesDocument, dry_run: bool| {
        bench.authority.apply_identity_sources(
            &operator(),
            "platform",
            ApplyIdentitySources {
                dry_run,
                ..apply(document.clone(), true)
            },
        )
    };
    for dry_run in [false, true] {
        let refused = prune(&kept, dry_run).expect_err("past one change");
        assert_eq!(
            refused.code(),
            codes::common::INVALID_ARGUMENT,
            "{refused:?}"
        );
        let said = refused.message();
        assert!(
            said.contains("16777216 bytes") && said.contains("in two"),
            "{said}"
        );
    }
    assert_eq!(states(&bench), [SourceState::Active; HEAVY]);
    assert_eq!(sources.revision().expect("read"), revision);
    assert_eq!(recorded(&bench), records, "no record of a change not made");

    // In two: the first keeps one of those it would retire.
    let mut first = kept.clone();
    first.identity_sources.push(
        bench
            .authority
            .get_identity_source(&operator(), "platform", "heavy-0")
            .expect("read")
            .identity_source,
    );
    for document in [&first, &kept] {
        prune(document, false).expect("within one change");
    }
    assert_eq!(states(&bench), [SourceState::Retired; HEAVY]);
}

/// D-053: a source is recorded whole, its certificates with it, so one the audit trail has no room
/// for is refused for what it is, `invalid_argument` and never `unavailable`, with what weighs, the
/// bound and the way out, its dry run alike; nothing is written, no record nor revision. Divided in
/// two, as the refusal says, it is written.
fn a_source_its_record_has_no_room_for_is_refused_and_writes_nothing() {
    let bench = bench("heavy-record");
    // As heavy as CAs with RSA keys of 4096 bits: the name is in a certificate twice.
    let cas: Vec<Ca> = (0..14)
        .map(|at| Ca::new(&format!("{at:0>1000}"), None))
        .collect();
    let holding = |name: &str, cas: &[Ca]| {
        let pem: String = cas.iter().map(Ca::pem).collect();
        source_body(
            name,
            "x509",
            serde_json::json!({ "anchor": { "pem": pem } }),
        )
    };
    let sources = bench.authority.identity_sources();
    let (revision, records) = (sources.revision().expect("read"), recorded(&bench));
    let applying = |dry_run: bool| {
        let mut document = exported(&bench).expect("exported");
        document.revision = None;
        document.identity_sources.push(holding("heavy", &cas));
        bench
            .authority
            .apply_identity_sources(
                &operator(),
                "platform",
                ApplyIdentitySources {
                    dry_run,
                    ..apply(document, false)
                },
            )
            .expect_err("past its record")
    };
    let created = bench
        .authority
        .create_identity_source(&operator(), "platform", write(holding("heavy", &cas)))
        .expect_err("past its record");
    for refused in [created, applying(true), applying(false)] {
        assert_eq!(
            refused.code(),
            codes::common::INVALID_ARGUMENT,
            "{refused:?}"
        );
        let said = refused.message();
        for told in ["`heavy`", "30720 bytes", "`anchor`", "between two sources"] {
            assert!(said.contains(told), "{told}: {said}");
        }
    }
    assert_eq!(sources.revision().expect("read"), revision);
    assert_eq!(recorded(&bench), records, "no record of a change not made");

    for (name, cas) in [("heavy-1", &cas[..7]), ("heavy-2", &cas[7..])] {
        bench
            .authority
            .create_identity_source(&operator(), "platform", write(holding(name, cas)))
            .expect("within its record");
    }
}

#[test]
fn a_source_its_record_has_no_room_for_is_refused_and_writes_nothing_on_a_volume() {
    a_source_its_record_has_no_room_for_is_refused_and_writes_nothing();
}

#[test]
fn a_source_its_record_has_no_room_for_is_refused_and_writes_nothing_on_postgresql() {
    on_postgresql(
        "a_source_its_record_has_no_room_for_is_refused_and_writes_nothing_on_postgresql",
        a_source_its_record_has_no_room_for_is_refused_and_writes_nothing,
    );
}

/// On `postgresql-s3`, which bounds no change, the same prune is one change.
#[test]
fn a_heavy_prune_is_one_change_on_postgresql() {
    on_postgresql("a_heavy_prune_is_one_change_on_postgresql", || {
        let bench = bench("heavy-prune-postgresql");
        let mut kept = exported(&bench).expect("exported");
        kept.revision = None;
        trust_heavy(&bench);
        bench
            .authority
            .apply_identity_sources(&operator(), "platform", apply(kept, true))
            .expect("one change");
        assert_eq!(states(&bench), [SourceState::Retired; HEAVY]);
    });
}

/// Under dual control no plan is made for a change past what the store takes at once: nobody
/// approves what would then be refused.
#[test]
fn no_plan_is_made_for_a_change_past_what_one_change_takes() {
    let bench = bench_with(
        "heavy-plan",
        AssuranceProfile::Regulated,
        Authorization::permissive(),
    );
    let mut kept = exported(&bench).expect("exported");
    kept.revision = None;
    trust_heavy(&bench);
    let refused = bench
        .authority
        .apply_identity_sources(&operator(), "platform", apply(kept, true))
        .expect_err("past one change");
    assert_eq!(
        refused.code(),
        codes::common::INVALID_ARGUMENT,
        "{refused:?}"
    );
}

/// D-050: an export the store would not take back at once is refused `export_too_large`, saying
/// what it weighs, the bound and that no setting raises it: the Identity Sources of a tenant and
/// its identities alike. Each of them is still read on its own.
#[test]
fn an_export_past_what_the_store_takes_at_once_is_refused() {
    let bench = bench("heavy-export");
    let refused = |refusal: Refusal| {
        assert_eq!(refusal.code(), codes::iam::EXPORT_TOO_LARGE, "{refusal:?}");
        let said = refusal.message();
        assert!(
            said.contains("16777216 bytes") && said.contains("no setting"),
            "{said}"
        );
    };
    exported(&bench).expect("the sources as the bench starts");
    trust_heavy(&bench);
    refused(exported(&bench).expect_err("past one change"));
    bench
        .authority
        .get_identity_source(&operator(), "platform", "heavy-0")
        .expect("read on its own");

    let identities = || {
        bench
            .authority
            .export_identities(&operator(), Tenant::Platform)
    };
    identities().expect("the identities as the bench starts");
    for host in [CP, DP] {
        bench.seed(Identity {
            description: "-".repeat(9 * 1024 * 1024),
            ..identity(host, &[])
        });
    }
    refused(identities().expect_err("past one change"));
}
