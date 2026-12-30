// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;
use crate::catalog::Selector;
use crate::codes;

const UUID: &str = "0198f2aa-0000-7000-8000-000000000010";
const HOST: &str = "01a26437-4af8-7cdf-a862-9ef8d58f9abf";
/// An Account ID: 16 decimal digits, the first not `0`.
const ACCOUNT: &str = "1048293746102938";
const P: &str = "permguard://acme.com/global/eu-west-1/platform";

fn identifier(text: &str) -> PermguardId {
    PermguardId::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn reference(text: &str) -> Reference {
    Reference::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn account() -> Tenant {
    Tenant::Account(AccountId::parse(ACCOUNT).expect("an Account ID"))
}

fn reference_refused(text: &str) -> Reason {
    let error = Reference::parse(text).expect_err(text);
    assert_eq!(error.code(), codes::common::INVALID_ARGUMENT, "{text}");
    assert_eq!(error.expected(), Expected::Reference, "{text}");
    error.reason()
}

/// `named_tenant`: `platform` when the call names none; a refusal names `platform` or an Account
/// ID, `invalid_argument`.
/// `community_serves`: the four object kinds Community serves pass, and nothing else of a pool.
#[test]
fn community_serves_its_four_object_kinds_and_refuses_every_other() {
    for object_kind in ObjectKind::ALL {
        let checked = community_serves(Some(object_kind));
        if ObjectKind::COMMUNITY.contains(&object_kind) {
            assert!(checked.is_ok(), "{object_kind}");
        } else {
            let error = checked.expect_err("refused");
            assert_eq!(
                error.code(),
                codes::common::INVALID_ARGUMENT,
                "{object_kind}"
            );
            assert!(
                error.message().contains(&format!("`{object_kind}`")),
                "{}",
                error.message()
            );
        }
    }
    assert!(community_serves(None).is_ok(), "a Plane, a Host or a pool");
    let group = identifier(
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/group/admins",
    );
    assert!(community_serves(group.object_kind()).is_err());
}

#[test]
fn a_named_tenant_is_platform_when_left_out_and_refused_otherwise() {
    assert_eq!(named_tenant(None).expect("platform"), Tenant::Platform);
    assert_eq!(named_tenant(Some("")).expect("platform"), Tenant::Platform);
    assert_eq!(
        named_tenant(Some("platform")).expect("platform"),
        Tenant::Platform
    );
    assert_eq!(named_tenant(Some(ACCOUNT)).expect("an account"), account());
    for refused in ["administration", "application", UUID, "0104829374610293"] {
        let error = named_tenant(Some(refused)).expect_err(refused);
        assert_eq!(error.code(), codes::common::INVALID_ARGUMENT, "{refused}");
        assert_eq!(
            error.message(),
            format!(
                "`{refused}` is not a tenant: `platform` or an Account ID, exactly 16 decimal \
                 digits, the first not `0`"
            )
        );
    }
}

/// Every refused spelling of Canonical form, with the reason the specification gives.

#[test]
fn a_reference_reads_its_plane_tenant_zone_ledger_and_ref() {
    let text = format!(
        "{P}/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@main"
    );
    let parsed = reference(&text);
    assert_eq!(
        parsed.identifier(),
        &identifier(&format!("{P}/control-plane/billing"))
    );
    assert_eq!(parsed.tenant(), Tenant::Platform);
    assert_eq!(parsed.zone(), Some(&Selector::Name("delivery".to_owned())));
    assert_eq!(
        parsed.ledger(),
        Some(&Selector::Name("release-pipeline".to_owned()))
    );
    assert_eq!(parsed.ref_name(), Some("main"));
    assert_eq!(parsed.to_string(), text);

    // A tenant's first Control Plane is named like any other (D-019).
    let first = reference(&format!(
        "{P}/control-plane/default/tenants/{ACCOUNT}/profile/native/zones/invoices/ledgers/main@main"
    ));
    assert_eq!(
        first.identifier(),
        &identifier(&format!("{P}/control-plane/default"))
    );
    assert_eq!(first.tenant(), account());
    assert_eq!(first.ref_name(), Some("main"));

    let by_id = reference(&format!(
        "{P}/data-plane/billing-dp-01/tenants/{ACCOUNT}/profile/native/zones/{UUID}"
    ));
    assert_eq!(
        by_id.zone(),
        Some(&Selector::Id(ZoneId::parse(UUID).expect("a zone's id")))
    );
    assert_eq!(by_id.ledger(), None);

    for (text, kind, named) in [
        (
            format!("{P}/authority-plane/tenants/platform"),
            Kind::AuthorityPlane,
            false,
        ),
        (
            format!("{P}/audit-plane/default/tenants/platform"),
            Kind::AuditPlane,
            true,
        ),
        (
            format!("{P}/audit-plane/2027/tenants/{ACCOUNT}"),
            Kind::AuditPlane,
            true,
        ),
        (
            format!("{P}/inventory-plane/default/tenants/platform"),
            Kind::InventoryPlane,
            true,
        ),
        (
            format!("{P}/inventory-plane/2027/tenants/platform"),
            Kind::InventoryPlane,
            true,
        ),
        (
            format!("{P}/control-plane/default/tenants/platform"),
            Kind::ControlPlane,
            true,
        ),
        (
            format!("{P}/control-plane/billing/tenants/platform"),
            Kind::ControlPlane,
            true,
        ),
        (
            format!(
                "permguard://acme.com/global/eu-west-1/{ACCOUNT}/control-plane/orders/tenants/{ACCOUNT}"
            ),
            Kind::ControlPlane,
            true,
        ),
    ] {
        let parsed = reference(&text);
        assert_eq!(parsed.identifier().kind(), kind, "{text}");
        assert_eq!(parsed.identifier().name().is_some(), named, "{text}");
        assert_eq!(parsed.zone(), None, "{text}");
        assert_eq!(parsed.to_string(), text);
    }
}

#[test]
fn a_reference_follows_only_its_planes_grammar() {
    let cp = format!("{P}/control-plane/billing");
    let first = format!("{P}/control-plane");
    let dp = format!("{P}/data-plane/billing-dp-01");
    for (text, reason) in [
        (cp.clone(), Reason::Shape),
        (first.clone(), Reason::NameRequired),
        // Every Plane but the Authority Plane is named (D-019): `tenants` is never its name.
        (format!("{first}/tenants/platform"), Reason::TenantsName),
        (format!("{P}/audit-plane/tenants/platform"), Reason::TenantsName),
        (format!("{P}/inventory-plane/tenants/platform"), Reason::TenantsName),
        (format!("{cp}/tenants"), Reason::Shape),
        (format!("{cp}/tenants/billing"), Reason::Tenant),
        (format!("{cp}/tenants/application"), Reason::Tenant),
        (format!("{cp}/tenants/administration"), Reason::Tenant),
        (format!("{cp}/tenants/{UUID}"), Reason::Tenant),
        (format!("{cp}/tenants/0104829374610293"), Reason::Tenant),
        (format!("{cp}/tenants/platform/"), Reason::TrailingSlash),
        (format!("{cp}/tenants/platform/profile/native"), Reason::Shape),
        (format!("{cp}/tenants/platform/profile/native/zones/delivery@main"), Reason::Shape),
        (format!("{cp}/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@"), Reason::RefName),
        (format!("{cp}/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline@Main"), Reason::RefName),
        (format!("{cp}/tenants/platform/profile/native/zones/Delivery"), Reason::CatalogName),
        (format!("{cp}/tenants/platform/profile/native/zones/{}", UUID.to_uppercase()), Reason::CatalogName),
        (format!("{cp}/tenants/platform/profile/native/zones/delivery/ledgers/a.b"), Reason::CatalogName),
        (format!("{cp}/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline/more"), Reason::Shape),
        (format!("{dp}/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline"), Reason::Shape),
        (format!("{dp}/tenants/platform/profile/native/zones/delivery/ledgers/main@main"), Reason::Shape),
        (format!("{P}/data-plane/tenants/platform"), Reason::TenantsName),
        (format!("{P}/platform-plane/tenants/platform"), Reason::NotAPlane),
        (format!("{P}/tenant-plane/tenants/platform"), Reason::NotAPlane),
        (format!("{P}/host/{HOST}/tenants/platform"), Reason::NotAPlane),
        (format!("{P}/identity-pool/default/tenants/platform"), Reason::NotAPlane),
        (format!("{P}/identity-pool/default/identity/lucia"), Reason::NotAPlane),
        (
            format!("permguard://acme.com/global/eu-west-1/{ACCOUNT}/audit-plane/tenants/{ACCOUNT}"),
            Reason::PlatformKind,
        ),
        // References of before: the Plane without its tenant, refused for it.
        (
            "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/native/zones/delivery".to_owned(),
            Reason::NoTenant,
        ),
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application".to_owned(),
            Reason::NoTenant,
        ),
        (
            "permguard://acme.com/global/eu-west-1/audit-plane/tenants/administration".to_owned(),
            Reason::NoTenant,
        ),
    ] {
        assert_eq!(reference_refused(&text), reason, "{text}");
    }
}

/// A reference is no identifier: the parser refuses it wherever an identifier is expected, and an
/// identifier or a prefix is never a reference.
#[test]
fn a_reference_is_never_an_identifier_nor_the_reverse() {
    for text in [
        format!(
            "{P}/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release-pipeline"
        ),
        format!("{P}/control-plane/default/tenants/platform/profile/native/zones/delivery"),
        format!("{P}/audit-plane/default/tenants/platform"),
        format!("{P}/authority-plane/tenants/platform"),
    ] {
        reference(&text);
        assert!(PermguardId::parse(&text).is_err(), "{text}");
        assert!(PermguardIdPrefix::parse(&text).is_err(), "{text}");
    }
    for text in [
        format!("{P}/control-plane/billing"),
        format!("{P}/control-plane/default"),
        format!("{P}/identity-pool/default/identity/lucia"),
    ] {
        identifier(&text);
        assert!(Reference::parse(&text).is_err(), "{text}");
    }
}

/// SEC-048: a reference naming another resource profile than `native` is refused, never read as
/// native.
#[test]
fn sec_048_a_reference_with_another_profile_is_refused() {
    for plane in ["control-plane/billing", "control-plane/default"] {
        for profile in ["iam", "Native", "NATIVE", "native2"] {
            let text = format!("{P}/{plane}/tenants/platform/profile/{profile}/zones/delivery");
            assert_eq!(reference_refused(&text), Reason::ProfileOther, "{text}");
        }
    }
}

/// SEC-048: a zone without the profile before it is malformed, never read as the native zone.
#[test]
fn sec_048_a_reference_without_a_profile_where_a_zone_follows_is_refused() {
    for plane in [
        "control-plane/billing",
        "control-plane/default",
        "data-plane/billing-dp-01",
    ] {
        let text = format!("{P}/{plane}/tenants/platform/zones/delivery");
        assert_eq!(reference_refused(&text), Reason::ProfileRequired, "{text}");
    }
    let ledger = format!(
        "{P}/control-plane/billing/tenants/platform/zones/delivery/ledgers/release-pipeline"
    );
    assert_eq!(reference_refused(&ledger), Reason::ProfileRequired);
}

/// SEC-048: a profile is named or left out, never matched.
#[test]
fn sec_048_a_reference_with_profile_wildcard_is_refused() {
    for tail in [
        "profile/*/zones/delivery",
        "profile/*",
        "profile/native/zones/*",
    ] {
        let text = format!("{P}/control-plane/billing/tenants/platform/{tail}");
        assert_eq!(reference_refused(&text), Reason::Wildcard, "{text}");
    }
}

/// SEC-048: only a Control or Data Plane takes a profile; the Authority, Audit and Inventory Planes
/// stop at the tenant.
#[test]
fn sec_048_a_profile_below_a_plane_without_zones_is_refused() {
    for plane in [
        "authority-plane",
        "audit-plane/default",
        "audit-plane/2027",
        "inventory-plane/default",
    ] {
        let text = format!("{P}/{plane}/tenants/platform/profile/native/zones/delivery");
        assert_eq!(reference_refused(&text), Reason::ProfileNotHere, "{text}");
    }
}

/// SEC-048: a reference has one canonical form, written as it is read, with `profile/native`
/// between the tenant and the zone; the identifier part carries no profile.
#[test]
fn sec_048_a_reference_has_one_canonical_form_written_and_read_the_same() {
    for text in [
        format!("{P}/control-plane/billing/tenants/platform/profile/native/zones/delivery"),
        format!(
            "{P}/control-plane/billing/tenants/platform/profile/native/zones/delivery/ledgers/release_pipeline@feature/login"
        ),
        format!(
            "{P}/control-plane/default/tenants/platform/profile/native/zones/delivery/ledgers/release_pipeline@main"
        ),
        format!("{P}/data-plane/billing-dp-01/tenants/{ACCOUNT}/profile/native/zones/{UUID}"),
    ] {
        let parsed = reference(&text);
        let written = parsed.to_string();
        assert_eq!(written, text);
        assert_eq!(reference(&written), parsed);
        let identifier = parsed.identifier().to_string();
        assert!(!identifier.contains("profile"), "{identifier}");
        assert!(written.contains("/profile/native/zones/"), "{written}");
    }
}

/// SEC-048: workload and pool object identifiers carry no profile: one with a profile segment is
/// refused.
#[test]
fn sec_048_an_identifier_carries_no_profile() {
    for text in [
        format!("{P}/control-plane/billing/profile/native"),
        format!("{P}/control-plane/default/profile/native"),
        format!("{P}/identity-pool/default/profile/native/identity/lucia"),
        format!("{P}/identity-pool/default/identity/lucia/profile/native"),
    ] {
        assert!(PermguardId::parse(&text).is_err(), "{text}");
    }
}

#[test]
fn a_refused_reference_is_never_quoted_back_whole() {
    let long = "x".repeat(MAX_BYTES + 1);
    let error = Reference::parse(&long).expect_err("refused");
    assert_eq!(
        error.to_string(),
        "a reference of 2049 bytes is refused: it is longer than 2048 bytes"
    );
}

/// A principal of type `administration` is an identity or a workload of that type, never an
/// application, a Host or a Plane.
#[test]
fn an_administration_principal_is_an_identity_or_a_workload_of_that_type() {
    let administration = Some(TenantType::Administration);
    assert!(administration_principal(
        administration,
        Some(ObjectKind::Identity)
    ));
    assert!(administration_principal(
        administration,
        Some(ObjectKind::Workload)
    ));
    assert!(!administration_principal(
        administration,
        Some(ObjectKind::Application)
    ));
    assert!(!administration_principal(administration, None));
    assert!(!administration_principal(
        Some(TenantType::Application),
        Some(ObjectKind::Identity)
    ));
}

/// WP-11 (fresh eyes 6): a reference that names a ledger and no ref is given one, and written by
/// `Reference` itself; a ref it names stays; one without a ledger, or a ref that is no ref's name,
/// is given none.
#[test]
fn a_reference_with_a_ledger_takes_a_ref_when_it_names_none() {
    let cp = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
    let ledger = format!("{cp}/tenants/platform/profile/native/zones/delivery/ledgers/release");
    assert_eq!(
        reference(&ledger)
            .or_ref("main")
            .map(|named| named.to_string()),
        Some(format!("{ledger}@main"))
    );
    assert_eq!(
        reference(&format!("{ledger}@v2"))
            .or_ref("main")
            .map(|named| named.to_string()),
        Some(format!("{ledger}@v2"))
    );
    assert_eq!(
        reference(&format!("{cp}/tenants/platform")).or_ref("main"),
        None
    );
    assert_eq!(reference(&ledger).or_ref("no ref"), None);
}
