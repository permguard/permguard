// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;
use crate::catalog::Selector;

const UUID: &str = "0198f2aa-0000-7000-8000-000000000010";
const HOST: &str = "01a26437-4af8-7cdf-a862-9ef8d58f9abf";

fn identifier(text: &str) -> Identifier {
    Identifier::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn prefix(text: &str) -> Prefix {
    Prefix::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn reference(text: &str) -> Reference {
    Reference::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

/// The refusal of `text` as an identifier, checked for its code.
fn identifier_refused(text: &str) -> Reason {
    let error = Identifier::parse(text).expect_err(text);
    assert_eq!(error.code(), codes::common::INVALID_ARGUMENT, "{text}");
    assert_eq!(error.expected(), Expected::Identifier, "{text}");
    error.reason()
}

fn prefix_refused(text: &str) -> Reason {
    let error = Prefix::parse(text).expect_err(text);
    assert_eq!(error.code(), codes::common::INVALID_ARGUMENT, "{text}");
    error.reason()
}

fn reference_refused(text: &str) -> Reason {
    let error = Reference::parse(text).expect_err(text);
    assert_eq!(error.code(), codes::common::INVALID_ARGUMENT, "{text}");
    assert_eq!(error.expected(), Expected::Reference, "{text}");
    error.reason()
}

/// An identifier's path after its region, with the kind, tenant, principal and name it reads as.
type Case = (
    String,
    Kind,
    Option<Tenant>,
    Option<Principal>,
    Option<&'static str>,
);

#[test]
fn every_kind_reads_with_its_parts_and_writes_back_the_same() {
    let cases: [Case; 13] = [
        (
            "platform-plane".into(),
            Kind::PlatformPlane,
            None,
            None,
            None,
        ),
        (
            "authority-plane".into(),
            Kind::AuthorityPlane,
            None,
            None,
            None,
        ),
        ("audit-plane".into(), Kind::AuditPlane, None, None, None),
        (
            "audit-plane/2027".into(),
            Kind::AuditPlane,
            None,
            None,
            Some("2027"),
        ),
        (
            "inventory-plane".into(),
            Kind::InventoryPlane,
            None,
            None,
            None,
        ),
        ("tenant-plane".into(), Kind::TenantPlane, None, None, None),
        (
            "control-plane/billing".into(),
            Kind::ControlPlane,
            None,
            None,
            Some("billing"),
        ),
        (
            "data-plane/billing-dp-01".into(),
            Kind::DataPlane,
            None,
            None,
            Some("billing-dp-01"),
        ),
        (format!("host/{HOST}"), Kind::Host, None, None, Some(HOST)),
        (
            "application/orders".into(),
            Kind::Application,
            None,
            None,
            Some("orders"),
        ),
        (
            "application/tenants/application/invoices".into(),
            Kind::Application,
            Some(Tenant::Application),
            None,
            Some("invoices"),
        ),
        (
            "authority-plane/tenants/administration/identity/mario".into(),
            Kind::AuthorityPlane,
            Some(Tenant::Administration),
            Some(Principal::Identity),
            Some("mario"),
        ),
        (
            format!("authority-plane/tenants/{UUID}/workload/billing"),
            Kind::AuthorityPlane,
            Some(Tenant::Id(Uuid::parse(UUID).expect("a UUID"))),
            Some(Principal::Workload),
            Some("billing"),
        ),
    ];
    for (path, kind, tenant, principal, name) in cases {
        let text = format!("permguard://acme.com/global/eu-west-1/{path}");
        let parsed = identifier(&text);
        assert_eq!(parsed.org().as_str(), "acme.com");
        assert_eq!(parsed.partition(), Partition::Global);
        assert_eq!(parsed.region().as_str(), "eu-west-1");
        assert_eq!(parsed.kind(), kind, "{text}");
        assert_eq!(parsed.tenant(), tenant, "{text}");
        assert_eq!(parsed.principal(), principal, "{text}");
        assert_eq!(parsed.name().map(Segment::as_str), name, "{text}");
        assert_eq!(parsed.to_string(), text);
    }
}

#[test]
fn a_dedicated_partition_is_a_uuid_and_global_is_a_name() {
    let text = format!("permguard://acme.com/{UUID}/eu-west-1/control-plane/billing");
    let parsed = identifier(&text);
    assert_eq!(
        parsed.partition(),
        Partition::Id(Uuid::parse(UUID).expect("a UUID"))
    );
    assert_eq!(parsed.to_string(), text);
    for refused in ["Global", "dedicated", &UUID.to_uppercase()] {
        assert_eq!(
            identifier_refused(&format!(
                "permguard://acme.com/{refused}/eu-west-1/control-plane/billing"
            )),
            Reason::Partition,
            "{refused}"
        );
    }
}

/// Every refused spelling of Canonical form, with the reason the specification gives.
#[test]
fn the_refused_spellings_of_the_canonical_form_are_refused_for_their_reason() {
    for (text, reason) in [
        (
            "permguard://ACME.com/global/eu-west-1/control-plane/billing",
            Reason::Org,
        ),
        (
            "permguard://acme.com/%67lobal/eu-west-1/control-plane/billing",
            Reason::Encoded,
        ),
        (
            "permguard://acme.com/*/eu-west-1/control-plane/billing",
            Reason::Wildcard,
        ),
        (
            "permguard://acme.com/global/eu-west-1//control-plane/billing",
            Reason::EmptySegment,
        ),
        (
            "permguard://acme.com:443/global/eu-west-1/control-plane/billing",
            Reason::Org,
        ),
        (
            "permguard://acme.com/global/eu-west-1/control-plane/billing/",
            Reason::TrailingSlash,
        ),
        (
            "permguard://acme.com/global/eu-west-1/application/tenants",
            Reason::TenantsName,
        ),
        (
            "permguard://acme.com/global/eu-west-1/application/tenants/administration/orders",
            Reason::AdministrationApplication,
        ),
        (
            "permguard://acme.com/global/eu-west-1/data-plane",
            Reason::NameRequired,
        ),
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/billing",
            Reason::NameRefused,
        ),
        (
            "permguard://acme.com/global/eu-west-1/database/orders",
            Reason::Kind,
        ),
    ] {
        assert_eq!(identifier_refused(text), reason, "{text}");
    }
}

#[test]
fn other_spellings_are_refused_never_normalised() {
    let long = format!(
        "permguard://acme.com/global/eu-west-1/control-plane/{}",
        "b".repeat(MAX_BYTES)
    );
    for (text, reason) in [
        (long.as_str(), Reason::TooLong),
        (
            "PERMGUARD://acme.com/global/eu-west-1/control-plane/billing",
            Reason::Scheme,
        ),
        (
            "https://acme.com/global/eu-west-1/control-plane/billing",
            Reason::Scheme,
        ),
        (
            "permguard://mario@acme.com/global/eu-west-1/control-plane/billing",
            Reason::Org,
        ),
        (
            "permguard://acme.com./global/eu-west-1/control-plane/billing",
            Reason::Org,
        ),
        (
            "permguard://10.0.0.1/global/eu-west-1/control-plane/billing",
            Reason::Org,
        ),
        (
            "permguard://acme_corp.com/global/eu-west-1/control-plane/billing",
            Reason::Org,
        ),
        (
            "permguard://acme.com/global/eu-west-1/control-plane/billing?view=1",
            Reason::QueryOrFragment,
        ),
        (
            "permguard://acme.com/global/eu-west-1/control-plane/billing#top",
            Reason::QueryOrFragment,
        ),
        (
            "permguard://acme.com/global/eu-west-1/control-plane/Billing",
            Reason::Segment,
        ),
        (
            "permguard://acme.com/global/eu-west-1/control-plane/-billing",
            Reason::Segment,
        ),
        (
            "permguard://acme.com/global/eu-west-1/control-plane/..",
            Reason::Segment,
        ),
        (
            "permguard://acme.com/global/./control-plane/billing",
            Reason::Segment,
        ),
        (
            "permguard://acme.com/global/eu-west-1/control-plane/b\u{ef}lling",
            Reason::Segment,
        ),
        ("permguard://acme.com", Reason::Shape),
        ("permguard://acme.com/global/eu-west-1", Reason::Shape),
        (
            "permguard://acme.com/global/eu-west-1/control-plane/tenants",
            Reason::TenantsName,
        ),
        (
            "permguard://acme.com/global/eu-west-1/platform-plane/main",
            Reason::NameRefused,
        ),
        (
            "permguard://acme.com/global/eu-west-1/tenant-plane/main",
            Reason::NameRefused,
        ),
        (
            "permguard://acme.com/global/eu-west-1/host/host-01",
            Reason::HostName,
        ),
        (
            "permguard://acme.com/global/eu-west-1/audit-plane/2027/more",
            Reason::Shape,
        ),
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application",
            Reason::Shape,
        ),
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/billing/identity/mario",
            Reason::Tenant,
        ),
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/person/lucia",
            Reason::Principal,
        ),
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/client/ci",
            Reason::Principal,
        ),
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/billing",
            Reason::Principal,
        ),
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/tenants",
            Reason::TenantsName,
        ),
    ] {
        assert_eq!(identifier_refused(text), reason, "{text}");
    }
    let upper_host = format!(
        "permguard://acme.com/global/eu-west-1/host/{}",
        HOST.to_uppercase()
    );
    assert_eq!(identifier_refused(&upper_host), Reason::HostName);
}

/// The kind `application` is the fourth segment, the tenant `application` follows `tenants/`:
/// the parser never confuses them.
#[test]
fn the_kind_application_and_the_tenant_application_are_never_confused() {
    let parsed = identifier(
        "permguard://acme.com/global/eu-west-1/application/tenants/application/invoices",
    );
    assert_eq!(parsed.kind(), Kind::Application);
    assert_eq!(parsed.tenant(), Some(Tenant::Application));
    let platform = identifier("permguard://acme.com/global/eu-west-1/application/application");
    assert_eq!(platform.kind(), Kind::Application);
    assert_eq!(platform.tenant(), None);
    assert_eq!(platform.name().map(Segment::as_str), Some("application"));
}

/// `…/audit-plane` beside `…/audit-plane/2027`: two Audit Planes.
#[test]
fn an_audit_plane_and_its_successor_are_two_identifiers() {
    let first = identifier("permguard://acme.com/global/eu-west-1/audit-plane");
    let successor = identifier("permguard://acme.com/global/eu-west-1/audit-plane/2027");
    assert_ne!(first, successor);
    assert_eq!(first.name(), None);
    assert_eq!(successor.name().map(Segment::as_str), Some("2027"));
}

#[test]
fn each_kind_owns_its_port_and_its_naming() {
    let expected = [
        (
            Kind::PlatformPlane,
            "platform-plane",
            Some(11443),
            Naming::Never,
        ),
        (
            Kind::AuthorityPlane,
            "authority-plane",
            Some(8443),
            Naming::Never,
        ),
        (
            Kind::AuditPlane,
            "audit-plane",
            Some(9443),
            Naming::Successor,
        ),
        (
            Kind::InventoryPlane,
            "inventory-plane",
            Some(10443),
            Naming::Successor,
        ),
        (
            Kind::ControlPlane,
            "control-plane",
            Some(6443),
            Naming::Always,
        ),
        (Kind::DataPlane, "data-plane", Some(7443), Naming::Always),
        (Kind::Host, "host", None, Naming::Always),
        (Kind::Application, "application", None, Naming::Always),
        (Kind::TenantPlane, "tenant-plane", None, Naming::Never),
        (
            Kind::InfrastructureHost,
            "infrastructure-host",
            None,
            Naming::Always,
        ),
    ];
    assert_eq!(Kind::ALL.len(), expected.len());
    for (kind, text, port, naming) in expected {
        assert_eq!(Kind::parse(text), Some(kind));
        assert_eq!(kind.as_str(), text);
        assert_eq!(kind.port(), port, "{text}");
        assert_eq!(kind.naming(), naming, "{text}");
    }
}

#[test]
fn a_prefix_covers_whole_segments_below_it_and_never_part_of_a_name() {
    let data_planes = prefix("permguard://acme.com/global/eu-west-1/data-plane/");
    assert!(data_planes.covers(&identifier(
        "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01"
    )));
    assert!(!data_planes.covers(&identifier(
        "permguard://acme.com/global/eu-west-1/control-plane/billing"
    )));
    assert!(!data_planes.covers(&identifier(
        "permguard://acme.com/global/us-east-1/data-plane/billing-dp-01"
    )));
    assert!(!data_planes.covers(&identifier(
        "permguard://acme.org/global/eu-west-1/data-plane/billing-dp-01"
    )));

    // `tenant/app` never contains `tenant/application2`, and a prefix covers only what lies below.
    let invoices = identifier(&format!(
        "permguard://acme.com/global/eu-west-1/application/tenants/{UUID}/invoices"
    ));
    assert!(
        prefix(&format!(
            "permguard://acme.com/global/eu-west-1/application/tenants/{UUID}/"
        ))
        .covers(&invoices)
    );
    assert!(
        !prefix("permguard://acme.com/global/eu-west-1/application/tenants/application/")
            .covers(&invoices)
    );
    assert!(
        !prefix("permguard://acme.com/global/eu-west-1/authority-plane/").covers(&identifier(
            "permguard://acme.com/global/eu-west-1/authority-plane"
        ))
    );
    assert!(prefix("permguard://acme.com/global/eu-west-1/authority-plane/").covers(&identifier(
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/lucia"
    )));
    assert!(
        prefix("permguard://acme.com/global/eu-west-1/audit-plane/").covers(&identifier(
            "permguard://acme.com/global/eu-west-1/audit-plane/2027"
        ))
    );

    let partition = prefix("permguard://acme.com/global/");
    assert!(partition.segments().is_empty());
    assert!(partition.covers(&identifier(
        "permguard://acme.com/global/eu-west-1/authority-plane"
    )));
    assert!(!partition.covers(&identifier(&format!(
        "permguard://acme.com/{UUID}/eu-west-1/authority-plane"
    ))));
}

#[test]
fn a_prefix_writes_back_the_same() {
    for text in [
        "permguard://acme.com/global/".to_owned(),
        "permguard://acme.com/global/eu-west-1/".to_owned(),
        "permguard://acme.com/global/eu-west-1/host/".to_owned(),
        "permguard://acme.com/global/eu-west-1/application/tenants/".to_owned(),
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/workload/"
            .to_owned(),
        format!("permguard://acme.com/{UUID}/eu-west-1/control-plane/"),
    ] {
        assert_eq!(prefix(&text).to_string(), text);
    }
}

#[test]
fn a_prefix_that_covers_no_identifier_or_is_spelled_otherwise_is_refused() {
    for (text, reason) in [
        (
            "permguard://acme.com/global/eu-west-1/data-plane",
            Reason::MissingSlash,
        ),
        ("permguard://acme.com", Reason::MissingSlash),
        ("permguard://acme.com/", Reason::Shape),
        (
            "permguard://acme.com/global/eu-west-1/data-plane/*",
            Reason::Wildcard,
        ),
        (
            "permguard://acme.com/global/eu-west-1//",
            Reason::EmptySegment,
        ),
        (
            "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01/",
            Reason::CoversNothing,
        ),
        (
            "permguard://acme.com/global/eu-west-1/platform-plane/",
            Reason::CoversNothing,
        ),
        (
            "permguard://acme.com/global/eu-west-1/tenant-plane/",
            Reason::CoversNothing,
        ),
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/billing/",
            Reason::CoversNothing,
        ),
        (
            "permguard://acme.com/global/eu-west-1/control-plane/tenants/",
            Reason::CoversNothing,
        ),
        (
            "permguard://acme.com/global/eu-west-1/database/",
            Reason::Kind,
        ),
        (
            "permguard://acme.com/global/eu-west-1/Data-plane/",
            Reason::Segment,
        ),
        ("permguard://acme.com/Global/", Reason::Partition),
        (
            "permguard://acme.com/global/eu-west-1/application/tenants/administration/",
            Reason::AdministrationApplication,
        ),
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/mario/",
            Reason::CoversNothing,
        ),
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/billing/",
            Reason::Tenant,
        ),
    ] {
        assert_eq!(prefix_refused(text), reason, "{text}");
    }
}

#[test]
fn a_reference_reads_its_plane_tenant_zone_ledger_and_ref() {
    let text = "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline@main";
    let parsed = reference(text);
    assert_eq!(
        parsed.identifier(),
        &identifier("permguard://acme.com/global/eu-west-1/control-plane/billing")
    );
    assert_eq!(parsed.tenant(), Tenant::Application);
    assert_eq!(parsed.zone(), Some(&Selector::Name("delivery".to_owned())));
    assert_eq!(
        parsed.ledger(),
        Some(&Selector::Name("release-pipeline".to_owned()))
    );
    assert_eq!(parsed.ref_name(), Some("main"));
    assert_eq!(parsed.to_string(), text);

    let by_id = reference(&format!(
        "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01/tenants/{UUID}/profile/native/zones/{UUID}"
    ));
    assert_eq!(by_id.zone(), Some(&Selector::Id(UUID.to_owned())));
    assert_eq!(by_id.ledger(), None);

    for (text, kind) in [
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application",
            Kind::AuthorityPlane,
        ),
        (
            "permguard://acme.com/global/eu-west-1/audit-plane/tenants/administration",
            Kind::AuditPlane,
        ),
        (
            "permguard://acme.com/global/eu-west-1/audit-plane/2027/tenants/application",
            Kind::AuditPlane,
        ),
        (
            "permguard://acme.com/global/eu-west-1/inventory-plane/tenants/application",
            Kind::InventoryPlane,
        ),
        (
            "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application",
            Kind::ControlPlane,
        ),
    ] {
        let parsed = reference(text);
        assert_eq!(parsed.identifier().kind(), kind, "{text}");
        assert_eq!(parsed.zone(), None, "{text}");
        assert_eq!(parsed.to_string(), text);
    }
}

#[test]
fn a_reference_follows_only_its_planes_grammar() {
    const CP: &str = "permguard://acme.com/global/eu-west-1/control-plane/billing";
    const DP: &str = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01";
    for (text, reason) in [
        (CP.to_owned(), Reason::Shape),
        (format!("{CP}/tenants"), Reason::Shape),
        (format!("{CP}/tenants/billing"), Reason::Tenant),
        (format!("{CP}/tenants/application/"), Reason::TrailingSlash),
        (format!("{CP}/tenants/application/profile/native"), Reason::Shape),
        (format!("{CP}/tenants/application/profile/native/zones/delivery@main"), Reason::Shape),
        (format!("{CP}/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline@"), Reason::RefName),
        (format!("{CP}/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline@Main"), Reason::RefName),
        (format!("{CP}/tenants/application/profile/native/zones/Delivery"), Reason::CatalogName),
        (format!("{CP}/tenants/application/profile/native/zones/{}", UUID.to_uppercase()), Reason::CatalogName),
        (format!("{CP}/tenants/application/profile/native/zones/delivery/ledgers/a.b"), Reason::CatalogName),
        (format!("{CP}/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline/more"), Reason::Shape),
        (format!("{DP}/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline"), Reason::Shape),
        (
            "permguard://acme.com/global/eu-west-1/control-plane/tenants/application".to_owned(),
            Reason::TenantsName,
        ),
        (
            "permguard://acme.com/global/eu-west-1/platform-plane/tenants/application".to_owned(),
            Reason::NotAPlane,
        ),
        (format!("permguard://acme.com/global/eu-west-1/host/{HOST}/tenants/application"), Reason::NotAPlane),
        (
            "permguard://acme.com/global/eu-west-1/application/orders/tenants/application".to_owned(),
            Reason::NotAPlane,
        ),
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/lucia".to_owned(),
            Reason::Shape,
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
        "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/native/zones/delivery/ledgers/release-pipeline",
        "permguard://acme.com/global/eu-west-1/audit-plane/tenants/application",
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application",
    ] {
        reference(text);
        assert!(Identifier::parse(text).is_err(), "{text}");
        assert!(Prefix::parse(text).is_err(), "{text}");
    }
    for text in [
        "permguard://acme.com/global/eu-west-1/control-plane/billing",
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/lucia",
    ] {
        identifier(text);
        assert!(Reference::parse(text).is_err(), "{text}");
    }
}

/// SEC-048: a reference naming another resource profile than `native` is refused, never read as
/// native.
#[test]
fn sec_048_a_reference_with_another_profile_is_refused() {
    for profile in ["iam", "Native", "NATIVE", "native2"] {
        let text = format!(
            "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/{profile}/zones/delivery"
        );
        assert_eq!(reference_refused(&text), Reason::ProfileOther, "{text}");
    }
}

/// SEC-048: a zone without the profile before it is malformed, never read as the native zone.
#[test]
fn sec_048_a_reference_without_a_profile_where_a_zone_follows_is_refused() {
    for plane in ["control-plane/billing", "data-plane/billing-dp-01"] {
        let text = format!(
            "permguard://acme.com/global/eu-west-1/{plane}/tenants/application/zones/delivery"
        );
        assert_eq!(reference_refused(&text), Reason::ProfileRequired, "{text}");
    }
    let ledger = "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/zones/delivery/ledgers/release-pipeline";
    assert_eq!(reference_refused(ledger), Reason::ProfileRequired);
}

/// SEC-048: a profile is named or left out, never matched.
#[test]
fn sec_048_a_reference_with_profile_wildcard_is_refused() {
    for tail in [
        "profile/*/zones/delivery",
        "profile/*",
        "profile/native/zones/*",
    ] {
        let text = format!(
            "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/{tail}"
        );
        assert_eq!(reference_refused(&text), Reason::Wildcard, "{text}");
    }
}

/// SEC-048: only a Control or Data Plane takes a profile; the Authority, Audit and Inventory Planes
/// stop at the tenant.
#[test]
fn sec_048_a_profile_below_a_plane_without_zones_is_refused() {
    for plane in [
        "authority-plane",
        "audit-plane",
        "audit-plane/2027",
        "inventory-plane",
    ] {
        let text = format!(
            "permguard://acme.com/global/eu-west-1/{plane}/tenants/application/profile/native/zones/delivery"
        );
        assert_eq!(reference_refused(&text), Reason::ProfileNotHere, "{text}");
    }
}

/// SEC-048: a reference has one canonical form, written as it is read, with `profile/native`
/// between the tenant and the zone; the identifier part carries no profile.
#[test]
fn sec_048_a_reference_has_one_canonical_form_written_and_read_the_same() {
    for text in [
        "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/native/zones/delivery".to_owned(),
        "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/application/profile/native/zones/delivery/ledgers/release_pipeline@feature/login".to_owned(),
        format!("permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01/tenants/application/profile/native/zones/{UUID}"),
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

/// SEC-048: workload and principal identifiers carry no profile: one with a profile segment is
/// refused.
#[test]
fn sec_048_an_identifier_carries_no_profile() {
    for text in [
        "permguard://acme.com/global/eu-west-1/control-plane/billing/profile/native",
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/profile/native/identity/lucia",
        "permguard://acme.com/global/eu-west-1/application/tenants/application/profile/native/invoices",
    ] {
        identifier_refused(text);
    }
}

#[test]
fn a_refusal_names_what_was_expected_and_why() {
    let error =
        Identifier::parse("permguard://acme.com/global/eu-west-1/data-plane").expect_err("refused");
    assert_eq!(
        error.to_string(),
        "`permguard://acme.com/global/eu-west-1/data-plane` is not an identifier: a Control Plane, \
         a Data Plane, a Host or an application always has a name"
    );
    let long = "x".repeat(MAX_BYTES + 1);
    let error = Reference::parse(&long).expect_err("refused");
    assert_eq!(
        error.to_string(),
        "a reference of 2049 bytes is refused: it is longer than 2048 bytes"
    );
}
