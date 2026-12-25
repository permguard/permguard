// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;
use crate::catalog::Selector;

const UUID: &str = "0198f2aa-0000-7000-8000-000000000010";
const HOST: &str = "01a26437-4af8-7cdf-a862-9ef8d58f9abf";
/// An Account ID: 16 decimal digits, the first not `0`.
const ACCOUNT: &str = "1048293746102938";
/// A pool and an object id as Enterprise writes them: UUIDs v7.
const POOL_V7: &str = "019b0001-7a12-7e34-b567-89abcdef0001";
const OBJECT_V7: &str = "019a695a-cda9-7e60-8988-cb07a0e0ae04";
const P: &str = "permguard://acme.com/global/eu-west-1/platform";

fn identifier(text: &str) -> Identifier {
    Identifier::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn prefix(text: &str) -> Prefix {
    Prefix::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn reference(text: &str) -> Reference {
    Reference::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn account() -> Tenant {
    Tenant::Account(AccountId::parse(ACCOUNT).expect("an Account ID"))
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
    assert_eq!(error.expected(), Expected::Prefix, "{text}");
    error.reason()
}

fn reference_refused(text: &str) -> Reason {
    let error = Reference::parse(text).expect_err(text);
    assert_eq!(error.code(), codes::common::INVALID_ARGUMENT, "{text}");
    assert_eq!(error.expected(), Expected::Reference, "{text}");
    error.reason()
}

/// An identifier's path after its region, with the tenant, kind, name and object it reads as.
struct Case {
    path: String,
    tenant: Tenant,
    kind: Kind,
    name: Option<&'static str>,
    object: Option<(ObjectKind, &'static str)>,
}

fn case(path: &str, kind: Kind, name: Option<&'static str>) -> Case {
    Case {
        path: path.to_owned(),
        tenant: Tenant::Platform,
        kind,
        name,
        object: None,
    }
}

fn pool_object(object_kind: ObjectKind, id: &'static str) -> Case {
    Case {
        path: format!("platform/identity-pool/default/{object_kind}/{id}"),
        tenant: Tenant::Platform,
        kind: Kind::IdentityPool,
        name: Some("default"),
        object: Some((object_kind, id)),
    }
}

#[test]
fn every_kind_reads_with_its_parts_and_writes_back_the_same() {
    let cases = [
        case("platform/platform-plane", Kind::PlatformPlane, None),
        case("platform/authority-plane", Kind::AuthorityPlane, None),
        case("platform/audit-plane", Kind::AuditPlane, None),
        case("platform/audit-plane/2027", Kind::AuditPlane, Some("2027")),
        case("platform/inventory-plane", Kind::InventoryPlane, None),
        case(
            "platform/inventory-plane/2027",
            Kind::InventoryPlane,
            Some("2027"),
        ),
        case("platform/tenant-plane", Kind::TenantPlane, None),
        case("platform/control-plane", Kind::ControlPlane, None),
        case(
            "platform/control-plane/billing",
            Kind::ControlPlane,
            Some("billing"),
        ),
        case(
            "platform/data-plane/default",
            Kind::DataPlane,
            Some("default"),
        ),
        case(
            "platform/data-plane/billing-dp-01",
            Kind::DataPlane,
            Some("billing-dp-01"),
        ),
        case(&format!("platform/host/{HOST}"), Kind::Host, Some(HOST)),
        case(
            &format!("platform/infrastructure-host/{HOST}"),
            Kind::InfrastructureHost,
            Some(HOST),
        ),
        case(
            "platform/identity-pool/default",
            Kind::IdentityPool,
            Some("default"),
        ),
        pool_object(ObjectKind::Identity, "mario"),
        pool_object(ObjectKind::Workload, "billing"),
        pool_object(ObjectKind::Application, "orders"),
        pool_object(ObjectKind::IdentitySource, "acme-ca"),
        Case {
            path: format!("{ACCOUNT}/control-plane"),
            tenant: account(),
            kind: Kind::ControlPlane,
            name: None,
            object: None,
        },
        Case {
            path: format!("{ACCOUNT}/data-plane/orders-dp-01"),
            tenant: account(),
            kind: Kind::DataPlane,
            name: Some("orders-dp-01"),
            object: None,
        },
        Case {
            path: format!("{ACCOUNT}/identity-pool/{POOL_V7}/identity/{OBJECT_V7}"),
            tenant: account(),
            kind: Kind::IdentityPool,
            name: Some(POOL_V7),
            object: Some((ObjectKind::Identity, OBJECT_V7)),
        },
    ];
    for case in cases {
        let text = format!("permguard://acme.com/global/eu-west-1/{}", case.path);
        let parsed = identifier(&text);
        assert_eq!(parsed.org().as_str(), "acme.com");
        assert_eq!(parsed.partition(), Partition::Global);
        assert_eq!(parsed.region().as_str(), "eu-west-1");
        assert_eq!(parsed.tenant(), case.tenant, "{text}");
        assert_eq!(parsed.kind(), case.kind, "{text}");
        assert_eq!(parsed.name().map(Segment::as_str), case.name, "{text}");
        let pool = (case.kind == Kind::IdentityPool)
            .then_some(case.name)
            .flatten();
        assert_eq!(parsed.pool().map(Segment::as_str), pool, "{text}");
        assert_eq!(
            parsed.object_kind(),
            case.object.map(|(kind, _)| kind),
            "{text}"
        );
        assert_eq!(
            parsed.object_id().map(Segment::as_str),
            case.object.map(|(_, id)| id),
            "{text}"
        );
        assert_eq!(parsed.to_string(), text);
        assert_eq!(identifier(&parsed.to_string()), parsed);
    }
}

#[test]
fn a_dedicated_partition_is_a_uuid_and_global_is_a_name() {
    let text = format!("permguard://acme.com/{UUID}/eu-west-1/platform/control-plane/billing");
    let parsed = identifier(&text);
    assert_eq!(
        parsed.partition(),
        Partition::Id(Uuid::parse(UUID).expect("a UUID"))
    );
    assert_eq!(parsed.to_string(), text);
    for refused in ["Global", "dedicated", &UUID.to_uppercase()] {
        assert_eq!(
            identifier_refused(&format!(
                "permguard://acme.com/{refused}/eu-west-1/platform/control-plane/billing"
            )),
            Reason::Partition,
            "{refused}"
        );
    }
}

/// A tenant is `platform` or an Account ID, in one spelling: 16 decimal digits, the first not `0`.
#[test]
fn a_tenant_is_platform_or_an_account_id_in_one_spelling() {
    assert_eq!(Tenant::parse("platform"), Some(Tenant::Platform));
    assert_eq!(Tenant::parse(ACCOUNT), Some(account()));
    assert_eq!(account().to_string(), ACCOUNT);
    assert_eq!(
        Tenant::parse("1000000000000000")
            .map(|t| t.to_string())
            .as_deref(),
        Some("1000000000000000")
    );
    assert_eq!(
        Tenant::parse("9999999999999999")
            .map(|t| t.to_string())
            .as_deref(),
        Some("9999999999999999")
    );
    for refused in [
        "",
        "Platform",
        "PLATFORM",
        "administration",
        "application",
        UUID,
        "104829374610293",
        "10482937461029381",
        "0104829374610293",
        "104829374610293a",
        "+104829374610293",
        "-104829374610293",
        " 104829374610293",
        "1048293746102938 ",
        "１048293746102938",
    ] {
        assert_eq!(Tenant::parse(refused), None, "{refused:?}");
    }
    // Serialised and read back in the one spelling; any other refused.
    let json = serde_json::to_string(&account()).expect("serialised");
    assert_eq!(json, format!("\"{ACCOUNT}\""));
    assert_eq!(
        serde_json::from_str::<Tenant>(&json).expect("read back"),
        account()
    );
    assert_eq!(
        serde_json::to_string(&Tenant::Platform).expect("serialised"),
        "\"platform\""
    );
    let error = serde_json::from_str::<Tenant>("\"application\"").expect_err("refused");
    assert!(
        error.to_string().contains("`platform` or an Account ID"),
        "{error}"
    );
}

/// `Tenant::named`: `platform` when the call names none; a refusal names `platform` or an Account
/// ID, `invalid_argument`.
#[test]
fn a_named_tenant_is_platform_when_left_out_and_refused_otherwise() {
    assert_eq!(Tenant::named(None).expect("platform"), Tenant::Platform);
    assert_eq!(Tenant::named(Some("")).expect("platform"), Tenant::Platform);
    assert_eq!(
        Tenant::named(Some("platform")).expect("platform"),
        Tenant::Platform
    );
    assert_eq!(Tenant::named(Some(ACCOUNT)).expect("an account"), account());
    for refused in ["administration", "application", UUID, "0104829374610293"] {
        let error = Tenant::named(Some(refused)).expect_err(refused);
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
fn the_refused_spellings_of_the_canonical_form_are_refused_for_their_reason() {
    for (text, reason) in [
        (
            "permguard://ACME.com/global/eu-west-1/platform/control-plane/billing".to_owned(),
            Reason::Org,
        ),
        (
            "permguard://acme.com/%67lobal/eu-west-1/platform/control-plane/billing".to_owned(),
            Reason::Encoded,
        ),
        (
            "permguard://acme.com/*/eu-west-1/platform/control-plane/billing".to_owned(),
            Reason::Wildcard,
        ),
        (
            "permguard://acme.com/global/eu-west-1//platform/control-plane/billing".to_owned(),
            Reason::EmptySegment,
        ),
        (
            "permguard://acme.com:443/global/eu-west-1/platform/control-plane/billing".to_owned(),
            Reason::Org,
        ),
        (format!("{P}/control-plane/billing/"), Reason::TrailingSlash),
        (
            "permguard://acme.com/global/eu-west-1/control-plane/billing".to_owned(),
            Reason::NoTenant,
        ),
        (
            "permguard://acme.com/global/eu-west-1/acme/control-plane/billing".to_owned(),
            Reason::Tenant,
        ),
        (
            "permguard://acme.com/global/eu-west-1/0104829374610293/control-plane".to_owned(),
            Reason::Tenant,
        ),
        (format!("{P}/control-plane/tenants"), Reason::TenantsName),
        (format!("{P}/data-plane"), Reason::NameRequired),
        (format!("{P}/authority-plane/billing"), Reason::NameRefused),
        (format!("{P}/identity-pool"), Reason::PoolRequired),
        (
            format!("{P}/identity-pool/default/identity"),
            Reason::ObjectIdRequired,
        ),
        (
            format!("{P}/identity-pool/default/client/ci"),
            Reason::ObjectKind,
        ),
        (
            format!("{P}/data-plane/billing-dp-01/identity/mario"),
            Reason::ObjectOutsidePool,
        ),
        (format!("{P}/database/orders"), Reason::Kind),
    ] {
        assert_eq!(identifier_refused(&text), reason, "{text}");
    }
}

/// An Account ID has exactly 16 decimal digits, the first not `0`.
#[test]
fn an_account_id_of_another_length_or_with_another_character_is_refused() {
    for tenant in [
        "104829374610293",
        "10482937461029381",
        "0104829374610293",
        "104829374610293a",
        "104829374610293A",
        "administration",
        UUID,
    ] {
        let text = format!("permguard://acme.com/global/eu-west-1/{tenant}/control-plane");
        assert_eq!(identifier_refused(&text), Reason::Tenant, "{text}");
    }
    // `application` was a kind before Permguard IDs: refused as that form.
    assert_eq!(
        identifier_refused("permguard://acme.com/global/eu-west-1/application/control-plane"),
        Reason::NoTenant
    );
}

/// The Planes one per partition and the Hosts are `platform`'s: under an Account ID they are
/// refused; a Control Plane, a Data Plane and an identity pool are of their tenant.
#[test]
fn a_kind_only_platform_runs_is_refused_under_an_account_id() {
    for kind in [
        "platform-plane".to_owned(),
        "authority-plane".to_owned(),
        "audit-plane".to_owned(),
        "inventory-plane".to_owned(),
        "tenant-plane".to_owned(),
        format!("host/{HOST}"),
        format!("infrastructure-host/{HOST}"),
    ] {
        let text = format!("permguard://acme.com/global/eu-west-1/{ACCOUNT}/{kind}");
        assert_eq!(identifier_refused(&text), Reason::PlatformKind, "{text}");
    }
    for kind in [
        "control-plane",
        "control-plane/orders",
        "data-plane/orders-dp-01",
        "identity-pool/default",
        "identity-pool/default/application/invoices",
    ] {
        let text = format!("permguard://acme.com/global/eu-west-1/{ACCOUNT}/{kind}");
        assert_eq!(identifier(&text).tenant(), account(), "{text}");
    }
}

/// Every identifier of the form before Permguard IDs is refused at parse time, never read,
/// converted or kept as a fallback.
#[test]
fn every_identifier_of_before_is_refused_for_its_reason() {
    const BEFORE: &str = "permguard://acme.com/global/eu-west-1";
    for (text, reason) in [
        (format!("{BEFORE}/platform-plane"), Reason::NoTenant),
        (format!("{BEFORE}/authority-plane"), Reason::NoTenant),
        (format!("{BEFORE}/audit-plane"), Reason::NoTenant),
        (format!("{BEFORE}/audit-plane/2027"), Reason::NoTenant),
        (format!("{BEFORE}/inventory-plane"), Reason::NoTenant),
        (format!("{BEFORE}/tenant-plane"), Reason::NoTenant),
        (format!("{BEFORE}/control-plane/billing"), Reason::NoTenant),
        (
            format!("{BEFORE}/data-plane/billing-dp-01"),
            Reason::NoTenant,
        ),
        (format!("{BEFORE}/host/{HOST}"), Reason::NoTenant),
        (
            format!("{BEFORE}/infrastructure-host/{HOST}"),
            Reason::NoTenant,
        ),
        (format!("{BEFORE}/application/orders"), Reason::NoTenant),
        (
            format!("{BEFORE}/application/tenants/application/invoices"),
            Reason::NoTenant,
        ),
        (
            format!("{BEFORE}/application/tenants/{UUID}/invoices"),
            Reason::NoTenant,
        ),
        (
            format!("{BEFORE}/authority-plane/tenants/administration/identity/mario"),
            Reason::NoTenant,
        ),
        (
            format!("{BEFORE}/authority-plane/tenants/application/workload/billing"),
            Reason::NoTenant,
        ),
        (
            format!("{BEFORE}/authority-plane/tenants/{UUID}/identity/anna"),
            Reason::NoTenant,
        ),
        (
            "permguard://cluster.local/global/default/control-plane/local".to_owned(),
            Reason::NoTenant,
        ),
        // The tenants of before in the fourth segment are no tenant.
        (
            format!("{BEFORE}/administration/control-plane"),
            Reason::Tenant,
        ),
        (format!("{BEFORE}/{UUID}/control-plane"), Reason::Tenant),
        // The principal paths of before under a Plane of the new grammar.
        (
            format!("{P}/authority-plane/tenants/administration/identity/mario"),
            Reason::NameRefused,
        ),
        (format!("{P}/application/orders"), Reason::Kind),
    ] {
        assert_eq!(identifier_refused(&text), reason, "{text}");
    }
}

#[test]
fn other_spellings_are_refused_never_normalised() {
    let long = format!("{P}/control-plane/{}", "b".repeat(MAX_BYTES));
    for (text, reason) in [
        (long, Reason::TooLong),
        (
            "PERMGUARD://acme.com/global/eu-west-1/platform/control-plane/billing".to_owned(),
            Reason::Scheme,
        ),
        (
            "https://acme.com/global/eu-west-1/platform/control-plane/billing".to_owned(),
            Reason::Scheme,
        ),
        (
            "permguard://mario@acme.com/global/eu-west-1/platform/control-plane/billing".to_owned(),
            Reason::Org,
        ),
        (
            "permguard://acme.com./global/eu-west-1/platform/control-plane/billing".to_owned(),
            Reason::Org,
        ),
        (
            "permguard://10.0.0.1/global/eu-west-1/platform/control-plane/billing".to_owned(),
            Reason::Org,
        ),
        (
            "permguard://acme_corp.com/global/eu-west-1/platform/control-plane/billing".to_owned(),
            Reason::Org,
        ),
        (
            format!("{P}/control-plane/billing?view=1"),
            Reason::QueryOrFragment,
        ),
        (
            format!("{P}/control-plane/billing#top"),
            Reason::QueryOrFragment,
        ),
        (format!("{P}/control-plane/Billing"), Reason::Segment),
        (format!("{P}/control-plane/-billing"), Reason::Segment),
        (format!("{P}/control-plane/.."), Reason::Segment),
        (
            "permguard://acme.com/global/./platform/control-plane/billing".to_owned(),
            Reason::Segment,
        ),
        (format!("{P}/control-plane/b\u{ef}lling"), Reason::Segment),
        ("permguard://acme.com".to_owned(), Reason::Shape),
        (
            "permguard://acme.com/global/eu-west-1".to_owned(),
            Reason::Shape,
        ),
        (P.to_owned(), Reason::Shape),
        (
            "permguard://acme.com/global/eu-west-1/Platform/control-plane".to_owned(),
            Reason::Tenant,
        ),
        (format!("{P}/platform-plane/main"), Reason::NameRefused),
        (format!("{P}/tenant-plane/main"), Reason::NameRefused),
        (format!("{P}/host"), Reason::NameRequired),
        (format!("{P}/infrastructure-host"), Reason::NameRequired),
        (format!("{P}/host/host-01"), Reason::HostName),
        (
            format!("{P}/infrastructure-host/infra-01"),
            Reason::HostName,
        ),
        (format!("{P}/audit-plane/2027/more"), Reason::Shape),
        (format!("{P}/audit-plane/tenants"), Reason::TenantsName),
        (format!("{P}/control-plane/billing/extra"), Reason::Shape),
        (format!("{P}/identity-pool/tenants"), Reason::TenantsName),
        (format!("{P}/identity-pool/Default"), Reason::Segment),
        (
            format!("{P}/identity-pool/default/identity/tenants"),
            Reason::TenantsName,
        ),
        (
            format!("{P}/identity-pool/default/identity/Mario"),
            Reason::Segment,
        ),
        (
            format!("{P}/identity-pool/default/identity/mario/more"),
            Reason::Shape,
        ),
        (
            format!("{P}/identity-pool/default/Identity/mario"),
            Reason::ObjectKind,
        ),
        // Enterprise's object kinds are not Community's (D-017).
        (
            format!("{P}/identity-pool/default/group/admins"),
            Reason::ObjectKind,
        ),
        (
            format!("{P}/identity-pool/default/role/reader"),
            Reason::ObjectKind,
        ),
        (
            format!("{P}/identity-pool/default/service-account/billing"),
            Reason::ObjectKind,
        ),
        (
            format!("{P}/identity-pool/default/person/lucia"),
            Reason::ObjectKind,
        ),
        (
            format!("{P}/identity-pool/default/workload"),
            Reason::ObjectIdRequired,
        ),
        (
            format!("{P}/identity-pool/default/identity-source"),
            Reason::ObjectIdRequired,
        ),
        (
            format!("{P}/control-plane/billing/workload/ci"),
            Reason::ObjectOutsidePool,
        ),
        (
            format!("{P}/authority-plane/identity/mario"),
            Reason::NameRefused,
        ),
    ] {
        assert_eq!(identifier_refused(&text), reason, "{text}");
    }
    let upper_host = format!("{P}/host/{}", HOST.to_uppercase());
    assert_eq!(identifier_refused(&upper_host), Reason::HostName);
}

/// The object kind `application` follows `identity-pool/{pool}/`; the type `application` is an
/// identity record's and never in an identifier: the parser never confuses the two, nor reads
/// `application` as a kind or a tenant.
#[test]
fn the_object_kind_application_is_never_a_kind_nor_a_tenant() {
    let parsed = identifier(&format!(
        "{P}/identity-pool/default/application/application"
    ));
    assert_eq!(parsed.tenant(), Tenant::Platform);
    assert_eq!(parsed.kind(), Kind::IdentityPool);
    assert_eq!(parsed.object_kind(), Some(ObjectKind::Application));
    assert_eq!(parsed.object_id().map(Segment::as_str), Some("application"));
    assert_eq!(Kind::parse("application"), None);
    assert_eq!(Tenant::parse("application"), None);
}

/// `identity` and `workload` are the principals; an application and an Identity Source are not.
#[test]
fn the_object_kinds_and_which_are_principals() {
    let expected = [
        (ObjectKind::Identity, "identity", true),
        (ObjectKind::Workload, "workload", true),
        (ObjectKind::Application, "application", false),
        (ObjectKind::IdentitySource, "identity-source", false),
    ];
    assert_eq!(ObjectKind::ALL.len(), expected.len());
    for (kind, text, principal) in expected {
        assert_eq!(ObjectKind::parse(text), Some(kind));
        assert_eq!(kind.as_str(), text);
        assert_eq!(kind.is_principal(), principal, "{text}");
    }
}

/// `…/audit-plane` beside `…/audit-plane/2027`: two Audit Planes; `…/control-plane` beside
/// `…/control-plane/billing`: a tenant's first and a further Control Plane.
#[test]
fn a_first_plane_and_one_after_it_are_two_identifiers() {
    for (first, after, name) in [
        ("audit-plane", "audit-plane/2027", "2027"),
        ("inventory-plane", "inventory-plane/2027", "2027"),
        ("control-plane", "control-plane/billing", "billing"),
    ] {
        let first = identifier(&format!("{P}/{first}"));
        let after = identifier(&format!("{P}/{after}"));
        assert_ne!(first, after);
        assert_eq!(first.kind(), after.kind());
        assert_eq!(first.name(), None);
        assert_eq!(after.name().map(Segment::as_str), Some(name));
    }
}

#[test]
fn each_kind_owns_its_port_its_naming_and_its_tenants() {
    let expected = [
        (
            Kind::PlatformPlane,
            "platform-plane",
            Some(11443),
            Naming::Never,
            true,
        ),
        (
            Kind::AuthorityPlane,
            "authority-plane",
            Some(8443),
            Naming::Never,
            true,
        ),
        (
            Kind::AuditPlane,
            "audit-plane",
            Some(9443),
            Naming::Successor,
            true,
        ),
        (
            Kind::InventoryPlane,
            "inventory-plane",
            Some(10443),
            Naming::Successor,
            true,
        ),
        (
            Kind::ControlPlane,
            "control-plane",
            Some(6443),
            Naming::Successor,
            false,
        ),
        (
            Kind::DataPlane,
            "data-plane",
            Some(7443),
            Naming::Always,
            false,
        ),
        (Kind::Host, "host", None, Naming::Always, true),
        (
            Kind::IdentityPool,
            "identity-pool",
            None,
            Naming::Always,
            false,
        ),
        (Kind::TenantPlane, "tenant-plane", None, Naming::Never, true),
        (
            Kind::InfrastructureHost,
            "infrastructure-host",
            None,
            Naming::Always,
            true,
        ),
    ];
    assert_eq!(Kind::ALL.len(), expected.len());
    for (kind, text, port, naming, platform_only) in expected {
        assert_eq!(Kind::parse(text), Some(kind));
        assert_eq!(kind.as_str(), text);
        assert_eq!(kind.port(), port, "{text}");
        assert_eq!(kind.naming(), naming, "{text}");
        assert_eq!(kind.platform_only(), platform_only, "{text}");
    }
}

#[test]
fn a_prefix_covers_whole_segments_below_it_and_never_part_of_a_name() {
    let data_planes = prefix(&format!("{P}/data-plane/"));
    assert!(data_planes.covers(&identifier(&format!("{P}/data-plane/billing-dp-01"))));
    assert!(!data_planes.covers(&identifier(&format!("{P}/control-plane/billing"))));
    assert!(!data_planes.covers(&identifier(
        "permguard://acme.com/global/us-east-1/platform/data-plane/billing-dp-01"
    )));
    assert!(!data_planes.covers(&identifier(
        "permguard://acme.org/global/eu-west-1/platform/data-plane/billing-dp-01"
    )));
    assert!(!data_planes.covers(&identifier(&format!(
        "permguard://acme.com/global/eu-west-1/{ACCOUNT}/data-plane/billing-dp-01"
    ))));

    // D-005: a prefix covers only what lies strictly below it, so `…/control-plane/` covers the
    // further Control Planes and never the first, which only an exact identity covers.
    let control_planes = prefix(&format!("{P}/control-plane/"));
    assert!(control_planes.covers(&identifier(&format!("{P}/control-plane/billing"))));
    assert!(!control_planes.covers(&identifier(&format!("{P}/control-plane"))));
    assert!(
        prefix(&format!("{P}/audit-plane/")).covers(&identifier(&format!("{P}/audit-plane/2027")))
    );
    assert!(!prefix(&format!("{P}/audit-plane/")).covers(&identifier(&format!("{P}/audit-plane"))));

    // A pool's prefix covers its objects; an object kind's prefix covers that kind only.
    let mario = identifier(&format!("{P}/identity-pool/default/identity/mario"));
    let billing = identifier(&format!("{P}/identity-pool/default/workload/billing"));
    let pool = prefix(&format!("{P}/identity-pool/default/"));
    assert!(pool.covers(&mario) && pool.covers(&billing));
    assert!(!pool.covers(&identifier(&format!("{P}/identity-pool/default"))));
    let people = prefix(&format!("{P}/identity-pool/default/identity/"));
    assert!(people.covers(&mario));
    assert!(!people.covers(&billing));
    assert!(!people.covers(&identifier(&format!(
        "{P}/identity-pool/default/identity-source/acme-ca"
    ))));
    assert!(
        !prefix(&format!("{P}/identity-pool/default/application/")).covers(&identifier(&format!(
            "{P}/identity-pool/defaults/application/orders"
        )))
    );

    // A tenant's prefix covers what is of the tenant, and never another's.
    let platform = prefix("permguard://acme.com/global/eu-west-1/platform/");
    assert!(platform.covers(&mario));
    assert!(!platform.covers(&identifier(&format!(
        "permguard://acme.com/global/eu-west-1/{ACCOUNT}/control-plane"
    ))));

    let partition = prefix("permguard://acme.com/global/");
    assert!(partition.segments().is_empty());
    assert!(partition.covers(&identifier(&format!("{P}/authority-plane"))));
    assert!(!partition.covers(&identifier(&format!(
        "permguard://acme.com/{UUID}/eu-west-1/platform/authority-plane"
    ))));
}

#[test]
fn a_prefix_writes_back_the_same() {
    for text in [
        "permguard://acme.com/global/".to_owned(),
        "permguard://acme.com/global/eu-west-1/".to_owned(),
        format!("{P}/"),
        format!("{P}/host/"),
        format!("{P}/control-plane/"),
        format!("{P}/identity-pool/"),
        format!("{P}/identity-pool/default/"),
        format!("{P}/identity-pool/default/workload/"),
        format!("permguard://acme.com/global/eu-west-1/{ACCOUNT}/"),
        format!(
            "permguard://acme.com/global/eu-west-1/{ACCOUNT}/identity-pool/{POOL_V7}/identity/"
        ),
        format!("permguard://acme.com/{UUID}/eu-west-1/platform/control-plane/"),
    ] {
        assert_eq!(prefix(&text).to_string(), text);
    }
}

#[test]
fn a_prefix_that_covers_no_identifier_or_is_spelled_otherwise_is_refused() {
    for (text, reason) in [
        (format!("{P}/data-plane"), Reason::MissingSlash),
        ("permguard://acme.com".to_owned(), Reason::MissingSlash),
        ("permguard://acme.com/".to_owned(), Reason::Shape),
        (format!("{P}/data-plane/*"), Reason::Wildcard),
        (
            "permguard://acme.com/global/eu-west-1//".to_owned(),
            Reason::EmptySegment,
        ),
        (
            format!("{P}/data-plane/billing-dp-01/"),
            Reason::CoversNothing,
        ),
        (format!("{P}/control-plane/billing/"), Reason::CoversNothing),
        (format!("{P}/platform-plane/"), Reason::CoversNothing),
        (format!("{P}/authority-plane/"), Reason::CoversNothing),
        (format!("{P}/tenant-plane/"), Reason::CoversNothing),
        (
            format!("{P}/authority-plane/billing/"),
            Reason::CoversNothing,
        ),
        (format!("{P}/control-plane/tenants/"), Reason::CoversNothing),
        (format!("{P}/database/"), Reason::Kind),
        (format!("{P}/Data-plane/"), Reason::Segment),
        ("permguard://acme.com/Global/".to_owned(), Reason::Partition),
        (
            "permguard://acme.com/global/eu-west-1/acme/".to_owned(),
            Reason::Tenant,
        ),
        (
            "permguard://acme.com/global/eu-west-1/0104829374610293/".to_owned(),
            Reason::Tenant,
        ),
        (
            "permguard://acme.com/global/eu-west-1/data-plane/".to_owned(),
            Reason::NoTenant,
        ),
        (
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/".to_owned(),
            Reason::NoTenant,
        ),
        (
            "permguard://acme.com/global/eu-west-1/application/".to_owned(),
            Reason::NoTenant,
        ),
        (
            format!("permguard://acme.com/global/eu-west-1/{ACCOUNT}/host/"),
            Reason::PlatformKind,
        ),
        (format!("{P}/identity-pool/tenants/"), Reason::TenantsName),
        (
            format!("{P}/identity-pool/default/client/"),
            Reason::ObjectKind,
        ),
        (
            format!("{P}/identity-pool/default/identity/mario/"),
            Reason::CoversNothing,
        ),
        (format!("{P}/host/{HOST}/"), Reason::CoversNothing),
    ] {
        assert_eq!(prefix_refused(&text), reason, "{text}");
    }
}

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

    // A tenant's first Control Plane has no name: `tenants` follows its kind.
    let first = reference(&format!(
        "{P}/control-plane/tenants/{ACCOUNT}/profile/native/zones/invoices/ledgers/main@main"
    ));
    assert_eq!(
        first.identifier(),
        &identifier(&format!("{P}/control-plane"))
    );
    assert_eq!(first.tenant(), account());
    assert_eq!(first.ref_name(), Some("main"));

    let by_id = reference(&format!(
        "{P}/data-plane/billing-dp-01/tenants/{ACCOUNT}/profile/native/zones/{UUID}"
    ));
    assert_eq!(by_id.zone(), Some(&Selector::Id(UUID.to_owned())));
    assert_eq!(by_id.ledger(), None);

    for (text, kind, named) in [
        (
            format!("{P}/authority-plane/tenants/platform"),
            Kind::AuthorityPlane,
            false,
        ),
        (
            format!("{P}/audit-plane/tenants/platform"),
            Kind::AuditPlane,
            false,
        ),
        (
            format!("{P}/audit-plane/2027/tenants/{ACCOUNT}"),
            Kind::AuditPlane,
            true,
        ),
        (
            format!("{P}/inventory-plane/tenants/platform"),
            Kind::InventoryPlane,
            false,
        ),
        (
            format!("{P}/inventory-plane/2027/tenants/platform"),
            Kind::InventoryPlane,
            true,
        ),
        (
            format!("{P}/control-plane/tenants/platform"),
            Kind::ControlPlane,
            false,
        ),
        (
            format!("{P}/control-plane/billing/tenants/platform"),
            Kind::ControlPlane,
            true,
        ),
        (
            format!(
                "permguard://acme.com/global/eu-west-1/{ACCOUNT}/control-plane/tenants/{ACCOUNT}"
            ),
            Kind::ControlPlane,
            false,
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
        (first.clone(), Reason::Shape),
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
        format!("{P}/control-plane/tenants/platform/profile/native/zones/delivery"),
        format!("{P}/audit-plane/tenants/platform"),
        format!("{P}/authority-plane/tenants/platform"),
    ] {
        reference(&text);
        assert!(Identifier::parse(&text).is_err(), "{text}");
        assert!(Prefix::parse(&text).is_err(), "{text}");
    }
    for text in [
        format!("{P}/control-plane/billing"),
        format!("{P}/control-plane"),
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
    for plane in ["control-plane/billing", "control-plane"] {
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
        "control-plane",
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
        "audit-plane",
        "audit-plane/2027",
        "inventory-plane",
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
            "{P}/control-plane/tenants/platform/profile/native/zones/delivery/ledgers/release_pipeline@main"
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
        format!("{P}/control-plane/profile/native"),
        format!("{P}/identity-pool/default/profile/native/identity/lucia"),
        format!("{P}/identity-pool/default/identity/lucia/profile/native"),
    ] {
        identifier_refused(&text);
    }
}

#[test]
fn a_refusal_names_what_was_expected_and_why() {
    let error = Identifier::parse(&format!("{P}/data-plane")).expect_err("refused");
    assert_eq!(
        error.to_string(),
        format!(
            "`{P}/data-plane` is not an identifier: a Data Plane, a Host or an unfederated Host \
             always has a name"
        )
    );
    let error = Identifier::parse("permguard://acme.com/global/eu-west-1/control-plane/billing")
        .expect_err("refused");
    assert!(
        error
            .to_string()
            .contains("is the form before Permguard IDs, now `…/{region}/platform/{kind}`"),
        "{error}"
    );
    let error =
        Identifier::parse(&format!("{P}/identity-pool/default/group/admins")).expect_err("refused");
    assert!(
        error.to_string().ends_with(
            "an object kind is `identity`, `workload`, `application` or `identity-source`"
        ),
        "{error}"
    );
    let error =
        Identifier::parse("permguard://acme.com/global/eu-west-1/104829374610293/control-plane")
            .expect_err("refused");
    assert!(
        error
            .to_string()
            .contains("`platform` or an Account ID, exactly 16 decimal digits, the first not `0`"),
        "{error}"
    );
    let long = "x".repeat(MAX_BYTES + 1);
    let error = Reference::parse(&long).expect_err("refused");
    assert_eq!(
        error.to_string(),
        "a reference of 2049 bytes is refused: it is longer than 2048 bytes"
    );
}
