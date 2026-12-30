// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;

const UUID: &str = "0198f2aa-0000-7000-8000-000000000010";
const HOST: &str = "01a26437-4af8-7cdf-a862-9ef8d58f9abf";
/// An Account ID: 16 decimal digits, the first not `0`.
const ACCOUNT: &str = "1048293746102938";
/// A pool and an object id as Enterprise writes them: UUIDs v7.
const POOL_V7: &str = "019b0001-7a12-7e34-b567-89abcdef0001";
const OBJECT_V7: &str = "019a695a-cda9-7e60-8988-cb07a0e0ae04";
const P: &str = "permguard://acme.com/global/eu-west-1/platform";

fn identifier(text: &str) -> PermguardId {
    PermguardId::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn prefix(text: &str) -> PermguardIdPrefix {
    PermguardIdPrefix::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

fn account() -> Tenant {
    Tenant::Account(AccountId::parse(ACCOUNT).expect("an Account ID"))
}

/// The refusal of `text` as an identifier, checked for its code.
fn identifier_refused(text: &str) -> Reason {
    let error = PermguardId::parse(text).expect_err(text);
    assert_eq!(error.code(), INVALID_ARGUMENT, "{text}");
    assert_eq!(error.expected(), Expected::Identifier, "{text}");
    error.reason()
}

fn prefix_refused(text: &str) -> Reason {
    let error = PermguardIdPrefix::parse(text).expect_err(text);
    assert_eq!(error.code(), INVALID_ARGUMENT, "{text}");
    assert_eq!(error.expected(), Expected::Prefix, "{text}");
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
        case(
            "platform/audit-plane/default",
            Kind::AuditPlane,
            Some("default"),
        ),
        case("platform/audit-plane/2027", Kind::AuditPlane, Some("2027")),
        case(
            "platform/inventory-plane/default",
            Kind::InventoryPlane,
            Some("default"),
        ),
        case(
            "platform/inventory-plane/2027",
            Kind::InventoryPlane,
            Some("2027"),
        ),
        case("platform/tenant-plane", Kind::TenantPlane, None),
        case(
            "platform/control-plane/default",
            Kind::ControlPlane,
            Some("default"),
        ),
        case(
            &format!("platform/control-plane/{UUID}"),
            Kind::ControlPlane,
            Some(UUID),
        ),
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
        // Enterprise's object kinds: parsed by every edition, served by Enterprise only (D-021).
        pool_object(ObjectKind::Group, "admins"),
        pool_object(ObjectKind::Role, "reader"),
        pool_object(ObjectKind::Permission, "read"),
        pool_object(ObjectKind::ServiceCatalog, OBJECT_V7),
        pool_object(ObjectKind::AiGateway, "gateway"),
        pool_object(ObjectKind::Model, "model-1"),
        pool_object(ObjectKind::McpGateway, "mcp"),
        pool_object(ObjectKind::McpServer, "files"),
        pool_object(ObjectKind::Tool, "read-file"),
        Case {
            path: format!("{ACCOUNT}/control-plane/orders"),
            tenant: account(),
            kind: Kind::ControlPlane,
            name: Some("orders"),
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
        assert_eq!(parsed.name().map(Name::as_str), case.name, "{text}");
        let pool = (case.kind == Kind::IdentityPool)
            .then_some(case.name)
            .flatten();
        assert_eq!(parsed.pool().map(Name::as_str), pool, "{text}");
        assert_eq!(
            parsed.object_kind(),
            case.object.map(|(kind, _)| kind),
            "{text}"
        );
        assert_eq!(
            parsed.object_id().map(Name::as_str),
            case.object.map(|(_, id)| id),
            "{text}"
        );
        assert_eq!(parsed.to_string(), text);
        assert_eq!(parsed.as_str(), text);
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
        // Every instance is named (D-019): the first Control, Audit or Inventory Plane too.
        (format!("{P}/control-plane"), Reason::NameRequired),
        (format!("{P}/audit-plane"), Reason::NameRequired),
        (format!("{P}/inventory-plane"), Reason::NameRequired),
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
        "control-plane/default",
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
        (format!("{P}/control-plane/Billing"), Reason::Name),
        (format!("{P}/control-plane/-billing"), Reason::Name),
        (format!("{P}/control-plane/.."), Reason::Name),
        (
            "permguard://acme.com/global/./platform/control-plane/billing".to_owned(),
            Reason::Segment,
        ),
        (format!("{P}/control-plane/b\u{ef}lling"), Reason::Name),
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
        (format!("{P}/identity-pool/Default"), Reason::Name),
        (
            format!("{P}/identity-pool/default/identity/tenants"),
            Reason::TenantsName,
        ),
        (
            format!("{P}/identity-pool/default/identity/Mario"),
            Reason::Name,
        ),
        (
            format!("{P}/identity-pool/default/identity/mario/more"),
            Reason::Shape,
        ),
        (
            format!("{P}/identity-pool/default/Identity/mario"),
            Reason::ObjectKind,
        ),
        // Neither Community's nor Enterprise's object kind.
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
    assert_eq!(parsed.object_id().map(Name::as_str), Some("application"));
    assert_eq!(Kind::parse("application"), None);
    assert_eq!(Tenant::parse("application"), None);
}

/// `identity` and `workload` are the principals; an application and an Identity Source are not.
/// Every object kind of req2 is parsed; Community serves its four (D-021).
#[test]
fn the_object_kinds_which_are_principals_and_which_community_serves() {
    let expected = [
        (ObjectKind::Identity, "identity", true, true),
        (ObjectKind::Workload, "workload", true, true),
        (ObjectKind::Application, "application", false, true),
        (ObjectKind::IdentitySource, "identity-source", false, true),
        (ObjectKind::Group, "group", false, false),
        (ObjectKind::Role, "role", false, false),
        (ObjectKind::Permission, "permission", false, false),
        (ObjectKind::ServiceCatalog, "service-catalog", false, false),
        (ObjectKind::AiGateway, "ai-gateway", false, false),
        (ObjectKind::Model, "model", false, false),
        (ObjectKind::McpGateway, "mcp-gateway", false, false),
        (ObjectKind::McpServer, "mcp-server", false, false),
        (ObjectKind::Tool, "tool", false, false),
    ];
    assert_eq!(ObjectKind::ALL.len(), expected.len());
    for (kind, text, principal, community) in expected {
        assert_eq!(ObjectKind::parse(text), Some(kind));
        assert_eq!(kind.as_str(), text);
        assert_eq!(kind.is_principal(), principal, "{text}");
        assert_eq!(kind.is_served_by_community(), community, "{text}");
        assert_eq!(ObjectKind::COMMUNITY.contains(&kind), community, "{text}");
    }
}

/// A singleton is never named and an instance always is (D-019): `…/control-plane/default` beside
/// `…/control-plane/billing` are two Control Planes, and `…/control-plane` is none.
#[test]
fn every_instance_is_named_and_no_singleton_is() {
    for kind in Kind::ALL {
        let bare = format!("{P}/{kind}");
        let named = format!("{P}/{kind}/{HOST}");
        match kind.naming() {
            Naming::Never => {
                assert_eq!(identifier(&bare).name(), None, "{bare}");
                assert_eq!(identifier_refused(&named), Reason::NameRefused, "{named}");
            }
            Naming::Always if kind == Kind::IdentityPool => {
                assert_eq!(identifier_refused(&bare), Reason::PoolRequired, "{bare}");
                assert_eq!(identifier(&named).pool().map(Name::as_str), Some(HOST));
            }
            Naming::Always => {
                assert_eq!(identifier_refused(&bare), Reason::NameRequired, "{bare}");
                assert_eq!(identifier(&named).name().map(Name::as_str), Some(HOST));
            }
        }
    }
    for (first, after) in [
        ("audit-plane/default", "audit-plane/2027"),
        ("inventory-plane/default", "inventory-plane/2027"),
        ("control-plane/default", "control-plane/billing"),
    ] {
        let first = identifier(&format!("{P}/{first}"));
        let after = identifier(&format!("{P}/{after}"));
        assert_ne!(first, after);
        assert_eq!(first.kind(), after.kind());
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
            Naming::Always,
            true,
        ),
        (
            Kind::InventoryPlane,
            "inventory-plane",
            Some(10443),
            Naming::Always,
            true,
        ),
        (
            Kind::ControlPlane,
            "control-plane",
            Some(6443),
            Naming::Always,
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

    // D-019: one prefix covers every Control Plane, the first named `default` included.
    let control_planes = prefix(&format!("{P}/control-plane/"));
    assert!(control_planes.covers(&identifier(&format!("{P}/control-plane/billing"))));
    assert!(control_planes.covers(&identifier(&format!("{P}/control-plane/default"))));
    assert!(control_planes.covers(&identifier(&format!("{P}/control-plane/{UUID}"))));
    assert!(!control_planes.covers(&identifier(&format!("{P}/data-plane/default"))));
    assert!(
        prefix(&format!("{P}/audit-plane/")).covers(&identifier(&format!("{P}/audit-plane/2027")))
    );
    assert!(
        !prefix(&format!("{P}/audit-plane/"))
            .covers(&identifier(&format!("{P}/inventory-plane/2027")))
    );
    // A name is a whole segment: `…/control-plane/bill` is no prefix of `…/billing`.
    assert!(
        !prefix(&format!("{P}/identity-pool/default/identity/")).covers(&identifier(&format!(
            "{P}/identity-pool/defaults/identity/mario"
        )))
    );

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
        "permguard://acme.com/global/eu-west-1/{ACCOUNT}/control-plane/orders"
    ))));

    let partition = prefix("permguard://acme.com/global/");
    assert_eq!(partition.depth(), 0);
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
        (format!("{P}/Data-plane/"), Reason::Kind),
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
fn a_refusal_names_what_was_expected_and_why() {
    let error = PermguardId::parse(&format!("{P}/data-plane")).expect_err("refused");
    assert_eq!(
        error.to_string(),
        format!(
            "`{P}/data-plane` is not an identifier: a Control, Data, Audit or Inventory Plane and \
             a Host, federated or not, always have a name"
        )
    );
    let error = PermguardId::parse("permguard://acme.com/global/eu-west-1/control-plane/billing")
        .expect_err("refused");
    assert!(
        error
            .to_string()
            .contains("is the form before Permguard IDs, now `…/{region}/platform/{kind}`"),
        "{error}"
    );
    let error =
        PermguardId::parse(&format!("{P}/identity-pool/default/client/ci")).expect_err("refused");
    assert!(
        error.to_string().ends_with(
            "an object kind is identity, workload, application, identity-source, group, role, \
             permission, service-catalog, ai-gateway, model, mcp-gateway, mcp-server or tool"
        ),
        "{error}"
    );
    let error =
        PermguardId::parse("permguard://acme.com/global/eu-west-1/104829374610293/control-plane")
            .expect_err("refused");
    assert!(
        error
            .to_string()
            .contains("`platform` or an Account ID, exactly 16 decimal digits, the first not `0`"),
        "{error}"
    );
    let long = "x".repeat(MAX_BYTES + 1);
    let error = PermguardId::parse(&long).expect_err("refused");
    assert_eq!(
        error.to_string(),
        "an identifier of 2049 bytes is refused: it is longer than 2048 bytes"
    );
    let error = Name::parse(&long).expect_err("refused");
    assert_eq!(
        error.to_string(),
        "a name of 2049 bytes is refused: it is longer than 2048 bytes"
    );
    assert_eq!(Reason::NameUuid.as_str(), "name_uuid");
}

fn scope() -> Scope {
    Scope::new(
        Org::parse("acme.com").expect("an org"),
        Partition::Global,
        Segment::parse("eu-west-1").expect("a region"),
    )
}

fn name(text: &str) -> Name {
    Name::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

/// A name is a UUID v7 in its one spelling or a chosen name, never shaped as a UUID otherwise
/// (D-020).
#[test]
fn a_name_is_a_uuid_v7_or_a_chosen_name() {
    for chosen in ["default", "a", "0", "lab-a", "eu-orders-2", &"n".repeat(63)] {
        let parsed = name(chosen);
        assert!(!parsed.is_uuid(), "{chosen}");
        assert_eq!(parsed.as_uuid(), None, "{chosen}");
        assert_eq!(parsed.as_str(), chosen);
    }
    for uuid in [UUID, HOST, POOL_V7, OBJECT_V7] {
        let parsed = name(uuid);
        assert!(parsed.is_uuid(), "{uuid}");
        assert_eq!(
            parsed.as_uuid().map(|uuid| uuid.to_string()).as_deref(),
            Some(uuid)
        );
    }
    for (refused, reason) in [
        ("", Reason::Name),
        ("-lab", Reason::Name),
        ("lab-", Reason::Name),
        ("Lab", Reason::Name),
        ("lab_a", Reason::Name),
        ("lab.a", Reason::Name),
        ("l\u{e0}b", Reason::Name),
        (&"n".repeat(64), Reason::Name),
        ("tenants", Reason::TenantsName),
        // UUIDs of another version, or of another variant, are no names.
        ("0198f2aa-0000-4000-8000-000000000010", Reason::NameUuid),
        ("0198f2aa-0000-1000-8000-000000000010", Reason::NameUuid),
        ("0198f2aa-0000-7000-c000-000000000010", Reason::NameUuid),
        ("0198f2aa-0000-7000-0000-000000000010", Reason::NameUuid),
        // Shaped as a UUID: never a chosen name.
        ("0198F2AA-0000-7000-8000-000000000010", Reason::NameUuid),
        ("abcdefgh-ijkl-mnop-qrst-uvwxyzabcdef", Reason::NameUuid),
        ("00000000-0000-0000-0000-000000000000", Reason::NameUuid),
    ] {
        let error = Name::parse(refused).expect_err(refused);
        assert_eq!(error.expected(), Expected::Name, "{refused}");
        assert_eq!(error.reason(), reason, "{refused}");
        assert_eq!(error.code(), INVALID_ARGUMENT);
    }
    // 36 characters not shaped as a UUID are a chosen name.
    assert!(!name("abcdefgh-ijkl-mnop-qrst-uvwxyzabcdefg").is_uuid());
}

/// The UUID v7 a server makes: 48 bits of milliseconds, the version, the variant, the randomness
/// given (RFC 9562), written in its one spelling.
#[test]
fn a_generated_name_is_a_uuid_v7() {
    let generated = Name::generate_v7(0x0198_f2aa_0000, [0xff; 10]);
    assert_eq!(generated.as_str(), "0198f2aa-0000-7fff-bfff-ffffffffffff");
    assert!(generated.is_uuid());
    assert_eq!(name(generated.as_str()), generated);
    let zero = Name::generate_v7(0, [0; 10]);
    assert_eq!(zero.as_str(), "00000000-0000-7000-8000-000000000000");
    let v4 = Uuid::parse("0198f2aa-0000-4000-8000-000000000010").expect("a UUID");
    assert_eq!(Name::from_uuid(v4), None);
    assert!(Uuid::v7(1, [7; 10]).is_v7());
}

/// The constructors make what the parser reads, and refuse what it refuses.
#[test]
fn the_constructors_make_what_the_parser_reads_and_refuse_what_it_refuses() {
    let scope = scope();
    assert_eq!(
        PermguardId::singleton(&scope, Kind::AuthorityPlane).expect("a singleton"),
        identifier(&format!("{P}/authority-plane"))
    );
    let made = PermguardId::instance(
        &scope,
        Tenant::Platform,
        Kind::ControlPlane,
        &name("default"),
    )
    .expect("an instance");
    assert_eq!(made, identifier(&format!("{P}/control-plane/default")));
    assert_eq!(made.scope(), &scope);
    assert_eq!(
        PermguardId::instance(&scope, Tenant::Platform, Kind::Host, &name(HOST)).expect("a Host"),
        identifier(&format!("{P}/host/{HOST}"))
    );
    assert_eq!(
        PermguardId::identity_pool(&scope, account(), &name(POOL_V7)),
        identifier(&format!(
            "permguard://acme.com/global/eu-west-1/{ACCOUNT}/identity-pool/{POOL_V7}"
        ))
    );
    assert_eq!(
        PermguardId::pool_object(
            &scope,
            Tenant::Platform,
            &name("default"),
            ObjectKind::Workload,
            &name("billing"),
        ),
        identifier(&format!("{P}/identity-pool/default/workload/billing"))
    );
    for (refused, reason) in [
        (
            PermguardId::singleton(&scope, Kind::ControlPlane),
            Reason::NameRequired,
        ),
        (
            PermguardId::instance(&scope, Tenant::Platform, Kind::PlatformPlane, &name("main")),
            Reason::NameRefused,
        ),
        (
            PermguardId::instance(&scope, account(), Kind::AuditPlane, &name("default")),
            Reason::PlatformKind,
        ),
        (
            PermguardId::instance(&scope, Tenant::Platform, Kind::Host, &name("host-01")),
            Reason::HostName,
        ),
    ] {
        let error = refused.expect_err("refused");
        assert_eq!(error.reason(), reason, "{error}");
        assert_eq!(error.expected(), Expected::Identifier);
    }
}

/// `scope`, `pool` and `parent`: a pool object lies below its pool, and nothing else below another
/// identifier.
#[test]
fn an_identifier_names_its_scope_its_pool_and_its_parent() {
    let mario = identifier(&format!("{P}/identity-pool/default/identity/mario"));
    assert_eq!(mario.scope(), &scope());
    assert_eq!(mario.pool().map(Name::as_str), Some("default"));
    assert_eq!(
        mario.parent(),
        Some(identifier(&format!("{P}/identity-pool/default")))
    );
    for text in [
        format!("{P}/identity-pool/default"),
        format!("{P}/control-plane/default"),
        format!("{P}/authority-plane"),
    ] {
        assert_eq!(identifier(&text).parent(), None, "{text}");
    }
    assert_eq!(
        identifier(&format!("{P}/control-plane/default")).pool(),
        None
    );
}

/// The SPIFFE ID of a Permguard ID is its path under the trust domain `{org}`, both ways.
#[test]
fn the_spiffe_id_is_the_path_under_the_org_both_ways() {
    for path in [
        "authority-plane".to_owned(),
        "control-plane/default".to_owned(),
        format!("host/{HOST}"),
        "identity-pool/default/application/checkout".to_owned(),
    ] {
        let permguard = identifier(&format!("{P}/{path}"));
        let spiffe = format!("spiffe://acme.com/global/eu-west-1/platform/{path}");
        assert_eq!(permguard.to_spiffe(), spiffe);
        assert_eq!(
            PermguardId::from_spiffe(&spiffe).expect("a SPIFFE ID"),
            permguard
        );
    }
    for (refused, reason) in [
        (format!("{P}/control-plane/default"), Reason::SpiffeScheme),
        (
            "SPIFFE://acme.com/global/eu-west-1/platform/control-plane/default".to_owned(),
            Reason::SpiffeScheme,
        ),
        (
            "spiffe://acme.com/ns/checkout/sa/checkout".to_owned(),
            Reason::Partition,
        ),
        (
            "spiffe://acme.com/global/eu-west-1/platform/control-plane".to_owned(),
            Reason::NameRequired,
        ),
        (
            "spiffe://acme.com/global/eu-west-1/control-plane/default".to_owned(),
            Reason::NoTenant,
        ),
    ] {
        let error = PermguardId::from_spiffe(&refused).expect_err(&refused);
        assert_eq!(error.expected(), Expected::SpiffeId, "{refused}");
        assert_eq!(error.reason(), reason, "{refused}");
    }
}

/// serde writes the canonical text and refuses on read what the parser refuses.
#[test]
fn serde_carries_the_canonical_text_and_refuses_another() {
    let mario = identifier(&format!("{P}/identity-pool/default/identity/mario"));
    let json = serde_json::to_string(&mario).expect("written");
    assert_eq!(json, format!("\"{mario}\""));
    assert_eq!(
        serde_json::from_str::<PermguardId>(&json).expect("read"),
        mario
    );
    let error = serde_json::from_str::<PermguardId>(&format!("\"{P}/control-plane\""))
        .expect_err("unnamed");
    assert!(error.to_string().contains("always have a name"), "{error}");
    let people = prefix(&format!("{P}/identity-pool/default/identity/"));
    let json = serde_json::to_string(&people).expect("written");
    assert_eq!(
        serde_json::from_str::<PermguardIdPrefix>(&json).expect("read"),
        people
    );
    assert!(serde_json::from_str::<PermguardIdPrefix>(&format!("\"{P}/data-plane\"")).is_err());
    assert_eq!(
        serde_json::from_str::<Name>("\"default\"").expect("read"),
        name("default")
    );
    assert!(serde_json::from_str::<Name>("\"Default\"").is_err());
    assert_eq!(
        serde_json::to_string(&ObjectKind::IdentitySource).expect("written"),
        "\"identity-source\""
    );
    assert_eq!(
        serde_json::from_str::<Kind>("\"control-plane\"").expect("read"),
        Kind::ControlPlane
    );
    assert!(serde_json::from_str::<ObjectKind>("\"person\"").is_err());
}

/// Equality, order and hashing are the canonical text's.
#[test]
fn identifiers_compare_as_their_texts() {
    let mut texts = vec![
        format!("{P}/identity-pool/default/identity/mario"),
        format!("permguard://acme.com/global/eu-west-1/{ACCOUNT}/control-plane/orders"),
        format!("{P}/authority-plane"),
        format!("{P}/control-plane/default"),
    ];
    let mut parsed: Vec<PermguardId> = texts.iter().map(|text| identifier(text)).collect();
    texts.sort();
    parsed.sort();
    let written: Vec<String> = parsed.iter().map(PermguardId::to_string).collect();
    assert_eq!(written, texts);
    let set: std::collections::HashSet<PermguardId> = parsed.iter().cloned().collect();
    assert!(set.contains(&identifier(&format!("{P}/authority-plane"))));
    assert!("…".parse::<PermguardId>().is_err());
    assert_eq!(
        PermguardId::try_from(format!("{P}/authority-plane").as_str()).expect("read"),
        identifier(&format!("{P}/authority-plane"))
    );
}

/// `parse_leading` reads the identifier a text starts with, to the end its kind says, and leaves
/// the rest.
#[test]
fn the_identifier_a_text_starts_with_ends_where_its_kind_says() {
    for (text, identifier_text, rest) in [
        (
            format!("{P}/control-plane/default/tenants/platform"),
            format!("{P}/control-plane/default"),
            "/tenants/platform",
        ),
        (
            format!("{P}/authority-plane/tenants/platform"),
            format!("{P}/authority-plane"),
            "/tenants/platform",
        ),
        (
            format!("{P}/data-plane/default"),
            format!("{P}/data-plane/default"),
            "",
        ),
        (
            format!("{P}/identity-pool/default/identity/mario"),
            format!("{P}/identity-pool/default"),
            "/identity/mario",
        ),
    ] {
        let (read, after) =
            PermguardId::parse_leading(&text, Expected::Reference).expect("an identifier");
        assert_eq!(read, identifier(&identifier_text), "{text}");
        assert_eq!(after, rest, "{text}");
    }
    let error = PermguardId::parse_leading(
        "permguard://acme.com/global/eu-west-1/control-plane/billing/tenants/platform",
        Expected::Reference,
    )
    .expect_err("before Permguard IDs");
    assert_eq!(error.reason(), Reason::NoTenant);
    assert_eq!(error.expected(), Expected::Reference);
}

/// The prefix constructors make what the parser reads; a singleton covers nothing.
#[test]
fn the_prefix_constructors_make_what_the_parser_reads() {
    let scope = scope();
    assert_eq!(
        PermguardIdPrefix::for_partition(scope.org(), Partition::Global),
        prefix("permguard://acme.com/global/")
    );
    assert_eq!(
        PermguardIdPrefix::for_scope(&scope),
        prefix("permguard://acme.com/global/eu-west-1/")
    );
    assert_eq!(
        PermguardIdPrefix::for_tenant(&scope, account()),
        prefix(&format!("permguard://acme.com/global/eu-west-1/{ACCOUNT}/"))
    );
    assert_eq!(
        PermguardIdPrefix::for_instances(&scope, Tenant::Platform, Kind::ControlPlane)
            .expect("every Control Plane"),
        prefix(&format!("{P}/control-plane/"))
    );
    assert_eq!(
        PermguardIdPrefix::for_pool(&scope, Tenant::Platform, &name("default")),
        prefix(&format!("{P}/identity-pool/default/"))
    );
    assert_eq!(
        PermguardIdPrefix::for_pool_objects(
            &scope,
            Tenant::Platform,
            &name("default"),
            ObjectKind::Identity
        ),
        prefix(&format!("{P}/identity-pool/default/identity/"))
    );
    for (kind, tenant, reason) in [
        (
            Kind::AuthorityPlane,
            Tenant::Platform,
            Reason::CoversNothing,
        ),
        (Kind::Host, account(), Reason::PlatformKind),
    ] {
        let error = PermguardIdPrefix::for_instances(&scope, tenant, kind).expect_err("refused");
        assert_eq!(error.reason(), reason, "{error}");
        assert_eq!(error.expected(), Expected::Prefix);
    }
    let platform = prefix(&format!("{P}/"));
    assert!(platform.covers_prefix(&prefix(&format!("{P}/control-plane/"))));
    assert!(!platform.covers_prefix(&platform));
}

#[test]
fn a_prefix_names_its_parts_as_far_as_it_reaches() {
    let above = prefix("permguard://acme.com/global/");
    assert_eq!(
        (above.region(), above.tenant(), above.kind(), above.depth()),
        (None, None, None, 0)
    );
    let tenant = prefix(&format!("permguard://acme.com/global/eu-west-1/{ACCOUNT}/"));
    assert_eq!(tenant.region().map(Segment::as_str), Some("eu-west-1"));
    assert_eq!((tenant.tenant(), tenant.kind()), (Some(account()), None));
    let planes = prefix(&format!("{P}/control-plane/"));
    assert_eq!(planes.kind(), Some(Kind::ControlPlane));
    assert_eq!((planes.pool(), planes.object_kind()), (None, None));
    let pool = prefix(&format!("{P}/identity-pool/default/"));
    assert_eq!(pool.pool(), Some(name("default")));
    assert_eq!(pool.object_kind(), None);
    let groups = prefix(&format!("{P}/identity-pool/default/group/"));
    assert_eq!(groups.object_kind(), Some(ObjectKind::Group));
    assert_eq!(groups.depth(), 5);
}

#[test]
fn every_prefix_that_covers_an_identifier_stops_short_of_it() {
    for (text, expected) in [
        (
            format!("{P}/authority-plane"),
            vec![
                "permguard://acme.com/global/",
                "permguard://acme.com/global/eu-west-1/",
                "permguard://acme.com/global/eu-west-1/platform/",
            ],
        ),
        (
            format!("{P}/control-plane/default"),
            vec![
                "permguard://acme.com/global/",
                "permguard://acme.com/global/eu-west-1/",
                "permguard://acme.com/global/eu-west-1/platform/",
                "permguard://acme.com/global/eu-west-1/platform/control-plane/",
            ],
        ),
        (
            format!("{P}/identity-pool/default"),
            vec![
                "permguard://acme.com/global/",
                "permguard://acme.com/global/eu-west-1/",
                "permguard://acme.com/global/eu-west-1/platform/",
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/",
            ],
        ),
        (
            format!("{P}/identity-pool/default/identity/mario"),
            vec![
                "permguard://acme.com/global/",
                "permguard://acme.com/global/eu-west-1/",
                "permguard://acme.com/global/eu-west-1/platform/",
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/",
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/",
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/",
            ],
        ),
    ] {
        let identifier = identifier(&text);
        let prefixes = identifier.prefixes();
        let written: Vec<&str> = prefixes.iter().map(PermguardIdPrefix::as_str).collect();
        assert_eq!(written, expected, "{text}");
        for (depth, covering) in prefixes.iter().enumerate() {
            assert!(covering.covers(&identifier), "{covering}");
            assert_eq!(covering.depth(), depth, "{covering}");
            assert_eq!(covering, &prefix(covering.as_str()), "parsed alike");
            assert!(covering.depth() < identifier.depth(), "{covering}");
        }
    }
    assert_eq!(identifier(&format!("{P}/authority-plane")).depth(), 3);
    assert_eq!(identifier(&format!("{P}/control-plane/default")).depth(), 4);
    assert_eq!(
        identifier(&format!("{P}/identity-pool/default/identity/mario")).depth(),
        6
    );
}

/// `has_scheme` tells a Permguard ID's text from another name by its scheme alone, in its one
/// spelling, and says nothing of the rest.
#[test]
fn has_scheme_reads_the_scheme_alone() {
    assert!(crate::has_scheme(
        "permguard://cluster.local/global/local-region/platform/platform-plane"
    ));
    assert!(crate::has_scheme("permguard://not an identifier"));
    for other in [
        "spiffe://cluster.local/global/local-region/platform/data-plane/default",
        "https://localhost:9443",
        "PERMGUARD://cluster.local/global/local-region/platform/platform-plane",
        "origin/tenants/platform/profile/native/zones/z/ledgers/l",
        "",
    ] {
        assert!(!crate::has_scheme(other), "{other}");
    }
}

/// Every UUID has one spelling: what the helpers this type replaced were lenient about, a sign
/// `from_str_radix` takes, upper case, a hyphen moved, a character of several bytes, is refused.
#[test]
fn a_uuid_is_read_in_its_one_spelling() {
    let uuid = Uuid::parse(UUID).expect("a UUID");
    assert_eq!(uuid.to_string(), UUID);
    assert_eq!(Uuid::from_bytes(*uuid.as_bytes()), uuid);
    for refused in [
        "",
        "0198f2aa000070008000000000000010",
        "0198F2AA-0000-7000-8000-000000000010",
        "+198f2aa-0000-7000-8000-000000000010",
        "0198f2aa-0000-7000-8000-0000000000+1",
        "0198f2a-a0000-7000-8000-000000000010",
        "0198f2aa-0000-7000-8000-00000000001",
        "0198f2aa-0000-7000-8000-0000000000100",
        "0198f2aa-0000-7000-8000-0000000000é",
        "é198f2a-0000-7000-8000-000000000010",
        "{198f2aa-0000-7000-8000-00000000001}",
        " 198f2aa-0000-7000-8000-000000000010",
    ] {
        assert_eq!(Uuid::parse(refused), None, "{refused}");
        assert_eq!(ZoneId::parse(refused), None, "{refused}");
        assert_eq!(LedgerId::parse(refused), None, "{refused}");
        assert_eq!(HostId::parse_hyphenated(refused), None, "{refused}");
    }
}

/// A Host's id is read and written in the spelling its caller names, never in the other's.
#[test]
fn a_host_id_names_its_spelling() {
    const HYPHENATED: &str = "0198f2aa-0000-7000-8000-00000000abcd";
    const HEX: &str = "0198f2aa00007000800000000000abcd";
    let host = HostId::parse_hyphenated(HYPHENATED).expect("a Host's id");
    assert_eq!(HostId::parse_hex(HEX), Some(host));
    assert_eq!(host.hyphenated(), HYPHENATED);
    assert_eq!(host.hex(), HEX);
    assert_eq!(HostId::from_bytes(*host.as_bytes()), host);
    assert_eq!(HostId::from_uuid(host.uuid()), host);
    assert_eq!(HostId::parse_hyphenated(HEX), None);
    for refused in [
        HYPHENATED,
        "",
        "0198F2AA00007000800000000000ABCD",
        "0198f2aa00007000800000000000abc",
        "0198f2aa00007000800000000000abcde",
        "+198f2aa00007000800000000000abcd",
        "0198f2aa00007000800000000000abcg",
        "0198f2aa00007000800000000000abé",
    ] {
        assert_eq!(HostId::parse_hex(refused), None, "{refused}");
    }
}

/// The three ids say which they are, order as their bytes and hash apart by type only.
#[test]
fn an_id_names_its_type_and_orders_as_its_bytes() {
    let (low, high) = ([1u8; 16], [2u8; 16]);
    assert!(HostId::from_bytes(low) < HostId::from_bytes(high));
    assert!(ZoneId::from_bytes(low) < ZoneId::from_bytes(high));
    assert!(LedgerId::from_bytes(low) < LedgerId::from_bytes(high));
    let text = "01010101-0101-0101-0101-010101010101";
    assert_eq!(
        format!("{:?}", HostId::from_bytes(low)),
        format!("HostId({text})")
    );
    assert_eq!(
        format!("{:?}", ZoneId::from_bytes(low)),
        format!("ZoneId({text})")
    );
    assert_eq!(
        format!("{:?}", LedgerId::from_bytes(low)),
        format!("LedgerId({text})")
    );
}

/// A zone's and a ledger's id are carried by serde as their text, as a value and as a map's key,
/// and what is not one is refused with what it should have been.
#[test]
fn a_zone_s_and_a_ledger_s_id_are_carried_as_their_text() {
    let zone = ZoneId::parse(UUID).expect("a zone's id");
    let ledger = LedgerId::parse(UUID).expect("a ledger's id");
    let json = format!("\"{UUID}\"");
    assert_eq!(serde_json::to_string(&zone).expect("written"), json);
    assert_eq!(serde_json::to_string(&ledger).expect("written"), json);
    assert_eq!(serde_json::from_str::<ZoneId>(&json).expect("read"), zone);
    assert_eq!(
        serde_json::from_str::<LedgerId>(&json).expect("read"),
        ledger
    );
    let keyed = std::collections::BTreeMap::from([(zone, 1)]);
    let json = serde_json::to_string(&keyed).expect("written");
    assert_eq!(json, format!("{{\"{UUID}\":1}}"));
    assert_eq!(
        serde_json::from_str::<std::collections::BTreeMap<ZoneId, i32>>(&json).expect("read"),
        keyed
    );
    let refused = serde_json::from_str::<ZoneId>("\"zone-1\"").expect_err("refused");
    assert!(
        refused.to_string().contains("`zone-1` is not a zone's id"),
        "{refused}"
    );
    assert!(serde_json::from_str::<LedgerId>("\"ledger-1\"").is_err());
}

/// A document's field names the spelling of the Host's id it carries, and reads no other.
#[test]
fn a_document_names_the_spelling_of_a_host_id() {
    #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    struct Document {
        #[serde(with = "crate::host_id::hex")]
        hex: HostId,
        #[serde(with = "crate::host_id::hyphenated")]
        hyphenated: HostId,
    }
    const HEX: &str = "0198f2aa000070008000000000000010";
    let host = HostId::parse_hex(HEX).expect("a Host's id");
    let document = Document {
        hex: host,
        hyphenated: host,
    };
    let json = format!("{{\"hex\":\"{HEX}\",\"hyphenated\":\"{UUID}\"}}");
    assert_eq!(serde_json::to_string(&document).expect("written"), json);
    assert_eq!(
        serde_json::from_str::<Document>(&json).expect("read"),
        document
    );
    for (hex, hyphenated) in [(UUID, UUID), (HEX, HEX), ("host-1", UUID), (HEX, "host-1")] {
        let json = format!("{{\"hex\":\"{hex}\",\"hyphenated\":\"{hyphenated}\"}}");
        let refused = serde_json::from_str::<Document>(&json).expect_err("another spelling");
        assert!(
            refused.to_string().contains("is not a Host's id"),
            "{refused}"
        );
    }
}

/// A record that keeps the sixteen bytes themselves holds them in JSON as an array of sixteen
/// numbers: what the Audit Plane's records on a volume hold today, read back after an upgrade.
#[test]
fn a_record_keeps_a_host_id_as_sixteen_numbers() {
    #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    struct Record {
        #[serde(with = "crate::host_id::bytes")]
        host_id: HostId,
    }
    let record = Record {
        host_id: HostId::from_bytes([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 255]),
    };
    let json = r#"{"host_id":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,255]}"#;
    assert_eq!(serde_json::to_string(&record).expect("written"), json);
    assert_eq!(serde_json::from_str::<Record>(json).expect("read"), record);
    for refused in [
        r#"{"host_id":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14]}"#.to_owned(),
        r#"{"host_id":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,255,16]}"#.to_owned(),
        r#"{"host_id":[0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,256]}"#.to_owned(),
        format!("{{\"host_id\":\"{UUID}\"}}"),
    ] {
        assert!(
            serde_json::from_str::<Record>(&refused).is_err(),
            "{refused}"
        );
    }
}

/// An id with no type of its own is 32 hexadecimal digits in either case, and nothing else: a sign
/// `from_str_radix` takes is no digit.
#[test]
fn an_id_without_a_type_is_read_in_either_case() {
    let id = [0xab, 0xcd, 0xef, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
    for text in [
        "abcdef0102030405060708090a0b0c0d",
        "ABCDEF0102030405060708090A0B0C0D",
        "aBcDeF0102030405060708090a0B0c0D",
    ] {
        assert_eq!(crate::read_hex(text), Some(id), "{text}");
    }
    for refused in [
        "",
        "abcdef0102030405060708090a0b0c0",
        "abcdef0102030405060708090a0b0c0d0",
        "+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1+1",
        "gbcdef0102030405060708090a0b0c0d",
        "abcdef0102030405060708090a0b0cé",
        "abcdef01-0203-0405-0607-08090a0b",
    ] {
        assert_eq!(crate::read_hex(refused), None, "{refused}");
    }
}

/// A field that may name no Host is `null` then, and reads the same spelling otherwise.
#[test]
fn a_document_may_name_no_host() {
    #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    struct Document {
        #[serde(default, with = "crate::host_id::hex::optional")]
        hex: Option<HostId>,
        #[serde(default, with = "crate::host_id::hyphenated::optional")]
        hyphenated: Option<HostId>,
    }
    let read = |json: &str| serde_json::from_str::<Document>(json);
    let host = HostId::parse_hyphenated(UUID);
    assert!(host.is_some());
    for (document, json) in [
        (
            Document {
                hex: None,
                hyphenated: None,
            },
            r#"{"hex":null,"hyphenated":null}"#.to_owned(),
        ),
        (
            Document {
                hex: host,
                hyphenated: host,
            },
            format!("{{\"hex\":\"0198f2aa000070008000000000000010\",\"hyphenated\":\"{UUID}\"}}"),
        ),
    ] {
        assert_eq!(serde_json::to_string(&document).expect("written"), json);
        assert_eq!(read(&json).expect("read"), document);
    }
    let absent = read("{}").expect("both absent");
    assert_eq!((absent.hex, absent.hyphenated), (None, None));
    assert!(read(&format!("{{\"hex\":\"{UUID}\"}}")).is_err());
    assert!(read(r#"{"hyphenated":"host-1"}"#).is_err());
}

/// A map by Host names each in the field's spelling, and refuses a key that names none.
#[test]
fn a_document_maps_by_host() {
    use std::collections::BTreeMap;

    #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
    struct Document {
        #[serde(default, with = "crate::host_id::hex::keys")]
        hex: BTreeMap<HostId, u64>,
        #[serde(default, with = "crate::host_id::hyphenated::keys")]
        hyphenated: BTreeMap<HostId, u64>,
    }
    let read = |json: &str| serde_json::from_str::<Document>(json);
    let host = HostId::parse_hyphenated(UUID).expect("a Host's id");
    let document = Document {
        hex: BTreeMap::from([(host, 1)]),
        hyphenated: BTreeMap::from([(host, 2)]),
    };
    let json = format!(
        "{{\"hex\":{{\"0198f2aa000070008000000000000010\":1}},\"hyphenated\":{{\"{UUID}\":2}}}}"
    );
    assert_eq!(serde_json::to_string(&document).expect("written"), json);
    assert_eq!(read(&json).expect("read"), document);
    assert!(read(&format!("{{\"hex\":{{\"{UUID}\":1}}}}")).is_err());
    assert!(read(r#"{"hyphenated":{"host-1":1}}"#).is_err());
}
