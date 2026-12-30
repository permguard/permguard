// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The release gate's invariants, for the part the core builds (`req1-iam-community.md` Release
//! gate): the typed principal, the token's elements and their selectors, tenant containment, the
//! roles, `permguard_crit`, the resource profile and the extension points with Community's
//! implementations. Each test is named after the invariant it proves and asserts the behaviour:
//! a refusal with its code, an element with its operations.

#![allow(clippy::expect_used)]

use std::collections::BTreeSet;

use permguard_authority_contract::claims::{CritError, check_crit};
use permguard_authority_contract::permissions::catalog;
use permguard_core::authz::{
    ActorContext, Assignment, AuthorizationDetail, Confirmation, Principal, Resource, Selector,
    TokenGrant, contained, operations, resolve,
};
use permguard_core::codes;
use permguard_core::extension::{
    Admission, AdmissionRequest, AdmitAll, FixedTenants, PermissionPolicy, TenantBound,
    TenantDirectory, TenantEntry, TenantState,
};
use permguard_core::identifier::{LedgerId, PermguardId, Tenant, TenantType, ZoneId};
use permguard_core::security::{MutationRegistry, MutationType, SecuritySeq};
use permguard_core::{ApiError, ErrorClass};

const ISSUER: &str = "https://ap.acme.com:8443";
const ZONE: &str = "0198f2aa-0000-7000-8000-000000000010";
const LEDGER: &str = "0198f2aa-0000-7000-8000-000000000020";

fn zone_id() -> ZoneId {
    ZoneId::parse(ZONE).expect("a zone's id")
}

fn ledger_id() -> LedgerId {
    LedgerId::parse(LEDGER).expect("a ledger's id")
}
/// A tenant other than `platform`: an Account ID.
const ACCOUNT: &str = "1048293746102938";

fn account(text: &str) -> Tenant {
    Tenant::parse(text).expect("an Account ID")
}

fn selector(text: &str) -> Selector {
    Selector::parse(text).expect("a selector")
}

fn assignment(text: &str) -> Assignment {
    Assignment::parse(text, &catalog().permissions).expect("an assignment")
}

fn grant(details: Vec<AuthorizationDetail>) -> TokenGrant {
    TokenGrant {
        tenant: None,
        expires_at: u64::MAX,
        degraded: false,
        details,
        audience: "permguard://acme.com/global/eu-west-1/platform/control-plane/billing".to_owned(),
        confirmation: Confirmation::Key("jkt".to_owned()),
        jti: "0198f2aa-0000-7000-8000-000000000020".to_owned(),
        list_uri: "https://ap.acme.com:8443/authority/v1/status-lists/1".to_owned(),
        list_iat: 1,
        list_digest: [0; 32],
        list_index: 0,
    }
}

/// What `/token` step 8 decides for a principal of `tenant`, of `tenant_type` as its identity
/// record gives it, through the extension points alone: the directory says whether the tenant
/// admits that type, the role policy narrows each (selector, operation), and every element signed
/// lies inside the tenant unless its type is `administration`.
fn effective(
    directory: &dyn TenantDirectory,
    policy: &dyn PermissionPolicy,
    tenant: Tenant,
    tenant_type: TenantType,
    assignments: &[Assignment],
) -> Result<Vec<AuthorizationDetail>, &'static str> {
    let entry = directory.tenant(tenant).ok_or(codes::iam::TENANT_UNKNOWN)?;
    if entry.state != TenantState::Active {
        return Err(codes::iam::TENANT_FENCED);
    }
    if !entry.admits(tenant_type) {
        return Err(codes::iam::TENANT_FORBIDDEN);
    }
    let elements = resolve(assignments, |selector, operation| {
        policy.admits(tenant, tenant_type, operation, selector)
    });
    let outside = elements
        .iter()
        .any(|element| !contained(tenant, &element.selector));
    if tenant_type == TenantType::Application && outside {
        return Err(codes::iam::TENANT_FORBIDDEN);
    }
    Ok(elements)
}

/// SEC-022: under Community's role policy a principal of a tenant of type `application` holds zone
/// operations only, inside its own tenant; the platform's operations, a member's and any selector
/// outside the tenant are never given, and nothing resolved lies outside it.
#[test]
fn sec_022_a_tenant_of_type_application_holds_only_zone_operations_inside_its_own_tenant() {
    let policy = TenantBound;
    let admits = |operation: &str, text: &str| {
        policy.admits(
            Tenant::Platform,
            TenantType::Application,
            operation,
            &selector(text),
        )
    };
    assert!(admits(
        operations::CATALOG_WRITE,
        "plane/control/tenant/platform/profile/native/*"
    ));
    assert!(admits(
        operations::AUDIT_READ,
        "plane/audit/tenant/platform/*"
    ));
    for (operation, outside) in [
        (
            operations::ZONES_WRITE,
            "plane/control/tenant/platform/profile/native/*",
        ),
        (
            operations::IDENTITIES_WRITE,
            "plane/authority/tenant/platform",
        ),
        (
            operations::MEMBERS_JOIN,
            "plane/control/tenant/platform/profile/native/*",
        ),
        (operations::CATALOG_READ, "plane/control/*"),
        (operations::CATALOG_READ, "plane/control/tenant/*"),
        (
            operations::CATALOG_READ,
            "plane/control/tenant/1048293746102938/*",
        ),
        (
            operations::DECISION_EVALUATE,
            "plane/data/tenant/2000000000000099/profile/native/*",
        ),
    ] {
        assert!(!admits(operation, outside), "{operation} on {outside}");
    }
    assert!(
        policy.admits(
            Tenant::Platform,
            TenantType::Administration,
            operations::ZONES_WRITE,
            &selector("plane/control/*"),
        ),
        "administration may hold any role, on every tenant"
    );

    let lucia = [
        assignment(&format!(
            "ledger-manager@plane/control/tenant/platform/profile/native/zone/{ZONE}/*"
        )),
        assignment(&format!(
            "zone-manager@plane/control/tenant/platform/profile/native/zone/{ZONE}/*"
        )),
        assignment("ledger-reader@plane/control/*"),
        assignment("membership-manager@plane/data/tenant/platform/*"),
    ];
    let elements = effective(
        &FixedTenants,
        &TenantBound,
        Tenant::Platform,
        TenantType::Application,
        &lucia,
    )
    .expect("issued, narrowed");
    assert_eq!(elements.len(), 1, "deriving only narrows");
    assert_eq!(
        elements[0].actions,
        BTreeSet::from([operations::CATALOG_READ, operations::CATALOG_WRITE].map(str::to_owned))
    );
    assert!(
        elements
            .iter()
            .all(|element| contained(Tenant::Platform, &element.selector))
    );
    let elsewhere = Resource::zone("control", account(ACCOUNT), zone_id());
    assert!(!grant(elements).permits(operations::CATALOG_READ, &elsewhere));
}

/// SEC-022, the directory: Community holds `platform` alone, active, and no other tenant
/// (`tenant_unknown`).
#[test]
fn sec_022_the_tenant_directory_holds_the_fixed_tenant_and_no_other() {
    assert_eq!(
        FixedTenants
            .tenant(Tenant::Platform)
            .map(|entry| entry.state),
        Some(TenantState::Active)
    );
    let account = PermguardId::parse(&format!(
        "permguard://acme.com/global/eu-west-1/{ACCOUNT}/identity-pool/default/application/orders"
    ))
    .expect("an identifier")
    .tenant();
    assert_eq!(FixedTenants.tenant(account), None);
    assert_eq!(
        effective(
            &FixedTenants,
            &TenantBound,
            account,
            TenantType::Application,
            &[],
        )
        .expect_err("unknown"),
        codes::iam::TENANT_UNKNOWN
    );
}

/// SEC-025: a Plane decides from an element's operations and selector only, so a person, a
/// workload, an application and a member with the same elements get the same answer; a
/// role never reaches the token, and a member runs no task its token does not hold.
#[test]
fn sec_025_the_same_elements_give_every_kind_of_caller_the_same_answer() {
    let member = [assignment(&format!(
        "data-plane-member@plane/control/tenant/platform/profile/native/zone/{ZONE}/*"
    ))];
    let elements = resolve(&member, |_, _| true);
    assert_eq!(elements.len(), 1);
    assert_eq!(
        elements[0].actions,
        BTreeSet::from(
            [
                operations::MEMBERS_JOIN,
                operations::POLICY_MIRROR,
                operations::EVENTS_IMPORT,
                operations::ZONE_SECRETS,
                operations::DECISIONS_SHIP,
                operations::EVENTS_SHIP,
            ]
            .map(str::to_owned)
        ),
        "the role is resolved into its operations and gone"
    );
    let written = serde_norway::to_string(&elements[0]).expect("written");
    assert!(!written.contains("data-plane-member"), "{written}");

    let id = |text: &str| PermguardId::parse(text).expect("an identifier");
    let callers = [
        Principal::identified(
            ISSUER,
            id(
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia",
            ),
        ),
        Principal::of_subject(
            ISSUER,
            "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing",
        )
        .expect("a principal"),
        Principal::identified(
            ISSUER,
            id("permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders"),
        ),
        Principal::identified(
            ISSUER,
            id("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"),
        ),
    ];
    let ledger = Resource::ledger(
        "control",
        Tenant::Platform,
        zone_id(),
        LedgerId::parse("0198f2aa-0000-7000-8000-000000000011").expect("a ledger's id"),
    );
    let other = Resource::zone(
        "control",
        Tenant::Platform,
        ZoneId::parse("0198f2aa-0000-7000-8000-000000000012").expect("a zone's id"),
    );
    for caller in callers {
        let actor = ActorContext::of_token(caller.clone(), grant(elements.clone()));
        let token = actor.token().expect("a token");
        assert!(
            token.permits(operations::POLICY_MIRROR, &ledger),
            "{caller}"
        );
        assert!(
            !token.permits(operations::POLICY_MIRROR, &other),
            "{caller}"
        );
        assert!(
            !token.permits(operations::CATALOG_WRITE, &ledger),
            "{caller}"
        );
        assert_eq!(actor.issuer(), Some(ISSUER));
    }

    // A member whose token lacks a task's operation runs no session of it.
    let shipping_only = grant(vec![AuthorizationDetail {
        selector: selector(&format!(
            "plane/data/tenant/platform/profile/native/zone/{ZONE}/*"
        )),
        actions: BTreeSet::from([operations::DECISIONS_SHIP.to_owned()]),
    }]);
    let data_zone = Resource::zone("data", Tenant::Platform, zone_id());
    assert!(shipping_only.permits(operations::DECISIONS_SHIP, &data_zone));
    assert!(!shipping_only.permits(operations::EVENTS_SHIP, &data_zone));
    // Elements are never joined: one holds the operation, another the selector.
    let split = grant(vec![
        AuthorizationDetail {
            selector: selector("plane/data/tenant/platform/profile/native/zone/other/*"),
            actions: BTreeSet::from([operations::EVENTS_SHIP.to_owned()]),
        },
        AuthorizationDetail {
            selector: selector(&format!(
                "plane/data/tenant/platform/profile/native/zone/{ZONE}/*"
            )),
            actions: BTreeSet::from([operations::DECISIONS_SHIP.to_owned()]),
        },
    ]);
    assert!(!split.permits(operations::EVENTS_SHIP, &data_zone));
}

/// SEC-043, the core: `permguard_crit` names only claims the token holds and the Plane enforces;
/// any other name, and an empty list, refuse the token.
#[test]
fn sec_043_permguard_crit_naming_a_claim_the_plane_does_not_enforce_refuses_the_token() {
    let claims = [
        "iss",
        "sub",
        "aud",
        "exp",
        "iat",
        "status",
        "permguard_scopes",
        "permguard_plan",
    ];
    let holds = |name: &str| claims.contains(&name);
    assert_eq!(check_crit(&["aud", "status"], holds), Ok(()));
    assert_eq!(
        check_crit(&["permguard_plan"], holds),
        Err(CritError::Unknown("permguard_plan".to_owned()))
    );
    assert_eq!(
        check_crit(&["cnf"], holds),
        Err(CritError::NotHeld("cnf".to_owned()))
    );
    assert_eq!(check_crit(&[], holds), Err(CritError::Empty));
}

/// SEC-048, the core: a Control or Data Plane resource has one canonical form under
/// `profile/native`; another profile, none where a zone follows, and `profile/*` are refused, in a
/// resource (`invalid_argument`) and in a selector (`invalid_selector`), and never read as native;
/// a native selector covers no other profile, and a zone operation on an administrative selector
/// is told apart.
#[test]
fn sec_048_another_profile_none_or_a_wildcard_is_refused_and_never_read_as_native() {
    let native = format!("plane/control/tenant/platform/profile/native/zone/{ZONE}");
    let resource = Resource::parse(&native).expect("the native form");
    assert_eq!(resource.to_string(), native, "one canonical form");
    assert_eq!(
        resource,
        Resource::zone("control", Tenant::Platform, zone_id())
    );
    for refused in [
        format!("plane/control/tenant/platform/profile/iam/zone/{ZONE}"),
        format!("plane/control/tenant/platform/zone/{ZONE}"),
        format!("plane/control/zone/{ZONE}"),
        format!("plane/control/tenant/platform/profile/*/zone/{ZONE}"),
        format!("plane/audit/tenant/platform/profile/native/zone/{ZONE}"),
    ] {
        let error = Resource::parse(&refused).expect_err(&refused);
        assert_eq!(error.code(), codes::common::INVALID_ARGUMENT, "{refused}");
        let error = Selector::parse(&format!("{refused}/*")).expect_err(&refused);
        assert_eq!(error.code(), codes::host::INVALID_SELECTOR, "{refused}");
    }
    let error = Selector::parse("plane/control/tenant/platform/profile/*").expect_err("profile/*");
    assert_eq!(error.code(), codes::host::INVALID_SELECTOR);

    // A selector that names the profile covers only it; one that stops above covers every
    // profile and is administrative.
    let named = selector("plane/control/tenant/platform/profile/native/*");
    assert!(named.contains(&resource));
    assert!(!named.contains(&Resource::plane_tenant("control", Tenant::Platform)));
    assert!(!named.is_administrative());
    assert!(!selector(&format!("{native}/*")).is_administrative());
    for administrative in [
        "plane/control/*",
        "plane/data/tenant/platform/*",
        "plane/control/tenant/*",
    ] {
        assert!(
            selector(administrative).is_administrative(),
            "{administrative}"
        );
    }
    assert!(
        !selector("plane/audit/tenant/platform/*").is_administrative(),
        "no profile there"
    );
    let refused = Assignment::parse(
        "ledger-reader@plane/control/tenant/platform/profile/other/*",
        &catalog().permissions,
    )
    .expect_err("another profile");
    assert_eq!(refused.code(), codes::host::INVALID_SELECTOR);
}

/// ARCH-010, the core: the resource profile is a namespace only. A resource keeps its tenant, zone
/// and ledger and no profile, its text writes `profile/native`, a persisted selector holds it, and
/// identifiers and principals carry none.
#[test]
fn arch_010_the_profile_is_written_in_resources_and_selectors_and_kept_in_no_type() {
    let ledger = Resource::ledger("data", Tenant::Platform, zone_id(), ledger_id());
    let Resource::Ledger {
        plane,
        tenant,
        zone_id,
        ledger_id,
    } = &ledger
    else {
        unreachable!("a ledger");
    };
    assert_eq!(
        (
            plane.as_str(),
            *tenant,
            zone_id.as_str(),
            ledger_id.as_str()
        ),
        ("data", Tenant::Platform, ZONE, LEDGER)
    );
    assert_eq!(
        ledger.to_string(),
        format!("plane/data/tenant/platform/profile/native/zone/{ZONE}/ledger/{LEDGER}")
    );
    let persisted = selector("plane/data/tenant/platform/profile/native/*");
    assert_eq!(
        persisted.to_string(),
        "plane/data/tenant/platform/profile/native/*"
    );
    let detail = AuthorizationDetail {
        selector: persisted,
        actions: BTreeSet::from([operations::DECISION_EVALUATE.to_owned()]),
    };
    let written = serde_norway::to_string(&detail).expect("written");
    assert!(written.contains("profile/native"), "{written}");
    for identifier in [
        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing/profile/native",
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/profile/native",
    ] {
        assert!(PermguardId::parse(identifier).is_err(), "{identifier}");
    }
    let lucia = PermguardId::parse(
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia",
    )
    .expect("an identifier");
    assert!(
        !Principal::identified(ISSUER, lucia)
            .to_string()
            .contains("profile")
    );
}

/// ARCH-001, the core: Community's implementation of every extension point decides on its own,
/// with no licence, no Enterprise crate and no service to call, and the core depends on nothing
/// but its configuration crates.
#[test]
fn arch_001_community_s_extension_points_decide_with_nothing_outside_community() {
    let root = Principal::Anonymous;
    assert!(
        AdmitAll
            .admit(&AdmissionRequest {
                principal: &root,
                tenant: Some(Tenant::Platform),
                operation: Some(operations::IDENTITIES_WRITE),
            })
            .is_ok()
    );
    assert!(FixedTenants.tenant(Tenant::Platform).is_some());
    assert!(TenantBound.admits(
        Tenant::Platform,
        TenantType::Administration,
        operations::IDENTITIES_WRITE,
        &selector("plane/authority"),
    ));
    let mut registry = MutationRegistry::<u8>::default();
    registry
        .register(MutationType {
            name: "zones.created",
            version: 1,
            decode: |record| record.first().copied().ok_or_else(|| "empty".to_owned()),
        })
        .expect("registered");
    assert_eq!(registry.decode("zones.created", 1, &[7]), Ok(7));
    assert_eq!(SecuritySeq::FIRST.next().map(SecuritySeq::number), Some(2));

    let manifest = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))
        .expect("the core's manifest");
    let dependencies = manifest
        .split("[dependencies]")
        .nth(1)
        .and_then(|rest| rest.split("\n[").next())
        .expect("its dependencies");
    for line in dependencies
        .lines()
        .filter(|line| line.contains(".workspace"))
    {
        let name = line.split('.').next().unwrap_or_default().trim();
        assert!(
            [
                "anyhow",
                "permguard-authority-contract",
                "permguard-id",
                "serde",
                "serde_norway",
                "zeroize"
            ]
            .contains(&name),
            "the core depends on `{name}`"
        );
    }
}

/// An Enterprise directory, for ARCH-002: a tenant of its own, by Account ID, and one suspended.
struct EnterpriseTenants {
    own: Tenant,
    suspended: Tenant,
}

impl TenantDirectory for EnterpriseTenants {
    fn tenant(&self, tenant: Tenant) -> Option<TenantEntry> {
        let state = if tenant == self.suspended {
            TenantState::Suspended
        } else {
            TenantState::Active
        };
        (tenant == self.own || tenant == self.suspended || tenant == Tenant::Platform).then(|| {
            TenantEntry {
                state,
                types: if tenant == Tenant::Platform {
                    TenantEntry::PLATFORM_TYPES
                } else {
                    TenantEntry::ACCOUNT_TYPES
                },
            }
        })
    }
}

/// An Enterprise role policy, for ARCH-002: a tenant manages its own zones, and holds platform
/// operations inside its tenant only, on the native profile.
struct SelfManaged;

impl PermissionPolicy for SelfManaged {
    fn admits(
        &self,
        tenant: Tenant,
        tenant_type: TenantType,
        operation: &str,
        selector: &Selector,
    ) -> bool {
        match tenant_type {
            TenantType::Administration => true,
            TenantType::Application => {
                contained(tenant, selector)
                    && (TenantBound.admits(tenant, tenant_type, operation, selector)
                        || (operation == operations::ZONES_WRITE && !selector.is_administrative()))
            }
        }
    }

    fn delegates(
        &self,
        giver: Tenant,
        giver_type: TenantType,
        operation: &str,
        selector: &Selector,
    ) -> bool {
        self.admits(giver, giver_type, operation, selector)
    }
}

/// An Enterprise admission, for ARCH-002: a quota refused before the change.
struct Quota;

impl Admission for Quota {
    fn admit(&self, request: &AdmissionRequest<'_>) -> Result<(), ApiError> {
        if request.operation == Some(operations::ZONES_WRITE) {
            return Err(ApiError::new(
                ErrorClass::Unavailable,
                codes::common::EXHAUSTED,
                "the tenant's plan holds no more zones",
            ));
        }
        Ok(())
    }
}

/// ARCH-002, the core: Enterprise's implementations compose in place of Community's through the
/// traits alone, and the same Community code path gives what they decide, containment unchanged.
#[test]
fn arch_002_enterprise_implementations_compose_in_place_of_community_s() {
    let own = PermguardId::parse(&format!(
        "permguard://acme.com/global/eu-west-1/{ACCOUNT}/identity-pool/default/application/orders"
    ))
    .expect("an identifier")
    .tenant();
    let suspended_text = "1000000000000098";
    let suspended = PermguardId::parse(&format!(
        "permguard://acme.com/global/eu-west-1/{suspended_text}/identity-pool/default/application/orders"
    ))
    .expect("an identifier")
    .tenant();
    let enterprise = EnterpriseTenants { own, suspended };
    let assignments = [assignment(&format!(
        "zone-manager@plane/control/tenant/{own}/profile/native/*"
    ))];

    let community = effective(
        &FixedTenants,
        &TenantBound,
        own,
        TenantType::Application,
        &assignments,
    );
    assert_eq!(
        community.expect_err("unknown in Community"),
        codes::iam::TENANT_UNKNOWN
    );

    let elements = effective(
        &enterprise,
        &SelfManaged,
        own,
        TenantType::Application,
        &assignments,
    )
    .expect("issued");
    assert_eq!(
        elements[0].actions,
        BTreeSet::from([operations::ZONES_WRITE, operations::CATALOG_READ].map(str::to_owned)),
        "its policy gives what Community's does not, tenants.fence still not on a native selector"
    );
    assert!(
        elements
            .iter()
            .all(|element| contained(own, &element.selector))
    );
    assert_eq!(
        effective(
            &enterprise,
            &SelfManaged,
            suspended,
            TenantType::Application,
            &assignments,
        )
        .expect_err("suspended"),
        codes::iam::TENANT_FENCED
    );
    assert_eq!(
        effective(
            &enterprise,
            &SelfManaged,
            own,
            TenantType::Administration,
            &assignments,
        )
        .expect_err("a type the tenant does not admit"),
        codes::iam::TENANT_FORBIDDEN,
        "a tenant named by an Account ID admits type `application` alone (D-008)"
    );
    let outside = [assignment("zone-manager@plane/control/*")];
    assert!(
        effective(
            &enterprise,
            &SelfManaged,
            own,
            TenantType::Application,
            &outside,
        )
        .expect("narrowed")
        .is_empty(),
        "no policy widens past the tenant"
    );

    let caller = Principal::Anonymous;
    let request = AdmissionRequest {
        principal: &caller,
        tenant: Some(own),
        operation: Some(operations::ZONES_WRITE),
    };
    let admissions: [&dyn Admission; 2] = [&AdmitAll, &Quota];
    let answers: Vec<bool> = admissions
        .iter()
        .map(|admission| admission.admit(&request).is_ok())
        .collect();
    assert_eq!(answers, vec![true, false]);
}
