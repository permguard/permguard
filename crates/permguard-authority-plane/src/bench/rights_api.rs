// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The rights table at runtime, end to end on a whole Authority (`req1-iam-community.md` Manage
//! the rights): every write through the API, its one check, its revocations, its record in the
//! trail with its `security_seq`, and what `/token` issues after it.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::codes;
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::Tenant;
use permguard_host::audit::record::{AuditRecord, FactValue};
use permguard_host::authz::Authorization;

use super::*;
use crate::authority::{ApplyRights, ApprovePlan, DeleteGrant, Refusal, RightsDocument, SetGrant};
use crate::rights::Move;

const PAYMENTS: &str = "permguard://acme.com/global/eu-west-1/control-plane/payments";
const NATIVE: &str = "plane/control/tenant/application/profile/native/*";
const ADMIN: &str = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/service-account/admin";
const INVOICES: &str =
    "permguard://acme.com/global/eu-west-1/application/tenants/application/invoices";
const APPS: &str = "permguard://acme.com/global/eu-west-1/application/tenants/application/";
const ANNA: &str =
    "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/identity/anna";
const TENANT_PLANE: &str = "permguard://acme.com/global/eu-west-1/tenant-plane";
const AUDIT_PLANE: &str = "permguard://acme.com/global/eu-west-1/audit-plane";

fn zone(plane: &str) -> String {
    format!("plane/{plane}/tenant/application/profile/native/zone/{ZONE}/*")
}

/// A caller whose token gives the identities, the sources and the catalogue on `plane/authority`.
fn giver(subject: &str) -> Actor {
    bearer(
        subject,
        &[(
            &[
                operations::IDENTITIES_READ,
                operations::IDENTITIES_WRITE,
                operations::IDENTITY_SOURCES_READ,
                operations::IDENTITY_SOURCES_WRITE,
                operations::PERMISSIONS_READ,
            ],
            "plane/authority",
        )],
    )
}

use permguard_core::authz::operations;

fn admin() -> Actor {
    giver(ADMIN)
}

fn set(identifier: &str, resource: &str, scopes: &[&str]) -> SetGrant {
    SetGrant {
        identifier: identifier.to_owned(),
        resource: resource.to_owned(),
        scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        ..SetGrant::default()
    }
}

/// The administrator's key `key` on `PUT /authority/v1/rights/entry`, as the transport reads it.
fn keyed(key: &str) -> Idempotency {
    Idempotency::new(Some(key), "PUT", "/authority/v1/rights/entry", "", &admin())
}

fn delete(identifier: &str, resource: Option<&str>) -> DeleteGrant {
    DeleteGrant {
        identifier: identifier.to_owned(),
        resource: resource.map(str::to_owned),
        ..DeleteGrant::default()
    }
}

fn code(refusal: &Refusal) -> &str {
    match refusal {
        Refusal::Api(error) => error.code(),
        Refusal::Denied(denial) => denial.code(),
    }
}

/// The code a change was refused with.
fn refused<T: std::fmt::Debug>(result: Result<T, Refusal>) -> String {
    code(&result.expect_err("refused")).to_owned()
}

fn actions(claims: &serde_json::Value) -> BTreeSet<String> {
    claims["authorization_details"]
        .as_array()
        .expect("elements")
        .iter()
        .flat_map(|detail| detail["actions"].as_array().expect("actions").clone())
        .map(|action| action.as_str().expect("an action").to_owned())
        .collect()
}

fn fact<'a>(record: &'a AuditRecord, name: &str) -> Option<&'a FactValue> {
    record.facts.get(name)
}

fn uint(record: &AuditRecord, name: &str) -> u64 {
    match fact(record, name) {
        Some(FactValue::Uint(value)) => *value,
        other => panic!("{name}: {other:?}"),
    }
}

fn text<'a>(record: &'a AuditRecord, name: &str) -> &'a str {
    match fact(record, name) {
        Some(FactValue::Text(value)) => value,
        other => panic!("{name}: {other:?}"),
    }
}

/// The administrator `mario`, attested by `acme-ca`, with `authority-admin@plane/authority`.
fn with_mario(bench: &Bench) {
    bench
        .authority
        .set_grant(
            &admin(),
            set(MARIO, AP, &["authority-admin@plane/authority"]),
        )
        .expect("mario");
}

/// SEC-001: a token carries only the scopes of its one destination.
#[test]
fn sec_001_a_token_carries_only_the_scopes_of_its_one_destination() {
    let bench = bench("rights-sec-001");
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                LUCIA,
                CP,
                &["ledger-manager,ledger-pusher@plane/control/tenant/application/profile/native/*"],
            ),
        )
        .expect("billing");
    bench
        .authority
        .set_grant(
            &admin(),
            set(LUCIA, PAYMENTS, &[&format!("ledger-reader@{NATIVE}")]),
        )
        .expect("payments");
    let billing = bench
        .issue(&Bench::attested(&bench.ca, LUCIA, Some(CP)))
        .expect("billing's token");
    assert!(actions(&billing).contains("policy.push"));
    let payments = bench
        .issue(&Bench::attested(&bench.ca, LUCIA, Some(PAYMENTS)))
        .expect("payments' token");
    assert_eq!(
        actions(&payments),
        BTreeSet::from(["catalog.read".to_owned()]),
        "lucia never gets policy.push for payments"
    );
    assert_eq!(payments["aud"], PAYMENTS);
}

/// SEC-011 and ARCH-005: a right taken away through the API is gone at once and stays gone, its
/// revisions only rise, and the change is in the trail whole, before and after.
#[test]
fn sec_011_and_arch_005_a_right_taken_away_stays_away_and_its_revisions_rise() {
    let bench = bench("rights-sec-011");
    let set_answer = bench
        .authority
        .set_grant(
            &admin(),
            set(LUCIA, CP, &[&format!("ledger-reader@{NATIVE}")]),
        )
        .expect("set");
    assert_eq!(set_answer.answer.state, "committed");
    assert_eq!(set_answer.answer.propagation, "bounded");
    assert!(set_answer.answer.bounded_at.is_some());
    let revision = bench.authority.rights().table().revision().expect("read");
    bench
        .issue(&Bench::attested(&bench.ca, LUCIA, Some(CP)))
        .expect("a token, with no restart");
    let deleted = bench
        .authority
        .delete_grant(&admin(), delete(LUCIA, None))
        .expect("deleted");
    assert_eq!(deleted.answer.tokens_revoked, 1, "the token it revoked");
    assert!(bench.authority.rights().table().revision().expect("read") > revision);
    assert!(matches!(
        bench.issue(&Bench::attested(&bench.ca, LUCIA, Some(CP))),
        Err(TokenRefusal::InvalidTarget(_))
    ));
    let bench = bench.reopen(Authorization::permissive(), Extensions::community());
    assert!(
        bench
            .authority
            .rights()
            .applying(&identifier(LUCIA))
            .expect("read")
            .is_none_or(|entry| entry.identifier.to_string() != LUCIA),
        "a restart gives back no right taken away"
    );
    let records = bench.recorded(
        "plane/authority/tenant/application",
        crate::authority::rights_actions::RECORDED,
    );
    assert_eq!(
        records.len(),
        2,
        "one record each change, in lucia's tenant's trail"
    );
    assert!(
        fact(&records[0], "before").is_none()
            && text(&records[0], "after").contains("ledger-reader")
    );
    assert!(
        text(&records[1], "before").contains("ledger-reader")
            && fact(&records[1], "after").is_none()
    );
}

/// SEC-027: every change of the rights and of the authorities is a security mutation that takes
/// the next number of the space's `security_seq`, in its record.
#[test]
fn sec_027_every_change_takes_the_next_security_seq_in_its_record() {
    let bench = bench("rights-sec-027");
    with_mario(&bench);
    bench
        .authority
        .set_grant(
            &admin(),
            set(LUCIA, CP, &[&format!("ledger-reader@{NATIVE}")]),
        )
        .expect("lucia");
    let platform = bench.recorded(
        "plane/authority/tenant/administration",
        crate::authority::rights_actions::RECORDED,
    );
    let tenant = bench.recorded(
        "plane/authority/tenant/application",
        crate::authority::rights_actions::RECORDED,
    );
    assert_eq!(uint(&platform[0], "security_number"), 1);
    assert_eq!(
        uint(&tenant[0], "security_number"),
        2,
        "one order across the owners' trails"
    );
    assert_eq!(uint(&tenant[0], "security_epoch"), 0);
    assert_eq!(text(&tenant[0], "owner"), "application");
    // The record carries the whole mutation: the type the registry knows replays it.
    let mut registry = permguard_core::security::MutationRegistry::default();
    crate::security::register(&mut registry).expect("registered");
    let mutation = registry
        .decode(
            crate::security::RIGHTS,
            1,
            &permguard_host::restore::reconcile::replay_bytes(&tenant[0]),
        )
        .expect("replayed");
    assert_eq!(
        mutation,
        crate::security::Mutation::Rights {
            identifier: Key::parse(LUCIA).expect("a key"),
            after: bench.authority.rights().table().get(LUCIA).expect("read"),
            moved: None,
            move_ended: false,
        }
    );
    let unknown = registry.decode("authority.rights.recorded", 2, b"{}");
    assert!(unknown.is_err(), "a version no Plane registers is a gap");
}

/// The authorities' changes too (Trust the CA, Audit): each a record, the whole authority before
/// and after with its certificates, in its owner's trail, with its `security_seq`.
#[test]
fn an_authority_change_is_recorded_whole_before_and_after_in_its_owners_trail() {
    let bench = bench("rights-authority-record");
    let body = |state: Option<&str>| crate::authority::AuthorityBody {
        id: "spire-ca".to_owned(),
        owner: None,
        state: state.map(str::to_owned),
        format: authorities::X509.to_owned(),
        anchor: Some(AnchorBody {
            pem: bench.ca.pem(),
        }),
        crl: None,
        prefixes: vec![DP.to_owned()],
        trust_domain: None,
        bundle: None,
        map: Vec::new(),
    };
    bench
        .authority
        .set_authority(
            &admin(),
            "spire-ca",
            SetAuthority {
                authority: body(None),
                tenant: None,
                expected_revision: None,
                allow_widen: false,
                plan: None,
                idempotency: Idempotency::none(),
            },
        )
        .expect("set");
    bench
        .authority
        .set_authority_state(&admin(), "spire-ca", false, StateChange::default())
        .expect("disabled");
    let records = bench.recorded(
        "plane/authority/tenant/administration",
        crate::authority::actions::AUTHORITY_RECORDED,
    );
    assert_eq!(records.len(), 2);
    let anchor: String = bench
        .ca
        .pem()
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    assert!(text(&records[1], "before").contains("\"active\""));
    assert!(text(&records[1], "after").contains("\"disabled\""));
    assert!(
        text(&records[1], "after").contains(&anchor),
        "its certificate whole"
    );
    assert_eq!(
        uint(&records[1], "security_number"),
        uint(&records[0], "security_number") + 1
    );
    let mut registry = permguard_core::security::MutationRegistry::default();
    crate::security::register(&mut registry).expect("registered");
    let replayed = registry
        .decode(
            crate::security::AUTHORITIES,
            1,
            &permguard_host::restore::reconcile::replay_bytes(&records[1]),
        )
        .expect("replayed");
    let held = bench
        .authority
        .authorities()
        .get("platform/spire-ca")
        .expect("read")
        .expect("held");
    assert_eq!(
        replayed,
        crate::security::Mutation::Authority(held),
        "a replay rebuilds the authority whole"
    );
}

/// SEC-016 and D-962: in `production` no access key holds a privileged operation, `admin`
/// included. An automated operator is a service account proved by its certificate: its own entry
/// names the narrow privileged operations it holds, its token bound to that certificate, while its
/// access key gets none of them; a prefix reaching every service account is given none, and an
/// account suspended or missing gets no token, whatever proves it.
#[test]
fn sec_016_no_access_key_holds_a_privileged_operation_in_production() {
    let bench = bench_with(
        "rights-sec-016",
        AssuranceProfile::Production,
        Authorization::permissive(),
    );
    let (access_key, secret) =
        account_with_key(&bench, Tenant::Administration, accounts::ADMIN, now());
    let toward_authority = bench
        .issue(&TokenRequest {
            resource: Some(AP.to_owned()),
            ..request(&access_key, &secret)
        })
        .expect("admin's token");
    let held = actions(&toward_authority);
    assert!(!held.contains("identities.write") && !held.contains("identities.write"));
    let toward_control = bench
        .issue(&TokenRequest {
            resource: Some(CP.to_owned()),
            ..request(&access_key, &secret)
        })
        .expect("admin's token toward a Control Plane");
    let held = actions(&toward_control);
    assert!(held.contains("zones.write"), "what is not privileged stays");
    assert!(!held.contains("members.grant") && !held.contains("tenants.fence"));

    // An automated operator whose command revokes: membership.read and members.revoke on the
    // memberships it manages (the chart's drain controller holds no members.revoke, D-1067).
    let (ops_key, ops_secret) = account_with_key(&bench, Tenant::Administration, "ops", now());
    let ops = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/service-account/ops";
    let groups = "plane/control/tenant/application/profile/native/*";
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                ops,
                CP,
                &[&format!("membership.read,members.revoke@{groups}")],
            ),
        )
        .expect("an automated operator's own entry names its privileged operations");
    let by_certificate = bench
        .issue(&Bench::attested(&bench.ca, ops, Some(CP)))
        .expect("the operator's token, by its certificate");
    assert_eq!(
        actions(&by_certificate),
        BTreeSet::from(["membership.read".to_owned(), "members.revoke".to_owned()])
    );
    assert!(
        by_certificate["cnf"]["x5t#S256"].is_string(),
        "bound to the certificate that proved it: {by_certificate}"
    );
    let by_key = bench
        .issue(&TokenRequest {
            resource: Some(CP.to_owned()),
            ..request(&ops_key, &ops_secret)
        })
        .expect("its access key's token");
    assert_eq!(
        actions(&by_key),
        BTreeSet::from(["membership.read".to_owned()]),
        "its access key holds no privileged operation: members.revoke is left out"
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(
                "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/service-account/",
                AP,
                &["authority-admin@plane/authority"]
            )
        )),
        codes::iam::PERMISSION_FORBIDDEN,
        "a prefix reaching every service account is given no privileged operation"
    );
    bench
        .authority
        .set_account_status(
            &super::operator(),
            Tenant::Administration,
            "ops",
            true,
            super::change(1),
        )
        .expect("suspended");
    assert_eq!(
        bench.issue(&Bench::attested(&bench.ca, ops, Some(CP))),
        Err(TokenRefusal::InvalidClient),
        "a suspended account gets no token by its certificate either"
    );
    let ghost = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/service-account/ghost";
    assert_eq!(
        bench.issue(&Bench::attested(&bench.ca, ghost, Some(CP))),
        Err(TokenRefusal::InvalidClient),
        "no certificate makes an account that does not exist"
    );
    let missing = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/ghost";
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(missing, CP, &[&format!("ledger-reader@{NATIVE}")])
        )),
        codes::common::INVALID_ARGUMENT,
        "an entry names an account that exists in its tenant"
    );
}

/// SEC-022 and SEC-046: a principal or an application of a tenant of type `application` holds
/// only zone roles inside its own tenant, refused at write, never narrowed.
#[test]
fn sec_022_and_sec_046_a_tenant_entry_holds_zone_roles_inside_its_tenant() {
    let bench = bench("rights-sec-022");
    assert_eq!(
        refused(
            bench
                .authority
                .set_grant(&admin(), set(LUCIA, CP, &["zone-manager@plane/control/*"]))
        ),
        codes::iam::TENANT_FORBIDDEN
    );
    let other = "plane/control/tenant/0198f2aa-0000-7000-8000-0000000000aa/profile/native/*";
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(LUCIA, CP, &[&format!("ledger-reader@{other}")])
        )),
        codes::iam::TENANT_FORBIDDEN
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(
                INVOICES,
                "permguard://acme.com/global/eu-west-1/data-plane/",
                &["evaluator@plane/data/tenant/administration/profile/native/*"]
            )
        )),
        codes::iam::TENANT_FORBIDDEN
    );
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                INVOICES,
                "permguard://acme.com/global/eu-west-1/data-plane/",
                &[&format!("evaluator@{}", zone("data"))],
            ),
        )
        .expect("inside its tenant");
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(
                "permguard://acme.com/global/eu-west-1/application/",
                CP,
                &[&format!("ledger-reader@{NATIVE}")]
            )
        )),
        codes::iam::TENANT_FORBIDDEN,
        "a key above a tenant's branch"
    );
    assert_eq!(
        refused(
            bench
                .authority
                .set_grant(&admin(), set(LUCIA, CP, &["nobody@plane/control/*"]))
        ),
        codes::iam::PERMISSION_UNKNOWN
    );
}

/// SEC-022: which tenants exist is the tenant directory's, so `rights set` and `apply` refuse an
/// entry of a principal of a tenant it does not hold, `tenant_unknown`, `400`, and write nothing.
#[test]
fn sec_022_rights_set_for_a_tenant_the_directory_does_not_hold_is_tenant_unknown() {
    let bench = bench("rights-sec-022-unknown");
    let stranger = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/0198f2aa-0000-7000-8000-0000000000aa/identity/x";
    let scope =
        "ledger-reader@plane/control/tenant/0198f2aa-0000-7000-8000-0000000000aa/profile/native/*";
    let table = bench.authority.rights().table();
    let before = table.revision().expect("read");
    let unknown = |refusal: Refusal| match refusal {
        Refusal::Api(error) => {
            assert_eq!(error.code(), codes::iam::TENANT_UNKNOWN, "{error:?}");
            assert_eq!(error.http_status(), 400, "{error:?}");
        }
        Refusal::Denied(denial) => panic!("a refusal, not a denial: {denial:?}"),
    };
    unknown(
        bench
            .authority
            .set_grant(&admin(), set(stranger, CP, &[scope]))
            .expect_err("no such tenant"),
    );
    let document = RightsDocument {
        version: 1,
        revision: before,
        rights: vec![crate::authority::EntryBody {
            identifier: stranger.to_owned(),
            grants: vec![crate::authority::GrantBody {
                resource: CP.to_owned(),
                scopes: vec![scope.to_owned()],
            }],
        }],
    };
    for dry_run in [true, false] {
        unknown(
            bench
                .authority
                .apply_rights(
                    &admin(),
                    ApplyRights {
                        document: document.clone(),
                        prune: false,
                        dry_run,
                        allow_widen: false,
                        idempotency: Idempotency::none(),
                    },
                )
                .expect_err("no such tenant"),
        );
    }
    assert_eq!(table.revision().expect("read"), before, "nothing written");
    assert_eq!(
        refused(bench.authority.get_rights(&admin(), stranger)),
        codes::common::NOT_FOUND,
        "no entry keyed by it"
    );
}

/// SEC-048: a zone operation on a selector above the profile only for `administration` and the
/// management entry; another profile refused.
#[test]
fn sec_048_a_zone_operation_above_the_profile_only_for_administration() {
    let bench = bench("rights-sec-048");
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(
                LUCIA,
                CP,
                &["ledger-reader@plane/control/tenant/application/*"]
            )
        )),
        codes::host::INVALID_SELECTOR
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(
                "permguard://acme.com/global/eu-west-1/application/orders",
                "permguard://acme.com/global/eu-west-1/data-plane/",
                &["evaluator@plane/data/*"]
            )
        )),
        codes::host::INVALID_SELECTOR
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(
                LUCIA,
                CP,
                &["ledger-reader@plane/control/tenant/application/profile/iam/*"]
            )
        )),
        codes::host::INVALID_SELECTOR
    );
    bench
        .authority
        .set_grant(
            &admin(),
            set(MARIO, CP, &["zone-manager,ledger-reader@plane/control/*"]),
        )
        .expect("a principal of administration holds zone operations above the profile");
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(
                LUCIA,
                AP,
                &["ledger-reader@plane/control/tenant/application/profile/native/*"]
            )
        )),
        codes::host::INVALID_SELECTOR,
        "a selector off its destination's Plane"
    );
}

/// SEC-028 and SEC-040: only a Data Plane's exact entry names its Control Plane, one at most; its
/// removal records the move, and the new one is given only through a barrier that holds.
#[test]
fn sec_028_and_sec_040_one_control_plane_moved_only_through_its_barrier() {
    let bench = bench("rights-sec-040");
    let member = |plane: &str| format!("data-plane-member@{}", zone(plane));
    bench
        .authority
        .set_grant(
            &admin(),
            set(DP, CP, &[&member("control"), &member("data")]),
        )
        .expect("billing");
    assert_eq!(
        refused(
            bench
                .authority
                .set_grant(&admin(), set(DP, PAYMENTS, &[&member("control")]))
        ),
        codes::iam::CLUSTER_CONFLICT
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(
                "permguard://acme.com/global/eu-west-1/data-plane/",
                CP,
                &[&member("control")]
            )
        )),
        codes::iam::CLUSTER_CONFLICT
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(
                DP,
                "permguard://acme.com/global/eu-west-1/control-plane/",
                &[&member("control")]
            )
        )),
        codes::iam::CLUSTER_CONFLICT,
        "an identifier, never a prefix"
    );
    bench
        .authority
        .set_grant(
            &admin(),
            set(DP, AUDIT_PLANE, &["audit-member@plane/audit/*"]),
        )
        .expect("its Audit Plane");
    bench
        .issue(&Bench::attested(&bench.ca, DP, Some(CP)))
        .expect("toward billing");
    assert!(matches!(
        bench.issue(&Bench::attested(&bench.ca, DP, Some(PAYMENTS))),
        Err(TokenRefusal::InvalidTarget(_))
    ));
    let removed = bench
        .authority
        .delete_grant(&admin(), delete(DP, Some(CP)))
        .expect("step 2");
    assert_eq!(
        removed.answer.tokens_revoked, 1,
        "the old Control Plane's tokens"
    );
    let moved = bench
        .authority
        .moves()
        .get(DP)
        .expect("read")
        .expect("the move recorded");
    assert_eq!(moved.control_plane.to_string(), CP);
    let records = bench.recorded(
        "plane/authority/tenant/administration",
        crate::authority::rights_actions::RECORDED,
    );
    assert_eq!(text(records.last().expect("a record"), "moved_from"), CP);
    assert_eq!(
        refused(
            bench
                .authority
                .set_grant(&admin(), set(DP, PAYMENTS, &[&member("control")]))
        ),
        codes::iam::BARRIER_UNMET
    );
    let expired = SetGrant {
        barrier: Some("expired".to_owned()),
        expire_after: Some(600),
        ..set(DP, PAYMENTS, &[&member("control")])
    };
    assert_eq!(
        refused(bench.authority.set_grant(&admin(), expired.clone())),
        codes::iam::BARRIER_UNMET,
        "T + the token's life + its tolerance + the session + expire_after + the skew has not passed"
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            SetGrant {
                expire_after: None,
                ..expired.clone()
            }
        )),
        codes::iam::BARRIER_UNMET,
        "no expire_after, no expired barrier"
    );
    let document = RightsDocument {
        version: 1,
        revision: bench.authority.rights().table().revision().expect("read"),
        rights: vec![crate::authority::EntryBody {
            identifier: DP.to_owned(),
            grants: vec![
                crate::authority::GrantBody {
                    resource: AUDIT_PLANE.to_owned(),
                    scopes: vec!["audit-member@plane/audit/*".to_owned()],
                },
                crate::authority::GrantBody {
                    resource: PAYMENTS.to_owned(),
                    scopes: vec![member("control")],
                },
            ],
        }],
    };
    assert_eq!(
        refused(bench.authority.apply_rights(
            &admin(),
            ApplyRights {
                document,
                prune: false,
                dry_run: false,
                allow_widen: false,
                idempotency: Idempotency::none()
            }
        )),
        codes::iam::BARRIER_UNMET,
        "apply never gives a moved Data Plane a Control Plane"
    );
    // The move as a commit an hour and a half ago left it: the `expired` barrier holds.
    bench
        .authority
        .moves()
        .change(
            None,
            vec![state::Written::put(Move {
                at: now() - 5_400,
                ..moved
            })],
            "bench",
            now(),
        )
        .expect("aged");
    let given = bench
        .authority
        .set_grant(
            &admin(),
            SetGrant {
                expire_after: Some(600),
                max_session: Some(600),
                ..expired
            },
        )
        .expect("through the barrier");
    assert!(
        given
            .entry
            .grants
            .iter()
            .any(|grant| grant.resource == PAYMENTS)
    );
    assert!(
        bench.authority.moves().get(DP).expect("read").is_none(),
        "the move is done"
    );
    let records = bench.recorded(
        "plane/authority/tenant/administration",
        crate::authority::rights_actions::RECORDED,
    );
    let last = records.last().expect("a record");
    assert_eq!(text(last, "barrier"), "expired");
    assert_eq!(uint(last, "expire_after"), 600);
    bench
        .issue(&Bench::attested(&bench.ca, DP, Some(PAYMENTS)))
        .expect("toward payments now");
}

/// SEC-011 and SEC-027 (Restore and clone): a right and an authority taken away after a snapshot
/// stay taken away once `restore reconcile` replays the records past it, in their `security_seq`
/// order across the owners' trails: the state rebuilt is the state the changes left.
#[test]
fn sec_011_reconcile_gives_back_no_right_or_authority_taken_away() {
    let bench = bench("rights-reconcile-taken-away");
    with_mario(&bench);
    bench
        .authority
        .set_grant(
            &admin(),
            set(LUCIA, CP, &[&format!("ledger-reader@{NATIVE}")]),
        )
        .expect("lucia");
    let body = |state: Option<&str>| crate::authority::AuthorityBody {
        id: "spire-ca".to_owned(),
        owner: None,
        state: state.map(str::to_owned),
        format: authorities::X509.to_owned(),
        anchor: Some(AnchorBody {
            pem: bench.ca.pem(),
        }),
        crl: None,
        prefixes: vec![DP.to_owned()],
        trust_domain: None,
        bundle: None,
        map: Vec::new(),
    };
    bench
        .authority
        .set_authority(
            &admin(),
            "spire-ca",
            SetAuthority {
                authority: body(None),
                tenant: None,
                expected_revision: None,
                allow_widen: false,
                plan: None,
                idempotency: Idempotency::none(),
            },
        )
        .expect("set");
    // Taken away after the snapshot.
    bench
        .authority
        .delete_grant(&admin(), delete(LUCIA, None))
        .expect("lucia's right taken away");
    bench
        .authority
        .set_authority_state(&admin(), "spire-ca", false, StateChange::default())
        .expect("disabled");
    let mut records = Vec::new();
    for tenant in ["administration", "application"] {
        let resource = format!("plane/authority/tenant/{tenant}");
        records.extend(bench.recorded(&resource, crate::authority::rights_actions::RECORDED));
        records.extend(bench.recorded(&resource, crate::authority::actions::AUTHORITY_RECORDED));
    }
    records.sort_by_key(|record| {
        (
            uint(record, "security_number"),
            fact(record, "part")
                .cloned()
                .map(|part| format!("{part:?}")),
        )
    });
    let fresh = super::bench("rights-reconcile-taken-away-fresh");
    replay(&fresh, &records);
    assert_eq!(
        fresh.authority.rights().table().get(LUCIA).expect("read"),
        None,
        "the right taken away stays away"
    );
    assert_eq!(
        fresh.authority.rights().table().get(MARIO).expect("read"),
        bench.authority.rights().table().get(MARIO).expect("read"),
    );
    assert_eq!(
        fresh
            .authority
            .authorities()
            .get(&crate::state::Item::key(
                &bench
                    .authority
                    .authorities()
                    .all()
                    .expect("all")
                    .into_iter()
                    .find(|held| held.id == "spire-ca")
                    .expect("spire-ca"),
            ))
            .expect("read")
            .map(|held| held.state),
        Some(authorities::State::Disabled),
        "the authority disabled stays disabled"
    );
}

/// Replays `records`, as `restore reconcile` does, into `bench`'s state.
fn replay(bench: &Bench, records: &[AuditRecord]) {
    let mut registry = permguard_core::security::MutationRegistry::default();
    crate::security::register(&mut registry).expect("registered");
    let authority = &bench.authority;
    let state = crate::replay::State {
        rights: Arc::clone(authority.rights().table()),
        moves: Arc::clone(authority.moves()),
        authorities: Arc::clone(authority.authorities()),
        revocations: Arc::clone(authority.revocations()),
        accounts: Arc::clone(authority.accounts()),
        successions: Arc::clone(authority.successions().expect("the bench keeps them")),
    };
    for record in records {
        let mutation = registry
            .decode(
                &record.action,
                1,
                &permguard_host::restore::reconcile::replay_bytes(record),
            )
            .expect("every record replays");
        crate::replay::apply(&state, None, mutation, now()).expect("applied");
    }
}

/// SEC-040 and SEC-027 (Moving a Data Plane, step 2; Restore and clone): the move, its old Control
/// Plane and T, and its end are in the security mutation itself, so a replay of the records into a
/// fresh state keeps the barrier the next `rights set` meets, and ends it where the change did.
#[test]
fn sec_040_and_sec_027_a_move_and_its_barrier_survive_a_replay() {
    let bench = bench("rights-move-replay");
    let member = format!("data-plane-member@{}", zone("control"));
    bench
        .authority
        .set_grant(&admin(), set(DP, CP, &[&member]))
        .expect("billing");
    bench
        .authority
        .set_grant(
            &admin(),
            set(DP, AUDIT_PLANE, &["audit-member@plane/audit/*"]),
        )
        .expect("its Audit Plane");
    bench
        .authority
        .delete_grant(&admin(), delete(DP, Some(CP)))
        .expect("step 2");
    let held = bench
        .authority
        .moves()
        .get(DP)
        .expect("read")
        .expect("the move recorded");
    let records = bench.recorded(
        "plane/authority/tenant/administration",
        crate::authority::rights_actions::RECORDED,
    );
    let last = records.last().expect("the move's record");
    assert_eq!(text(last, "moved_from"), CP);
    assert_eq!(uint(last, "moved_at"), held.at, "T travels in the mutation");

    let fresh = super::bench("rights-move-replay-fresh");
    replay(&fresh, &records);
    assert_eq!(
        fresh.authority.moves().get(DP).expect("read"),
        Some(held.clone()),
        "the replay rebuilds the move whole"
    );
    assert_eq!(
        refused(
            fresh
                .authority
                .set_grant(&admin(), set(DP, PAYMENTS, &[&member]))
        ),
        codes::iam::BARRIER_UNMET,
        "the barrier holds after the replay"
    );

    // Through the barrier on the bench, then a replay of every record: the move is over there too.
    bench
        .authority
        .moves()
        .change(
            None,
            vec![state::Written::put(Move {
                at: now() - 5_400,
                ..held
            })],
            "bench",
            now(),
        )
        .expect("aged");
    bench
        .authority
        .set_grant(
            &admin(),
            SetGrant {
                barrier: Some("expired".to_owned()),
                expire_after: Some(600),
                max_session: Some(600),
                ..set(DP, PAYMENTS, &[&member])
            },
        )
        .expect("through the barrier");
    let records = bench.recorded(
        "plane/authority/tenant/administration",
        crate::authority::rights_actions::RECORDED,
    );
    assert_eq!(
        fact(records.last().expect("the end's record"), "move_ended"),
        Some(&FactValue::Bool(true))
    );
    let again = super::bench("rights-move-replay-again");
    replay(&again, &records);
    assert!(again.authority.moves().get(DP).expect("read").is_none());
    let entry = again
        .authority
        .rights()
        .table()
        .get(DP)
        .expect("read")
        .expect("the entry");
    assert!(
        entry
            .grants
            .iter()
            .any(|grant| grant.resource.to_string() == PAYMENTS)
    );
}

/// The one plan `planner` holds of the changes under dual control.
fn plan_of(bench: &Bench, planner: &str) -> String {
    let held: Vec<_> = bench
        .authority
        .plans()
        .all()
        .expect("read")
        .into_iter()
        .filter(|held| held.plan.principal == planner && !held.consumed)
        .collect();
    assert_eq!(held.len(), 1, "one plan of {planner}");
    held[0].plan.plan_id.clone()
}

/// The `stopped` barrier is the operator's statement: under `regulated`, `operations.dual_control`
/// takes a second principal's approval of it, never the caller's own.
#[test]
fn a_stopped_barrier_under_regulated_takes_a_second_principal() {
    let bench = bench_with(
        "rights-stopped",
        AssuranceProfile::Regulated,
        Authorization::closed(),
    );
    let member = format!("data-plane-member@{}", zone("control"));
    bench
        .authority
        .set_grant(&admin(), set(DP, CP, &[&member]))
        .expect("billing");
    bench
        .authority
        .set_grant(
            &admin(),
            set(DP, AUDIT_PLANE, &["audit-member@plane/audit/*"]),
        )
        .expect("audit");
    bench
        .authority
        .delete_grant(&admin(), delete(DP, Some(CP)))
        .expect("moved");
    let stopped = SetGrant {
        barrier: Some("stopped".to_owned()),
        ..set(DP, PAYMENTS, &[&member])
    };
    assert_eq!(
        refused(bench.authority.set_grant(&admin(), stopped.clone())),
        codes::host::PLAN_APPROVALS_MISSING,
        "one administrator alone does not cross the barrier"
    );
    let plan = plan_of(&bench, ADMIN);
    let run = SetGrant {
        plan: Some(plan.clone()),
        ..stopped
    };
    assert_eq!(
        refused(bench.authority.set_grant(&admin(), run.clone())),
        codes::host::PLAN_APPROVALS_MISSING
    );
    assert_eq!(
        refused(
            bench
                .authority
                .approve_plan(&admin(), &plan, ApprovePlan::default())
        ),
        codes::host::PLAN_SELF_APPROVAL
    );
    bench
        .authority
        .approve_plan(&giver(MARIO), &plan, ApprovePlan::default())
        .expect("a second principal approves");
    bench
        .authority
        .set_grant(&admin(), run)
        .expect("stopped, approved");
    let records = bench.recorded(
        "plane/authority/tenant/administration",
        crate::authority::rights_actions::RECORDED,
    );
    let last = records.last().expect("a record");
    assert_eq!(text(last, "barrier"), "stopped");
    assert_eq!(text(last, "plan_id"), plan);
    assert_eq!(text(last, "planned_by"), ADMIN);
    assert_eq!(text(last, "approved_by"), MARIO);
    assert!(uint(last, "approved_at") > 0);
}

/// Trust the CA, Who: under `regulated`, `identity-sources.write` takes `operations.dual_control`, an
/// approval by a principal other than the caller holding `identity-sources.write` on the owner; the
/// change runs once, only as it was planned, and its record names the plan and who approved it.
#[test]
fn under_regulated_an_authority_change_takes_a_second_principals_approval() {
    let bench = bench_with(
        "rights-dual",
        AssuranceProfile::Regulated,
        Authorization::closed(),
    );
    let disable = |plan: Option<&str>| StateChange {
        plan: plan.map(str::to_owned),
        ..StateChange::default()
    };
    assert_eq!(
        refused(
            bench
                .authority
                .set_authority_state(&admin(), "acme-ca", false, disable(None))
        ),
        codes::host::PLAN_APPROVALS_MISSING,
        "one administrator alone is refused"
    );
    let plan = plan_of(&bench, ADMIN);
    let planned = bench
        .authority
        .get_plan(&giver(MARIO), &plan)
        .expect("an approver reads what it approves");
    assert_eq!(planned.status, "pending");
    assert_eq!(planned.target, "platform/acme-ca");
    assert_eq!(
        refused(bench.authority.set_authority_state(
            &admin(),
            "acme-ca",
            false,
            disable(Some(&plan))
        )),
        codes::host::PLAN_APPROVALS_MISSING,
        "its own declaration is no approval"
    );
    assert_eq!(
        refused(
            bench
                .authority
                .approve_plan(&admin(), &plan, ApprovePlan::default())
        ),
        codes::host::PLAN_SELF_APPROVAL
    );
    let reader = bearer(
        ANNA,
        &[(&[operations::IDENTITY_SOURCES_READ], "plane/authority")],
    );
    assert!(
        matches!(
            bench
                .authority
                .approve_plan(&reader, &plan, ApprovePlan::default()),
            Err(Refusal::Denied(_))
        ),
        "an approver holds identity-sources.write on the owner"
    );
    let approved = bench
        .authority
        .approve_plan(&giver(MARIO), &plan, ApprovePlan::default())
        .expect("a distinct principal approves");
    assert_eq!(approved.plan.status, "ready");
    assert_eq!(
        (
            approved.answer.state.as_str(),
            approved.answer.propagation.as_str()
        ),
        ("committed", "complete"),
        "an approval answers how far it went, complete at commit"
    );
    assert!(!approved.answer.operation_id.is_empty());
    assert_eq!(
        refused(
            bench
                .authority
                .approve_plan(&giver(MARIO), &plan, ApprovePlan::default())
        ),
        codes::host::PLAN_APPROVAL_REFUSED,
        "once each"
    );
    assert_eq!(
        refused(bench.authority.set_authority_state(
            &admin(),
            "acme-ca",
            true,
            disable(Some(&plan))
        )),
        codes::host::PLAN_DIGEST_MISMATCH,
        "a plan runs only the change it was made for"
    );
    bench
        .authority
        .set_authority_state(&admin(), "acme-ca", false, disable(Some(&plan)))
        .expect("approved");
    assert_eq!(
        refused(bench.authority.set_authority_state(
            &admin(),
            "acme-ca",
            false,
            disable(Some(&plan))
        )),
        codes::host::PLAN_EXPIRED,
        "a plan runs once"
    );
    let records = bench.recorded(
        "plane/authority/tenant/administration",
        crate::authority::actions::AUTHORITY_RECORDED,
    );
    let last = records.last().expect("a record");
    assert_eq!(text(last, "plan_id"), plan);
    assert_eq!(text(last, "planned_by"), ADMIN);
    assert_eq!(text(last, "approved_by"), MARIO);
    assert!(text(last, "after").contains("disabled"));
}

/// SEC-029: removing an entry or a destination never widens what another gives without
/// `--allow-widen`, and says what applies after it.
#[test]
fn sec_029_removing_an_entry_never_widens_without_allow_widen() {
    let bench = bench("rights-sec-029");
    let dataplanes = "permguard://acme.com/global/eu-west-1/data-plane/";
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                APPS,
                dataplanes,
                &["evaluator@plane/data/tenant/application/profile/native/*"],
            ),
        )
        .expect("every application of the tenant");
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                INVOICES,
                dataplanes,
                &[&format!("evaluator@{}", zone("data"))],
            ),
        )
        .expect("invoices, one zone");
    let refusal = bench
        .authority
        .delete_grant(&admin(), delete(INVOICES, None))
        .expect_err("it widens");
    assert_eq!(code(&refusal), codes::iam::ASSIGNMENT_WIDENING);
    assert!(
        format!("{refusal:?}").contains(APPS),
        "it names what would apply"
    );
    let widened = bench
        .authority
        .delete_grant(
            &admin(),
            DeleteGrant {
                allow_widen: true,
                ..delete(INVOICES, None)
            },
        )
        .expect("allowed");
    let change = &widened.changes[0];
    assert_eq!(change.action, "removed");
    assert_eq!(change.replaced_by, APPS);
    assert_eq!(
        change.after,
        vec!["evaluator@plane/data/tenant/application/profile/native/*".to_owned()]
    );
    // The shorter entry reaches a destination the removed one never named: invoices, given only
    // the Data Planes, would reach the Control Plane through it.
    let native_data = "evaluator@plane/data/tenant/application/profile/native/*";
    bench
        .authority
        .set_grant(&admin(), set(INVOICES, dataplanes, &[native_data]))
        .expect("invoices, as every application toward the Data Planes");
    bench
        .authority
        .set_grant(
            &admin(),
            set(APPS, CP, &[&format!("ledger-reader@{NATIVE}")]),
        )
        .expect("every application reads billing's ledgers");
    let refusal = bench
        .authority
        .delete_grant(&admin(), delete(INVOICES, None))
        .expect_err("it widens toward billing");
    assert_eq!(code(&refusal), codes::iam::ASSIGNMENT_WIDENING);
    assert!(
        format!("{refusal:?}").contains(CP),
        "it names the destination newly reached: {refusal:?}"
    );
    let widened = bench
        .authority
        .delete_grant(
            &admin(),
            DeleteGrant {
                allow_widen: true,
                ..delete(INVOICES, None)
            },
        )
        .expect("allowed");
    let toward_billing = widened
        .changes
        .iter()
        .find(|change| change.resource == CP)
        .expect("billing, before and after");
    assert!(toward_billing.before.is_empty());
    assert_eq!(
        toward_billing.after,
        vec![format!("ledger-reader@{NATIVE}")]
    );
    assert_eq!(toward_billing.replaced_by, APPS);
    // A destination taken away, a shorter one of the same entry widening.
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                MARIO,
                "permguard://acme.com/global/eu-west-1/control-plane/",
                &["zone-manager@plane/control/*"],
            ),
        )
        .expect("every Control Plane");
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                MARIO,
                CP,
                &["ledger-reader@plane/control/tenant/application/profile/native/*"],
            ),
        )
        .expect("billing, less");
    assert_eq!(
        refused(
            bench
                .authority
                .delete_grant(&admin(), delete(MARIO, Some(CP)))
        ),
        codes::iam::ASSIGNMENT_WIDENING
    );
}

/// SEC-029, through `apply` and `--prune`: a file that drops a destination of an entry, when a
/// shorter destination of it then gives more, or, with `--prune`, an entry, when a shorter entry
/// then gives more, widens; it is refused `assignment_widening` and applied only with `--allow-widen`.
#[test]
fn sec_029_apply_and_prune_never_widen_without_allow_widen() {
    let bench = bench("rights-sec-029-apply");
    let dataplanes = "permguard://acme.com/global/eu-west-1/data-plane/";
    let native_data = "evaluator@plane/data/tenant/application/profile/native/*";
    let dp = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01";
    for (identifier, resource, scope) in [
        (INVOICES, dataplanes, native_data.to_owned()),
        (INVOICES, dp, format!("evaluator@{}", zone("data"))),
        (INVOICES, CP, format!("ledger-reader@{NATIVE}")),
        (APPS, CP, format!("ledger-manager@{NATIVE}")),
    ] {
        bench
            .authority
            .set_grant(&admin(), set(identifier, resource, &[&scope]))
            .expect("an entry");
    }
    let apply = |document: RightsDocument, prune: bool, allow_widen: bool| ApplyRights {
        document,
        prune,
        dry_run: false,
        allow_widen,
        idempotency: Idempotency::none(),
    };
    // `apply`: invoices' entry, replaced whole, loses billing-dp-01; its shorter destination, every
    // Data Plane, applies there in its place, every zone of the tenant where it had one.
    let exported = bench.authority.export_rights(&admin()).expect("export");
    let mut dropped = exported.clone();
    for entry in dropped
        .rights
        .iter_mut()
        .filter(|entry| entry.identifier == INVOICES)
    {
        entry.grants.retain(|grant| grant.resource != dp);
    }
    let refusal = bench
        .authority
        .apply_rights(&admin(), apply(dropped.clone(), false, false))
        .expect_err("it widens toward billing-dp-01");
    assert_eq!(code(&refusal), codes::iam::ASSIGNMENT_WIDENING);
    assert!(format!("{refusal:?}").contains(dp), "{refusal:?}");
    let widened = bench
        .authority
        .apply_rights(&admin(), apply(dropped, false, true))
        .expect("allowed");
    let toward = widened
        .changes
        .iter()
        .find(|change| change.identifier == INVOICES && change.resource == dp)
        .expect("billing-dp-01, before and after");
    assert_eq!(toward.after, vec![native_data.to_owned()]);

    // `--prune`: the file lacks invoices' entry; every application's gives more toward billing.
    let exported = bench.authority.export_rights(&admin()).expect("export");
    let mut pruned = exported.clone();
    pruned.rights.retain(|entry| entry.identifier != INVOICES);
    assert_eq!(
        refused(
            bench
                .authority
                .apply_rights(&admin(), apply(pruned.clone(), true, false))
        ),
        codes::iam::ASSIGNMENT_WIDENING
    );
    assert!(
        bench.authority.get_rights(&admin(), INVOICES).is_ok(),
        "nothing applied"
    );
    let widened = bench
        .authority
        .apply_rights(&admin(), apply(pruned, true, true))
        .expect("allowed");
    let toward_billing = widened
        .changes
        .iter()
        .find(|change| change.identifier == INVOICES && change.resource == CP)
        .expect("billing, before and after");
    assert_eq!(toward_billing.action, "removed");
    assert_eq!(
        toward_billing.after,
        vec![format!("ledger-manager@{NATIVE}")]
    );
    assert!(bench.authority.get_rights(&admin(), INVOICES).is_err());
}

/// SEC-029, the second refusal: `--allow-widen` passes only when the state after the change passes
/// the caller's delegation check; a giver that is not the platform's root widens only within what
/// its own entry holds.
#[test]
fn sec_029_allow_widen_passes_only_what_the_caller_may_delegate() {
    let bench = bench("rights-sec-029-delegate");
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                ANNA,
                AP,
                &["identities.write,identities.read@plane/authority/tenant/application"],
            ),
        )
        .expect("anna manages application's entries");
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                ANNA,
                CP,
                &[&format!("ledger-reader,ledger-pusher@{NATIVE}")],
            ),
        )
        .expect("anna's own rights toward billing");
    let anna = bearer(
        ANNA,
        &[(
            &[operations::IDENTITIES_WRITE, operations::IDENTITIES_READ],
            "plane/authority/tenant/application",
        )],
    );
    for (identifier, scope) in [
        (APPS, format!("ledger-manager@{NATIVE}")),
        (INVOICES, format!("ledger-reader@{NATIVE}")),
    ] {
        bench
            .authority
            .set_grant(&admin(), set(identifier, CP, &[&scope]))
            .expect("an entry");
    }
    let without = DeleteGrant {
        allow_widen: false,
        ..delete(INVOICES, None)
    };
    assert_eq!(
        refused(bench.authority.delete_grant(&anna, without)),
        codes::iam::ASSIGNMENT_WIDENING
    );
    // `catalog.write` reached through every application's entry is not anna's to delegate.
    let refusal = bench
        .authority
        .delete_grant(
            &anna,
            DeleteGrant {
                allow_widen: true,
                ..delete(INVOICES, None)
            },
        )
        .expect_err("beyond what anna may delegate");
    assert_eq!(code(&refusal), codes::iam::ASSIGNMENT_WIDENING);
    let said = format!("{refusal:?}");
    assert!(
        said.contains("beyond what the caller may delegate") && said.contains("catalog.write"),
        "{said}"
    );
    assert!(bench.authority.get_rights(&admin(), INVOICES).is_ok());
    // Within what anna holds, `--allow-widen` passes.
    bench
        .authority
        .set_grant(
            &admin(),
            set(APPS, CP, &[&format!("ledger-pusher@{NATIVE}")]),
        )
        .expect("every application pushes");
    let widened = bench
        .authority
        .delete_grant(
            &anna,
            DeleteGrant {
                allow_widen: true,
                ..delete(INVOICES, None)
            },
        )
        .expect("policy.push is anna's to delegate");
    assert_eq!(widened.changes[0].replaced_by, APPS);
}

/// SEC-035 and SEC-045: a giver that is not the platform's root gives no more than its own entry
/// holds, read as it stood before the change; it changes only the entries of an owner it manages,
/// read from their key.
#[test]
fn sec_035_and_sec_045_a_giver_stays_within_its_ceiling_and_its_owners() {
    let bench = bench("rights-sec-035");
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                ANNA,
                AP,
                &["identities.write,identities.read@plane/authority/tenant/application"],
            ),
        )
        .expect("anna manages application's entries");
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                ANNA,
                CP,
                &[&format!("ledger-reader,ledger-pusher@{NATIVE}")],
            ),
        )
        .expect("anna's own rights toward billing");
    let anna = bearer(
        ANNA,
        &[(
            &[operations::IDENTITIES_WRITE, operations::IDENTITIES_READ],
            "plane/authority/tenant/application",
        )],
    );
    bench
        .authority
        .set_grant(&anna, set(LUCIA, CP, &[&format!("ledger-reader@{NATIVE}")]))
        .expect("inside her ceiling");
    assert_eq!(
        refused(bench.authority.set_grant(
            &anna,
            set(LUCIA, CP, &[&format!("ledger-manager@{NATIVE}")])
        )),
        codes::iam::ASSIGNMENT_CEILING,
        "catalog.write is not hers to give"
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &anna,
            set(LUCIA, PAYMENTS, &[&format!("ledger-reader@{NATIVE}")])
        )),
        codes::iam::ASSIGNMENT_CEILING,
        "toward a destination hers does not cover"
    );
    // The platform's entries are not hers, whatever her token says.
    let forged = giver(ANNA);
    assert_eq!(
        refused(bench.authority.set_grant(
            &forged,
            set(
                "permguard://acme.com/global/eu-west-1/application/orders",
                "permguard://acme.com/global/eu-west-1/data-plane/",
                &[&format!("evaluator@{}", zone("data"))]
            )
        )),
        codes::iam::OWNER_FORBIDDEN
    );
    // Her rights taken away meanwhile, she changes nothing.
    bench
        .authority
        .delete_grant(&admin(), delete(ANNA, Some(AP)))
        .expect("taken away");
    assert_eq!(
        refused(bench.authority.set_grant(
            &anna,
            set(
                LUCIA,
                CP,
                &[&format!("ledger-reader,ledger-pusher@{NATIVE}")]
            )
        )),
        codes::iam::OWNER_FORBIDDEN
    );
}

/// SEC-036: the management entry of `…/tenant-plane` holds only the operations of its allowlist,
/// on tenants other than `administration`; `tenant/*` nowhere else.
#[test]
fn sec_036_the_management_entry_holds_only_its_allowlist() {
    let bench = bench("rights-sec-036");
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                TENANT_PLANE,
                CP,
                &[
                    "zone-manager,membership-manager@plane/control/tenant/*",
                    "gc.manage@plane/control/tenant/*",
                ],
            ),
        )
        .expect("its allowlist, every tenant but administration");
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                TENANT_PLANE,
                AUDIT_PLANE,
                &["audit-member@plane/audit/*", "auditor@plane/audit/tenant/*"],
            ),
        )
        .expect("its Audit Plane");
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(TENANT_PLANE, CP, &["keys.admin@plane/control/tenant/*"])
        )),
        codes::iam::PERMISSION_FORBIDDEN
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(
                TENANT_PLANE,
                CP,
                &["zone-manager@plane/control/tenant/administration/*"]
            )
        )),
        codes::iam::PERMISSION_FORBIDDEN
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(TENANT_PLANE, CP, &["zone-manager@plane/control/*"])
        )),
        codes::iam::PERMISSION_FORBIDDEN,
        "a selector of no tenant"
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(MARIO, CP, &["zone-manager@plane/control/tenant/*"])
        )),
        codes::host::INVALID_SELECTOR,
        "`tenant/*` only in the management entry"
    );
    assert_eq!(
        refused(
            bench
                .authority
                .set_grant(&admin(), set(DP, CP, &["ledger-pusher@plane/control/*"]))
        ),
        codes::iam::PERMISSION_FORBIDDEN,
        "an entry that covers a Plane holds member roles only"
    );
    assert_eq!(
        refused(
            bench
                .authority
                .set_grant(&admin(), set(DP, CP, &["key-reporter@plane/authority"]))
        ),
        codes::host::INVALID_SELECTOR,
        "key-reporter's selector is the Authority Plane's"
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(DP, AUDIT_PLANE, &["keys.report@plane/audit/*"])
        )),
        codes::iam::PERMISSION_FORBIDDEN,
        "key-reporter toward another Plane than its Authority Plane"
    );
}

/// SEC-047: a destination toward a shared Plane the platform record does not name is refused.
#[test]
fn sec_047_a_destination_toward_a_shared_plane_not_named_is_refused() {
    let bench = bench("rights-sec-047");
    for destination in [
        "permguard://acme.com/global/eu-west-1/platform-plane",
        "permguard://acme.com/global/us-east-1/authority-plane",
        "permguard://acme.com/0198f2aa-0000-7000-8000-0000000000aa/eu-west-1/audit-plane",
    ] {
        assert_eq!(
            refused(bench.authority.set_grant(
                &admin(),
                set(DP, destination, &["audit-member@plane/audit/*"])
            )),
            codes::iam::INFRASTRUCTURE_MISMATCH,
            "{destination}"
        );
    }
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                DP,
                "permguard://acme.com/global/eu-west-1/audit-plane/2027",
                &["audit-member@plane/audit/*"],
            ),
        )
        .expect("a successor's rights are written before it is named");
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(
                DP,
                "permguard://pluto.com/global/eu-west-1/control-plane/x",
                &[&format!("data-plane-member@{}", zone("control"))]
            )
        )),
        codes::common::INVALID_ARGUMENT,
        "outside the namespace"
    );
}

/// A change revokes the tokens of every identifier whose longest match it moves: the entry that
/// applies changed, or another applies now.
#[test]
fn a_change_revokes_the_tokens_of_every_identifier_whose_longest_match_moves() {
    let bench = bench("rights-revoke");
    let dataplanes = "permguard://acme.com/global/eu-west-1/data-plane/";
    let billing_dp = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01";
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                APPS,
                dataplanes,
                &["evaluator@plane/data/tenant/application/profile/native/*"],
            ),
        )
        .expect("every application");
    bench
        .issue(&Bench::attested(&bench.ca, INVOICES, Some(billing_dp)))
        .expect("invoices' token");
    let other = "permguard://acme.com/global/eu-west-1/application/tenants/application/receipts";
    bench
        .issue(&Bench::attested(&bench.ca, other, Some(billing_dp)))
        .expect("receipts' token");
    let longer = bench
        .authority
        .set_grant(
            &admin(),
            set(
                INVOICES,
                dataplanes,
                &[&format!("evaluator@{}", zone("data"))],
            ),
        )
        .expect("a longer entry");
    assert_eq!(
        longer.answer.tokens_revoked, 1,
        "invoices' alone: its longest match moved"
    );
    assert_eq!(valid_tokens(&bench, other), 1);
    assert_eq!(valid_tokens(&bench, INVOICES), 0);
}

/// Never locked out: no change leaves no attested identity with `identities.write`.
#[test]
fn a_rights_change_that_leaves_no_attested_administrator_is_refused() {
    let bench = bench("rights-lockout");
    with_mario(&bench);
    let refusal = bench
        .authority
        .delete_grant(&admin(), delete(MARIO, None))
        .expect_err("locked out");
    assert_eq!(code(&refusal), codes::iam::ADMIN_LOCKOUT);
    assert!(format!("{refusal:?}").contains("bootstrap"));
}

/// ARCH-006: the rights API keeps the contract of Management APIs: revision, pagination, export
/// that `apply` reads back, dry run, and a retry by its key applied once (SEC-041).
#[test]
fn arch_006_and_sec_041_the_rights_api_keeps_the_management_contract() {
    let bench = bench("rights-arch-006");
    let first = bench
        .authority
        .set_grant(
            &admin(),
            SetGrant {
                idempotency: keyed("lucia-1"),
                ..set(LUCIA, CP, &[&format!("ledger-reader@{NATIVE}")])
            },
        )
        .expect("set");
    let again = bench
        .authority
        .set_grant(
            &admin(),
            SetGrant {
                idempotency: keyed("lucia-1"),
                ..set(LUCIA, CP, &[&format!("ledger-reader@{NATIVE}")])
            },
        )
        .expect("the same answer");
    assert_eq!(
        first.answer.operation_id, again.answer.operation_id,
        "applied once"
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            SetGrant {
                idempotency: keyed("lucia-1"),
                ..set(LUCIA, CP, &[&format!("ledger-manager@{NATIVE}")])
            }
        )),
        codes::iam::IDEMPOTENCY_CONFLICT,
        "the key with another request"
    );
    let owner = first.answer.revision;
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            SetGrant {
                expected_revision: Some(owner + 5),
                ..set(LUCIA, PAYMENTS, &[&format!("ledger-reader@{NATIVE}")])
            }
        )),
        codes::catalog::REVISION_CONFLICT
    );
    bench
        .authority
        .set_grant(
            &admin(),
            SetGrant {
                expected_revision: Some(owner),
                ..set(LUCIA, PAYMENTS, &[&format!("ledger-reader@{NATIVE}")])
            },
        )
        .expect("the owner's revision, as read");
    with_mario(&bench);
    let page = bench
        .authority
        .list_rights(&admin(), None, Some(1), None)
        .expect("one");
    assert_eq!(page.entries.len(), 1);
    assert!(!page.next_page_token.is_empty());
    let exported = bench.authority.export_rights(&admin()).expect("export");
    assert!(
        exported
            .rights
            .iter()
            .all(|entry| entry.identifier != ADMIN),
        "never the built-in admin"
    );
    let dry = bench
        .authority
        .apply_rights(
            &admin(),
            ApplyRights {
                document: exported.clone(),
                prune: true,
                dry_run: true,
                allow_widen: false,
                idempotency: Idempotency::none(),
            },
        )
        .expect("a dry run");
    assert_eq!(dry.answer.state, "dry_run");
    assert!(dry.changes.is_empty(), "the table as exported");
    let mut changed = exported.clone();
    changed.rights.retain(|entry| entry.identifier != LUCIA);
    let pruned = bench
        .authority
        .apply_rights(
            &admin(),
            ApplyRights {
                document: changed.clone(),
                prune: true,
                dry_run: false,
                allow_widen: false,
                idempotency: Idempotency::none(),
            },
        )
        .expect("applied");
    assert!(
        pruned
            .changes
            .iter()
            .all(|change| change.identifier == LUCIA && change.action == "removed")
    );
    assert_eq!(
        refused(bench.authority.apply_rights(
            &admin(),
            ApplyRights {
                document: changed,
                prune: true,
                dry_run: false,
                allow_widen: false,
                idempotency: Idempotency::none()
            }
        )),
        codes::catalog::REVISION_CONFLICT,
        "export again, merge, apply"
    );
    let got = bench
        .authority
        .get_rights(&admin(), ADMIN)
        .expect("the built-in admin is shown");
    assert_eq!(got.entry.identifier, ADMIN);
    assert_eq!(
        refused(bench.authority.delete_grant(&admin(), delete(ADMIN, None))),
        codes::common::INVALID_ARGUMENT,
        "no write changes the built-in admin"
    );
    assert_eq!(
        refused(
            bench
                .authority
                .set_grant(&admin(), set(ADMIN, CP, &["zone-manager@plane/control/*"]))
        ),
        codes::common::INVALID_ARGUMENT
    );
}

/// `explain` and `whoami`'s own entry: a principal reads its own without `identities.read`.
#[test]
fn explain_answers_the_entry_the_destination_and_what_a_token_carries() {
    let bench = bench("rights-explain");
    let orders = "permguard://acme.com/global/eu-west-1/application/orders";
    let dataplanes = "permguard://acme.com/global/eu-west-1/data-plane/";
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                orders,
                dataplanes,
                &[&format!("decision.evaluate@{}", zone("data"))],
            ),
        )
        .expect("orders");
    let explained = bench
        .authority
        .explain_right(
            &admin(),
            orders,
            "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
        )
        .expect("explained");
    assert_eq!(explained.entry, orders);
    assert_eq!(explained.destination, dataplanes);
    assert_eq!(
        explained.alternatives[0].roles,
        vec!["evaluator".to_owned()]
    );
    assert_eq!(
        explained.authorization_details[0].actions,
        BTreeSet::from(["decision.evaluate".to_owned()])
    );
    let itself = bearer(orders, &[]);
    bench
        .authority
        .explain_right(
            &itself,
            orders,
            "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
        )
        .expect("its own, with no identities.read");
    assert!(
        bench.authority.explain_right(&itself, LUCIA, CP).is_err(),
        "another's needs identities.read"
    );
}

/// The built-in roles: listed and read, none written.
#[test]
fn the_roles_are_the_built_in_ones_and_none_is_written() {
    let bench = bench("rights-roles");
    let listed = bench
        .authority
        .list_roles(&admin(), None, None)
        .expect("listed");
    assert_eq!(
        listed.roles.len(),
        permguard_authority_contract::permissions::catalogue()
            .permissions
            .len()
    );
    let manager = bench
        .authority
        .get_role(&admin(), "ledger-manager")
        .expect("one");
    assert_eq!(manager.class, "zone");
    assert_eq!(
        refused(bench.authority.get_role(&admin(), "root")),
        codes::iam::PERMISSION_UNKNOWN
    );
    assert!(
        bench
            .authority
            .list_roles(&bearer(LUCIA, &[]), None, None)
            .is_err()
    );
}

/// `bootstrap`, offline: the first administrator and the authority that attests him; only an
/// identity of `administration`, never a retired authority, and only one that attests him.
#[test]
fn bootstrap_gives_the_first_administrator_and_the_authority_that_attests_him() {
    let bench = bench("rights-bootstrap");
    let ca = Ca::new("mario's CA", None);
    let authority = trusted(
        "platform",
        "people-ca",
        &ca,
        &["permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/"],
    );
    assert!(
        bench
            .authority
            .bootstrap(LUCIA, Some(authority.clone()))
            .is_err(),
        "not administration's"
    );
    assert!(
        bench
            .authority
            .bootstrap("permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/service-account/ops", None)
            .is_err(),
        "never a service account"
    );
    let elsewhere = trusted("platform", "people-ca", &ca, &[DP]);
    assert!(
        bench.authority.bootstrap(MARIO, Some(elsewhere)).is_err(),
        "an authority that does not attest him"
    );
    let done = bench
        .authority
        .bootstrap(MARIO, Some(authority))
        .expect("bootstrapped");
    assert_eq!(done.authority.as_deref(), Some("platform/people-ca"));
    let token = bench
        .issue(&Bench::attested(&ca, MARIO, Some(AP)))
        .expect("mario's token");
    assert!(actions(&token).contains("identities.write"));
    let records = bench.recorded(
        "plane/authority/tenant/administration",
        crate::authority::rights_actions::RECORDED,
    );
    assert!(!records.is_empty(), "recorded in the audit");
    bench
        .authority
        .retire_authority(&admin(), "people-ca", RetireAuthority::default())
        .expect_err("mario's authority, the last that attests an administrator");
}

/// The tests the audit of group 3 found missing (Trust the CA at the Authority Plane).
#[test]
fn two_authorities_with_one_prefix_are_refused_naming_no_owner() {
    let bench = bench("rights-same-prefix");
    let ca = Ca::new("another", None);
    let refusal = bench
        .authority
        .set_authority(
            &admin(),
            "second",
            SetAuthority {
                authority: crate::authority::AuthorityBody {
                    id: "second".to_owned(),
                    owner: None,
                    state: None,
                    format: authorities::X509.to_owned(),
                    anchor: Some(AnchorBody { pem: ca.pem() }),
                    crl: None,
                    prefixes: vec!["permguard://acme.com/global/eu-west-1/".to_owned()],
                    trust_domain: None,
                    bundle: None,
                    map: Vec::new(),
                },
                tenant: None,
                expected_revision: None,
                allow_widen: false,
                plan: None,
                idempotency: Idempotency::none(),
            },
        )
        .expect_err("one prefix, one authority");
    assert_eq!(code(&refusal), codes::common::CONFLICT);
    assert!(
        !format!("{refusal:?}").contains("platform/acme-ca"),
        "naming no owner"
    );
}

#[test]
fn trust_widening_when_the_caller_may_not_manage_the_authority_that_takes_over() {
    let bench = bench_with(
        "rights-trust-widening",
        AssuranceProfile::Development,
        Authorization::closed(),
    );
    let tenant_ca = Ca::new("tenant CA", None);
    let tenant_admin = bearer(
        ANNA,
        &[(
            &[
                operations::IDENTITY_SOURCES_WRITE,
                operations::IDENTITY_SOURCES_READ,
            ],
            "plane/authority/tenant/application",
        )],
    );
    bench.trust(&trusted("application", "corp-ca", &tenant_ca, &[LUCIA]));
    let refusal = bench
        .authority
        .retire_authority(
            &tenant_admin,
            "corp-ca",
            RetireAuthority {
                tenant: Some("application".to_owned()),
                release: true,
                allow_widen: true,
                ..RetireAuthority::default()
            },
        )
        .expect_err("passes lucia to the platform's acme-ca");
    assert_eq!(code(&refusal), codes::iam::TRUST_WIDENING);
}

#[test]
fn no_token_under_an_authority_whose_crl_is_past_its_next_update() {
    let bench = bench("rights-crl-fresh");
    bench.seed(entry(
        DP,
        &[(CP, &[&format!("data-plane-member@{}", zone("control"))])],
    ));
    bench
        .issue(&Bench::attested(&bench.ca, DP, Some(CP)))
        .expect("a fresh CRL");
    let mut stale = trusted(
        "platform",
        "acme-ca",
        &bench.ca,
        &["permguard://acme.com/global/eu-west-1/"],
    );
    stale.crl = Some(authorities::Crl {
        url: None,
        pem: Some(bench.ca.crl_pem_until(&[], 2021)),
    });
    bench.trust(&stale);
    assert!(
        matches!(
            bench.issue(&Bench::attested(&bench.ca, DP, Some(CP))),
            Err(TokenRefusal::InvalidClient)
        ),
        "past nextUpdate, no new token under it"
    );
}

/// N5: a tenant listing its authorities sees its own revision, never the table's.
#[test]
fn a_tenant_sees_only_its_own_revision_of_the_authorities() {
    let bench = bench_with(
        "rights-tenant-revision",
        AssuranceProfile::Development,
        Authorization::closed(),
    );
    let tenant_ca = Ca::new("tenant CA", None);
    bench.trust(&trusted("application", "corp-ca", &tenant_ca, &[LUCIA]));
    let reader = bearer(
        ANNA,
        &[(
            &[operations::IDENTITY_SOURCES_READ],
            "plane/authority/tenant/application",
        )],
    );
    let listed = bench
        .authority
        .list_authorities(&reader, Some("application"), None, None)
        .expect("its own");
    assert_eq!(listed.revision, 1, "application's revision");
    assert!(bench.authority.authorities().revision().expect("read") > 1);
}

/// The Important note: an element outside the tenant refuses the token, and the refusal is in
/// the Authority Plane's trail, not only in the log.
#[tokio::test]
async fn a_token_refused_tenant_forbidden_is_recorded_in_the_trail() {
    let bench = bench("rights-refused-trail");
    // State that broke the rule, as a restore or a bug could leave it: seeded, never written by
    // the API, which refuses it.
    bench.seed(entry(
        LUCIA,
        &[(
            CP,
            &["ledger-reader@plane/control/tenant/administration/profile/native/*"],
        )],
    ));
    let refusal = bench
        .issue(&Bench::attested(&bench.ca, LUCIA, Some(CP)))
        .expect_err("refused, never narrowed");
    assert!(matches!(refusal, TokenRefusal::TenantForbidden(_)));
    bench
        .authority
        .record_refused(LUCIA, "192.0.2.1", &refusal)
        .await;
    let recorded = bench.recorded(
        "plane/authority",
        permguard_host::audit::AUDIT_TOKEN_REFUSED,
    );
    assert_eq!(
        text(recorded.last().expect("recorded"), "reason"),
        codes::iam::TENANT_FORBIDDEN
    );
}

/// `TenantDirectory` (Extension points): a directory that holds a tenant suspended, as
/// Enterprise's does, gets no token for its principals.
#[test]
fn a_suspended_tenant_gets_no_token_for_its_principals() {
    struct Suspended;
    impl permguard_core::extension::TenantDirectory for Suspended {
        fn tenant(&self, tenant: Tenant) -> Option<permguard_core::extension::TenantEntry> {
            permguard_core::extension::FixedTenants
                .tenant(tenant)
                .map(|entry| permguard_core::extension::TenantEntry {
                    state: if tenant == Tenant::Application {
                        permguard_core::extension::TenantState::Suspended
                    } else {
                        entry.state
                    },
                    ..entry
                })
        }
    }
    let bench = bench("rights-suspended");
    bench.seed(entry(LUCIA, &[(CP, &[&format!("ledger-reader@{NATIVE}")])]));
    let bench = bench.reopen(
        Authorization::permissive(),
        Extensions {
            directory: Arc::new(Suspended),
            ..Extensions::community()
        },
    );
    assert!(matches!(
        bench.issue(&Bench::attested(&bench.ca, LUCIA, Some(CP))),
        Err(TokenRefusal::TenantFenced)
    ));
}

/// A tenant-scoped caller, `plane/authority/tenant/<t>`, manages its own service accounts, keys
/// and tokens, and nothing else.
#[test]
fn a_tenant_scoped_caller_manages_its_own_accounts_keys_and_tokens_only() {
    let bench = bench_with(
        "rights-tenant-scoped",
        AssuranceProfile::Development,
        Authorization::closed(),
    );
    let tenant = bearer(
        ANNA,
        &[(
            &[
                operations::IDENTITIES_READ,
                operations::IDENTITIES_WRITE,
                operations::TOKENS_READ,
                operations::TOKENS_REVOKE,
            ],
            "plane/authority/tenant/application",
        )],
    );
    let create = |name: &str| crate::authority::CreateAccount {
        name: name.to_owned(),
        description: String::new(),
        idempotency: Idempotency::none(),
    };
    bench
        .authority
        .create_account(&tenant, Tenant::Application, create("billing"))
        .expect("its own tenant");
    assert!(matches!(
        bench
            .authority
            .create_account(&tenant, Tenant::Administration, create("ops")),
        Err(Refusal::Denied(_))
    ));
    bench
        .authority
        .create_key(
            &tenant,
            Tenant::Application,
            "billing",
            crate::authority::CreateKey {
                idempotency: Idempotency::none(),
                expires_at: None,
            },
        )
        .expect("its own account's key");
    let listed = bench
        .authority
        .list_accounts(&tenant, None, None)
        .expect("listed");
    assert!(
        listed
            .accounts
            .iter()
            .all(|account| account.tenant == "application")
    );
    bench
        .authority
        .list_tokens(
            &tenant,
            Some((Tenant::Application, "billing")),
            None,
            None,
            None,
        )
        .expect("its own account's tokens");
    assert!(
        bench
            .authority
            .list_tokens(&tenant, None, None, None, None)
            .is_err(),
        "every token is the platform's"
    );
}

/// ARCH-003: the Authority Plane's state reopened under another composition answers the same:
/// its identifier, issuer, key set, rights and authorities, and the token they issue.
#[test]
fn arch_003_the_state_reopened_under_another_composition_answers_the_same() {
    struct Directory;
    impl permguard_core::extension::TenantDirectory for Directory {
        fn tenant(&self, tenant: Tenant) -> Option<permguard_core::extension::TenantEntry> {
            permguard_core::extension::FixedTenants.tenant(tenant)
        }
    }
    let bench = bench("rights-arch-003");
    with_mario(&bench);
    bench
        .authority
        .set_grant(
            &admin(),
            set(LUCIA, CP, &[&format!("ledger-reader@{NATIVE}")]),
        )
        .expect("lucia");
    let before = bench
        .issue(&Bench::attested(&bench.ca, LUCIA, Some(CP)))
        .expect("a token");
    let (own, issuer, keys) = (
        bench.authority.own().clone(),
        bench.authority.issuer().to_owned(),
        bench.authority.keys_document().expect("keys"),
    );
    let entries = bench.authority.rights().entries().expect("rights");
    let trusted = bench.authority.authorities().all().expect("authorities");
    let bench = bench.reopen(
        Authorization::permissive(),
        Extensions {
            directory: Arc::new(Directory),
            ..Extensions::community()
        },
    );
    assert_eq!(bench.authority.own(), &own);
    assert_eq!(bench.authority.issuer(), issuer);
    assert_eq!(bench.authority.keys_document().expect("keys"), keys);
    assert_eq!(bench.authority.rights().entries().expect("rights"), entries);
    assert_eq!(
        bench.authority.authorities().all().expect("authorities"),
        trusted
    );
    let after = bench
        .issue(&Bench::attested(&bench.ca, LUCIA, Some(CP)))
        .expect("a token");
    for claim in [
        "iss",
        "sub",
        "aud",
        "authorization_details",
        "permguard_tenant",
        "permguard_attestation",
    ] {
        assert_eq!(before[claim], after[claim], "{claim}");
    }
}

/// ARCH-004: the token, its header, its `cnf`, its elements, the answer and the metadata, each
/// in the form its standard states: RFC 9068, 8705, 9396, 8707, 8414.
#[test]
fn arch_004_every_credential_and_token_is_in_its_standard_form() {
    use base64::Engine as _;
    let bench = bench("rights-arch-004");
    bench
        .authority
        .set_grant(
            &admin(),
            set(DP, CP, &[&format!("data-plane-member@{}", zone("control"))]),
        )
        .expect("dp");
    let issued = bench
        .authority
        .issue_token(&Bench::attested(&bench.ca, DP, Some(CP)), "192.0.2.1")
        .expect("issued");
    let answer = serde_json::to_value(&issued.answer).expect("the answer");
    // RFC 6749 § 5.1 and RFC 9396 § 7.
    for member in [
        "access_token",
        "token_type",
        "expires_in",
        "scope",
        "authorization_details",
    ] {
        assert!(!answer[member].is_null(), "{member}");
    }
    assert_eq!(
        answer["token_type"], "Bearer",
        "RFC 8705: a certificate-bound token is a bearer on mTLS"
    );
    let header = issued
        .answer
        .access_token
        .split('.')
        .next()
        .expect("a header");
    let header: serde_json::Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(header)
            .expect("base64url"),
    )
    .expect("JSON");
    // RFC 9068 § 2.1.
    assert_eq!(header["typ"], permguard_core::domains::jwt::ACCESS_TOKEN);
    assert_eq!(header["alg"], "EdDSA");
    assert!(header["kid"].is_string());
    let claims = claims(&issued.answer.access_token);
    // RFC 9068 § 2.2.
    for claim in ["iss", "exp", "aud", "sub", "client_id", "iat", "jti"] {
        assert!(!claims[claim].is_null(), "{claim}");
    }
    // RFC 8707: the audience is the resource asked.
    assert_eq!(claims["aud"], CP);
    // RFC 8705 § 3.1: one confirmation, the certificate's SHA-256 thumbprint.
    let cnf = claims["cnf"].as_object().expect("cnf");
    assert_eq!(cnf.keys().collect::<Vec<_>>(), vec!["x5t#S256"]);
    // RFC 9396 § 2: each element its `type` and the members that type defines, nothing else.
    for element in claims["authorization_details"]
        .as_array()
        .expect("elements")
    {
        let mut members: Vec<&String> = element.as_object().expect("an element").keys().collect();
        members.sort();
        assert_eq!(members, ["actions", "selector", "type"]);
        assert_eq!(
            element["type"],
            permguard_authority_contract::claims::SCOPE_TYPE
        );
    }
    // RFC 8414 § 2, RFC 8705 § 3.3, RFC 9396 § 10.
    let metadata = serde_json::to_value(bench.authority.metadata()).expect("JSON");
    for member in [
        "issuer",
        "token_endpoint",
        "jwks_uri",
        "grant_types_supported",
        "token_endpoint_auth_methods_supported",
    ] {
        assert!(!metadata[member].is_null(), "{member}");
    }
    assert_eq!(metadata["tls_client_certificate_bound_access_tokens"], true);
    assert_eq!(
        metadata["authorization_details_types_supported"],
        serde_json::json!([permguard_authority_contract::claims::SCOPE_TYPE])
    );
    assert!(
        metadata.get("permguard_authority_plane").is_none(),
        "no member nothing reads"
    );
}

/// What every change of a management API answers (Management APIs): its operation, committed,
/// `bounded` with `bounded_at`, never `witnessed` in Community.
fn bounded(answer: &crate::authority::ManagementAnswer, what: &str) {
    assert!(!answer.operation_id.is_empty(), "{what}: an operation id");
    assert_eq!(answer.state, "committed", "{what}");
    assert_eq!(answer.propagation, "bounded", "{what}");
    assert!(answer.bounded_at.is_some(), "{what}: bounded_at");
    assert!(!answer.witnessed, "{what}");
}

/// ARCH-006: every management API of the Authority Plane, service accounts, access keys, token
/// and Host revocation and the authorities beside the rights, answers how far its change went, lists by
/// page, and in `production` bounds a revoked token that allowed `decision.evaluate` by its end.
#[test]
fn arch_006_every_management_api_of_the_authority_plane_keeps_the_contract() {
    use crate::authority::{CreateAccount, CreateKey, RevokeToken, UpdateAccount};

    let bench = bench_with(
        "arch-006-every",
        AssuranceProfile::Production,
        Authorization::permissive(),
    );
    let exp_of = |claims: &serde_json::Value| claims["exp"].as_u64().expect("exp");
    let end = |exp: u64| Some(permguard_core::time::to_rfc3339(exp as i64));
    let create = |name: &str| CreateAccount {
        idempotency: Idempotency::none(),
        name: name.to_owned(),
        description: String::new(),
    };
    let created = bench
        .authority
        .create_account(&operator(), Tenant::Application, create("billing"))
        .expect("created");
    bounded(&created.answer, "create");
    assert_eq!(created.answer.revision, created.account.revision);
    bench
        .authority
        .create_account(&operator(), Tenant::Application, create("orders"))
        .expect("another");
    let updated = bench
        .authority
        .update_account(
            &operator(),
            Tenant::Application,
            "billing",
            UpdateAccount {
                idempotency: Idempotency::none(),
                description: "the billing service".to_owned(),
                expected_revision: Some(created.account.revision),
            },
        )
        .expect("updated");
    bounded(&updated.answer, "update");
    assert!(updated.answer.revision > created.answer.revision);
    let new_key = || CreateKey {
        idempotency: Idempotency::none(),
        expires_at: None,
    };
    let key = bench
        .authority
        .create_key(&operator(), Tenant::Application, "billing", new_key())
        .expect("a key");
    bounded(&key.answer, "create key");
    bench.seed(billing_entry());
    let token_of = |access_key: &str, secret: &str| {
        let mut asked = request(access_key, &Zeroizing::new(secret.to_owned()));
        asked.resource = Some(DP.to_owned());
        bench.issue(&asked).expect("a token allowing decisions")
    };

    // Suspended: its token that allowed decisions bounds the change by its end.
    let token = token_of(&key.key.access_key, &key.secret_key);
    let suspended = bench
        .authority
        .set_account_status(&operator(), Tenant::Application, "billing", true, change(1))
        .expect("suspended");
    bounded(&suspended.answer, "suspend");
    assert_eq!(suspended.answer.tokens_revoked, 1);
    assert_eq!(suspended.answer.bounded_at, end(exp_of(&token)));
    let resumed = bench
        .authority
        .set_account_status(
            &operator(),
            Tenant::Application,
            "billing",
            false,
            change(2),
        )
        .expect("resumed");
    bounded(&resumed.answer, "resume");

    // A key deleted, and a token revoked, the same.
    let token = token_of(&key.key.access_key, &key.secret_key);
    let deleted = bench
        .authority
        .delete_key(
            &operator(),
            Tenant::Application,
            "billing",
            &key.key.access_key,
            change(3),
        )
        .expect("deleted");
    bounded(&deleted.answer, "delete key");
    assert_eq!(deleted.answer.tokens_revoked, 1);
    assert_eq!(deleted.answer.bounded_at, end(exp_of(&token)));
    let key = bench
        .authority
        .create_key(&operator(), Tenant::Application, "billing", new_key())
        .expect("another key");
    let token = token_of(&key.key.access_key, &key.secret_key);
    let revoked = bench
        .authority
        .revoke_token(
            &operator(),
            token["jti"].as_str().expect("a jti"),
            RevokeToken {
                idempotency: Idempotency::none(),
            },
        )
        .expect("revoked");
    bounded(&revoked.answer, "revoke");
    assert_eq!(revoked.answer.tokens_revoked, 1);
    assert_eq!(revoked.answer.bounded_at, end(exp_of(&token)));
    assert_eq!(revoked.token.status, "invalid");

    // Lists by page: 100 by default, 1 to 1 000, the next page from its token.
    let first = bench
        .authority
        .list_accounts(&operator(), Some(1), None)
        .expect("a page");
    assert_eq!(first.accounts.len(), 1);
    assert!(!first.next_page_token.is_empty());
    let second = bench
        .authority
        .list_accounts(&operator(), Some(1), Some(&first.next_page_token))
        .expect("the next page");
    assert_ne!(first.accounts[0].name, second.accounts[0].name);
    for size in [0, 1_001] {
        assert_eq!(
            refused(bench.authority.list_accounts(&operator(), Some(size), None)),
            codes::common::INVALID_ARGUMENT
        );
    }
    let tenant = bench
        .authority
        .list_tenant_accounts(&operator(), Tenant::Application, Some(1), None)
        .expect("a tenant's page");
    assert!(!tenant.next_page_token.is_empty());
    let keys = bench
        .authority
        .list_keys(&operator(), Tenant::Application, "billing", None, None)
        .expect("its keys");
    assert_eq!(keys.keys.len(), 1);
    assert!(keys.next_page_token.is_empty());
    let tokens = bench
        .authority
        .list_tokens(&operator(), None, None, Some(1), None)
        .expect("a page of tokens");
    assert_eq!(tokens.tokens.len(), 1);
    assert!(!tokens.next_page_token.is_empty());

    let gone = bench
        .authority
        .delete_account(&operator(), Tenant::Application, "orders", change(4))
        .expect("deleted");
    bounded(&gone.answer, "delete account");

    // A Host revoked answers the same, and the revocations are listed by page.
    let host = bench
        .authority
        .revoke_host(
            &operator(),
            crate::authority::RevokeHost {
                idempotency: Idempotency::none(),
                identifier:
                    "permguard://acme.com/global/eu-west-1/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf"
                        .to_owned(),
            },
        )
        .expect("revoked");
    bounded(&host.answer, "revoke a Host");
    let listed = bench
        .authority
        .list_revocations(&operator(), Some(1), None)
        .expect("a page");
    assert_eq!(listed.revocations.len(), 1);
    assert!(listed.next_page_token.is_empty());
    for size in [0, 1_001] {
        assert_eq!(
            refused(
                bench
                    .authority
                    .list_revocations(&operator(), Some(size), None)
            ),
            codes::common::INVALID_ARGUMENT
        );
    }

    // The authorities' too: a CA disabled bounds its change by the end of the longest token it
    // revoked that allowed decisions, as the rights do.
    let orders = "permguard://acme.com/global/eu-west-1/application/orders";
    bench.seed(entry(
        orders,
        &[(
            "permguard://acme.com/global/eu-west-1/data-plane/",
            &[&format!(
                "evaluator@plane/data/tenant/application/profile/native/zone/{ZONE}/*"
            )],
        )],
    ));
    let attested = bench
        .issue(&Bench::attested(&bench.ca, orders, Some(DP)))
        .expect("a workload's token");
    let disabled = bench
        .authority
        .set_authority_state(&operator(), "acme-ca", false, StateChange::default())
        .expect("disabled");
    bounded(&disabled.answer, "disable");
    assert_eq!(disabled.answer.tokens_revoked, 1);
    assert_eq!(disabled.answer.bounded_at, end(exp_of(&attested)));
}

/// A tenant's reader lists and exports its tenant's entries, none yet included, and a principal
/// that manages one tenant's entries applies a document of them (Manage the rights, Who).
#[test]
fn a_tenant_reader_lists_its_tenant_and_a_tenant_manager_applies_its_entries() {
    let bench = bench_with(
        "rights-tenant-manager",
        AssuranceProfile::Development,
        Authorization::closed(),
    );
    let reader = bearer(
        ANNA,
        &[(
            &[operations::IDENTITIES_READ],
            "plane/authority/tenant/application",
        )],
    );
    let listed = bench
        .authority
        .list_rights(&reader, None, None, None)
        .expect("an empty list, not a refusal");
    assert!(listed.entries.is_empty());
    let exported = bench
        .authority
        .export_rights(&reader)
        .expect("an empty document");
    assert!(exported.rights.is_empty());
    let outsider = bearer(ANNA, &[(&[operations::IDENTITIES_READ], "plane/control/*")]);
    assert!(matches!(
        bench.authority.list_rights(&outsider, None, None, None),
        Err(Refusal::Denied(_))
    ));

    // anna manages the tenant `application`'s entries, and reads billing's ledgers herself.
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                ANNA,
                AP,
                &["identities.write,identities.read@plane/authority/tenant/application"],
            ),
        )
        .expect("anna's rights");
    bench
        .authority
        .set_grant(
            &admin(),
            set(ANNA, CP, &[&format!("ledger-reader@{NATIVE}")]),
        )
        .expect("anna's ceiling");
    let manager = bearer(
        ANNA,
        &[(
            &[operations::IDENTITIES_READ, operations::IDENTITIES_WRITE],
            "plane/authority/tenant/application",
        )],
    );
    let mut document = bench.authority.export_rights(&manager).expect("exported");
    document.rights.push(crate::authority::EntryBody {
        identifier: LUCIA.to_owned(),
        grants: vec![crate::authority::GrantBody {
            resource: CP.to_owned(),
            scopes: vec![format!("ledger-reader@{NATIVE}")],
        }],
    });
    let applied = bench
        .authority
        .apply_rights(
            &manager,
            ApplyRights {
                document,
                prune: false,
                dry_run: false,
                allow_widen: false,
                idempotency: Idempotency::none(),
            },
        )
        .expect("applied for its tenant");
    assert!(
        applied
            .changes
            .iter()
            .any(|change| change.identifier == LUCIA && change.action == "added")
    );
    assert!(
        bench
            .authority
            .rights()
            .table()
            .get(LUCIA)
            .expect("read")
            .is_some()
    );
}

/// `req1-iam-community.md` Rights (Its own entry, No entry no grant) and Roles (Who reads the
/// role): a principal whose entry gives it nothing toward the Authority Plane gets there, asking
/// nothing, a token of one element no route asks, inside its tenant; with it, it reads its own
/// entry, and nothing else: no other entry, no listing, no role, no token, not even its own
/// token's revocation. Asking anything there is `invalid_target`, as is any token with no entry.
#[test]
fn a_principal_with_no_destination_at_the_authority_plane_reads_only_its_own_entry() {
    use permguard_authority_contract::claims::SCOPE_TYPE;
    use permguard_core::authz::WHOAMI;

    let bench = bench_with(
        "rights-own-entry",
        AssuranceProfile::Development,
        Authorization::closed(),
    );
    let reader = format!("ledger-reader@{NATIVE}");
    bench
        .authority
        .set_grant(&admin(), set(LUCIA, CP, &[&reader]))
        .expect("lucia, toward billing alone");
    with_mario(&bench);

    let claims = bench
        .issue(&Bench::attested(&bench.ca, LUCIA, None))
        .expect("a token toward the Authority Plane");
    assert_eq!(claims["aud"], AP);
    assert_eq!(
        claims["authorization_details"],
        serde_json::json!([{
            "type": SCOPE_TYPE,
            "selector": "plane/authority/tenant/application",
            "actions": [WHOAMI],
        }]),
        "one element, inside lucia's tenant, no right of her entry"
    );
    assert_eq!(claims["scope"], WHOAMI);
    assert_eq!(claims["permguard_tenant"]["id"], "application");

    // Asking anything toward a destination the entry does not give, and having no entry.
    let mut asking = Bench::attested(&bench.ca, LUCIA, None);
    asking.scope = Some(operations::IDENTITIES_READ.to_owned());
    assert!(matches!(
        bench.issue(&asking),
        Err(TokenRefusal::InvalidTarget(_))
    ));
    let mut detailed = Bench::attested(&bench.ca, LUCIA, None);
    detailed.authorization_details = Some(
        serde_json::json!([{
            "type": SCOPE_TYPE,
            "selector": "plane/authority/tenant/application",
            "actions": [WHOAMI],
        }])
        .to_string(),
    );
    assert!(matches!(
        bench.issue(&detailed),
        Err(TokenRefusal::InvalidTarget(_))
    ));
    let nobody = "permguard://acme.com/global/eu-west-1/application/nobody";
    assert!(matches!(
        bench.issue(&Bench::attested(&bench.ca, nobody, None)),
        Err(TokenRefusal::InvalidTarget(_))
    ));
    // An application of no tenant reads its own entry too, as a CLI in its pod does (CLI,
    // `whoami --resource`); a Plane's credential, held to its memberships, gets nothing there.
    let orders = "permguard://acme.com/global/eu-west-1/application/orders";
    bench
        .authority
        .set_grant(
            &admin(),
            set(
                orders,
                "permguard://acme.com/global/eu-west-1/data-plane/",
                &[&format!("evaluator@{}", zone("data"))],
            ),
        )
        .expect("orders, toward every Data Plane");
    let workload = bench
        .issue(&Bench::attested(&bench.ca, orders, None))
        .expect("the application's token toward the Authority Plane");
    assert_eq!(
        workload["authorization_details"][0]["selector"],
        "plane/authority"
    );
    assert_eq!(actions(&workload), BTreeSet::from([WHOAMI.to_owned()]));
    bench
        .authority
        .set_grant(
            &admin(),
            set(DP, CP, &[&format!("data-plane-member@{}", zone("control"))]),
        )
        .expect("a Data Plane toward its Control Plane");
    assert!(matches!(
        bench.issue(&Bench::attested(&bench.ca, DP, None)),
        Err(TokenRefusal::InvalidTarget(_))
    ));
    // An entry that names the Authority Plane gives its own rights there, never this element.
    let mario = bench
        .issue(&Bench::attested(&bench.ca, MARIO, None))
        .expect("mario's token");
    assert!(actions(&mario).contains(operations::IDENTITIES_READ));
    assert!(!actions(&mario).contains(WHOAMI));

    // What the token reads: its own entry, toward any destination, and no destination here.
    let itself = bearer(LUCIA, &[(&[WHOAMI], "plane/authority/tenant/application")]);
    let own = bench
        .authority
        .explain_right(&itself, LUCIA, AP)
        .expect("its own entry toward the Authority Plane");
    assert_eq!(own.entry, LUCIA);
    assert!(own.destination.is_empty() && own.scopes.is_empty());
    assert!(own.authorization_details.is_empty());
    let billing = bench
        .authority
        .explain_right(&itself, LUCIA, CP)
        .expect("its own entry toward billing");
    assert_eq!(billing.destination, CP);
    assert_eq!(billing.scopes, vec![reader.clone()]);
    let got = bench
        .authority
        .get_rights(&itself, LUCIA)
        .expect("its own entry by its key");
    assert_eq!(got.entry.identifier, LUCIA);

    // Nothing else.
    let denied = |result: Result<(), Refusal>, what: &str| {
        assert!(matches!(result, Err(Refusal::Denied(_))), "{what}");
    };
    denied(
        bench.authority.get_rights(&itself, MARIO).map(drop),
        "another's entry",
    );
    denied(
        bench.authority.explain_right(&itself, MARIO, AP).map(drop),
        "another's explanation",
    );
    denied(
        bench
            .authority
            .list_rights(&itself, None, None, None)
            .map(drop),
        "the table",
    );
    denied(
        bench.authority.export_rights(&itself).map(drop),
        "the export",
    );
    denied(
        bench.authority.list_roles(&itself, None, None).map(drop),
        "the roles",
    );
    denied(
        bench.authority.get_role(&itself, "evaluator").map(drop),
        "a role",
    );
    denied(
        bench
            .authority
            .list_tokens(&itself, None, None, None, None)
            .map(drop),
        "the tokens",
    );
    denied(
        bench
            .authority
            .list_authorities(&itself, None, None, None)
            .map(drop),
        "the authorities",
    );
    denied(
        bench
            .authority
            .list_revocations(&itself, None, None)
            .map(drop),
        "the revocations",
    );
    denied(
        bench
            .authority
            .set_grant(
                &itself,
                set(LUCIA, AP, &["authority-admin@plane/authority"]),
            )
            .map(drop),
        "a change of its own entry",
    );
    denied(
        bench
            .authority
            .revoke_token(
                &itself,
                "0198f2aa-0000-7000-8000-000000000001",
                crate::authority::RevokeToken {
                    idempotency: Idempotency::none(),
                },
            )
            .map(drop),
        "its own token: it reaches no route but its entry",
    );
}

/// SEC-042 (`req1-iam-community.md` One semantics on both backends): these security tests again,
/// unchanged, with the bench's state on `postgresql-s3`.
mod sec_042_on_postgresql {
    #[test]
    fn sec_001_a_token_carries_only_the_scopes_of_its_one_destination_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_001_a_token_carries_only_the_scopes_of_its_one_destination_on_postgresql",
            super::sec_001_a_token_carries_only_the_scopes_of_its_one_destination,
        );
    }

    #[test]
    fn sec_011_and_arch_005_a_right_taken_away_stays_away_and_its_revisions_rise_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_011_and_arch_005_a_right_taken_away_stays_away_and_its_revisions_rise_on_postgresql",
            super::sec_011_and_arch_005_a_right_taken_away_stays_away_and_its_revisions_rise,
        );
    }

    #[test]
    fn sec_027_every_change_takes_the_next_security_seq_in_its_record_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_027_every_change_takes_the_next_security_seq_in_its_record_on_postgresql",
            super::sec_027_every_change_takes_the_next_security_seq_in_its_record,
        );
    }

    #[test]
    fn sec_016_no_access_key_holds_a_privileged_operation_in_production_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_016_no_access_key_holds_a_privileged_operation_in_production_on_postgresql",
            super::sec_016_no_access_key_holds_a_privileged_operation_in_production,
        );
    }

    #[test]
    fn sec_022_and_sec_046_a_tenant_entry_holds_zone_roles_inside_its_tenant_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_022_and_sec_046_a_tenant_entry_holds_zone_roles_inside_its_tenant_on_postgresql",
            super::sec_022_and_sec_046_a_tenant_entry_holds_zone_roles_inside_its_tenant,
        );
    }

    #[test]
    fn sec_022_rights_set_for_a_tenant_the_directory_does_not_hold_is_tenant_unknown_on_postgresql()
    {
        crate::bench::on_postgresql(
            "sec_022_rights_set_for_a_tenant_the_directory_does_not_hold_is_tenant_unknown_on_postgresql",
            super::sec_022_rights_set_for_a_tenant_the_directory_does_not_hold_is_tenant_unknown,
        );
    }

    #[test]
    fn sec_048_a_zone_operation_above_the_profile_only_for_administration_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_048_a_zone_operation_above_the_profile_only_for_administration_on_postgresql",
            super::sec_048_a_zone_operation_above_the_profile_only_for_administration,
        );
    }

    #[test]
    fn sec_028_and_sec_040_one_control_plane_moved_only_through_its_barrier_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_028_and_sec_040_one_control_plane_moved_only_through_its_barrier_on_postgresql",
            super::sec_028_and_sec_040_one_control_plane_moved_only_through_its_barrier,
        );
    }

    #[test]
    fn sec_011_reconcile_gives_back_no_right_or_authority_taken_away_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_011_reconcile_gives_back_no_right_or_authority_taken_away_on_postgresql",
            super::sec_011_reconcile_gives_back_no_right_or_authority_taken_away,
        );
    }

    #[test]
    fn sec_040_and_sec_027_a_move_and_its_barrier_survive_a_replay_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_040_and_sec_027_a_move_and_its_barrier_survive_a_replay_on_postgresql",
            super::sec_040_and_sec_027_a_move_and_its_barrier_survive_a_replay,
        );
    }

    #[test]
    fn sec_029_removing_an_entry_never_widens_without_allow_widen_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_029_removing_an_entry_never_widens_without_allow_widen_on_postgresql",
            super::sec_029_removing_an_entry_never_widens_without_allow_widen,
        );
    }

    #[test]
    fn sec_029_apply_and_prune_never_widen_without_allow_widen_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_029_apply_and_prune_never_widen_without_allow_widen_on_postgresql",
            super::sec_029_apply_and_prune_never_widen_without_allow_widen,
        );
    }

    #[test]
    fn sec_029_allow_widen_passes_only_what_the_caller_may_delegate_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_029_allow_widen_passes_only_what_the_caller_may_delegate_on_postgresql",
            super::sec_029_allow_widen_passes_only_what_the_caller_may_delegate,
        );
    }

    #[test]
    fn sec_035_and_sec_045_a_giver_stays_within_its_ceiling_and_its_owners_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_035_and_sec_045_a_giver_stays_within_its_ceiling_and_its_owners_on_postgresql",
            super::sec_035_and_sec_045_a_giver_stays_within_its_ceiling_and_its_owners,
        );
    }

    #[test]
    fn sec_036_the_management_entry_holds_only_its_allowlist_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_036_the_management_entry_holds_only_its_allowlist_on_postgresql",
            super::sec_036_the_management_entry_holds_only_its_allowlist,
        );
    }

    #[test]
    fn sec_047_a_destination_toward_a_shared_plane_not_named_is_refused_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_047_a_destination_toward_a_shared_plane_not_named_is_refused_on_postgresql",
            super::sec_047_a_destination_toward_a_shared_plane_not_named_is_refused,
        );
    }

    #[test]
    fn arch_006_and_sec_041_the_rights_api_keeps_the_management_contract_on_postgresql() {
        crate::bench::on_postgresql(
            "arch_006_and_sec_041_the_rights_api_keeps_the_management_contract_on_postgresql",
            super::arch_006_and_sec_041_the_rights_api_keeps_the_management_contract,
        );
    }

    #[test]
    fn arch_003_the_state_reopened_under_another_composition_answers_the_same_on_postgresql() {
        crate::bench::on_postgresql(
            "arch_003_the_state_reopened_under_another_composition_answers_the_same_on_postgresql",
            super::arch_003_the_state_reopened_under_another_composition_answers_the_same,
        );
    }

    #[test]
    fn arch_004_every_credential_and_token_is_in_its_standard_form_on_postgresql() {
        crate::bench::on_postgresql(
            "arch_004_every_credential_and_token_is_in_its_standard_form_on_postgresql",
            super::arch_004_every_credential_and_token_is_in_its_standard_form,
        );
    }

    #[test]
    fn arch_006_every_management_api_of_the_authority_plane_keeps_the_contract_on_postgresql() {
        crate::bench::on_postgresql(
            "arch_006_every_management_api_of_the_authority_plane_keeps_the_contract_on_postgresql",
            super::arch_006_every_management_api_of_the_authority_plane_keeps_the_contract,
        );
    }
}
