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
use crate::authority::{ApplyRights, Approval, DeleteGrant, Refusal, RightsDocument, SetGrant};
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

/// A caller whose token gives the rights API on `plane/authority`.
fn giver(subject: &str) -> Actor {
    bearer(
        subject,
        &[(
            &[
                operations::RIGHTS_READ,
                operations::RIGHTS_WRITE,
                operations::ATTESTATIONS_READ,
                operations::ATTESTATIONS_WRITE,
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
    let replayed = serde_json::json!({
        "identifier": text(&tenant[0], "identifier"),
        "after": serde_json::from_str::<serde_json::Value>(text(&tenant[0], "after")).expect("JSON"),
    });
    let mutation = registry
        .decode(
            crate::security::RIGHTS,
            1,
            &serde_json::to_vec(&replayed).expect("bytes"),
        )
        .expect("replayed");
    assert_eq!(
        mutation,
        crate::security::Mutation::Rights {
            identifier: Key::parse(LUCIA).expect("a key"),
            after: bench.authority.rights().table().get(LUCIA).expect("read"),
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
        anchor: AnchorBody {
            pem: bench.ca.pem(),
        },
        crl: None,
        prefixes: vec![DP.to_owned()],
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
                approval: None,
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
            text(&records[1], "after").as_bytes(),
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

/// SEC-016: in `production` no access key holds a privileged operation, `admin` included, and no
/// service account's entry is given one.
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
    assert!(!held.contains("rights.write") && !held.contains("accounts.write"));
    let toward_control = bench
        .issue(&TokenRequest {
            resource: Some(CP.to_owned()),
            ..request(&access_key, &secret)
        })
        .expect("admin's token toward a Control Plane");
    let held = actions(&toward_control);
    assert!(held.contains("zones.write"), "what is not privileged stays");
    assert!(!held.contains("members.grant") && !held.contains("tenants.fence"));
    account_with_key(&bench, Tenant::Administration, "ops", now());
    let ops = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/service-account/ops";
    assert_eq!(
        refused(
            bench
                .authority
                .set_grant(&admin(), set(ops, AP, &["authority-admin@plane/authority"]))
        ),
        codes::iam::ROLE_FORBIDDEN
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(
                ops,
                CP,
                &["policy.push@plane/control/tenant/application/profile/native/*"]
            )
        )),
        codes::iam::ROLE_FORBIDDEN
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
        codes::iam::ROLE_UNKNOWN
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

/// The `stopped` barrier, and under `regulated` its operator's approval (`operations.dual_control`).
#[test]
fn a_stopped_barrier_under_regulated_takes_dual_control() {
    let bench = bench_with(
        "rights-stopped",
        AssuranceProfile::Regulated,
        Authorization::permissive(),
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
        codes::host::ASSURANCE_REFUSED
    );
    bench
        .authority
        .set_grant(
            &admin(),
            SetGrant {
                approval: Some(Approval {
                    reason: "every replica of billing-dp-01 stopped, sessions checked".to_owned(),
                    expires_at: permguard_core::time::to_rfc3339(now() as i64 + 600),
                }),
                ..stopped
            },
        )
        .expect("stopped, approved");
    let records = bench.recorded(
        "plane/authority/tenant/administration",
        crate::authority::rights_actions::RECORDED,
    );
    let last = records.last().expect("a record");
    assert_eq!(text(last, "barrier"), "stopped");
    assert!(text(last, "approval_reason").contains("stopped"));
}

/// Trust the CA, Who: under `regulated`, `attestations.write` takes `operations.dual_control`.
#[test]
fn under_regulated_an_authority_change_takes_dual_control() {
    let bench = bench_with(
        "rights-dual",
        AssuranceProfile::Regulated,
        Authorization::permissive(),
    );
    let disable = |approval| StateChange {
        approval,
        ..StateChange::default()
    };
    assert_eq!(
        refused(
            bench
                .authority
                .set_authority_state(&admin(), "acme-ca", false, disable(None))
        ),
        codes::host::ASSURANCE_REFUSED
    );
    assert_eq!(
        refused(bench.authority.set_authority_state(
            &admin(),
            "acme-ca",
            false,
            disable(Some(Approval {
                reason: "rotation".to_owned(),
                expires_at: "2001-01-01T00:00:00Z".to_owned()
            }))
        )),
        codes::common::INVALID_ARGUMENT,
        "an approval already expired"
    );
    bench
        .authority
        .set_authority_state(
            &admin(),
            "acme-ca",
            false,
            disable(Some(Approval {
                reason: "the CA's key is being rotated".to_owned(),
                expires_at: permguard_core::time::to_rfc3339(now() as i64 + 600),
            })),
        )
        .expect("approved");
    let records = bench.recorded(
        "plane/authority/tenant/administration",
        crate::authority::actions::AUTHORITY_RECORDED,
    );
    assert_eq!(
        text(records.last().expect("a record"), "approval_reason"),
        "the CA's key is being rotated"
    );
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
    assert_eq!(code(&refusal), codes::iam::RIGHTS_WIDENING);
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
        codes::iam::RIGHTS_WIDENING
    );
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
                &["rights.write,rights.read@plane/authority/tenant/application"],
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
            &[operations::RIGHTS_WRITE, operations::RIGHTS_READ],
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
        codes::iam::RIGHTS_CEILING,
        "catalog.write is not hers to give"
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &anna,
            set(LUCIA, PAYMENTS, &[&format!("ledger-reader@{NATIVE}")])
        )),
        codes::iam::RIGHTS_CEILING,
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
        codes::iam::ROLE_FORBIDDEN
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
        codes::iam::ROLE_FORBIDDEN
    );
    assert_eq!(
        refused(bench.authority.set_grant(
            &admin(),
            set(TENANT_PLANE, CP, &["zone-manager@plane/control/*"])
        )),
        codes::iam::ROLE_FORBIDDEN,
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
        codes::iam::ROLE_FORBIDDEN,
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
        codes::iam::ROLE_FORBIDDEN,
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

/// Never locked out: no change leaves no attested identity with `rights.write`.
#[test]
fn a_rights_change_that_leaves_no_attested_administrator_is_refused() {
    let bench = bench("rights-lockout");
    with_mario(&bench);
    let refusal = bench
        .authority
        .delete_grant(&admin(), delete(MARIO, None))
        .expect_err("locked out");
    assert_eq!(code(&refusal), codes::iam::RIGHTS_LOCKOUT);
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

/// `explain` and `whoami`'s own entry: a principal reads its own without `rights.read`.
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
        .expect("its own, with no rights.read");
    assert!(
        bench.authority.explain_right(&itself, LUCIA, CP).is_err(),
        "another's needs rights.read"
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
        permguard_core::authz::BUILT_IN_ROLES.len()
    );
    let manager = bench
        .authority
        .get_role(&admin(), "ledger-manager")
        .expect("one");
    assert_eq!(manager.class, "zone");
    assert_eq!(
        refused(bench.authority.get_role(&admin(), "root")),
        codes::iam::ROLE_UNKNOWN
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
    assert!(actions(&token).contains("rights.write"));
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
                    anchor: AnchorBody { pem: ca.pem() },
                    crl: None,
                    prefixes: vec!["permguard://acme.com/global/eu-west-1/".to_owned()],
                },
                tenant: None,
                expected_revision: None,
                allow_widen: false,
                approval: None,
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
                operations::ATTESTATIONS_WRITE,
                operations::ATTESTATIONS_READ,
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
            &[operations::ATTESTATIONS_READ],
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
                operations::ACCOUNTS_READ,
                operations::ACCOUNTS_WRITE,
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
    let listed = bench.authority.list_accounts(&tenant).expect("listed");
    assert!(listed.iter().all(|account| account.tenant == "application"));
    bench
        .authority
        .list_tokens(&tenant, Some((Tenant::Application, "billing")), None)
        .expect("its own account's tokens");
    assert!(
        bench.authority.list_tokens(&tenant, None, None).is_err(),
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
        assert_eq!(element["type"], permguard_core::authz::SCOPE_TYPE);
    }
    // RFC 8414 § 2, RFC 8705 § 3.3, RFC 9396 § 10.
    let metadata = bench.authority.metadata();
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
        serde_json::json!([permguard_core::authz::SCOPE_TYPE])
    );
    assert!(
        metadata.get("permguard_authority_plane").is_none(),
        "no member nothing reads"
    );
}
