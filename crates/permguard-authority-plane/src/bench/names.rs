// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Names on a whole Authority (`req1-iam-community.md` Names, SEC-066, SEC-067, SEC-068; D-020,
//! D-021 and D-024 of iteration 3): a name is unique, two creations of it at once giving one
//! resource and one `conflict`; an Identity Source created without a name is given a UUID v7; an
//! object kind Community does not serve is refused `invalid_argument` before any store is read;
//! deleting an object leaves nothing bound to its name. Each runs on a volume and on PostgreSQL.

#![allow(clippy::expect_used, clippy::panic)]

use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::Name;

use super::*;
use crate::authority::{AttachPermission, CreateIdentity, IdentitySourceAction};

const DATA_PLANES: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/";
const ZONE_EVALUATOR: &str = "evaluator@plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";

/// The code of a refusal, whichever its kind.
fn code<T: std::fmt::Debug>(result: Result<T, Refusal>) -> String {
    match result {
        Err(Refusal::Api(error)) => error.code().to_owned(),
        Err(Refusal::Denied(denial)) => denial.code().to_owned(),
        Ok(answer) => panic!("refused, not answered: {answer:?}"),
    }
}

/// A creation of the exact identity `name` whose subject, proved by `acme-ca`, is `identifier`,
/// described as `description`.
fn exact(name: &str, identifier: &str, description: &str) -> CreateIdentity {
    CreateIdentity {
        idempotency: Idempotency::none(),
        name: name.to_owned(),
        description: description.to_owned(),
        sources: vec!["acme-ca".to_owned()],
        r#type: crate::identities::test_type_named(Some(identifier), None),
        subject: Some(identifier.to_owned()),
        identifier: None,
    }
}

/// A creation of the prefix identity `name` of `prefix`, admitting `acme-ca`.
fn prefix(name: &str, prefix: &str) -> CreateIdentity {
    CreateIdentity {
        idempotency: Idempotency::none(),
        name: name.to_owned(),
        description: String::new(),
        sources: vec!["acme-ca".to_owned()],
        r#type: Some("administration".to_owned()),
        subject: None,
        identifier: Some(prefix.to_owned()),
    }
}

fn attach(resource: &str, assignment: &str) -> AttachPermission {
    AttachPermission {
        idempotency: Idempotency::none(),
        resource: resource.to_owned(),
        assignments: vec![assignment.to_owned()],
        expected_revision: None,
        barrier: None,
        expire_after: None,
        max_session: None,
        plan: None,
    }
}

/// A body of an `x509` source of `platform`, of type `administration`, named `name`, holding
/// `ca`.
fn x509_body(name: &str, ca: &Ca) -> IdentitySourceBody {
    source_body(
        name,
        "x509",
        serde_json::json!({ "anchor": { "pem": ca.pem() } }),
    )
}

/// SEC-068: two creations of one identity's name at once give one identity and one `conflict`,
/// never one merged into the other, whichever comes first.
#[test]
fn sec_068_two_creations_of_one_identity_name_give_one_and_a_conflict() {
    let bench = bench("names-identity-race");
    let admin = bench.administrator();
    let mario = format!("{POOL}/identity/mario");
    let lucia = format!("{POOL}/identity/lucia");
    let results: Vec<Result<_, Refusal>> = std::thread::scope(|scope| {
        let creations: Vec<_> = [(&mario, "the first"), (&lucia, "the second")]
            .into_iter()
            .map(|(identifier, description)| {
                let (bench, admin) = (&bench, &admin);
                scope.spawn(move || {
                    bench.authority.create_identity(
                        admin,
                        Tenant::Platform,
                        exact("people", identifier, description),
                    )
                })
            })
            .collect();
        creations
            .into_iter()
            .map(|creation| creation.join().expect("a creation ends"))
            .collect()
    });
    let (created, refused): (Vec<_>, Vec<_>) = results.into_iter().partition(Result::is_ok);
    assert_eq!(created.len(), 1, "one identity: {created:?} {refused:?}");
    let refused: Vec<String> = refused.into_iter().map(code).collect();
    assert_eq!(refused, [codes::common::CONFLICT.to_owned()]);
    let held = bench
        .identities
        .get(&IdentityRef {
            tenant: Tenant::Platform,
            name: "people".to_owned(),
        })
        .expect("read")
        .expect("held");
    let Some(Ok(answer)) = created.first() else {
        panic!("one created");
    };
    assert_eq!(
        held.identifier.to_string(),
        answer.identity.identifier,
        "the identity held is the one answered, whole"
    );
    assert_eq!(held.description, answer.identity.description);
}

/// SEC-068: two creations of one Identity Source's name at once give one source and one
/// `conflict`.
#[test]
fn sec_068_two_creations_of_one_identity_source_name_give_one_and_a_conflict() {
    let bench = bench("names-source-race");
    let (first, second) = (Ca::new("partner CA 1", None), Ca::new("partner CA 2", None));
    let results: Vec<Result<_, Refusal>> = std::thread::scope(|scope| {
        let creations: Vec<_> = [&first, &second]
            .into_iter()
            .map(|ca| {
                let bench = &bench;
                let body = x509_body("partner-ca", ca);
                scope.spawn(move || {
                    bench
                        .authority
                        .create_identity_source(&operator(), "platform", write(body))
                })
            })
            .collect();
        creations
            .into_iter()
            .map(|creation| creation.join().expect("a creation ends"))
            .collect()
    });
    assert_eq!(
        results.iter().filter(|result| result.is_ok()).count(),
        1,
        "one source: {results:?}"
    );
    let refused: Vec<String> = results
        .into_iter()
        .filter(Result::is_err)
        .map(code)
        .collect();
    assert_eq!(refused, [codes::common::CONFLICT.to_owned()]);
}

/// D-020: an Identity Source created without a name is named by the Authority Plane, a UUID v7,
/// answered; a name is a UUID v7 or a chosen name, and a chosen name ending with `-`, a UUID of
/// another version and a text shaped as a UUID are refused `invalid_argument`.
#[test]
fn d_020_a_source_created_without_a_name_is_given_a_uuid_v7() {
    let bench = bench("names-generated");
    let answer = bench
        .authority
        .create_identity_source(
            &operator(),
            "platform",
            write(x509_body("", &Ca::new("unnamed CA", None))),
        )
        .expect("named by the Authority Plane");
    let name = Name::parse(&answer.identity_source.name).expect("a name");
    assert!(name.is_uuid(), "a UUID v7: {name}");
    assert!(
        bench
            .authority
            .identity_sources()
            .get(&SourceRef {
                tenant: Tenant::Platform,
                name: name.to_string(),
            })
            .expect("read")
            .is_some(),
        "held under the name answered"
    );
    for refused in [
        "partner-",
        "0198f2aa-0000-4000-8000-000000000002",
        "0198F2AA-0000-7000-8000-000000000002",
        "0198f2aa-0000-7000-8000-00000000000g",
    ] {
        assert_eq!(
            code(bench.authority.create_identity_source(
                &operator(),
                "platform",
                write(x509_body(refused, &Ca::new(refused, None))),
            )),
            codes::common::INVALID_ARGUMENT,
            "{refused}"
        );
    }
    bench
        .authority
        .create_identity_source(
            &operator(),
            "platform",
            write(x509_body(
                "0198f2aa-0000-7000-8000-000000000002",
                &Ca::new("a UUID v7", None),
            )),
        )
        .expect("a UUID v7 a caller chose");
}

/// D-021 and SEC-066: an identity of an object kind Community does not serve, by its subject or
/// by its prefix, and a list asked by one, are refused `invalid_argument`, naming it.
#[test]
fn d_021_an_object_kind_community_does_not_serve_is_refused() {
    let bench = bench("names-object-kinds");
    let admin = bench.administrator();
    for refused in [
        exact("admins", &format!("{POOL}/group/admins"), ""),
        exact("readers", &format!("{POOL}/role/readers"), ""),
        prefix("groups", &format!("{POOL}/group/")),
    ] {
        let name = refused.name.clone();
        let answer = bench
            .authority
            .create_identity(&admin, Tenant::Platform, refused);
        let Err(Refusal::Api(error)) = answer else {
            panic!("{name}: refused, not {answer:?}");
        };
        assert_eq!(error.code(), codes::common::INVALID_ARGUMENT, "{name}");
        assert!(
            error.message().contains("Community does not serve"),
            "{name}: {}",
            error.message()
        );
    }
    assert_eq!(
        code(bench.authority.list_identities(
            &admin,
            Some(Tenant::Platform),
            Some(&format!("{POOL}/group/admins")),
            None,
            None,
            None,
        )),
        codes::common::INVALID_ARGUMENT
    );
    let groups = Bench::certified(&bench.ca, &format!("{POOL}/group/admins"), Some(DP));
    assert!(
        bench.issue(&groups).is_err(),
        "a credential mapped to a group is no principal"
    );
}

/// SEC-067 for an identity, a workload and an application: deleting one removes its assignments
/// and revokes its tokens in the same write, so the one created again under the same name and
/// Permguard ID holds nothing the deleted one held.
fn deleted_holds_nothing(object_kind: &str, name: &str) {
    let bench = bench(&format!("names-deleted-{object_kind}"));
    let admin = bench.administrator();
    let identifier = format!("{POOL}/{object_kind}/{name}");
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            exact(name, &identifier, "the first"),
        )
        .expect("created");
    bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Platform,
            name,
            attach(DATA_PLANES, ZONE_EVALUATOR),
        )
        .expect("attached");
    bench
        .issue(&Bench::certified(&bench.ca, &identifier, Some(DP)))
        .expect("a token");
    assert_eq!(valid_tokens(&bench, &identifier), 1);
    let deleted = bench
        .authority
        .delete_identity(&admin, Tenant::Platform, name, change(1))
        .expect("deleted");
    assert_eq!(
        deleted.answer.tokens_revoked, 1,
        "revoked in the write that deleted it"
    );
    assert_eq!(valid_tokens(&bench, &identifier), 0);
    let again = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            exact(name, &identifier, "created again"),
        )
        .expect("created again, the name free");
    assert_eq!(
        again.identity.identifier, identifier,
        "the same Permguard ID"
    );
    assert!(again.identity.permissions.is_empty(), "{again:?}");
    let held = bench
        .identities
        .get(&IdentityRef {
            tenant: Tenant::Platform,
            name: name.to_owned(),
        })
        .expect("read")
        .expect("held");
    assert!(held.assignments.is_empty(), "nothing it held: {held:?}");
    assert!(
        matches!(
            bench.issue(&Bench::certified(&bench.ca, &identifier, Some(DP))),
            Err(TokenRefusal::InvalidTarget(_))
        ),
        "no destination of the deleted one"
    );
    assert_eq!(valid_tokens(&bench, &identifier), 0, "no token comes back");
}

#[test]
fn sec_067_a_deleted_identity_leaves_nothing_bound() {
    deleted_holds_nothing("identity", "eve");
}

#[test]
fn sec_067_a_deleted_workload_leaves_nothing_bound() {
    deleted_holds_nothing("workload", "billing");
}

#[test]
fn sec_067_a_deleted_application_leaves_nothing_bound() {
    deleted_holds_nothing("application", "orders");
}

/// SEC-067 for an Identity Source, stricter (States): retired, its tokens are revoked; deleted,
/// nothing is bound to its identifier, and its name stays taken, so no source comes back under it.
#[test]
fn sec_067_a_deleted_identity_source_leaves_nothing_bound_and_its_name_taken() {
    let bench = bench("names-deleted-source");
    let admin = bench.administrator();
    let partner = Ca::new("partner CA", None);
    bench
        .authority
        .create_identity_source(
            &operator(),
            "platform",
            write(x509_body("partner-ca", &partner)),
        )
        .expect("created");
    let workload = format!("{POOL}/workload/partner");
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            CreateIdentity {
                sources: vec!["partner-ca".to_owned()],
                ..exact("partner", &workload, "")
            },
        )
        .expect("an identity admitting it");
    bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Platform,
            "partner",
            attach(DATA_PLANES, ZONE_EVALUATOR),
        )
        .expect("attached");
    bench
        .issue(&Bench::certified(&partner, &workload, Some(DP)))
        .expect("a token through it");
    assert_eq!(valid_tokens(&bench, &workload), 1);
    bench
        .authority
        .retire_identity_source(
            &operator(),
            "platform",
            "partner-ca",
            IdentitySourceAction::default(),
        )
        .expect("retired");
    assert_eq!(valid_tokens(&bench, &workload), 0, "its tokens revoked");
    bench
        .authority
        .delete_identity(&admin, Tenant::Platform, "partner", change(2))
        .expect("the identity that admitted it deleted");
    bench
        .authority
        .delete_identity_source(
            &operator(),
            "platform",
            "partner-ca",
            IdentitySourceAction::default(),
        )
        .expect("deleted");
    assert!(
        bench
            .identities
            .all()
            .expect("read")
            .iter()
            .all(|identity| !identity
                .sources
                .iter()
                .any(|source| source.name == "partner-ca")),
        "no identity admits it"
    );
    assert_eq!(
        code(bench.authority.create_identity_source(
            &operator(),
            "platform",
            write(x509_body(
                "partner-ca",
                &Ca::new("another partner CA", None)
            )),
        )),
        codes::common::CONFLICT,
        "its name stays taken"
    );
    assert!(
        bench
            .issue(&Bench::certified(&partner, &workload, Some(DP)))
            .is_err(),
        "nothing it proved gets a token"
    );
}

mod on_postgresql {
    #[test]
    fn sec_068_two_creations_of_one_identity_name_give_one_and_a_conflict_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_068_two_creations_of_one_identity_name_give_one_and_a_conflict_on_postgresql",
            super::sec_068_two_creations_of_one_identity_name_give_one_and_a_conflict,
        );
    }

    #[test]
    fn sec_068_two_creations_of_one_identity_source_name_give_one_and_a_conflict_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_068_two_creations_of_one_identity_source_name_give_one_and_a_conflict_on_postgresql",
            super::sec_068_two_creations_of_one_identity_source_name_give_one_and_a_conflict,
        );
    }

    #[test]
    fn d_020_a_source_created_without_a_name_is_given_a_uuid_v7_on_postgresql() {
        crate::bench::on_postgresql(
            "d_020_a_source_created_without_a_name_is_given_a_uuid_v7_on_postgresql",
            super::d_020_a_source_created_without_a_name_is_given_a_uuid_v7,
        );
    }

    #[test]
    fn sec_067_a_deleted_identity_leaves_nothing_bound_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_067_a_deleted_identity_leaves_nothing_bound_on_postgresql",
            super::sec_067_a_deleted_identity_leaves_nothing_bound,
        );
    }

    #[test]
    fn sec_067_a_deleted_workload_leaves_nothing_bound_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_067_a_deleted_workload_leaves_nothing_bound_on_postgresql",
            super::sec_067_a_deleted_workload_leaves_nothing_bound,
        );
    }

    #[test]
    fn sec_067_a_deleted_application_leaves_nothing_bound_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_067_a_deleted_application_leaves_nothing_bound_on_postgresql",
            super::sec_067_a_deleted_application_leaves_nothing_bound,
        );
    }

    #[test]
    fn sec_067_a_deleted_identity_source_leaves_nothing_bound_and_its_name_taken_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_067_a_deleted_identity_source_leaves_nothing_bound_and_its_name_taken_on_postgresql",
            super::sec_067_a_deleted_identity_source_leaves_nothing_bound_and_its_name_taken,
        );
    }
}
