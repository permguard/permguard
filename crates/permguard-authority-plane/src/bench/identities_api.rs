// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The identities at runtime on a whole Authority (`req1-iam-community.md` Identities and
//! permissions, Manage identities and permissions, Service accounts, Exchange a credential for a
//! token): one way to create by the kind of the source, credentials a service account's only,
//! exact and prefix identities admitting sources, assignments, the one check, longest match and
//! admission at `/token`, export and apply, the catalogue, and the bootstrap bundle.

#![allow(clippy::expect_used, clippy::panic)]

use permguard_core::idempotency::Idempotency;

use super::*;
use crate::authority::{
    ApplyIdentities, AttachPermission, CreateCredential, CreateIdentity, DetachPermission,
    IdentitiesDocument, RevokeCredential, UpdateIdentity,
};
use crate::bootstrap::Bundle;

/// The code of a refusal, whichever its kind.
fn code<T: std::fmt::Debug>(result: Result<T, Refusal>) -> String {
    match result {
        Err(Refusal::Api(error)) => error.code().to_owned(),
        Err(Refusal::Denied(denial)) => denial.code().to_owned(),
        Ok(answer) => panic!("refused, not answered: {answer:?}"),
    }
}

fn create(
    name: &str,
    sources: &[&str],
    subject: Option<&str>,
    prefix: Option<&str>,
) -> CreateIdentity {
    CreateIdentity {
        idempotency: Idempotency::none(),
        name: name.to_owned(),
        description: String::new(),
        sources: sources.iter().map(|source| (*source).to_owned()).collect(),
        subject: subject.map(str::to_owned),
        identifier: prefix.map(str::to_owned),
    }
}

fn attach(resource: &str, assignments: &[&str]) -> AttachPermission {
    AttachPermission {
        idempotency: Idempotency::none(),
        resource: resource.to_owned(),
        assignments: assignments.iter().map(|text| (*text).to_owned()).collect(),
        expected_revision: None,
        barrier: None,
        expire_after: None,
        max_session: None,
        plan: None,
    }
}

fn detach(id: Option<&str>, resource: Option<&str>, allow_widen: bool) -> DetachPermission {
    DetachPermission {
        idempotency: Idempotency::none(),
        id: id.map(str::to_owned),
        resource: resource.map(str::to_owned),
        expected_revision: None,
        allow_widen,
    }
}

fn removal(allow_widen: bool) -> IdentityChange {
    IdentityChange {
        idempotency: Idempotency::none(),
        expected_revision: None,
        allow_widen,
    }
}

const ZONE_EVALUATOR: &str = "evaluator@plane/data/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";
const DATA_PLANES: &str = "permguard://acme.com/global/eu-west-1/data-plane/";
const HOSTS: &str = "permguard://acme.com/global/eu-west-1/host/";
const HOST: &str =
    "permguard://acme.com/global/eu-west-1/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf";

/// One way to create (D2, D-015, SEC-051, SEC-052): a service account of `permguard` gets its
/// identifier derived and its first credential, the secret shown once and kept as a hash; an
/// exact identity of a certificate source names its subject, mapped to its Permguard ID, and gets
/// no credential; a prefix names its identifier ending with `/`; every other form is refused.
#[test]
fn sec_051_and_sec_052_one_way_to_create_an_identity_by_the_kind_of_its_source() {
    let bench = bench("identities-create");
    let admin = bench.administrator();
    let created = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Application,
            create("billing", &["permguard"], None, None),
        )
        .expect("a service account");
    assert_eq!(created.identity.identifier, BILLING);
    assert!(created.identity.service_account && created.identity.subject.is_none());
    let credential = created.credential.expect("its first credential, once");
    assert!(credential.secret_key.starts_with("pgsk_"));
    let held = bench
        .identities
        .get(&IdentityRef {
            tenant: Tenant::Application,
            name: "billing".to_owned(),
        })
        .expect("read")
        .expect("held");
    let stored = held
        .credential(&credential.access_key)
        .expect("the credential");
    assert!(credentials::verify(
        &credential.secret_key,
        &stored.secret_hash
    ));
    assert!(
        !serde_json::to_string(&held)
            .expect("encodes")
            .contains(&credential.secret_key),
        "only its hash is kept"
    );
    let read = bench
        .authority
        .get_identity(&admin, Tenant::Application, "billing")
        .expect("read");
    assert!(
        !serde_json::to_string(&read)
            .expect("encodes")
            .contains(&credential.secret_key),
        "never read back"
    );

    let mario = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("a person of a certificate source");
    assert_eq!(mario.identity.identifier, MARIO);
    assert_eq!(mario.identity.subject.as_deref(), Some(MARIO));
    assert!(mario.credential.is_none(), "no credential is made for it");
    let hosts = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create(
                "hosts",
                &["acme-ca"],
                None,
                Some("permguard://acme.com/global/eu-west-1/host/"),
            ),
        )
        .expect("a prefix");
    assert_eq!(
        hosts.identity.identifier,
        "permguard://acme.com/global/eu-west-1/host/"
    );

    for (refused, expected) in [
        (
            create("again", &["permguard"], Some(MARIO), None),
            codes::common::INVALID_ARGUMENT,
        ),
        (
            create("exact", &["acme-ca"], None, Some(DP)),
            codes::common::INVALID_ARGUMENT,
        ),
        (
            create("none", &["acme-ca"], None, None),
            codes::common::INVALID_ARGUMENT,
        ),
        (
            create(
                "star",
                &["acme-ca"],
                None,
                Some("permguard://acme.com/global/eu-west-1/host/*"),
            ),
            codes::common::INVALID_ARGUMENT,
        ),
        (
            create("unheld", &["nowhere"], Some(DP), None),
            codes::common::INVALID_ARGUMENT,
        ),
        (
            create("Upper", &["acme-ca"], Some(DP), None),
            codes::common::INVALID_ARGUMENT,
        ),
    ] {
        assert_eq!(
            code(
                bench
                    .authority
                    .create_identity(&admin, Tenant::Administration, refused.clone())
            ),
            expected,
            "{refused:?}"
        );
    }
    assert_eq!(
        code(bench.authority.create_identity(
            &admin,
            Tenant::Administration,
            create("mario", &["acme-ca"], Some(MARIO), None)
        )),
        codes::common::CONFLICT,
        "one name, one identity"
    );
    assert_eq!(
        code(bench.authority.create_identity(
            &admin,
            Tenant::Administration,
            create("mario-again", &["acme-ca"], Some(MARIO), None)
        )),
        codes::common::CONFLICT,
        "one identifier, one identity"
    );
}

/// SEC-052: an exact identity's subject lies inside its source, else `subject_outside_source`:
/// what a source without rules maps, its SAN URI, is a Permguard ID of this trust domain and
/// partition; what a source with rules maps, a subject one of its rules maps. A person of
/// `application` lies inside that tenant, and its tenant's identity admits a source of
/// `administration` by its bare name.
#[test]
fn sec_052_a_subject_outside_its_source_is_refused() {
    let bench = bench("identities-subject");
    let admin = bench.administrator();
    for subject in [
        "permguard://other.example/global/eu-west-1/data-plane/x",
        "permguard://acme.com/emea/eu-west-1/data-plane/x",
    ] {
        let refused = bench.authority.create_identity(
            &admin,
            Tenant::Administration,
            create("stranger", &["acme-ca"], Some(subject), None),
        );
        assert_eq!(
            code(refused),
            codes::iam::SUBJECT_OUTSIDE_SOURCE,
            "{subject}"
        );
    }
    let mapping = IdentitySource {
        settings: settings(serde_json::json!({
            "anchor": { "pem": Ca::new("people CA", None).pem() },
            "map": [{
                "dns": "{name}.people.acme.com",
                "permguard": "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/identity/{name}",
            }],
        })),
        ..x509_source(Tenant::Administration, "people", &bench.ca)
    };
    bench.trust(&mapping);
    let refused = bench.authority.create_identity(
        &admin,
        Tenant::Administration,
        create(
            "stranger",
            &["people"],
            Some("mario.elsewhere.example"),
            None,
        ),
    );
    assert_eq!(
        code(refused),
        codes::iam::SUBJECT_OUTSIDE_SOURCE,
        "no rule maps it"
    );
    let mapped = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create("luigi", &["people"], Some("luigi.people.acme.com"), None),
        )
        .expect("a subject one of its rules maps");
    assert_eq!(
        mapped.identity.identifier,
        MARIO.replace("/mario", "/luigi")
    );
    let lucia = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Application,
            create("lucia", &["acme-ca"], Some(LUCIA), None),
        )
        .expect("a tenant's person, proved by the platform's source");
    assert_eq!(lucia.identity.sources, ["administration/acme-ca"]);
    assert_eq!(
        code(bench.authority.create_identity(
            &admin,
            Tenant::Application,
            create("mario", &["acme-ca"], Some(MARIO), None)
        )),
        codes::iam::OWNER_FORBIDDEN,
        "an identity of administration is created only under administration"
    );
}

/// Credentials (D-162, SEC-051): a service account's only, at most two live, a third refused
/// `conflict` until one is revoked; listed without a secret; a retry answered from what the first
/// attempt committed shows no secret; any other identity's credentials `invalid_argument`.
#[test]
fn sec_051_a_service_account_holds_at_most_two_live_credentials_shown_once() {
    let bench = bench("identities-credentials");
    let admin = bench.administrator();
    let first = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Application,
            create("billing", &["permguard"], None, None),
        )
        .expect("created")
        .credential
        .expect("its first");
    let made = |key: &str| CreateCredential {
        idempotency: Idempotency::keyed(key.to_owned()),
        expires_at: None,
    };
    let second = bench
        .authority
        .create_credential(&admin, Tenant::Application, "billing", made("second"))
        .expect("a second, for a rotation");
    assert!(second.credential.secret_key.starts_with("pgsk_"));
    let again = bench
        .authority
        .create_credential(&admin, Tenant::Application, "billing", made("second"))
        .expect("the same request again");
    assert_eq!(again.credential.access_key, second.credential.access_key);
    assert!(
        again.credential.secret_key.is_empty(),
        "the secret went once"
    );
    assert_eq!(
        code(bench.authority.create_credential(
            &admin,
            Tenant::Application,
            "billing",
            made("third")
        )),
        codes::common::CONFLICT
    );
    let listed = bench
        .authority
        .list_credentials(&admin, Tenant::Application, "billing", None, None)
        .expect("listed");
    assert_eq!(listed.credentials.len(), 2);
    assert!(
        !serde_json::to_string(&listed)
            .expect("encodes")
            .contains("pgsk_")
    );
    bench
        .authority
        .revoke_credential(
            &admin,
            Tenant::Application,
            "billing",
            &first.access_key,
            RevokeCredential {
                idempotency: Idempotency::none(),
                expected_revision: None,
            },
        )
        .expect("the old one revoked");
    bench
        .authority
        .create_credential(&admin, Tenant::Application, "billing", made("third"))
        .expect("room again");
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("a person");
    assert_eq!(
        code(
            bench
                .authority
                .create_credential(&admin, Tenant::Administration, "mario", made("x"))
        ),
        codes::common::INVALID_ARGUMENT,
        "no credential for an identity of a certificate source"
    );
}

/// SEC-053 and Exchange a credential for a token: the identity of the longest match admits the
/// source that proved the credential, both `active`, or `invalid_client`, and no shorter identity
/// that admits it is tried; a suspended identity gets no token and its tokens are revoked.
#[test]
fn sec_053_token_refuses_a_credential_its_identity_does_not_admit() {
    let bench = bench("identities-admission");
    let spire = Ca::new("acme spire", None);
    bench.trust(&x509_source(Tenant::Administration, "acme-spire", &spire));
    bench.seed(entry(
        DATA_PLANES,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    bench
        .issue(&Bench::attested(
            &bench.ca,
            "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02",
            Some(CP),
        ))
        .expect("the prefix admits acme-ca");
    // billing-dp-01's exact identity admits acme-spire alone: acme-ca's certificate is refused,
    // whatever the prefix above it admits.
    let mut exact = entry_admitting(
        DP,
        "acme-spire",
        &[(CP, &["data-plane-member@plane/control/*"])],
    );
    exact.name = "billing-dp-01".to_owned();
    bench.seed(exact);
    let refused = logged(|| {
        assert!(matches!(
            bench.issue(&Bench::attested(&bench.ca, DP, Some(CP))),
            Err(TokenRefusal::InvalidClient)
        ));
    });
    assert!(
        refused.contains("does not admit the source that proved it"),
        "{refused}"
    );
    // A service account admits `permguard` alone: a certificate naming it is refused (D-047).
    let (access_key, secret) = account_with_key(&bench, Tenant::Application, "billing", 1);
    bench.seed(billing_entry());
    assert!(matches!(
        bench.issue(&Bench::attested(&bench.ca, BILLING, Some(DP))),
        Err(TokenRefusal::InvalidClient)
    ));
    let mut by_key = request(&access_key, &secret);
    by_key.resource = Some(DP.to_owned());
    bench.issue(&by_key).expect("its access key");
    assert_eq!(valid_tokens(&bench, BILLING), 1);
    // Suspended, it gets none, its tokens revoked, and stays the longest match.
    let admin = bench.administrator();
    let answer = bench
        .authority
        .set_identity_state(
            &admin,
            Tenant::Application,
            "billing",
            IdentityState::Suspended,
            removal(false),
        )
        .expect("suspended");
    assert_eq!(answer.answer.tokens_revoked, 1);
    assert_eq!(valid_tokens(&bench, BILLING), 0);
    assert!(matches!(
        bench.issue(&by_key),
        Err(TokenRefusal::InvalidClient)
    ));
    bench
        .authority
        .set_identity_state(
            &admin,
            Tenant::Application,
            "billing",
            IdentityState::Active,
            removal(false),
        )
        .expect("resumed");
    bench.issue(&by_key).expect("active again");
    // A source disabled proves nothing its identities admit.
    let mut disabled = x509_source(Tenant::Administration, "acme-ca", &bench.ca);
    disabled.state = SourceState::Disabled;
    bench.trust(&disabled);
    assert!(matches!(
        bench.issue(&Bench::attested(
            &bench.ca,
            "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02",
            Some(CP)
        )),
        Err(TokenRefusal::InvalidClient)
    ));
}

/// Longest match and one destination: of the identities that cover an identifier, the longest
/// applies alone with its assignments; of its destinations, the longest that covers the resource.
#[test]
fn the_longest_identity_applies_alone_and_its_longest_destination() {
    let bench = bench("identities-longest");
    bench.seed(entry(
        DATA_PLANES,
        &[(
            "permguard://acme.com/global/eu-west-1/audit-plane",
            &["audit-member@plane/audit/*"],
        )],
    ));
    bench.seed(entry(DP, &[(CP, &["data-plane-member@plane/control/*"])]));
    let token = bench
        .issue(&Bench::attested(&bench.ca, DP, Some(CP)))
        .expect("the exact identity's");
    assert_eq!(token["aud"], CP);
    assert!(
        matches!(
            bench.issue(&Bench::attested(
                &bench.ca,
                DP,
                Some("permguard://acme.com/global/eu-west-1/audit-plane")
            )),
            Err(TokenRefusal::InvalidTarget(_))
        ),
        "identities never add up"
    );
    let admin = bench.administrator();
    let listed = bench
        .authority
        .list_identities(
            &admin,
            Some(Tenant::Administration),
            Some(DP),
            None,
            None,
            None,
        )
        .expect("listed");
    let names: Vec<(&str, bool)> = listed.tenants[0]
        .identities
        .iter()
        .map(|identity| (identity.identifier.as_str(), identity.longest_match))
        .collect();
    assert_eq!(names, [(DP, true), (DATA_PLANES, false)], "longest first");
    let explained = bench
        .authority
        .explain_identity(
            &admin,
            Tenant::Administration,
            "eu-west-1-data-plane",
            "permguard://acme.com/global/eu-west-1/audit-plane",
        )
        .expect("explained");
    assert_eq!(
        explained.destination,
        "permguard://acme.com/global/eu-west-1/audit-plane"
    );
    assert_eq!(explained.permissions, ["audit-member@plane/audit/*"]);
}

/// Attaching and detaching (D-019, D-158, D-163): one assignment for each `<permission>@<selector>`,
/// each with its UUID, one held already a success; a comma list refused; an unknown permission
/// `permission_unknown`; detached by its id, or every one toward a destination.
#[test]
fn assignments_are_attached_one_permission_each_and_detached_by_id_or_destination() {
    let bench = bench("identities-attach");
    let admin = bench.administrator();
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Application,
            create("lucia", &["acme-ca"], Some(LUCIA), None),
        )
        .expect("lucia");
    let manager = "ledger-manager@plane/control/tenant/application/profile/native/*";
    let pusher = "ledger-pusher@plane/control/tenant/application/profile/native/*";
    let attached = bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Application,
            "lucia",
            attach(CP, &[manager, pusher]),
        )
        .expect("attached");
    assert_eq!(attached.assignments.len(), 2);
    assert_ne!(attached.assignments[0].id, attached.assignments[1].id);
    assert_eq!(
        attached.operations,
        ["catalog.read", "catalog.write", "policy.push"]
    );
    let again = bench
        .authority
        .attach_permission(&admin, Tenant::Application, "lucia", attach(CP, &[manager]))
        .expect("one held already is a success");
    assert_eq!(
        again.assignments, attached.assignments,
        "nothing added, its id kept"
    );
    assert_eq!(
        code(bench.authority.attach_permission(
            &admin,
            Tenant::Application,
            "lucia",
            attach(
                CP,
                &["ledger-manager,ledger-pusher@plane/control/tenant/application/profile/native/*"]
            )
        )),
        codes::common::INVALID_ARGUMENT
    );
    assert_eq!(
        code(bench.authority.attach_permission(
            &admin,
            Tenant::Application,
            "lucia",
            attach(
                CP,
                &["ledger-writer@plane/control/tenant/application/profile/native/*"]
            )
        )),
        codes::iam::PERMISSION_UNKNOWN
    );
    assert_eq!(
        code(bench.authority.attach_permission(
            &admin,
            Tenant::Application,
            "lucia",
            attach(CP, &["zone-manager@plane/control/*"])
        )),
        codes::iam::TENANT_FORBIDDEN,
        "a tenant's person holds zone permissions inside its tenant"
    );
    bench
        .authority
        .detach_permission(
            &admin,
            Tenant::Application,
            "lucia",
            detach(Some(&attached.assignments[1].id), None, false),
        )
        .expect("one by its id");
    let held = bench
        .authority
        .list_assignments(&admin, Tenant::Application, "lucia")
        .expect("listed");
    assert_eq!(held.permissions[0].assignments, attached.assignments[..1]);
    bench
        .authority
        .detach_permission(
            &admin,
            Tenant::Application,
            "lucia",
            detach(None, Some(CP), false),
        )
        .expect("every one toward the destination");
    assert!(
        bench
            .authority
            .list_assignments(&admin, Tenant::Application, "lucia")
            .expect("listed")
            .permissions
            .is_empty()
    );
}

/// Owner and Ceiling: a giver changes only the identities of a tenant it manages, and, unless it
/// is the platform's root, gives only what its own identity holds toward a destination that
/// covers the gift's, compared by operations.
#[test]
fn a_giver_manages_its_tenants_and_gives_under_its_ceiling() {
    let bench = bench("identities-ceiling");
    let admin = bench.administrator();
    let reader = "ledger-reader@plane/control/tenant/application/profile/native/*";
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Application,
            create("lucia", &["acme-ca"], Some(LUCIA), None),
        )
        .expect("lucia");
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("mario");
    // Mario manages the identities of `application` only, and reads its ledgers.
    bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Administration,
            "mario",
            attach(AP, &["identities.write@plane/authority/tenant/application"]),
        )
        .expect("mario manages application's identities");
    bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Administration,
            "mario",
            attach(CP, &[reader]),
        )
        .expect("and reads its ledgers");
    let mario = bearer(
        MARIO,
        &[(
            &[permguard_core::authz::operations::IDENTITIES_WRITE],
            "plane/authority",
        )],
    );
    bench
        .authority
        .attach_permission(&mario, Tenant::Application, "lucia", attach(CP, &[reader]))
        .expect("within his ceiling");
    assert_eq!(
        code(bench.authority.attach_permission(
            &mario,
            Tenant::Application,
            "lucia",
            attach(
                CP,
                &["ledger-manager@plane/control/tenant/application/profile/native/*"]
            )
        )),
        codes::iam::ASSIGNMENT_CEILING
    );
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create(
                "paolo",
                &["acme-ca"],
                Some(&MARIO.replace("/mario", "/paolo")),
                None,
            ),
        )
        .expect("paolo");
    assert_eq!(
        code(bench.authority.attach_permission(
            &mario,
            Tenant::Administration,
            "paolo",
            attach(CP, &[reader])
        )),
        codes::iam::OWNER_FORBIDDEN,
        "his identity manages application's identities only, whatever his token says"
    );
}

/// Never locked out (D-062): a change that leaves no person of `administration` with
/// `identities.write` on `plane/authority`, `active` and admitting an `active` source, is refused
/// `admin_lockout`; the built-in `admin` changes only by its credentials.
#[test]
fn the_last_administrator_and_the_built_in_admin_stay() {
    let bench = bench("identities-lockout");
    let admin = bench.administrator();
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("mario");
    bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Administration,
            "mario",
            attach(AP, &["authority-admin@plane/authority"]),
        )
        .expect("the administrator");
    assert_eq!(
        code(bench.authority.delete_identity(
            &admin,
            Tenant::Administration,
            "mario",
            removal(false)
        )),
        codes::iam::ADMIN_LOCKOUT
    );
    assert_eq!(
        code(bench.authority.set_identity_state(
            &admin,
            Tenant::Administration,
            "mario",
            IdentityState::Suspended,
            removal(false)
        )),
        codes::iam::ADMIN_LOCKOUT
    );
    for refused in [
        code(bench.authority.delete_identity(
            &admin,
            Tenant::Administration,
            ADMIN_NAME,
            removal(false),
        )),
        code(bench.authority.attach_permission(
            &admin,
            Tenant::Administration,
            ADMIN_NAME,
            attach(CP, &["zone-manager@plane/control/*"]),
        )),
        code(bench.authority.set_identity_state(
            &admin,
            Tenant::Administration,
            ADMIN_NAME,
            IdentityState::Suspended,
            removal(false),
        )),
    ] {
        assert_eq!(refused, codes::common::INVALID_ARGUMENT);
    }
}

const ADMIN_NAME: &str = crate::identities::ADMIN;

/// Widening and trust widening (D-164): removing an identity that lets a shorter one reach more,
/// or admit a source the removed one did not, is refused unless `allow_widen`; with it the
/// platform's root passes.
#[test]
fn a_removal_that_widens_is_refused_unless_allowed() {
    let bench = bench("identities-widening");
    let admin = bench.administrator();
    let spire = Ca::new("acme spire", None);
    bench.trust(&x509_source(Tenant::Administration, "acme-spire", &spire));
    let mut prefix = entry(
        DATA_PLANES,
        &[(
            "permguard://acme.com/global/eu-west-1/audit-plane",
            &["audit-member@plane/audit/*"],
        )],
    );
    prefix.sources.push(SourceRef {
        tenant: Tenant::Administration,
        name: "acme-spire".to_owned(),
    });
    bench.seed(prefix);
    bench.seed(entry(DP, &[(CP, &["data-plane-member@plane/control/*"])]));
    let name = name_of(&Key::parse(DP).expect("a key"));
    assert_eq!(
        code(bench.authority.delete_identity(
            &admin,
            Tenant::Administration,
            &name,
            removal(false)
        )),
        codes::iam::TRUST_WIDENING,
        "the prefix admits acme-spire, the exact identity did not"
    );
    bench
        .authority
        .delete_identity(&admin, Tenant::Administration, &name, removal(true))
        .expect("allowed by the platform's root");
    // A detach that lets a shorter destination reach more.
    bench.seed(entry(
        "permguard://acme.com/global/eu-west-1/application/orders",
        &[
            (
                DATA_PLANES,
                &["evaluator@plane/data/tenant/application/profile/native/*"],
            ),
            (DP, &[ZONE_EVALUATOR]),
        ],
    ));
    let orders = name_of(
        &Key::parse("permguard://acme.com/global/eu-west-1/application/orders").expect("a key"),
    );
    assert_eq!(
        code(bench.authority.detach_permission(
            &admin,
            Tenant::Administration,
            &orders,
            detach(None, Some(DP), false)
        )),
        codes::iam::ASSIGNMENT_WIDENING
    );
    let answer = bench
        .authority
        .detach_permission(
            &admin,
            Tenant::Administration,
            &orders,
            detach(None, Some(DP), true),
        )
        .expect("allowed");
    assert!(
        answer
            .changes
            .iter()
            .any(|change| change.action == "removed"
                && change.replaced_by.ends_with("application/orders"))
    );
}

/// One cluster and Moving a Data Plane (SEC-028 on a volume): a Data Plane's exact identity names
/// one Control Plane; detaching it records the move; a new one passes only through the barrier.
#[test]
fn a_data_plane_names_one_control_plane_and_moves_through_the_barrier() {
    let bench = bench("identities-cluster");
    let admin = bench.administrator();
    bench.seed(entry(DP, &[]));
    let name = name_of(&Key::parse(DP).expect("a key"));
    let member = "data-plane-member@plane/control/*";
    let payments = "permguard://acme.com/global/eu-west-1/control-plane/payments";
    bench
        .authority
        .attach_permission(&admin, Tenant::Administration, &name, attach(CP, &[member]))
        .expect("its Control Plane");
    assert_eq!(
        code(bench.authority.attach_permission(
            &admin,
            Tenant::Administration,
            &name,
            attach(payments, &[member])
        )),
        codes::iam::CLUSTER_CONFLICT
    );
    bench
        .authority
        .detach_permission(
            &admin,
            Tenant::Administration,
            &name,
            detach(None, Some(CP), false),
        )
        .expect("the move recorded");
    assert!(bench.authority.moves().get(DP).expect("read").is_some());
    assert_eq!(
        code(bench.authority.attach_permission(
            &admin,
            Tenant::Administration,
            &name,
            attach(payments, &[member])
        )),
        codes::iam::BARRIER_UNMET
    );
}

/// `update`: the description and a prefix's sources change; an exact identity's source never
/// does; a source taken away revokes the tokens of what it proved.
#[test]
fn update_changes_the_description_and_a_prefixes_sources_only() {
    let bench = bench("identities-update");
    let admin = bench.administrator();
    let spire = Ca::new("acme spire", None);
    bench.trust(&x509_source(Tenant::Administration, "acme-spire", &spire));
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create("hosts", &["acme-ca", "acme-spire"], None, Some(HOSTS)),
        )
        .expect("a prefix of two sources");
    bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Administration,
            "hosts",
            attach(CP, &["hosts.enroll@plane/control/*"]),
        )
        .expect("attached");
    bench
        .issue(&Bench::attested(&bench.ca, HOST, Some(CP)))
        .expect("proved by acme-ca");
    let update = |description: Option<&str>, sources: Option<&[&str]>| UpdateIdentity {
        idempotency: Idempotency::none(),
        description: description.map(str::to_owned),
        sources: sources.map(|sources| sources.iter().map(|source| (*source).to_owned()).collect()),
        expected_revision: None,
    };
    let answer = bench
        .authority
        .update_identity(
            &admin,
            Tenant::Administration,
            "hosts",
            update(Some("every Data Plane"), Some(&["acme-spire"])),
        )
        .expect("updated");
    assert_eq!(answer.identity.description, "every Data Plane");
    assert_eq!(answer.identity.sources, ["acme-spire"]);
    assert_eq!(
        answer.answer.tokens_revoked, 1,
        "the source taken away ends its tokens"
    );
    assert!(matches!(
        bench.issue(&Bench::attested(&bench.ca, HOST, Some(CP))),
        Err(TokenRefusal::InvalidClient)
    ));
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("mario");
    assert_eq!(
        code(bench.authority.update_identity(
            &admin,
            Tenant::Administration,
            "mario",
            update(None, Some(&["acme-spire"]))
        )),
        codes::common::INVALID_ARGUMENT,
        "an exact identity's source never changes"
    );
}

/// Export and apply (D-020, D-032): the file round-trips without a credential and without `admin`;
/// an identity in the file replaces the live one whole, an assignment that stays keeping its id;
/// a moved revision is refused; `--prune` removes what the file lacks, `admin` never; `dry_run`
/// applies nothing.
#[test]
fn identities_export_and_apply_round_trip() {
    let bench = bench("identities-apply");
    let admin = bench.administrator();
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("mario");
    let attached = bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Administration,
            "mario",
            attach(CP, &["zone-manager@plane/control/*"]),
        )
        .expect("attached");
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create(
                "legacy",
                &["acme-ca"],
                Some("permguard://acme.com/global/eu-west-1/application/legacy"),
                None,
            ),
        )
        .expect("legacy");
    let exported = bench
        .authority
        .export_identities(&admin, Tenant::Administration)
        .expect("exported");
    assert!(
        exported
            .identities
            .iter()
            .all(|identity| identity.name != ADMIN_NAME)
    );
    let mut document: IdentitiesDocument = exported.clone();
    document
        .identities
        .retain(|identity| identity.name != "legacy");
    document.identities[0].permissions[0]
        .assignments
        .push("membership-manager@plane/control/tenant/application/*".to_owned());
    let apply = |document: IdentitiesDocument, prune: bool, dry_run: bool| ApplyIdentities {
        idempotency: Idempotency::none(),
        document,
        prune,
        dry_run,
        allow_widen: false,
    };
    let dry = bench
        .authority
        .apply_identities(
            &admin,
            Tenant::Administration,
            apply(document.clone(), true, true),
        )
        .expect("a dry run");
    assert_eq!(dry.answer.state, "dry_run");
    assert!(
        bench
            .authority
            .get_identity(&admin, Tenant::Administration, "legacy")
            .is_ok(),
        "nothing applied"
    );
    bench
        .authority
        .apply_identities(
            &admin,
            Tenant::Administration,
            apply(document.clone(), true, false),
        )
        .expect("applied");
    let mario = bench
        .authority
        .list_assignments(&admin, Tenant::Administration, "mario")
        .expect("listed");
    let ids: Vec<&str> = mario.permissions[0]
        .assignments
        .iter()
        .map(|held| held.id.as_str())
        .collect();
    assert_eq!(ids.len(), 2);
    assert_eq!(
        ids[0], attached.assignments[0].id,
        "the assignment that stays keeps its id"
    );
    assert_eq!(
        code(
            bench
                .authority
                .get_identity(&admin, Tenant::Administration, "legacy")
        ),
        codes::common::NOT_FOUND,
        "pruned"
    );
    assert!(
        bench
            .authority
            .get_identity(&admin, Tenant::Administration, ADMIN_NAME)
            .is_ok(),
        "never pruned"
    );
    assert_eq!(
        code(bench.authority.apply_identities(
            &admin,
            Tenant::Administration,
            apply(exported, false, false)
        )),
        codes::catalog::REVISION_CONFLICT,
        "exported before the last change"
    );
}

/// The catalogue (Permissions): read-only, listed in its order, one by name, an unknown one
/// `permission_unknown`, and its holders among the tenants the caller manages.
#[test]
fn the_permission_catalogue_is_read_with_its_holders() {
    let bench = bench("identities-catalogue");
    let admin = bench.administrator();
    let listed = bench
        .authority
        .list_permissions(&admin, None, None)
        .expect("listed");
    assert_eq!(
        listed.version,
        permguard_authority_contract::permissions::catalogue().version
    );
    assert!(
        listed
            .permissions
            .iter()
            .any(|permission| permission.name == "evaluator")
    );
    let evaluator = bench
        .authority
        .get_permission(&admin, "evaluator")
        .expect("one");
    assert_eq!(evaluator.operations, ["decision.evaluate"]);
    assert_eq!(
        code(bench.authority.get_permission(&admin, "ledger-writer")),
        codes::iam::PERMISSION_UNKNOWN
    );
    bench.seed(entry(
        "permguard://acme.com/global/eu-west-1/application/orders",
        &[(DATA_PLANES, &[ZONE_EVALUATOR])],
    ));
    let holders = bench
        .authority
        .list_holders(&admin, "evaluator", None, None, None)
        .expect("listed");
    assert_eq!(holders.holders.len(), 1);
    assert_eq!(holders.holders[0].assignment, ZONE_EVALUATOR);
}

/// The bootstrap bundle (D-022, D-032): its sources and identities in one change, the first
/// administrator among them, proved by a source of the bundle; run again it changes nothing; a
/// bundle without an administrator, or one giving a service account, is refused.
#[test]
fn the_bootstrap_bundle_gives_the_first_administrator_and_its_source() {
    let bench = bench("identities-bootstrap");
    let people = Ca::new("people CA", None);
    let source = source_body(
        "people",
        "x509",
        serde_json::json!({ "anchor": { "pem": people.pem() } }),
    );
    let document =
        |name: &str, identifier: &str, assignments: Vec<&str>| crate::authority::IdentityDocument {
            name: name.to_owned(),
            identifier: identifier.to_owned(),
            subject: (!identifier.ends_with('/')).then(|| identifier.to_owned()),
            sources: vec!["people".to_owned()],
            state: None,
            description: None,
            permissions: vec![crate::authority::DestinationDocument {
                resource: AP.to_owned(),
                assignments: assignments.into_iter().map(str::to_owned).collect(),
            }],
        };
    let bundle = Bundle {
        version: 1,
        tenant: "administration".to_owned(),
        identity_sources: vec![source.clone()],
        identities: vec![document(
            "mario",
            MARIO,
            vec!["authority-admin@plane/authority"],
        )],
    };
    let made = bench
        .authority
        .bootstrap(bundle.clone())
        .expect("bootstrapped");
    assert_eq!(made.sources, ["administration/people"]);
    assert_eq!(made.identities, ["mario"]);
    let token = bench
        .issue(&Bench::attested(&people, MARIO, None))
        .expect("the administrator, by the bundle's source");
    assert!(
        token["scope"]
            .as_str()
            .expect("a scope")
            .contains("identities.write")
    );
    bench.authority.bootstrap(bundle).expect("run again");
    let without = Bundle {
        version: 1,
        tenant: "administration".to_owned(),
        identity_sources: vec![source.clone()],
        identities: vec![document("mario", MARIO, vec!["auditor@plane/authority"])],
    };
    assert_eq!(
        code(bench.authority.bootstrap(without)),
        codes::common::INVALID_ARGUMENT
    );
    let account = Bundle {
        version: 1,
        tenant: "administration".to_owned(),
        identity_sources: vec![source],
        identities: vec![
            document("mario", MARIO, vec!["authority-admin@plane/authority"]),
            crate::authority::IdentityDocument {
                sources: vec!["permguard".to_owned()],
                subject: None,
                ..document(
                    "robot",
                    &format!("{AP}/tenants/administration/service-account/robot"),
                    vec!["auditor@plane/authority"],
                )
            },
        ],
    };
    assert_eq!(
        code(bench.authority.bootstrap(account)),
        codes::common::INVALID_ARGUMENT
    );
}

/// Its own identity: any principal reads the identity that applies to it, without
/// `identities.read`.
#[test]
fn a_principal_reads_its_own_identity() {
    let bench = bench("identities-own");
    bench.seed(entry(
        LUCIA,
        &[(
            CP,
            &["ledger-reader@plane/control/tenant/application/profile/native/*"],
        )],
    ));
    let lucia = bearer(LUCIA, &[]);
    let own = bench.authority.own_identity(&lucia).expect("her own");
    assert_eq!(own.identifier, LUCIA);
    assert_eq!(own.permissions[0].assignments.len(), 1);
}
