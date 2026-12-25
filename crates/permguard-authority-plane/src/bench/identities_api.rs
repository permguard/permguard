// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The identities at runtime on a whole Authority (`req1-iam-community.md` Identities and
//! permissions, Manage identities and permissions, A tenant's workloads, Exchange a credential for
//! a token): one way to create by the kind of the source, no credential for any identity, exact
//! and prefix identities admitting sources, assignments, the one check, longest match and
//! admission at `/token`, export and apply, the catalogue, and the bootstrap bundle.

#![allow(clippy::expect_used, clippy::panic)]

use permguard_core::idempotency::Idempotency;

use super::*;
use crate::authority::{
    ApplyIdentities, AttachPermission, CreateIdentity, DetachPermission, IdentitiesDocument,
    UpdateIdentity,
};
use crate::bootstrap::Bundle;
use crate::identity_sources::check::Overlap;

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

/// One way to create (D2, D-283, SEC-059, SEC-060): an exact identity of an `x509` or a `spiffe`
/// source names its subject, mapped to its Permguard ID, a tenant's workload among them; a prefix
/// names its identifier ending with `/`; every other form is refused. The answer is the identity
/// alone: no credential, no secret, no key, in the answer, the store or a read.
#[test]
fn sec_059_and_sec_060_one_way_to_create_an_identity_by_the_kind_of_its_source() {
    let bench = bench("identities-create");
    let admin = bench.administrator();
    bench.trust(&spiffe_source(
        Tenant::Administration,
        "acme-spire",
        &bench.ca,
    ));
    let no_secret = |text: String| {
        for word in [
            "secret",
            "credential",
            "access_key",
            "private",
            "pgsk_",
            "pgak_",
        ] {
            assert!(!text.contains(word), "{word}: {text}");
        }
    };
    let created = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Application,
            create("billing", &["acme-ca"], Some(BILLING), None),
        )
        .expect("a tenant's workload of an x509 source");
    assert_eq!(created.identity.identifier, BILLING);
    assert_eq!(created.identity.subject.as_deref(), Some(BILLING));
    no_secret(serde_json::to_string(&created).expect("encodes"));
    let checkout = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Application,
            create(
                "checkout",
                &["acme-spire"],
                Some("spiffe://acme.com/ns/application/checkout"),
                None,
            ),
        )
        .expect("a tenant's workload of a spiffe source: an SVID may prove a workload");
    assert_eq!(
        checkout.identity.identifier,
        BILLING.replace("/billing", "/checkout")
    );
    no_secret(serde_json::to_string(&checkout).expect("encodes"));
    for name in ["billing", "checkout"] {
        let reference = IdentityRef {
            tenant: Tenant::Application,
            name: name.to_owned(),
        };
        let held = bench
            .identities
            .get(&reference)
            .expect("read")
            .expect("held");
        no_secret(serde_json::to_string(&held).expect("encodes"));
        let read = bench
            .authority
            .get_identity(&admin, Tenant::Application, name)
            .expect("read");
        no_secret(serde_json::to_string(&read).expect("encodes"));
    }
    no_secret(
        serde_json::to_string(
            &bench
                .authority
                .export_identities(&admin, Tenant::Application)
                .expect("exported"),
        )
        .expect("encodes"),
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
    // The same request again is a success that changes nothing; another identity under the
    // name, `conflict` (Management APIs, Create).
    let revision = bench
        .identities
        .tenant_revision(Tenant::Administration)
        .expect("read");
    let again = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("the same request again");
    let mut created = mario.identity.clone();
    created.revision = revision;
    assert_eq!(again.identity, created, "the identity as created");
    assert_eq!(again.answer.revision, revision, "no revision raised");
    assert_eq!(again.answer.tokens_revoked, 0);
    assert_eq!(
        bench
            .identities
            .tenant_revision(Tenant::Administration)
            .expect("read"),
        revision,
        "nothing written"
    );
    let mut described = create("mario", &["acme-ca"], Some(MARIO), None);
    described.description = "another".to_owned();
    assert_eq!(
        code(
            bench
                .authority
                .create_identity(&admin, Tenant::Administration, described)
        ),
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

/// SEC-060: an exact identity's subject lies inside its source, else `subject_outside_source`:
/// what a source without rules maps, its SAN URI, is a Permguard ID of this trust domain and
/// partition; what a source with rules maps, a subject one of its rules maps. A person of
/// `application` lies inside that tenant, and its tenant's identity admits a source of
/// `administration` by its bare name.
#[test]
fn sec_060_a_subject_outside_its_source_is_refused() {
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
    // A `spiffe` source: a SPIFFE ID of another trust domain, or one no rule maps.
    bench.trust(&spiffe_source(
        Tenant::Administration,
        "acme-spire",
        &bench.ca,
    ));
    for subject in [
        "spiffe://other.example/ns/application/checkout",
        "spiffe://acme.com/ns/payroll/checkout",
    ] {
        let refused = bench.authority.create_identity(
            &admin,
            Tenant::Application,
            create("checkout", &["acme-spire"], Some(subject), None),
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

/// SEC-053 and Exchange a credential for a token: the identity of the longest match admits the
/// source that proved the credential, both `active`, or `invalid_client`, and no shorter identity
/// that admits it is tried; a suspended identity gets no token and its tokens are revoked.
#[test]
fn sec_053_token_refuses_a_credential_its_identity_does_not_admit() {
    let bench = bench("identities-admission");
    let spire = Ca::new("acme spire", None);
    bench.trust(&x509_source(Tenant::Administration, "acme-spire", &spire));
    bench.seed(identity(
        DATA_PLANES,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    bench
        .issue(&Bench::certified(
            &bench.ca,
            "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02",
            Some(CP),
        ))
        .expect("the prefix admits acme-ca");
    // billing-dp-01's exact identity admits acme-spire alone: acme-ca's certificate is refused,
    // whatever the prefix above it admits.
    let mut exact = identity_admitting(
        DP,
        "acme-spire",
        &[(CP, &["data-plane-member@plane/control/*"])],
    );
    exact.name = "billing-dp-01".to_owned();
    bench.seed(exact);
    let refused = logged(|| {
        assert!(matches!(
            bench.issue(&Bench::certified(&bench.ca, DP, Some(CP))),
            Err(TokenRefusal::InvalidClient)
        ));
    });
    assert!(
        refused.contains("does not admit the source that proved it"),
        "{refused}"
    );
    // A tenant's workload admits the one source its exact identity names (D-294).
    bench.seed(billing_entry());
    let by_certificate = Bench::certified(&bench.ca, BILLING, Some(DP));
    let by_spire = Bench::certified(&spire, BILLING, Some(DP));
    assert!(matches!(
        bench.issue(&by_spire),
        Err(TokenRefusal::InvalidClient)
    ));
    bench.issue(&by_certificate).expect("its certificate");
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
        bench.issue(&by_certificate),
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
    bench.issue(&by_certificate).expect("active again");
    // A source disabled proves nothing its identities admit.
    let mut disabled = x509_source(Tenant::Administration, "acme-ca", &bench.ca);
    disabled.state = SourceState::Disabled;
    bench.trust(&disabled);
    assert!(matches!(
        bench.issue(&Bench::certified(
            &bench.ca,
            "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02",
            Some(CP)
        )),
        Err(TokenRefusal::InvalidClient)
    ));
}

/// SEC-053 and An external PKI: a certificate the PKI names by its own URI or DNS name, and by no
/// Permguard ID, gets a token without `client_id`, its `sub` the Permguard ID its source's rules map
/// it to, as a JWT's does; a `client_id`, when sent, must be that Permguard ID, else
/// `invalid_client`; and its CA is one tenant's: another tenant's source of it is refused, and
/// held anyway, never takes nor blocks what `administration`'s maps outside every tenant.
#[test]
fn sec_053_an_external_pki_s_own_names_get_a_token_and_client_id_names_its_permguard_id() {
    const ORDERS: &str = "permguard://acme.com/global/eu-west-1/application/orders";
    const NAMED: &str = "https://id.acme.internal/eu-west-1/app/orders";
    const TENANTS_ORDERS: &str =
        "permguard://acme.com/global/eu-west-1/application/tenants/application/orders";
    let bench = bench("identities-pki");
    let pki = Ca::new("corp pki", None);
    bench.trust(&IdentitySource {
        settings: settings(serde_json::json!({
            "anchor": { "pem": pki.pem() },
            "map": [
                {
                    "uri": "https://id.acme.internal/eu-west-1/app/{name}",
                    "permguard": "permguard://acme.com/global/eu-west-1/application/{name}",
                },
                {
                    "dns": "{name}.dp.eu-west-1.acme.internal",
                    "permguard": "permguard://acme.com/global/eu-west-1/data-plane/{name}",
                },
            ],
        })),
        ..x509_source(Tenant::Administration, "corp-pki", &pki)
    });
    let mut orders = identity_admitting(ORDERS, "corp-pki", &[(DP, &[ZONE_EVALUATOR])]);
    orders.subject = Some(NAMED.to_owned());
    bench.seed(orders);
    let mut dp = identity_admitting(
        DP,
        "corp-pki",
        &[(CP, &["data-plane-member@plane/control/*"])],
    );
    dp.name = "billing-dp-01".to_owned();
    dp.subject = Some("billing-dp-01.dp.eu-west-1.acme.internal".to_owned());
    bench.seed(dp);

    // Its own URI: no `client_id`, the source's rules name it.
    let mut asked = Bench::certified(&pki, NAMED, Some(DP));
    asked.client_id = String::new();
    let token = bench.issue(&asked).expect("mapped by its source's rules");
    assert_eq!(token["sub"], ORDERS, "{token}");
    assert_eq!(token["client_id"], ORDERS, "{token}");
    assert_eq!(
        token["permguard_identity_source"]["name"], "corp-pki",
        "{token}"
    );
    assert_eq!(
        token["permguard_identity_source"]["subject"], NAMED,
        "{token}"
    );
    // Its Permguard ID as `client_id`: the same; another, or the PKI's own name, refused.
    asked.client_id = ORDERS.to_owned();
    assert_eq!(
        bench.issue(&asked).expect("its own Permguard ID")["sub"],
        ORDERS
    );
    for other in [
        "permguard://acme.com/global/eu-west-1/application/invoices",
        NAMED,
    ] {
        asked.client_id = other.to_owned();
        let refused = logged(|| {
            assert!(
                matches!(bench.issue(&asked), Err(TokenRefusal::InvalidClient)),
                "{other}"
            );
        });
        assert!(!refused.contains("corp-pki"), "naming no source: {refused}");
    }
    // A DNS name alone, a Data Plane's.
    let (certificate, _) = pki.issue_dns(&["billing-dp-01.dp.eu-west-1.acme.internal"]);
    let by_dns = TokenRequest {
        grant_type: CLIENT_CREDENTIALS.to_owned(),
        resource: Some(CP.to_owned()),
        chain: vec![certificate],
        ..TokenRequest::default()
    };
    assert_eq!(bench.issue(&by_dns).expect("its DNS name")["sub"], DP);

    // The same CA, a source of the tenant `application` too: refused, the CA is
    // `administration`'s (One CA, one source).
    let theirs_settings = serde_json::json!({
        "anchor": { "pem": pki.pem() },
        "map": [{
            "uri": "https://id.acme.internal/eu-west-1/app/{name}",
            "permguard":
                "permguard://acme.com/global/eu-west-1/application/tenants/application/{name}",
        }],
    });
    let refused = bench
        .authority
        .create_identity_source(
            &operator(),
            "application",
            write(source_body("apps-pki", "x509", theirs_settings.clone())),
        )
        .expect_err("another tenant's CA");
    let Refusal::Api(error) = refused else {
        panic!("a conflict, not {refused:?}");
    };
    assert_eq!(error.code(), codes::common::CONFLICT);
    assert_eq!(
        error.message(),
        "`apps-pki`: another source already holds its `anchor`: a CA certificate, a trust domain \
         and an issuer with its audience each belong to one source of one tenant"
    );
    // Held anyway, mapping the same URI inside the tenant, and an identity there admitting it:
    // the tenant's candidate neither takes nor blocks the application `administration` maps.
    bench.trust(&IdentitySource {
        settings: settings(theirs_settings),
        ..x509_source(Tenant::Application, "apps-pki", &pki)
    });
    let mut tenants_orders =
        identity_admitting(TENANTS_ORDERS, "corp-pki", &[(DP, &[ZONE_EVALUATOR])]);
    tenants_orders.sources = vec![SourceRef {
        tenant: Tenant::Application,
        name: "apps-pki".to_owned(),
    }];
    tenants_orders.subject = Some(NAMED.to_owned());
    bench.seed(tenants_orders);
    asked.client_id = String::new();
    assert_eq!(
        bench.issue(&asked).expect("administration's mapping")["sub"],
        ORDERS
    );
    asked.client_id = TENANTS_ORDERS.to_owned();
    assert!(matches!(
        bench.issue(&asked),
        Err(TokenRefusal::InvalidClient)
    ));
}

/// WP-20 final security review 1, `req1-iam-community.md` One CA, one source: a tenant's source
/// anchored at an intermediate of a root `administration` anchors is refused `conflict`; held
/// anyway, a certificate named by DNS alone under the intermediate, which `administration`'s source
/// maps into a tenant, is proved by `administration`'s source alone: the other tenant's candidate
/// is dropped, never refusing it as a second Permguard ID.
#[test]
fn a_tenant_s_intermediate_of_administration_s_root_neither_registers_nor_refuses() {
    const AMY: &str =
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/identity/amy";
    const PEOPLE: &str = "{name}.people.acme.internal";
    let bench = bench("identities-chain");
    let root = Ca::root("corp root");
    let issuing = root.intermediate("corp issuing");
    bench.trust(&IdentitySource {
        settings: settings(serde_json::json!({
            "anchor": { "pem": root.pem() },
            "map": [{
                "dns": PEOPLE,
                "permguard": format!("{AP}/tenants/administration/identity/{{name}}"),
            }],
        })),
        ..x509_source(Tenant::Administration, "corp-pki", &root)
    });
    let mut amy = identity_admitting(
        AMY,
        "corp-pki",
        &[(
            "permguard://acme.com/global/",
            &["platform-admin@plane/control/*"],
        )],
    );
    amy.subject = Some("amy.people.acme.internal".to_owned());
    bench.seed(amy);
    let theirs_settings = serde_json::json!({
        "anchor": { "pem": issuing.pem() },
        "map": [{
            "dns": PEOPLE,
            "permguard": "permguard://acme.com/global/eu-west-1/application/tenants/application/{name}",
        }],
    });
    let refused = bench
        .authority
        .create_identity_source(
            &operator(),
            "application",
            write(source_body("team-ca", "x509", theirs_settings.clone())),
        )
        .expect_err("an intermediate of administration's root");
    let Refusal::Api(error) = refused else {
        panic!("a conflict, not {refused:?}");
    };
    assert_eq!(error.code(), codes::common::CONFLICT);
    assert_eq!(
        error.message(),
        "`team-ca`: another source holds a CA that issued, or was issued by, a CA of its \
         `anchor`: the CAs of one chain belong to the sources of one tenant"
    );
    bench.trust(&IdentitySource {
        settings: settings(theirs_settings),
        ..x509_source(Tenant::Application, "team-ca", &issuing)
    });
    let mut theirs = identity_admitting(
        "permguard://acme.com/global/eu-west-1/application/tenants/application/amy",
        "team-ca",
        &[(DP, &[ZONE_EVALUATOR])],
    );
    theirs.sources = vec![SourceRef {
        tenant: Tenant::Application,
        name: "team-ca".to_owned(),
    }];
    theirs.subject = Some("amy.people.acme.internal".to_owned());
    bench.seed(theirs);
    let (certificate, _) = issuing.issue_dns(&["amy.people.acme.internal"]);
    let token = bench
        .issue(&TokenRequest {
            grant_type: CLIENT_CREDENTIALS.to_owned(),
            resource: Some(CP.to_owned()),
            chain: vec![certificate, issuing.der()],
            ..TokenRequest::default()
        })
        .expect("administration's mapping alone");
    assert_eq!(token["sub"], AMY, "{token}");
    assert_eq!(
        token["permguard_identity_source"]["name"], "corp-pki",
        "{token}"
    );
}

/// WP-20 final verification N3, `req1-iam-community.md` One CA, one source: two sources a release
/// before stored, a tenant's intermediate of `administration`'s root, are found without a write.
/// `list` of every tenant answers the pair once, on its first page, naming both and what they
/// share; a tenant's own `list` does not name another tenant's source; the start reports it in its
/// log and is not refused; once the operator disables the tenant's source, nothing is found.
#[test]
fn an_overlap_stored_before_is_listed_and_reported_at_start() {
    let bench = bench("identities-overlap");
    let root = Ca::root("corp root");
    let issuing = root.intermediate("corp issuing");
    bench.trust(&x509_source(Tenant::Administration, "corp-pki", &root));
    let team_ca = x509_source(Tenant::Application, "team-ca", &issuing);
    bench.trust(&team_ca);
    let overlap = Overlap {
        sources: vec![
            "administration/corp-pki".to_owned(),
            "application/team-ca".to_owned(),
        ],
        shared: "chain".to_owned(),
    };
    let listed = |tenant: Option<&str>, page_size: Option<usize>, page_token: Option<&str>| {
        bench
            .authority
            .list_identity_sources(&operator(), tenant, page_size, page_token)
            .expect("listed")
    };
    let every = listed(None, None, None);
    assert_eq!(every.overlaps, std::slice::from_ref(&overlap));
    let first = listed(None, Some(1), None);
    assert_eq!(
        first.overlaps,
        [overlap],
        "every source judged, not only the page's"
    );
    assert!(!first.next_page_token.is_empty());
    assert_eq!(
        listed(None, Some(1), Some(&first.next_page_token)).overlaps,
        [],
        "answered once, on the first page"
    );
    assert_eq!(listed(Some("application"), None, None).overlaps, []);
    assert_eq!(listed(Some("administration"), None, None).overlaps, []);
    let log = logged(|| bench.authority.report_overlaps());
    assert_eq!(
        log.matches("authority.identity_sources_overlap").count(),
        1,
        "{log}"
    );
    for named in [
        "identity_source=administration/corp-pki",
        "other_identity_source=application/team-ca",
        "shared=chain",
    ] {
        assert!(log.contains(named), "{named}: {log}");
    }

    bench.trust(&IdentitySource {
        state: SourceState::Disabled,
        ..team_ca
    });
    assert_eq!(listed(None, None, None).overlaps, []);
    assert!(logged(|| bench.authority.report_overlaps()).is_empty());
}

/// Longest match and one destination: of the identities that cover an identifier, the longest
/// applies alone with its assignments; of its destinations, the longest that covers the resource.
#[test]
fn the_longest_identity_applies_alone_and_its_longest_destination() {
    let bench = bench("identities-longest");
    bench.seed(identity(
        DATA_PLANES,
        &[(
            "permguard://acme.com/global/eu-west-1/audit-plane",
            &["audit-member@plane/audit/*"],
        )],
    ));
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let token = bench
        .issue(&Bench::certified(&bench.ca, DP, Some(CP)))
        .expect("the exact identity's");
    assert_eq!(token["aud"], CP);
    assert!(
        matches!(
            bench.issue(&Bench::certified(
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

/// SEC-036 (Manage identities and permissions, Management identities): the exact identity of
/// `…/tenant-plane` is given the operations of its allowlist on the tenants other than
/// `administration`, a selector of every tenant among them, and `gc.manage` for `gc tenant`; never
/// another Host operation, never on `administration` nor above the tenants; and no other identity
/// is given a selector of every tenant.
#[test]
fn sec_036_the_management_identity_is_given_its_allowlist_on_the_tenants_alone() {
    let bench = bench("identities-management");
    let admin = bench.administrator();
    let tenant_plane = "permguard://acme.com/global/eu-west-1/tenant-plane";
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create("tenant-plane", &["acme-ca"], Some(tenant_plane), None),
        )
        .expect("the management identity");
    for (resource, given) in [
        (CP, "zone-manager@plane/control/tenant/*"),
        (CP, "gc.manage@plane/control/tenant/application"),
        (AP, "authority-admin@plane/authority/tenant/*"),
    ] {
        bench
            .authority
            .attach_permission(
                &admin,
                Tenant::Administration,
                "tenant-plane",
                attach(resource, &[given]),
            )
            .unwrap_or_else(|refused| panic!("{given}: {refused:?}"));
    }
    for (resource, given, why) in [
        (
            CP,
            "zone-manager@plane/control/tenant/administration",
            "never on `administration`",
        ),
        (
            CP,
            "keys.admin@plane/control/tenant/application",
            "no Host operation but `gc.manage`",
        ),
        (
            AP,
            "authority-admin@plane/authority",
            "nothing above the tenants",
        ),
    ] {
        assert_eq!(
            code(bench.authority.attach_permission(
                &admin,
                Tenant::Administration,
                "tenant-plane",
                attach(resource, &[given]),
            )),
            codes::iam::PERMISSION_FORBIDDEN,
            "{why}"
        );
    }
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Administration,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("mario");
    assert_eq!(
        code(bench.authority.attach_permission(
            &admin,
            Tenant::Administration,
            "mario",
            attach(CP, &["zone-manager@plane/control/tenant/*"]),
        )),
        codes::host::INVALID_SELECTOR,
        "a selector of every tenant is the management identity's alone"
    );
}

/// Never locked out (D-062): a change that leaves no person of `administration` with
/// `identities.write` on `plane/authority`, `active` and admitting an `active` source of kind
/// `x509`, is refused `admin_lockout` (D-260): a person proved by a source of another kind does not
/// count.
#[test]
fn the_last_administrator_proved_by_a_certificate_stays() {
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
    // A person admitting a source of another kind, written as a backend of another product may
    // hold it: no certificate proves it, so it keeps nobody's way in.
    let other = Ca::new("other people", None);
    bench.trust(&IdentitySource {
        kind: "federated".to_owned(),
        ..x509_source(Tenant::Administration, "corporate-idp", &other)
    });
    let mut luigi = identity_admitting(
        &MARIO.replace("/mario", "/luigi"),
        "corporate-idp",
        &[(AP, &["authority-admin@plane/authority"])],
    );
    luigi.name = "luigi".to_owned();
    bench.seed(luigi);
    let mario = bearer(
        MARIO,
        &[(
            &[
                permguard_core::authz::operations::IDENTITIES_READ,
                permguard_core::authz::operations::IDENTITIES_WRITE,
            ],
            "plane/authority",
        )],
    );
    bench
        .authority
        .delete_identity(&mario, Tenant::Administration, "root", removal(false))
        .expect("mario stays the administrator");
    assert_eq!(
        code(bench.authority.delete_identity(
            &mario,
            Tenant::Administration,
            "mario",
            removal(false)
        )),
        codes::iam::ADMIN_LOCKOUT,
        "luigi, proved by no certificate, does not count"
    );
    assert_eq!(
        code(bench.authority.set_identity_state(
            &mario,
            Tenant::Administration,
            "mario",
            IdentityState::Suspended,
            removal(false)
        )),
        codes::iam::ADMIN_LOCKOUT
    );
}

/// Widening and trust widening (D-164): removing an identity that lets a shorter one reach more,
/// or admit a source the removed one did not, is refused unless `allow_widen`; with it the
/// platform's root passes.
#[test]
fn a_removal_that_widens_is_refused_unless_allowed() {
    let bench = bench("identities-widening");
    let admin = bench.administrator();
    let spire = Ca::new("acme spire", None);
    bench.trust(&x509_source(Tenant::Administration, "acme-spire", &spire));
    let mut prefix = identity(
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
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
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
    bench.seed(identity(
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
    bench.seed(identity(DP, &[]));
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
        .issue(&Bench::certified(&bench.ca, HOST, Some(CP)))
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
        bench.issue(&Bench::certified(&bench.ca, HOST, Some(CP))),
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
            .any(|identity| identity.name == "root"),
        "every identity of the tenant, the platform's root among them"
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
            .get_identity(&admin, Tenant::Administration, "root")
            .is_ok(),
        "kept: the file names it"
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
        permguard_authority_contract::permissions::catalog().version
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
    bench.seed(identity(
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

/// SEC-061, the bootstrap bundle (D-261, D-286): its sources and identities in one change, the
/// first administrator among them, a person proved with a certificate by an `x509` source of the
/// bundle; run again it changes nothing, and is the recovery of a lost administrator; a bundle
/// without an administrator, one whose administrator a source of another kind proves, or one
/// giving administration to a workload, is refused.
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
    // Before it, a fresh Authority Plane holds no identity: no certificate gets a token.
    assert!(bench.identities.all().expect("read").is_empty());
    bench.trust(&x509_source(Tenant::Administration, "people", &people));
    assert!(matches!(
        bench.issue(&Bench::certified(&people, MARIO, None)),
        Err(TokenRefusal::InvalidClient)
    ));
    let made = bench
        .authority
        .bootstrap(bundle.clone())
        .expect("bootstrapped");
    assert_eq!(made.sources, ["administration/people"]);
    assert_eq!(made.identities, ["mario"]);
    let token = bench
        .issue(&Bench::certified(&people, MARIO, None))
        .expect("the administrator, by the bundle's source");
    assert!(
        token["scope"]
            .as_str()
            .expect("a scope")
            .contains("identities.write")
    );
    bench
        .authority
        .bootstrap(bundle.clone())
        .expect("run again");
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
    let workload = Bundle {
        version: 1,
        tenant: "administration".to_owned(),
        identity_sources: vec![source.clone()],
        identities: vec![
            document("mario", MARIO, vec!["authority-admin@plane/authority"]),
            document(
                "robot",
                &format!("{AP}/tenants/administration/workload/robot"),
                vec!["authority-admin@plane/authority"],
            ),
        ],
    };
    assert_eq!(
        code(bench.authority.bootstrap(workload)),
        codes::common::INVALID_ARGUMENT,
        "no administrator is given to a workload"
    );
    let spire = source_body(
        "people-spire",
        "spiffe",
        serde_json::json!({
            "trust_domain": "acme.com",
            "anchor": { "pem": Ca::new("people spire", None).pem() },
            "map": [{
                "spiffe": "spiffe://acme.com/ns/administration/{name}",
                "permguard": format!("{AP}/tenants/administration/workload/{{name}}"),
            }],
        }),
    );
    let not_certified = Bundle {
        version: 1,
        tenant: "administration".to_owned(),
        identity_sources: vec![source.clone(), spire],
        identities: vec![crate::authority::IdentityDocument {
            sources: vec!["people-spire".to_owned()],
            subject: Some("spiffe://acme.com/ns/administration/robot".to_owned()),
            ..document(
                "robot",
                &format!("{AP}/tenants/administration/workload/robot"),
                vec!["authority-admin@plane/authority"],
            )
        }],
    };
    assert_eq!(
        code(bench.authority.bootstrap(not_certified)),
        codes::common::INVALID_ARGUMENT,
        "an administrator is proved by an `x509` source"
    );
    // A lost administrator: suspended, and every other gone; bootstrap again is the way back.
    bench
        .authority
        .identities()
        .change(
            None,
            crate::ports::IdentitiesChange {
                written: Vec::new(),
                removed: vec![IdentityRef {
                    tenant: Tenant::Administration,
                    name: "mario".to_owned(),
                }],
            },
            "lost",
            now(),
        )
        .expect("lost");
    assert!(matches!(
        bench.issue(&Bench::certified(&people, MARIO, None)),
        Err(TokenRefusal::InvalidClient)
    ));
    bench.authority.bootstrap(bundle).expect("recovered");
    bench
        .issue(&Bench::certified(&people, MARIO, None))
        .expect("the administrator is back, by its certificate");
}

/// SEC-061 on `postgresql-s3`: the bootstrap bundle, its refusals, and a lost administrator
/// recovered by `bootstrap` again, on the database's stores.
#[test]
fn the_bootstrap_bundle_gives_the_first_administrator_and_its_source_on_postgresql() {
    on_postgresql(
        "the_bootstrap_bundle_gives_the_first_administrator_and_its_source_on_postgresql",
        the_bootstrap_bundle_gives_the_first_administrator_and_its_source,
    );
}

/// Its own identity (`GET …/identities:whoami`): any principal reads the identity that applies to
/// it, explained toward a destination, the Authority Plane when left out, without
/// `identities.read`; never under another tenant, and the identity's own routes stay refused.
#[test]
fn a_principal_reads_its_own_identity() {
    let bench = bench("identities-own");
    let reader = "ledger-reader@plane/control/tenant/application/profile/native/*";
    bench.seed(identity(LUCIA, &[(CP, &[reader])]));
    let lucia = bearer(LUCIA, &[]);
    let own = bench
        .authority
        .whoami(&lucia, Tenant::Application, Some(CP))
        .expect("her own");
    assert_eq!(own.identifier, LUCIA);
    assert_eq!(own.destination, CP);
    assert_eq!(own.permissions, [reader]);
    assert_eq!(own.authorization_details.len(), 1);
    let here = bench
        .authority
        .whoami(&lucia, Tenant::Application, None)
        .expect("toward the Authority Plane");
    assert_eq!(here.identity, own.identity);
    assert!(here.destination.is_empty() && here.permissions.is_empty());
    assert_eq!(
        code(bench.authority.whoami(&lucia, Tenant::Administration, None)),
        codes::common::NOT_FOUND,
        "her identity is the tenant application's"
    );
    assert_eq!(
        code(
            bench
                .authority
                .get_identity(&lucia, Tenant::Application, &own.identity)
        ),
        codes::common::FORBIDDEN,
        "reading it by its name asks `identities.read`"
    );
}
