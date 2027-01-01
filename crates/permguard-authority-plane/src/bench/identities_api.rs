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
use permguard_authority_contract::management::{
    DestinationDocument, IdentitySourceOverlap, MAX_PAGE_BYTES,
};

/// The code of a refusal, whichever its kind.
fn code<T: std::fmt::Debug>(result: Result<T, Refusal>) -> String {
    match result {
        Err(refusal) => refusal.code().to_owned(),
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
        r#type: crate::identities::test_type_named(subject, prefix),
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

fn removal(allow_widen: bool) -> ChangeIdentity {
    ChangeIdentity {
        idempotency: Idempotency::none(),
        expected_revision: None,
        allow_widen,
    }
}

const ZONE_EVALUATOR: &str = "evaluator@plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";
const DATA_PLANES: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/";
const HOSTS: &str = "permguard://acme.com/global/eu-west-1/platform/host/";
const HOST: &str =
    "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf";

/// One way to create (D2, D-283, SEC-059, SEC-060): an exact identity of an `x509` or a `spiffe`
/// source names its subject, mapped to its Permguard ID, a tenant's workload among them; a prefix
/// names its identifier ending with `/`; every other form is refused. The answer is the identity
/// alone: no credential, no secret, no key, in the answer, the store or a read.
#[test]
fn sec_059_and_sec_060_one_way_to_create_an_identity_by_the_kind_of_its_source() {
    let bench = bench("identities-create");
    let admin = bench.administrator();
    bench.trust(&spiffe_source(Tenant::Platform, "acme-spire", &bench.ca));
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
            Tenant::Platform,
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
            Tenant::Platform,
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
            tenant: Tenant::Platform,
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
            .get_identity(&admin, Tenant::Platform, name)
            .expect("read");
        no_secret(serde_json::to_string(&read).expect("encodes"));
    }
    no_secret(
        serde_json::to_string(
            &bench
                .authority
                .export_identities(&admin, Tenant::Platform)
                .expect("exported"),
        )
        .expect("encodes"),
    );

    let mario = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("a person of a certificate source");
    assert_eq!(mario.identity.identifier, MARIO);
    assert_eq!(mario.identity.subject.as_deref(), Some(MARIO));
    let hosts = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            create(
                "hosts",
                &["acme-ca"],
                None,
                Some("permguard://acme.com/global/eu-west-1/platform/host/"),
            ),
        )
        .expect("a prefix");
    assert_eq!(
        hosts.identity.identifier,
        "permguard://acme.com/global/eu-west-1/platform/host/"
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
                Some("permguard://acme.com/global/eu-west-1/platform/host/*"),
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
                    .create_identity(&admin, Tenant::Platform, refused.clone())
            ),
            expected,
            "{refused:?}"
        );
    }
    // The same request again is a success that changes nothing; another identity under the
    // name, `conflict` (Management APIs, Create).
    let revision = bench
        .identities
        .tenant_revision(Tenant::Platform)
        .expect("read");
    let again = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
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
            .tenant_revision(Tenant::Platform)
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
                .create_identity(&admin, Tenant::Platform, described)
        ),
        codes::common::CONFLICT,
        "one name, one identity"
    );
    assert_eq!(
        code(bench.authority.create_identity(
            &admin,
            Tenant::Platform,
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
    let bench = bench("identities-subject").with_account();
    let admin = bench.administrator();
    for subject in [
        "permguard://other.example/global/eu-west-1/platform/data-plane/x",
        "permguard://acme.com/emea/eu-west-1/platform/data-plane/x",
    ] {
        let refused = bench.authority.create_identity(
            &admin,
            Tenant::Platform,
            create("stranger", &["acme-ca"], Some(subject), None),
        );
        assert_eq!(
            code(refused),
            codes::iam::SUBJECT_OUTSIDE_SOURCE,
            "{subject}"
        );
    }
    // A `spiffe` source: a SPIFFE ID of another trust domain, or one no rule maps.
    bench.trust(&spiffe_source(Tenant::Platform, "acme-spire", &bench.ca));
    for subject in [
        "spiffe://other.example/ns/application/checkout",
        "spiffe://acme.com/ns/payroll/checkout",
    ] {
        let refused = bench.authority.create_identity(
            &admin,
            Tenant::Platform,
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
                "permguard": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/{name}",
            }],
        })),
        ..x509_source(Tenant::Platform, "people", &bench.ca)
    };
    bench.trust(&mapping);
    let refused = bench.authority.create_identity(
        &admin,
        Tenant::Platform,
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
            Tenant::Platform,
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
            Tenant::Platform,
            create("lucia", &["acme-ca"], Some(LUCIA), None),
        )
        .expect("a person of type application, proved by the platform's source");
    assert_eq!(
        lucia.identity.sources,
        ["acme-ca"],
        "a source of its own tenant, by its bare name"
    );
    assert_eq!(
        code(bench.authority.create_identity(
            &admin,
            crate::test_account(),
            CreateIdentity {
                r#type: None,
                ..create(
                    "mario",
                    &["permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity-source/acme-ca"],
                    Some(MARIO),
                    None
                )
            }
        )),
        codes::iam::OWNER_FORBIDDEN,
        "an identity of `platform` is created only under `platform`"
    );
}

/// SEC-053 and Exchange a credential for a token: the identity of the longest match admits the
/// source that proved the credential, both `active`, or `invalid_client`, and no shorter identity
/// that admits it is tried; a suspended identity gets no token and its tokens are revoked.
#[test]
fn sec_053_token_refuses_a_credential_its_identity_does_not_admit() {
    let bench = bench("identities-admission");
    let spire = Ca::new("acme spire", None);
    bench.trust(&x509_source(Tenant::Platform, "acme-spire", &spire));
    bench.seed(identity(
        DATA_PLANES,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    bench
        .issue(&Bench::certified(
            &bench.ca,
            "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02",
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
            Tenant::Platform,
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
            Tenant::Platform,
            "billing",
            IdentityState::Active,
            removal(false),
        )
        .expect("resumed");
    bench.issue(&by_certificate).expect("active again");
    // A source disabled proves nothing its identities admit.
    let mut disabled = x509_source(Tenant::Platform, "acme-ca", &bench.ca);
    disabled.state = SourceState::Disabled;
    bench.trust(&disabled);
    assert!(matches!(
        bench.issue(&Bench::certified(
            &bench.ca,
            "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02",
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
    const ORDERS: &str =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders";
    const NAMED: &str = "https://id.acme.internal/eu-west-1/app/orders";
    const TENANTS_ORDERS: &str = "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/application/orders";
    let bench = bench("identities-pki").with_account();
    let pki = Ca::new("corp pki", None);
    bench.trust(&IdentitySource {
        settings: settings(serde_json::json!({
            "anchor": { "pem": pki.pem() },
            "map": [
                {
                    "uri": "https://id.acme.internal/eu-west-1/app/{name}",
                    "permguard": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/{name}",
                },
                {
                    "dns": "{name}.dp.eu-west-1.acme.internal",
                    "permguard": "permguard://acme.com/global/eu-west-1/platform/data-plane/{name}",
                },
            ],
        })),
        ..x509_source(Tenant::Platform, "corp-pki", &pki)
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
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/invoices",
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

    // The same CA, a source of `platform` of type `application` too: refused, the CA is the
    // source of type `administration`'s (One CA, one source).
    let theirs_settings = serde_json::json!({
        "anchor": { "pem": pki.pem() },
        "map": [{
            "uri": "https://id.acme.internal/eu-west-1/app/{name}",
            "permguard":
                "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/application/{name}",
        }],
    });
    let refused = bench
        .authority
        .create_identity_source(
            &operator(),
            "1048293746102938",
            write(account_body("apps-pki", "x509", theirs_settings.clone())),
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
        ..x509_source(crate::test_account(), "apps-pki", &pki)
    });
    let mut tenants_orders =
        identity_admitting(TENANTS_ORDERS, "corp-pki", &[(DP, &[ZONE_EVALUATOR])]);
    tenants_orders.sources = vec![SourceRef {
        tenant: crate::test_account(),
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
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/amy";
    const PEOPLE: &str = "{name}.people.acme.internal";
    let bench = bench("identities-chain").with_account();
    let root = Ca::root("corp root");
    let issuing = root.intermediate("corp issuing");
    bench.trust(&IdentitySource {
        settings: settings(serde_json::json!({
            "anchor": { "pem": root.pem() },
            "map": [{
                "dns": PEOPLE,
                "permguard": format!("{POOL}/identity/{{name}}"),
            }],
        })),
        ..x509_source(Tenant::Platform, "corp-pki", &root)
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
            "permguard": "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/identity/{name}",
        }],
    });
    let refused = bench
        .authority
        .create_identity_source(
            &operator(),
            "1048293746102938",
            write(account_body("team-ca", "x509", theirs_settings.clone())),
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
        ..x509_source(crate::test_account(), "team-ca", &issuing)
    });
    let mut theirs = identity_admitting(
        "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/identity/amy",
        "team-ca",
        &[(DP, &[ZONE_EVALUATOR])],
    );
    theirs.sources = vec![SourceRef {
        tenant: crate::test_account(),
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

/// D-047: a page of Identity Sources ends before what a client reads, whatever their CRLs weigh:
/// each page holds at most [`MAX_PAGE_BYTES`] of them, one source at least, and the
/// pages together hold every source once.
#[test]
fn a_page_of_sources_ends_before_what_a_client_reads() {
    use crate::identity_sources::settings::{MAX_CRL_BYTES, MAX_CRLS};

    const SOURCES: usize = 8;
    let bench = bench("heavy-pages");
    // A source as heavy as one may be: every CRL it may hold, each near its bound.
    let crl = bench.ca.crl_pem_listing(12_400);
    assert!(crl.len() > MAX_CRL_BYTES, "its PEM is longer than its DER");
    let crls: Vec<_> = vec![serde_json::json!({ "pem": crl }); MAX_CRLS];
    for at in 0..SOURCES {
        let mut source = x509_source(Tenant::Platform, &format!("heavy-{at}"), &bench.ca);
        source
            .settings
            .insert("crl".to_owned(), crls.clone().into());
        bench.trust(&source);
    }
    let (mut read, mut pages, mut after) = (Vec::new(), 0, String::new());
    loop {
        let page = bench
            .authority
            .list_identity_sources(&operator(), Some("platform"), None, None, Some(&after))
            .expect("listed");
        let bytes = serde_json::to_vec(&page.identity_sources)
            .expect("JSON")
            .len();
        assert!(!page.identity_sources.is_empty(), "no page is empty");
        assert!(bytes as u64 <= MAX_PAGE_BYTES, "{bytes}");
        read.extend(
            page.identity_sources
                .into_iter()
                .map(|listed| listed.identity_source.name)
                .filter(|name| name.starts_with("heavy-")),
        );
        pages += 1;
        after = page.next_page_token;
        if after.is_empty() {
            break;
        }
    }
    let every: Vec<_> = (0..SOURCES).map(|at| format!("heavy-{at}")).collect();
    assert_eq!(read, every, "every source, once, in order");
    assert_eq!(pages, 2, "no more pages than it takes");
}

/// WP-20 final verification N3, `req1-iam-community.md` One CA, one source: two sources a release
/// before stored, a tenant's intermediate of `administration`'s root, are found without a write.
/// `list` of every tenant answers the pair once, on its first page, naming both and what they
/// share; a tenant's own `list` does not name another tenant's source; the start reports it in its
/// log and is not refused; once the operator disables the tenant's source, nothing is found.
#[test]
fn an_overlap_stored_before_is_listed_and_reported_at_start() {
    let bench = bench("identities-overlap").with_account();
    let root = Ca::root("corp root");
    let issuing = root.intermediate("corp issuing");
    bench.trust(&x509_source(Tenant::Platform, "corp-pki", &root));
    let team_ca = x509_source(crate::test_account(), "team-ca", &issuing);
    bench.trust(&team_ca);
    let corp_pki = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity-source/corp-pki";
    let team_ca_id = "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/identity-source/team-ca";
    let overlap = IdentitySourceOverlap {
        sources: vec![team_ca_id.to_owned(), corp_pki.to_owned()],
        shared: "chain".to_owned(),
    };
    let listed = |tenant: Option<&str>, page_size: Option<usize>, page_token: Option<&str>| {
        bench
            .authority
            .list_identity_sources(&operator(), tenant, None, page_size, page_token)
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
    assert_eq!(listed(Some("1048293746102938"), None, None).overlaps, []);
    assert_eq!(listed(Some("platform"), None, None).overlaps, []);
    let log = logged(|| bench.authority.report_overlaps());
    assert_eq!(
        log.matches("authority.identity_sources_overlap").count(),
        1,
        "{log}"
    );
    for named in [
        format!("identity_source={team_ca_id}"),
        format!("other_identity_source={corp_pki}"),
        "shared=chain".to_owned(),
    ] {
        assert!(log.contains(&named), "{named}: {log}");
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
            "permguard://acme.com/global/eu-west-1/platform/audit-plane/default",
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
                Some("permguard://acme.com/global/eu-west-1/platform/audit-plane/default")
            )),
            Err(TokenRefusal::InvalidTarget(_))
        ),
        "identities never add up"
    );
    let admin = bench.administrator();
    let listed = bench
        .authority
        .list_identities(&admin, Some(Tenant::Platform), Some(DP), None, None, None)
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
            Tenant::Platform,
            "eu-west-1-platform-data-plane",
            "permguard://acme.com/global/eu-west-1/platform/audit-plane/default",
        )
        .expect("explained");
    assert_eq!(
        explained.destination,
        "permguard://acme.com/global/eu-west-1/platform/audit-plane/default"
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
            Tenant::Platform,
            create("lucia", &["acme-ca"], Some(LUCIA), None),
        )
        .expect("lucia");
    let manager = "ledger-manager@plane/control/tenant/platform/profile/native/*";
    let pusher = "ledger-pusher@plane/control/tenant/platform/profile/native/*";
    let attached = bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Platform,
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
        .attach_permission(&admin, Tenant::Platform, "lucia", attach(CP, &[manager]))
        .expect("one held already is a success");
    assert_eq!(
        again.assignments, attached.assignments,
        "nothing added, its id kept"
    );
    assert_eq!(
        code(bench.authority.attach_permission(
            &admin,
            Tenant::Platform,
            "lucia",
            attach(
                CP,
                &["ledger-manager,ledger-pusher@plane/control/tenant/platform/profile/native/*"]
            )
        )),
        codes::common::INVALID_ARGUMENT
    );
    assert_eq!(
        code(bench.authority.attach_permission(
            &admin,
            Tenant::Platform,
            "lucia",
            attach(
                CP,
                &["ledger-writer@plane/control/tenant/platform/profile/native/*"]
            )
        )),
        codes::iam::PERMISSION_UNKNOWN
    );
    assert_eq!(
        code(bench.authority.attach_permission(
            &admin,
            Tenant::Platform,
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
            Tenant::Platform,
            "lucia",
            detach(Some(&attached.assignments[1].id), None, false),
        )
        .expect("one by its id");
    let held = bench
        .authority
        .list_assignments(&admin, Tenant::Platform, "lucia")
        .expect("listed");
    assert_eq!(held.permissions[0].assignments, attached.assignments[..1]);
    bench
        .authority
        .detach_permission(
            &admin,
            Tenant::Platform,
            "lucia",
            detach(None, Some(CP), false),
        )
        .expect("every one toward the destination");
    assert!(
        bench
            .authority
            .list_assignments(&admin, Tenant::Platform, "lucia")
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
    let reader = "ledger-reader@plane/control/tenant/platform/profile/native/*";
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            create("lucia", &["acme-ca"], Some(LUCIA), None),
        )
        .expect("lucia");
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("mario");
    // Mario manages the identities of `application` only, and reads its ledgers.
    bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Platform,
            "mario",
            attach(AP, &["identities.write@plane/authority/tenant/platform"]),
        )
        .expect("mario manages application's identities");
    bench
        .authority
        .attach_permission(&admin, Tenant::Platform, "mario", attach(CP, &[reader]))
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
        .attach_permission(&mario, Tenant::Platform, "lucia", attach(CP, &[reader]))
        .expect("within his ceiling");
    assert_eq!(
        code(bench.authority.attach_permission(
            &mario,
            Tenant::Platform,
            "lucia",
            attach(
                CP,
                &["ledger-manager@plane/control/tenant/platform/profile/native/*"]
            )
        )),
        codes::iam::ASSIGNMENT_CEILING
    );
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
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
            Tenant::Platform,
            "paolo",
            attach(CP, &[reader])
        )),
        codes::iam::OWNER_FORBIDDEN,
        "his identity manages application's identities only, whatever his token says"
    );
}

/// SEC-036 (Manage identities and permissions, Management identities): the exact identity of
/// `…/tenant-plane` is given the operations of its allowlist on selectors that name a tenant,
/// `platform` among them, a selector of every tenant too, and `gc.manage` for `gc tenant`; never
/// another Host operation, never a selector that names no tenant nor `plane/authority`; and no
/// other identity is given a selector of every tenant.
#[test]
fn sec_036_the_management_identity_is_given_its_allowlist_on_the_tenants_alone() {
    let bench = bench("identities-management");
    let admin = bench.administrator();
    let tenant_plane = "permguard://acme.com/global/eu-west-1/platform/tenant-plane";
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            create("tenant-plane", &["acme-ca"], Some(tenant_plane), None),
        )
        .expect("the management identity");
    for (resource, given) in [
        (CP, "zone-manager@plane/control/tenant/*"),
        (CP, "gc.manage@plane/control/tenant/platform"),
        (CP, "zone-manager@plane/control/tenant/platform"),
        (AP, "authority-admin@plane/authority/tenant/*"),
        (AP, "authority-admin@plane/authority/tenant/platform"),
    ] {
        bench
            .authority
            .attach_permission(
                &admin,
                Tenant::Platform,
                "tenant-plane",
                attach(resource, &[given]),
            )
            .unwrap_or_else(|refused| panic!("{given}: {refused:?}"));
    }
    for (resource, given, why) in [
        (
            CP,
            "zone-manager@plane/control/*",
            "only on a selector that names a tenant",
        ),
        (
            CP,
            "keys.admin@plane/control/tenant/platform",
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
                Tenant::Platform,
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
            Tenant::Platform,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("mario");
    assert_eq!(
        code(bench.authority.attach_permission(
            &admin,
            Tenant::Platform,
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
            Tenant::Platform,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("mario");
    bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Platform,
            "mario",
            attach(AP, &["authority-admin@plane/authority"]),
        )
        .expect("the administrator");
    // A person admitting a source of another kind, written as a backend of another product may
    // hold it: no certificate proves it, so it keeps nobody's way in.
    let other = Ca::new("other people", None);
    bench.trust(&IdentitySource {
        kind: "federated".to_owned(),
        ..x509_source(Tenant::Platform, "corporate-idp", &other)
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
        .delete_identity(&mario, Tenant::Platform, "root", removal(false))
        .expect("mario stays the administrator");
    assert_eq!(
        code(
            bench
                .authority
                .delete_identity(&mario, Tenant::Platform, "mario", removal(false))
        ),
        codes::iam::ADMIN_LOCKOUT,
        "luigi, proved by no certificate, does not count"
    );
    assert_eq!(
        code(bench.authority.set_identity_state(
            &mario,
            Tenant::Platform,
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
    bench.trust(&x509_source(Tenant::Platform, "acme-spire", &spire));
    let mut prefix = identity(
        DATA_PLANES,
        &[(
            "permguard://acme.com/global/eu-west-1/platform/audit-plane/default",
            &["audit-member@plane/audit/*"],
        )],
    );
    prefix.sources.push(SourceRef {
        tenant: Tenant::Platform,
        name: "acme-spire".to_owned(),
    });
    bench.seed(prefix);
    bench.seed(identity(
        DP,
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let name = name_of(&Subject::parse(DP).expect("a key"));
    assert_eq!(
        code(
            bench
                .authority
                .delete_identity(&admin, Tenant::Platform, &name, removal(false))
        ),
        codes::iam::TRUST_WIDENING,
        "the prefix admits acme-spire, the exact identity did not"
    );
    bench
        .authority
        .delete_identity(&admin, Tenant::Platform, &name, removal(true))
        .expect("allowed by the platform's root");
    // A detach that lets a shorter destination reach more.
    bench.seed(identity(
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders",
        &[
            (
                DATA_PLANES,
                &["evaluator@plane/data/tenant/platform/profile/native/*"],
            ),
            (DP, &[ZONE_EVALUATOR]),
        ],
    ));
    let orders = name_of(
        &Subject::parse("permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders").expect("a key"),
    );
    assert_eq!(
        code(bench.authority.detach_permission(
            &admin,
            Tenant::Platform,
            &orders,
            detach(None, Some(DP), false)
        )),
        codes::iam::ASSIGNMENT_WIDENING
    );
    let answer = bench
        .authority
        .detach_permission(
            &admin,
            Tenant::Platform,
            &orders,
            detach(None, Some(DP), true),
        )
        .expect("allowed");
    assert!(
        answer
            .changes
            .iter()
            .any(|change| change.action == "removed"
                && change.replaced_by.ends_with("application/orders")),
        "{answer:?}"
    );
}

/// One cluster and Moving a Data Plane (SEC-028 on a volume): a Data Plane's exact identity names
/// one Control Plane; detaching it records the move; a new one passes only through the barrier.
#[test]
fn a_data_plane_names_one_control_plane_and_moves_through_the_barrier() {
    let bench = bench("identities-cluster");
    let admin = bench.administrator();
    bench.seed(identity(DP, &[]));
    let name = name_of(&Subject::parse(DP).expect("a key"));
    let member = "data-plane-member@plane/control/*";
    let payments = "permguard://acme.com/global/eu-west-1/platform/control-plane/payments";
    bench
        .authority
        .attach_permission(&admin, Tenant::Platform, &name, attach(CP, &[member]))
        .expect("its Control Plane");
    assert_eq!(
        code(bench.authority.attach_permission(
            &admin,
            Tenant::Platform,
            &name,
            attach(payments, &[member])
        )),
        codes::iam::CLUSTER_CONFLICT
    );
    bench
        .authority
        .detach_permission(
            &admin,
            Tenant::Platform,
            &name,
            detach(None, Some(CP), false),
        )
        .expect("the move recorded");
    assert!(bench.authority.moves().get(DP).expect("read").is_some());
    assert_eq!(
        code(bench.authority.attach_permission(
            &admin,
            Tenant::Platform,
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
    bench.trust(&x509_source(Tenant::Platform, "acme-spire", &spire));
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            create("hosts", &["acme-ca", "acme-spire"], None, Some(HOSTS)),
        )
        .expect("a prefix of two sources");
    bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Platform,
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
            Tenant::Platform,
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
            Tenant::Platform,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("mario");
    assert_eq!(
        code(bench.authority.update_identity(
            &admin,
            Tenant::Platform,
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
            Tenant::Platform,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("mario");
    let attached = bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Platform,
            "mario",
            attach(CP, &["zone-manager@plane/control/*"]),
        )
        .expect("attached");
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            create(
                "legacy",
                &["acme-ca"],
                Some("permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/legacy"),
                None,
            ),
        )
        .expect("legacy");
    let exported = bench
        .authority
        .export_identities(&admin, Tenant::Platform)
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
        .push("membership-manager@plane/control/tenant/platform/*".to_owned());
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
            Tenant::Platform,
            apply(document.clone(), true, true),
        )
        .expect("a dry run");
    assert_eq!(dry.answer.state, "dry_run");
    assert!(
        bench
            .authority
            .get_identity(&admin, Tenant::Platform, "legacy")
            .is_ok(),
        "nothing applied"
    );
    bench
        .authority
        .apply_identities(
            &admin,
            Tenant::Platform,
            apply(document.clone(), true, false),
        )
        .expect("applied");
    let mario = bench
        .authority
        .list_assignments(&admin, Tenant::Platform, "mario")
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
                .get_identity(&admin, Tenant::Platform, "legacy")
        ),
        codes::common::NOT_FOUND,
        "pruned"
    );
    assert!(
        bench
            .authority
            .get_identity(&admin, Tenant::Platform, "root")
            .is_ok(),
        "kept: the file names it"
    );
    assert_eq!(
        code(bench.authority.apply_identities(
            &admin,
            Tenant::Platform,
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
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders",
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
            r#type: crate::identities::test_type_named(None, Some(identifier)),
            identifier: identifier.to_owned(),
            subject: (!identifier.ends_with('/')).then(|| identifier.to_owned()),
            sources: vec!["people".to_owned()],
            state: None,
            description: None,
            permissions: vec![DestinationDocument {
                resource: AP.to_owned(),
                assignments: assignments.into_iter().map(str::to_owned).collect(),
            }],
        };
    let bundle = Bundle {
        version: 1,
        tenant: "platform".to_owned(),
        identity_sources: vec![source.clone()],
        identities: vec![document(
            "mario",
            MARIO,
            vec!["authority-admin@plane/authority"],
        )],
    };
    // Before it, a fresh Authority Plane holds no identity: no certificate gets a token.
    assert!(bench.identities.all().expect("read").is_empty());
    bench.trust(&x509_source(Tenant::Platform, "people", &people));
    assert!(matches!(
        bench.issue(&Bench::certified(&people, MARIO, None)),
        Err(TokenRefusal::InvalidClient)
    ));
    let made = bench
        .authority
        .bootstrap(bundle.clone())
        .expect("bootstrapped");
    assert_eq!(made.sources, ["platform/people"]);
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
        tenant: "platform".to_owned(),
        identity_sources: vec![source.clone()],
        identities: vec![document("mario", MARIO, vec!["auditor@plane/authority"])],
    };
    assert_eq!(
        code(bench.authority.bootstrap(without)),
        codes::common::INVALID_ARGUMENT
    );
    let workload = Bundle {
        version: 1,
        tenant: "platform".to_owned(),
        identity_sources: vec![source.clone()],
        identities: vec![
            document("mario", MARIO, vec!["authority-admin@plane/authority"]),
            document(
                "robot",
                &format!("{POOL}/workload/robot"),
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
                "permguard": format!("{POOL}/workload/{{name}}"),
            }],
        }),
    );
    let not_certified = Bundle {
        version: 1,
        tenant: "platform".to_owned(),
        identity_sources: vec![source.clone(), spire],
        identities: vec![crate::authority::IdentityDocument {
            sources: vec!["people-spire".to_owned()],
            subject: Some("spiffe://acme.com/ns/administration/robot".to_owned()),
            ..document(
                "robot",
                &format!("{POOL}/workload/robot"),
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
                    tenant: Tenant::Platform,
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
    let reader = "ledger-reader@plane/control/tenant/platform/profile/native/*";
    bench.seed(identity(LUCIA, &[(CP, &[reader])]));
    let lucia = bearer(LUCIA, &[]);
    let own = bench
        .authority
        .whoami(&lucia, Tenant::Platform, Some(CP))
        .expect("her own");
    assert_eq!(own.identifier, LUCIA);
    assert_eq!(own.destination, CP);
    assert_eq!(own.permissions, [reader]);
    assert_eq!(own.authorization_details.len(), 1);
    let here = bench
        .authority
        .whoami(&lucia, Tenant::Platform, None)
        .expect("toward the Authority Plane");
    assert_eq!(here.identity, own.identity);
    assert!(here.destination.is_empty() && here.permissions.is_empty());
    assert_eq!(
        code(bench.authority.whoami(&lucia, crate::test_account(), None)),
        codes::common::NOT_FOUND,
        "her identity is the tenant platform's"
    );
    assert_eq!(
        code(
            bench
                .authority
                .get_identity(&lucia, Tenant::Platform, &own.identity)
        ),
        codes::common::FORBIDDEN,
        "reading it by its name asks `identities.read`"
    );
}

/// D-002, D-008, D-012 and D-014 (Iteration 3, Permguard IDs): an identity of a pool is created
/// with its type, `administration` or `application`, one its tenant admits; a Host's or a Plane's
/// identity carries none; `platform`'s sources carry theirs and a tenant's carry none; a source's
/// type never changes; and a source of type `application` never vouches for an identity of type
/// `administration`.
#[test]
fn a_type_is_named_where_the_tenant_admits_it_and_never_changes() {
    use permguard_core::identifier::TenantType;
    const ANNA: &str =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/anna";
    const ACCOUNT_ANNA: &str = "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/identity/anna";
    let bench = bench("identities-typed").with_account();
    let admin = bench.administrator();
    let typed =
        |name: &str, sources: &[&str], subject: &str, tenant_type: Option<&str>| CreateIdentity {
            r#type: tenant_type.map(str::to_owned),
            ..create(name, sources, Some(subject), None)
        };

    // Identities.
    for (tenant, create, code_wanted, why) in [
        (
            Tenant::Platform,
            typed("anna", &["acme-ca"], ANNA, None),
            codes::common::INVALID_ARGUMENT,
            "an identity of a pool names its type",
        ),
        (
            Tenant::Platform,
            typed("anna", &["acme-ca"], ANNA, Some("admin")),
            codes::common::INVALID_ARGUMENT,
            "a type is `administration` or `application`",
        ),
        (
            Tenant::Platform,
            typed("dp", &["acme-ca"], DP, Some("administration")),
            codes::common::INVALID_ARGUMENT,
            "a Plane's identity carries no type",
        ),
        (
            crate::test_account(),
            typed(
                "anna",
                &[
                    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity-source/acme-ca",
                ],
                ACCOUNT_ANNA,
                Some("administration"),
            ),
            codes::iam::TENANT_FORBIDDEN,
            "a tenant named by an Account ID admits the type `application` alone",
        ),
    ] {
        assert_eq!(
            code(bench.authority.create_identity(&admin, tenant, create)),
            code_wanted,
            "{why}"
        );
    }
    let anna = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            typed("anna", &["acme-ca"], ANNA, Some("application")),
        )
        .expect("a person of type application");
    assert_eq!(anna.identity.r#type.as_deref(), Some("application"));

    // Sources.
    let apps = Ca::new("apps CA", None);
    let anchored = |ca: &Ca| serde_json::json!({ "anchor": { "pem": ca.pem() } });
    for (tenant, body, why) in [
        (
            "platform",
            account_body("apps-ca", "x509", anchored(&apps)),
            "a source of `platform` names its type",
        ),
        (
            "1048293746102938",
            app_body("apps-ca", "x509", anchored(&apps)),
            "a tenant's source carries no type",
        ),
    ] {
        assert_eq!(
            code(
                bench
                    .authority
                    .create_identity_source(&operator(), tenant, write(body))
            ),
            codes::common::INVALID_ARGUMENT,
            "{why}"
        );
    }
    bench
        .authority
        .create_identity_source(
            &operator(),
            "platform",
            write(app_body("apps-ca", "x509", anchored(&apps))),
        )
        .expect("a source of type application");
    assert_eq!(
        code(bench.authority.update_identity_source(
            &operator(),
            "platform",
            "apps-ca",
            write(source_body("apps-ca", "x509", anchored(&apps))),
        )),
        codes::common::INVALID_ARGUMENT,
        "a source's type never changes"
    );
    assert_eq!(
        bench
            .authority
            .identity_sources()
            .get(&SourceRef {
                tenant: Tenant::Platform,
                name: "apps-ca".to_owned(),
            })
            .expect("read")
            .expect("held")
            .r#type,
        Some(TenantType::Application)
    );
    assert_eq!(
        code(bench.authority.create_identity(
            &admin,
            Tenant::Platform,
            typed(
                "mario",
                &["apps-ca"],
                &ANNA.replace("/anna", "/mario"),
                Some("administration")
            ),
        )),
        codes::iam::IDENTITY_SOURCE_FORBIDDEN,
        "a source of type application never vouches for an administrator"
    );
}

/// D-015 and D-016 (Iteration 3, Permguard IDs): in `platform` two identities share a key, one of
/// each type, never a third; the source that proved a credential picks which applies at `/token`,
/// the token naming its type; and the two types keep one revision, so an `expected_revision` read
/// before a change of either type is refused.
#[test]
fn platform_holds_one_identity_of_each_type_at_a_key_and_one_revision() {
    use permguard_core::identifier::TenantType;
    const ANNA: &str =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/anna";
    let bench = bench("identities-two-types");
    let admin = bench.administrator();
    let apps = Ca::new("apps CA", None);
    bench.trust(&IdentitySource {
        r#type: Some(TenantType::Application),
        ..x509_source(Tenant::Platform, "apps-ca", &apps)
    });
    let typed = |name: &str, source: &str, tenant_type: &str| CreateIdentity {
        r#type: Some(tenant_type.to_owned()),
        ..create(name, &[source], Some(ANNA), None)
    };
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            typed("anna", "acme-ca", "administration"),
        )
        .expect("of type administration");
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            typed("anna-app", "apps-ca", "application"),
        )
        .expect("of type application, at the same key");
    assert_eq!(
        code(bench.authority.create_identity(
            &admin,
            Tenant::Platform,
            typed("anna-third", "acme-ca", "application"),
        )),
        codes::common::CONFLICT,
        "one of each type, never a third"
    );
    for (name, given) in [
        ("anna", "zone-manager@plane/control/*"),
        (
            "anna-app",
            "ledger-reader@plane/control/tenant/platform/profile/native/*",
        ),
    ] {
        bench
            .authority
            .attach_permission(&admin, Tenant::Platform, name, attach(CP, &[given]))
            .unwrap_or_else(|refused| panic!("{name}: {refused:?}"));
    }

    let by_admin = bench
        .issue(&Bench::certified(&bench.ca, ANNA, Some(CP)))
        .expect("proved by acme-ca");
    assert_eq!(
        by_admin["permguard_tenant"],
        serde_json::json!({"id": "platform", "type": "administration"})
    );
    assert_eq!(by_admin["permguard_identity_source"]["name"], "acme-ca");
    let by_app = bench
        .issue(&Bench::certified(&apps, ANNA, Some(CP)))
        .expect("proved by apps-ca");
    assert_eq!(
        by_app["permguard_tenant"],
        serde_json::json!({"id": "platform", "type": "application"})
    );
    assert_eq!(by_app["permguard_identity_source"]["name"], "apps-ca");
    assert_ne!(
        by_admin["authorization_details"], by_app["authorization_details"],
        "each identity its own assignments"
    );

    // One revision for both types: a change of the administrator's identity moves it.
    let read_at = bench
        .authority
        .export_identities(&admin, Tenant::Platform)
        .expect("exported")
        .revision
        .expect("its revision");
    bench
        .authority
        .update_identity(
            &admin,
            Tenant::Platform,
            "anna",
            UpdateIdentity {
                idempotency: Idempotency::none(),
                description: Some("the administrator".to_owned()),
                sources: None,
                expected_revision: Some(read_at),
            },
        )
        .expect("at the revision read");
    assert_eq!(
        code(bench.authority.update_identity(
            &admin,
            Tenant::Platform,
            "anna-app",
            UpdateIdentity {
                idempotency: Idempotency::none(),
                description: Some("the application's".to_owned()),
                sources: None,
                expected_revision: Some(read_at),
            },
        )),
        codes::catalog::REVISION_CONFLICT,
        "read before a change of the other type"
    );
}

/// Tenant branches (WP-11 F-1, D-027): an identity of type `application` whose key lies strictly
/// below the key of an identity of type `administration` is created only by a giver that manages
/// type `administration`, since it would take, by the longest match, the identifiers that the
/// identity of type `administration` resolves today; for each object kind of the pool. One that
/// stood there before the identity of type `administration` came above it stays its manager's.
#[test]
fn an_application_below_an_administration_identity_is_created_only_by_who_manages_administration() {
    use permguard_core::identifier::TenantType;
    let bench = bench("identities-shadow");
    let admin = bench.administrator();
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("mario");
    bench
        .authority
        .attach_permission(
            &admin,
            Tenant::Platform,
            "mario",
            attach(AP, &["identities.write@plane/authority/tenant/platform"]),
        )
        .expect("mario manages the identities of type application");
    let mario = bearer(
        MARIO,
        &[(
            &[permguard_core::authz::operations::IDENTITIES_WRITE],
            "plane/authority",
        )],
    );
    let typed =
        |name: &str, subject: Option<&str>, prefix: Option<&str>, tenant_type: TenantType| {
            CreateIdentity {
                r#type: Some(tenant_type.as_str().to_owned()),
                ..create(name, &["acme-ca"], subject, prefix)
            }
        };
    for kind in ["identity", "workload", "application"] {
        let below = |name: &str| format!("{POOL}/{kind}/{name}");
        bench
            .authority
            .create_identity(
                &mario,
                Tenant::Platform,
                typed(
                    &format!("{kind}-early"),
                    Some(&below("early")),
                    None,
                    TenantType::Application,
                ),
            )
            .unwrap_or_else(|refused| panic!("{kind}: nothing above it yet: {refused:?}"));
        bench
            .authority
            .create_identity(
                &admin,
                Tenant::Platform,
                typed(
                    &format!("{kind}-administrators"),
                    None,
                    Some(&format!("{POOL}/{kind}/")),
                    TenantType::Administration,
                ),
            )
            .unwrap_or_else(|refused| panic!("{kind}: the administrators' prefix: {refused:?}"));
        assert_eq!(
            code(bench.authority.create_identity(
                &mario,
                Tenant::Platform,
                typed(
                    &format!("{kind}-shadow"),
                    Some(&below("deployer")),
                    None,
                    TenantType::Application,
                ),
            )),
            codes::iam::OWNER_FORBIDDEN,
            "{kind}: it would take the deployer from the administrators' prefix"
        );
        assert!(
            bench
                .identities
                .get(&IdentityRef {
                    tenant: Tenant::Platform,
                    name: format!("{kind}-shadow"),
                })
                .expect("read")
                .is_none(),
            "{kind}: nothing written"
        );
        bench
            .authority
            .update_identity(
                &mario,
                Tenant::Platform,
                &format!("{kind}-early"),
                UpdateIdentity {
                    idempotency: Idempotency::none(),
                    description: Some("still his".to_owned()),
                    sources: None,
                    expected_revision: None,
                },
            )
            .unwrap_or_else(|refused| panic!("{kind}: it stood there before: {refused:?}"));
        bench
            .authority
            .create_identity(
                &admin,
                Tenant::Platform,
                typed(
                    &format!("{kind}-shadow"),
                    Some(&below("deployer")),
                    None,
                    TenantType::Application,
                ),
            )
            .unwrap_or_else(|refused| {
                panic!("{kind}: the platform's root manages both: {refused:?}")
            });
    }
}

/// [`an_application_below_an_administration_identity_is_created_only_by_who_manages_administration`]
/// on `postgresql-s3`.
#[test]
fn an_application_below_an_administration_identity_is_created_only_by_who_manages_administration_on_postgresql()
 {
    on_postgresql(
        "an_application_below_an_administration_identity_is_created_only_by_who_manages_administration_on_postgresql",
        an_application_below_an_administration_identity_is_created_only_by_who_manages_administration,
    );
}

/// One spelling, never normalised (WP-11 F-5; req2): a tenant, a name, an identifier or a subject
/// with whitespace around it is refused, never trimmed into the value acted on, so what a request
/// names is what an audit or a filter of it reads.
#[test]
fn whitespace_around_a_tenant_a_name_an_identifier_or_a_subject_is_refused() {
    let bench = bench("identities-whitespace");
    let admin = bench.administrator();
    assert_eq!(
        code(bench.authority.tenant(" platform")),
        codes::iam::TENANT_UNKNOWN
    );
    bench.authority.tenant("platform").expect("platform");
    assert_eq!(
        code(bench.authority.create_identity(
            &admin,
            Tenant::Platform,
            create(" mario", &["acme-ca"], Some(MARIO), None),
        )),
        codes::common::INVALID_ARGUMENT,
        "a name"
    );
    assert_eq!(
        code(bench.authority.create_identity(
            &admin,
            Tenant::Platform,
            create("mario", &["acme-ca"], Some(&format!(" {MARIO}")), None),
        )),
        codes::iam::SUBJECT_OUTSIDE_SOURCE,
        "a subject, which its source maps as written"
    );
    assert_eq!(
        code(bench.authority.create_identity(
            &admin,
            Tenant::Platform,
            create("mario", &[" acme-ca"], Some(MARIO), None),
        )),
        codes::common::INVALID_ARGUMENT,
        "a source's name"
    );
    let acme_ca = format!("{}/identity-source/acme-ca", POOL);
    assert_eq!(
        code(bench.authority.create_identity(
            &admin,
            Tenant::Platform,
            create("mario", &[&format!(" {acme_ca} ")], Some(MARIO), None),
        )),
        codes::common::INVALID_ARGUMENT,
        "a source named by its identifier"
    );
    bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            create("mario", &["acme-ca"], Some(MARIO), None),
        )
        .expect("mario, spelled once");
    assert_eq!(
        code(bench.authority.explain_identity(
            &admin,
            Tenant::Platform,
            "mario",
            &format!(" {AP}")
        )),
        codes::common::INVALID_ARGUMENT,
        "an identifier"
    );
    let refused = code(bench.authority.delete_identity(
        &admin,
        Tenant::Platform,
        " mario",
        removal(false),
    ));
    assert_ne!(refused, "", "a name with a space names no identity");
    bench
        .authority
        .get_identity(&admin, Tenant::Platform, "mario")
        .expect("mario stays");
    assert_eq!(
        code(bench.authority.create_identity_source(
            &operator(),
            "platform",
            write(source_body(
                " corp-ca",
                "x509",
                serde_json::json!({ "anchor": { "pem": Ca::new("corp", None).pem() } }),
            )),
        )),
        codes::common::INVALID_ARGUMENT,
        "a source's name"
    );
    assert_eq!(
        code(bench.authority.create_identity_source(
            &operator(),
            " platform",
            write(source_body(
                "corp-ca",
                "x509",
                serde_json::json!({ "anchor": { "pem": Ca::new("corp", None).pem() } }),
            )),
        )),
        codes::iam::TENANT_UNKNOWN,
        "a tenant"
    );
}
