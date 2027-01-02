// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A JWT of an `oidc` source at the token endpoint, end to end on a whole Authority
//! (`req1-iam-community.md` Authority Plane and OIDC, Configure, Revocation): the client assertion
//! with its DPoP proof, its ten ordered checks each refused `invalid_client` with the reason
//! recorded, the token bound to the proof's key and not capped by the JWT's `exp`, its `jti` spent
//! once, its source's JWKS fresh or closed, a key removed revoking its tokens, and in `production`
//! no privileged operation through a JWT (SEC-062 to SEC-065). The issuer is local: its keys and
//! its JWKS are the test's, no network.

#![allow(clippy::expect_used, clippy::panic)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_authority_contract::published::RuleForm;
use permguard_authority_contract::token::JWT_BEARER;
use zeroize::Zeroizing;

use super::revocations::Prover;
use super::*;
use crate::authority::Kept;
use crate::fetcher::Read;
use crate::identity_sources::Subject;
use crate::identity_sources::oidc::counted_keys;
use crate::identity_sources::oidc::tests::{
    AUDIENCE, ISSUER, IssuerKey, claims, held, jwks, source,
};

const CORP_IDP: &str = "corp-idp";
const ADMINISTRATORS: &str =
    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/";

/// `corp-idp`'s rules: `platform`'s people and pipelines of type `application`, workloads
/// (`req1-iam-community.md` A tenant's workloads), and its people and workloads of type
/// `administration`.
fn rules() -> serde_json::Value {
    serde_json::json!([
        {
            "subject": "user/{name}",
            "permguard": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/{name}",
        },
        {
            "subject": "pipeline/{name}",
            "permguard": BILLING.replace("/billing", "/{name}"),
        },
        {
            "subject": "admin/{name}",
            "permguard": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/{name}",
        },
        {
            "subject": "ops/{name}",
            "permguard": format!("{OPERATORS}{{name}}"),
        },
    ])
}

/// `billing`, a pipeline of `platform` of type `application`: a workload, proved by `corp-idp` as
/// `pipeline/billing`.
const BILLING: &str =
    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing";
/// The workloads of `administration`, its automated operators.
const OPERATORS: &str =
    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/";

/// `billing`, `evaluator` on one zone toward the Data Plane, proved by `corp-idp`.
fn billing() -> Identity {
    Identity {
        subject: Some("pipeline/billing".to_owned()),
        ..identity_admitting(
            BILLING,
            CORP_IDP,
            &[(
                DP,
                &[&format!(
                    "evaluator@plane/data/tenant/platform/profile/native/zone/{ZONE}/*"
                )],
            )],
        )
    }
}

/// `corp-idp` of `administration`, holding the JWKS of `keys` read `age` seconds ago.
fn corp_idp(keys: &[&IssuerKey], age: u64) -> IdentitySource {
    source(Tenant::Platform, CORP_IDP, rules(), held(keys, now() - age))
}

/// Lucia, a person of `application`, proved by `corp-idp` as `user/lucia`, `evaluator` on one
/// zone toward the Data Plane.
fn lucia() -> Identity {
    Identity {
        subject: Some("user/lucia".to_owned()),
        ..identity_admitting(
            LUCIA,
            CORP_IDP,
            &[(
                DP,
                &[&format!(
                    "evaluator@plane/data/tenant/platform/profile/native/zone/{ZONE}/*"
                )],
            )],
        )
    }
}

/// A bench of `profile` with `corp-idp` of `keys` and Lucia.
fn issuing(tag: &str, profile: AssuranceProfile, keys: &[&IssuerKey]) -> Bench {
    let bench = bench_with(tag, profile, Authorization::permissive());
    bench.trust(&corp_idp(keys, 60));
    bench.seed(lucia());
    bench
}

/// A token request presenting `jwt` toward `resource`, with no proof yet.
fn asserting(jwt: &str, resource: &str) -> TokenRequest {
    TokenRequest {
        grant_type: CLIENT_CREDENTIALS.to_owned(),
        resource: Some(resource.to_owned()),
        client_assertion_type: Some(JWT_BEARER.to_owned()),
        client_assertion: Zeroizing::new(jwt.to_owned()),
        ..TokenRequest::default()
    }
}

/// `jwt` presented toward `resource` with a proof of `prover`.
fn present(
    bench: &Bench,
    prover: &Prover,
    jwt: &str,
    resource: &str,
) -> Result<(serde_json::Value, String), TokenRefusal> {
    bench
        .authority
        .issue_token(
            &prover.proving(bench, &asserting(jwt, resource)),
            "192.0.2.1",
        )
        .map(|issued| {
            (
                claims_of(&issued.answer.access_token),
                issued.answer.token_type,
            )
        })
}

fn claims_of(token: &str) -> serde_json::Value {
    super::claims(token)
}

/// Asserts `refusal` is `invalid_client` on the wire, `401`, naming no source, and records
/// `reason`.
fn refused_for(refusal: &TokenRefusal, reason: &str) {
    assert_eq!(
        (refusal.error(), refusal.status(), refusal.reason()),
        (codes::iam::INVALID_CLIENT, 401, reason),
        "{refusal:?}"
    );
    let told = refusal.description();
    assert_eq!(told, "the client could not be authenticated");
    assert!(!told.contains(CORP_IDP) && !told.contains("idp.acme.com"));
}

/// SEC-063, admitted: a JWT of a registered issuer, presented as a client assertion with a DPoP
/// proof, gets a token bound to the proof's key, `token_type` `DPoP`, whose
/// `permguard_identity_source` names the source, `private_key_jwt` and the subject; the token lives
/// as a person's does, not as long as the JWT; the token records the JWKS key that signed the JWT;
/// `client_id`, sent, must be the Permguard ID; and the same JWT a second time is a replay.
fn sec_063_a_jwt_gets_a_token_bound_to_the_proofs_key() {
    let key = IssuerKey::new("k-2026-12", "ES256");
    let bench = issuing("oidc-admitted", AssuranceProfile::Development, &[&key]);
    let prover = Prover::new();
    let jwt = key.jwt("user/lucia", "jti-1", now(), 300);
    let (token, token_type) = present(&bench, &prover, &jwt, DP).expect("a token");
    assert_eq!(token_type, "DPoP");
    assert_eq!(token["sub"], LUCIA);
    assert_eq!(token["client_id"], LUCIA);
    assert_eq!(token["aud"], DP);
    assert_eq!(token["cnf"], serde_json::json!({ "jkt": prover.jkt() }));
    assert_eq!(
        token["permguard_identity_source"],
        serde_json::json!({
            "tenant": "platform", "name": CORP_IDP,
            "method": "private_key_jwt", "subject": "user/lucia",
        })
    );
    assert_eq!(token["permguard_tenant"]["id"], "platform");
    let lifetime = token["exp"].as_u64().expect("exp") - token["iat"].as_u64().expect("iat");
    assert_eq!(
        lifetime,
        crate::authority::DEFAULT_LIFETIME,
        "a person's, not the JWT's"
    );
    let stored = bench
        .tokens
        .live_tokens(0)
        .expect("read")
        .into_iter()
        .find(|held| held.subject.to_string() == LUCIA)
        .expect("recorded");
    assert_eq!(stored.anchor, Some(key.thumbprint()));
    assert_eq!(
        stored.source_subject,
        Some(Subject {
            form: RuleForm::Subject,
            value: "user/lucia".to_owned(),
        }),
        "the claim's value is kept as the subject its source vouched for, with its form"
    );
    assert_eq!(stored.key, Some(prover.jkt()));

    // SEC-064: the JWT is spent at `/token`.
    let again = present(&bench, &Prover::new(), &jwt, DP).expect_err("a replay");
    refused_for(&again, codes::iam::ASSERTION_REPLAYED);

    // SEC-053: `client_id`, when sent, names the Permguard ID the JWT maps to.
    let mut named = asserting(&key.jwt("user/lucia", "jti-2", now(), 300), DP);
    named.client_id = LUCIA.to_owned();
    bench
        .authority
        .issue_token(&prover.proving(&bench, &named), "192.0.2.1")
        .expect("client_id the Permguard ID");
    let mut other = asserting(&key.jwt("user/lucia", "jti-3", now(), 300), DP);
    other.client_id = MARIO.to_owned();
    let refused = bench
        .authority
        .issue_token(&prover.proving(&bench, &other), "192.0.2.1")
        .expect_err("another client_id");
    assert_eq!(refused, TokenRefusal::InvalidClient);
}

#[test]
fn sec_063_a_jwt_gets_a_token_bound_to_the_proofs_key_on_a_volume() {
    sec_063_a_jwt_gets_a_token_bound_to_the_proofs_key();
}

#[test]
fn sec_063_a_jwt_gets_a_token_bound_to_the_proofs_key_on_postgresql() {
    on_postgresql(
        "sec_063_a_jwt_gets_a_token_bound_to_the_proofs_key_on_postgresql",
        sec_063_a_jwt_gets_a_token_bound_to_the_proofs_key,
    );
}

/// WP-16 security, finding 2; `req1-iam-community.md` Present the JWT at `/token` (steps 3, 8
/// and 9), One CA, one source: one issuer registered by two tenants never lets one capture the
/// other's JWTs, since a tenant's source neither takes nor refuses a JWT `administration`'s maps
/// into another tenant; and a JWT is admitted once its issuer's, whichever source admits it, so
/// two sources of one issuer an identity admits never spend one `jti` twice.
fn one_issuer_in_two_tenants_neither_captures_nor_replays_a_jwt() {
    let key = IssuerKey::new("k-2026-12", "ES256");
    let other = "2048293746102938";
    let other_tenant = Tenant::parse(other).expect("a tenant");
    let bench = issuing("oidc-two-tenants", AssuranceProfile::Development, &[&key]);
    // Another tenant registers the issuer and audience `administration` uses, mapping the same
    // claim into its own tenant, and admits it.
    let theirs = source(
        other_tenant,
        "captured-idp",
        serde_json::json!([{
            "subject": "user/{name}",
            "permguard": format!(
                "permguard://acme.com/global/eu-west-1/{other}/identity-pool/default/identity/{{name}}"
            ),
        }]),
        held(&[&key], now() - 60),
    );
    bench.trust(&theirs);
    let mut capturing = identity_admitting(
        &format!("permguard://acme.com/global/eu-west-1/{other}/identity-pool/default/identity/"),
        "unused",
        &[(DP, &["evaluator@plane/data/*"])],
    );
    capturing.sources = vec![theirs.reference()];
    bench.seed(capturing);
    let prover = Prover::new();
    // `corp-idp` maps the claim into `application`: the other tenant's source is set aside, and
    // the JWT is Lucia's with no `client_id`.
    let (unnamed, _) = present(
        &bench,
        &prover,
        &key.jwt("user/lucia", "j-captured", now(), 300),
        DP,
    )
    .expect("`administration`'s mapping alone");
    assert_eq!(unnamed["sub"], LUCIA);
    assert_eq!(unnamed["permguard_identity_source"]["name"], "corp-idp");
    let named = bench
        .authority
        .issue_token(
            &prover.proving(
                &bench,
                &TokenRequest {
                    client_id: LUCIA.to_owned(),
                    ..asserting(&key.jwt("user/lucia", "j-named", now(), 300), DP)
                },
            ),
            "192.0.2.1",
        )
        .expect("client_id names one");
    assert_eq!(claims_of(&named.answer.access_token)["sub"], LUCIA);

    // Lucia's identity admits her tenant's source of the same issuer beside `corp-idp`: the JWT
    // maps to her by both, and is admitted once.
    let bench = issuing("oidc-two-sources", AssuranceProfile::Development, &[&key]);
    let hers = source(
        Tenant::Platform,
        "application-idp",
        serde_json::json!([{
            "subject": "user/{name}",
            "permguard": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/{name}",
        }]),
        held(&[&key], now() - 60),
    );
    bench.trust(&hers);
    let mut both = lucia();
    both.sources.push(hers.reference());
    bench.seed(both);
    let jwt = key.jwt("user/lucia", "j-once", now(), 300);
    present(&bench, &prover, &jwt, DP).expect("admitted once");
    refused_for(
        &present(&bench, &prover, &jwt, DP).expect_err("spent, whichever source admits it"),
        codes::iam::ASSERTION_REPLAYED,
    );
}

/// WP-20 security review 1; the owner's decision of 2026-12-24, `req1-iam-community.md` One CA,
/// one source: an issuer with its audience belongs to one source of one tenant. Another tenant
/// that registers `corp-idp`'s is refused `conflict`, naming the setting and nothing of
/// `corp-idp`; the same issuer for another audience is its own.
#[test]
fn an_issuer_with_its_audience_is_one_tenant_s() {
    let key = IssuerKey::new("k-2026-12", "ES256");
    let bench = issuing("oidc-one-tenant", AssuranceProfile::Development, &[&key]).with_account();
    let body = |audience: &str| {
        let mut copied = source(
            crate::test_account(),
            "copied-idp",
            serde_json::json!([{
                "subject": "user/{name}",
                "permguard": "permguard://acme.com/global/eu-west-1/1048293746102938/identity-pool/default/identity/{name}",
            }]),
            None,
        );
        copied
            .settings
            .insert("audience".to_owned(), serde_json::json!(audience));
        copied.settings.insert(
            "jwks".to_owned(),
            serde_json::json!({ "url": format!("{ISSUER}/keys") }),
        );
        write(account_body(
            "copied-idp",
            crate::identity_sources::OIDC,
            serde_json::Value::Object(copied.settings),
        ))
    };
    let refused = bench
        .authority
        .create_identity_source(&operator(), "1048293746102938", body(AUDIENCE))
        .expect_err("corp-idp's issuer and audience");
    let Refusal::Api(error) = refused else {
        panic!("a conflict, not {refused:?}");
    };
    assert_eq!(error.code(), codes::common::CONFLICT);
    assert_eq!(
        error.message(),
        "`copied-idp`: another source already holds its `issuer` with its `audience`: a CA \
         certificate, a trust domain and an issuer with its audience each belong to one source of \
         one tenant"
    );
    bench
        .authority
        .create_identity_source(
            &operator(),
            "1048293746102938",
            body("https://partner.example/token"),
        )
        .expect("the same issuer for another audience");
}

#[test]
fn one_issuer_in_two_tenants_neither_captures_nor_replays_a_jwt_on_a_volume() {
    one_issuer_in_two_tenants_neither_captures_nor_replays_a_jwt();
}

#[test]
fn one_issuer_in_two_tenants_neither_captures_nor_replays_a_jwt_on_postgresql() {
    on_postgresql(
        "one_issuer_in_two_tenants_neither_captures_nor_replays_a_jwt_on_postgresql",
        one_issuer_in_two_tenants_neither_captures_nor_replays_a_jwt,
    );
}

/// SEC-063, refused: an unregistered issuer, another audience, an expired JWT, one past
/// `max_lifetime`, a key outside the JWKS, `none`, `HS256`, a JWT that does not read and another
/// assertion type are each `invalid_client`, naming no source, their reason recorded in the log;
/// a JWT without a proof is `invalid_dpop_proof`; a claim no rule maps, or one whose identity does
/// not admit the source, is `invalid_client` as for any credential. The metadata lists
/// `private_key_jwt`.
fn sec_063_every_refusal_is_invalid_client_with_its_reason() {
    let key = IssuerKey::new("k-2026-12", "ES256");
    let bench = issuing("oidc-refused", AssuranceProfile::Development, &[&key]);
    let prover = Prover::new();
    let header = serde_json::json!({ "alg": "ES256", "kid": "k-2026-12" });
    let mut cases: Vec<(&str, String, &str)> = Vec::new();
    let mut foreign = claims("user/lucia", "j-iss", now(), 300);
    foreign["iss"] = serde_json::json!("https://unknown.acme.com");
    cases.push((
        "an unregistered issuer",
        key.signed(&header, &foreign),
        codes::iam::ISSUER_UNKNOWN,
    ));
    let mut elsewhere = claims("user/lucia", "j-aud", now(), 300);
    elsewhere["aud"] = serde_json::json!("https://other.acme.com/token");
    cases.push((
        "another audience",
        key.signed(&header, &elsewhere),
        codes::iam::ASSERTION_AUDIENCE,
    ));
    cases.push((
        "an expired JWT",
        key.jwt("user/lucia", "j-exp", now() - 900, 300),
        codes::iam::ASSERTION_EXPIRED,
    ));
    cases.push((
        "a JWT past max_lifetime",
        key.jwt("user/lucia", "j-life", now(), 3_600),
        codes::iam::ASSERTION_EXPIRED,
    ));
    cases.push((
        "a key outside the JWKS",
        IssuerKey::new("k-outside", "ES256").jwt("user/lucia", "j-kid", now(), 300),
        codes::iam::ASSERTION_SIGNATURE,
    ));
    let unsigned = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none","kid":"k-2026-12"}"#),
        URL_SAFE_NO_PAD.encode(claims("user/lucia", "j-none", now(), 300).to_string())
    );
    cases.push(("alg none", unsigned, codes::iam::ASSERTION_MALFORMED));
    cases.push((
        "HS256",
        key.signed(
            &serde_json::json!({ "alg": "HS256", "kid": "k-2026-12" }),
            &claims("user/lucia", "j-hs", now(), 300),
        ),
        codes::iam::ASSERTION_MALFORMED,
    ));
    cases.push((
        "a JWT that does not read",
        "a.b".to_owned(),
        codes::iam::ASSERTION_MALFORMED,
    ));
    for (case, jwt, reason) in &cases {
        let refused = present(&bench, &prover, jwt, DP).expect_err(case);
        refused_for(&refused, reason);
    }
    // The key outside the JWKS asked one fetch of its source's.
    assert!(
        bench
            .authority
            .wanted_jwks()
            .contains(&format!("platform/{CORP_IDP}"))
    );

    let mut typed = asserting(&key.jwt("user/lucia", "j-type", now(), 300), DP);
    typed.client_assertion_type =
        Some("urn:ietf:params:oauth:client-assertion-type:saml2-bearer".to_owned());
    let refused = bench
        .authority
        .issue_token(&prover.proving(&bench, &typed), "192.0.2.1")
        .expect_err("another assertion type");
    refused_for(&refused, codes::iam::ASSERTION_MALFORMED);

    // Step 1: no proof, no token.
    let refused = bench
        .authority
        .issue_token(
            &asserting(&key.jwt("user/lucia", "j-dpop", now(), 300), DP),
            "192.0.2.1",
        )
        .expect_err("no proof");
    assert_eq!(
        (refused.error(), refused.status()),
        (codes::iam::INVALID_DPOP_PROOF, 400)
    );

    // Step 9: a claim no rule maps; a person whose identity does not admit the source.
    for (jwt, why) in [
        (key.jwt("robot/r2", "j-rule", now(), 300), "no rule"),
        (
            key.jwt("admin/mario", "j-admit", now(), 300),
            "no identity admits it",
        ),
    ] {
        assert_eq!(
            present(&bench, &prover, &jwt, DP).expect_err(why),
            TokenRefusal::InvalidClient,
            "{why}"
        );
    }

    // The reason is recorded in the log, never the JWT.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let jwt = &cases[0].1;
    let said = logged(|| {
        let refusal = present(&bench, &prover, jwt, DP).expect_err("refused");
        runtime.block_on(bench.authority.record_refused("", "198.51.100.7", &refusal));
    });
    assert!(said.contains("reason=\"issuer_unknown\""), "{said}");
    assert!(!said.contains(jwt.as_str()), "{said}");

    let metadata = bench.authority.metadata();
    assert!(
        metadata
            .token_endpoint_auth_methods_supported
            .contains(&"private_key_jwt".to_owned()),
        "{metadata:?}"
    );
}

#[test]
fn sec_063_every_refusal_is_invalid_client_with_its_reason_on_a_volume() {
    sec_063_every_refusal_is_invalid_client_with_its_reason();
}

#[test]
fn sec_063_every_refusal_is_invalid_client_with_its_reason_on_postgresql() {
    on_postgresql(
        "sec_063_every_refusal_is_invalid_client_with_its_reason_on_postgresql",
        sec_063_every_refusal_is_invalid_client_with_its_reason,
    );
}

/// SEC-065: past `jwks.max_age` without a good fetch, no token under that source, while another
/// source is served; a JWKS read without a key it had revokes every token that key's JWTs
/// obtained, and that key's JWTs get none; the JWKS stored is a change of the sources.
fn sec_065_a_stale_jwks_closes_its_source_and_a_key_removed_revokes_its_tokens() {
    let old = IssuerKey::new("k-2026-11", "ES256");
    let new = IssuerKey::new("k-2026-12", "EdDSA");
    let bench = issuing("oidc-jwks", AssuranceProfile::Development, &[&old, &new]);
    let prover = Prover::new();
    present(
        &bench,
        &prover,
        &old.jwt("user/lucia", "j-old", now(), 300),
        DP,
    )
    .expect("old key");
    present(
        &bench,
        &prover,
        &new.jwt("user/lucia", "j-new", now(), 300),
        DP,
    )
    .expect("new key");
    assert_eq!(valid_tokens(&bench, LUCIA), 2);

    // The issuer rotates: its JWKS no longer holds the old key.
    let before = held_source(&bench);
    let kept = bench
        .authority
        .keep_fetched(
            &before,
            "https://idp.acme.com/keys",
            Read::Jwks {
                keys: counted_keys(&jwks(&[&new]), &["ES256".to_owned(), "EdDSA".to_owned()])
                    .expect("counted"),
                max_age: Some(600),
                discovered: None,
            },
        )
        .expect("kept");
    assert_eq!(kept, Kept::Stored { revoked: 1 });
    assert_eq!(
        valid_tokens(&bench, LUCIA),
        1,
        "the old key's token revoked"
    );
    let refused = present(
        &bench,
        &prover,
        &old.jwt("user/lucia", "j-old-2", now(), 300),
        DP,
    )
    .expect_err("a key removed");
    refused_for(&refused, codes::iam::ASSERTION_SIGNATURE);

    // Past max_age, nothing under corp-idp; another source still serves.
    bench.trust(&corp_idp(&[&new], 2 * 86_400));
    let other_issuer = "https://login.acme.com";
    let mut other = source(
        Tenant::Platform,
        "partner-idp",
        rules(),
        held(&[&new], now()),
    );
    other
        .settings
        .insert("issuer".to_owned(), serde_json::json!(other_issuer));
    bench.trust(&other);
    let stale = present(
        &bench,
        &prover,
        &new.jwt("user/lucia", "j-stale", now(), 300),
        DP,
    )
    .expect_err("stale");
    refused_for(&stale, codes::iam::JWKS_STALE);
    let mut theirs = claims("user/mario", "j-partner", now(), 300);
    theirs["iss"] = serde_json::json!(other_issuer);
    let mario = Identity {
        subject: Some("user/mario".to_owned()),
        ..identity_admitting(
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario",
            "partner-idp",
            &[(
                DP,
                &[&format!(
                    "evaluator@plane/data/tenant/platform/profile/native/zone/{ZONE}/*"
                )],
            )],
        )
    };
    bench.seed(mario);
    present(
        &bench,
        &prover,
        &new.signed(
            &serde_json::json!({ "alg": "EdDSA", "kid": "k-2026-12" }),
            &theirs,
        ),
        DP,
    )
    .expect("another issuer's source is served");
}

#[test]
fn sec_065_a_stale_jwks_closes_its_source_and_a_key_removed_revokes_its_tokens_on_a_volume() {
    sec_065_a_stale_jwks_closes_its_source_and_a_key_removed_revokes_its_tokens();
}

#[test]
fn sec_065_a_stale_jwks_closes_its_source_and_a_key_removed_revokes_its_tokens_on_postgresql() {
    on_postgresql(
        "sec_065_a_stale_jwks_closes_its_source_and_a_key_removed_revokes_its_tokens_on_postgresql",
        sec_065_a_stale_jwks_closes_its_source_and_a_key_removed_revokes_its_tokens,
    );
}

fn held_source(bench: &Bench) -> IdentitySource {
    bench
        .authority
        .identity_sources()
        .get(&SourceRef {
            tenant: Tenant::Platform,
            name: CORP_IDP.to_owned(),
        })
        .expect("read")
        .expect("held")
}

/// SEC-062: in `production` a token obtained with a JWT holds no `Administrative` operation,
/// whatever its identity's assignments, and the same identity proved by a certificate holds them;
/// in `development` the JWT's holds them too.
#[test]
fn sec_062_in_production_a_jwt_holds_no_privileged_operation() {
    let key = IssuerKey::new("k-2026-12", "ES256");
    for (profile, privileged) in [
        (AssuranceProfile::Production, false),
        (AssuranceProfile::Development, true),
    ] {
        let bench = issuing(
            &format!("oidc-sec-062-{}", profile.as_str()),
            profile,
            &[&key],
        );
        let administrators = Identity {
            sources: vec![
                SourceRef {
                    tenant: Tenant::Platform,
                    name: "acme-ca".to_owned(),
                },
                SourceRef {
                    tenant: Tenant::Platform,
                    name: CORP_IDP.to_owned(),
                },
            ],
            subject: None,
            ..identity(
                ADMINISTRATORS,
                &[(AP, &["authority-admin@plane/authority"])],
            )
        };
        bench.seed(administrators);
        let jwt = key.jwt(
            "admin/mario",
            &format!("j-{}", profile.as_str()),
            now(),
            300,
        );
        let (token, _) = present(&bench, &Prover::new(), &jwt, AP).expect("a token");
        let actions: Vec<String> = token["authorization_details"]
            .as_array()
            .expect("elements")
            .iter()
            .flat_map(|element| element["actions"].as_array().cloned().unwrap_or_default())
            .filter_map(|action| action.as_str().map(str::to_owned))
            .collect();
        assert_eq!(
            actions
                .iter()
                .any(|action| identities::check::privileged(action)),
            privileged,
            "{profile:?}: {actions:?}"
        );
        assert_eq!(
            actions.contains(&"identities.write".to_owned()),
            privileged,
            "{profile:?}"
        );
        let by_certificate = bench
            .issue(&Bench::certified(&bench.ca, MARIO, None))
            .expect("a certificate's token");
        assert!(
            by_certificate.to_string().contains("identities.write"),
            "{profile:?}: the certificate's token holds them: {by_certificate}"
        );
    }
}

/// SEC-062, its second half (D-259): in `production` a prefix identity that covers a tenant's
/// workloads, proved by a JWT of an `oidc` source, is refused a privileged operation,
/// `permission_forbidden`, naming the exact identity that holds one; the exact workload of the same
/// prefix, proved by its certificate, is given it, and so is the prefix a non-privileged one. In
/// `development` the prefix is given it too.
#[test]
fn sec_062_a_prefix_covering_workloads_is_refused_privileged_operations() {
    use crate::authority::{AttachPermission, CreateIdentity};
    use permguard_core::idempotency::Idempotency;

    let key = IssuerKey::new("k-2026-12", "ES256");
    let attach = |assignment: &str| AttachPermission {
        idempotency: Idempotency::none(),
        resource: AP.to_owned(),
        assignments: vec![assignment.to_owned()],
        expected_revision: None,
        barrier: None,
        expire_after: None,
        max_session: None,
        plan: None,
    };
    let create = |name: &str, sources: &[&str], subject: Option<&str>, prefix: Option<&str>| {
        CreateIdentity {
            idempotency: Idempotency::none(),
            name: name.to_owned(),
            description: String::new(),
            sources: sources.iter().map(|source| (*source).to_owned()).collect(),
            r#type: crate::identities::test_type_named(subject, prefix),
            subject: subject.map(str::to_owned),
            identifier: prefix.map(str::to_owned),
        }
    };
    for (profile, refused) in [
        (AssuranceProfile::Production, true),
        (AssuranceProfile::Development, false),
    ] {
        let bench = issuing(
            &format!("oidc-sec-062-prefix-{}", profile.as_str()),
            profile,
            &[&key],
        );
        let admin = bench.administrator();
        bench
            .authority
            .create_identity(
                &admin,
                Tenant::Platform,
                create("operators", &[CORP_IDP], None, Some(OPERATORS)),
            )
            .expect("a prefix of workloads an issuer proves");
        let privileged = bench.authority.attach_permission(
            &admin,
            Tenant::Platform,
            "operators",
            attach("authority-admin@plane/authority"),
        );
        if refused {
            let refusal = privileged.expect_err("refused in production");
            let (code, said) = (refusal.code(), format!("{refusal:?}"));
            assert_eq!(code, codes::iam::PERMISSION_FORBIDDEN, "{said}");
            assert!(
                said.contains("by its own exact identity only") && said.contains(OPERATORS),
                "{said}"
            );
        } else {
            privileged.expect("development gives it");
        }
        bench
            .authority
            .attach_permission(
                &admin,
                Tenant::Platform,
                "operators",
                attach("auditor@plane/authority"),
            )
            .expect("a permission of no privileged operation");
        let robot = format!("{OPERATORS}robot");
        bench
            .authority
            .create_identity(
                &admin,
                Tenant::Platform,
                create("robot", &["acme-ca"], Some(&robot), None),
            )
            .expect("an exact workload proved by its certificate");
        bench
            .authority
            .attach_permission(
                &admin,
                Tenant::Platform,
                "robot",
                attach("authority-admin@plane/authority"),
            )
            .expect("its own exact identity holds it");
    }
}

/// SEC-064 on one volume: one JWT presented twice at once gets one token.
#[test]
fn sec_064_one_jwt_presented_twice_at_once_gets_one_token() {
    let key = IssuerKey::new("k-2026-12", "ES256");
    let bench = issuing("oidc-race", AssuranceProfile::Development, &[&key]);
    // A pipeline's replicas, presenting the one JWT its issuer's agent wrote.
    bench.seed(billing());
    let jwt = key.jwt("pipeline/billing", "j-race", now(), 300);
    let requests: Vec<TokenRequest> = (0..4)
        .map(|_| Prover::new().proving(&bench, &asserting(&jwt, DP)))
        .collect();
    let issued = std::thread::scope(|scope| {
        let running: Vec<_> = requests
            .iter()
            .map(|request| scope.spawn(|| bench.authority.issue_token(request, "192.0.2.1")))
            .collect();
        running
            .into_iter()
            .map(|done| done.join().expect("joined"))
            .collect::<Vec<_>>()
    });
    assert_eq!(issued.iter().filter(|result| result.is_ok()).count(), 1);
    for refused in issued.iter().filter_map(|result| result.as_ref().err()) {
        refused_for(refused, codes::iam::ASSERTION_REPLAYED);
    }
    let token = issued
        .iter()
        .find_map(|result| result.as_ref().ok())
        .map(|issued| claims_of(&issued.answer.access_token))
        .expect("one token");
    // SEC-066: a workload's token carries its tenant, and lives ten minutes.
    assert_eq!(token["sub"], BILLING);
    assert_eq!(
        token["permguard_tenant"],
        serde_json::json!({ "id": "platform", "type": "application" })
    );
    assert!(
        token["exp"].as_u64().expect("exp") - token["iat"].as_u64().expect("iat")
            <= crate::authority::WORKLOAD_LIFETIME
    );
}

/// SEC-064: an issue judges by the time at which its turn came, not by the one at which it was
/// asked. While a change holds the turn for 100 seconds of the clock, a JWT that ends meanwhile, its
/// leeway too, is refused expired, and the token of one still in force is dated, and lives, from
/// its turn.
fn sec_064_an_issue_judges_by_the_time_of_its_turn() {
    use permguard_core::time::{Clock, ManualClock};
    use permguard_host::time::{ManualMonotonic, Monotonic};

    const WAITED: u64 = 100;
    let start = now();
    let (wall, monotonic) = (
        Arc::new(ManualClock::at(i64::try_from(start).expect("a time"))),
        Arc::new(ManualMonotonic::default()),
    );
    let bench = bench_at(
        "oidc-waited",
        AssuranceProfile::Development,
        Authorization::permissive(),
        Arc::new(TimeGuard::new(
            Arc::clone(&wall) as Arc<dyn Clock>,
            Arc::clone(&monotonic) as Arc<dyn Monotonic>,
            std::time::Duration::from_secs(30),
        )),
    );
    let key = IssuerKey::new("k-2026-12", "ES256");
    bench.trust(&corp_idp(&[&key], 60));
    bench.seed(lucia());
    let request = |jti: &str, lifetime: u64| {
        let jwt = key.jwt("user/lucia", jti, start, lifetime);
        Prover::new().proving(&bench, &asserting(&jwt, DP))
    };
    let (ending, lasting) = (request("j-ending", 30), request("j-lasting", 300));
    let authority = &bench.authority;
    let (ended, lasted) = std::thread::scope(|scope| {
        let (ended, lasted) = bench.beside_a_change(|| {
            let waiting = [&ending, &lasting]
                .map(|request| scope.spawn(move || authority.issue_token(request, "192.0.2.1")));
            // Long enough for both to have been asked, and to wait for their turn.
            std::thread::sleep(std::time::Duration::from_secs(1));
            assert!(waiting.iter().all(|issue| !issue.is_finished()), "in turn");
            wall.jump(i64::try_from(WAITED).expect("a time"));
            monotonic.advance(std::time::Duration::from_secs(WAITED));
            let [ended, lasted] = waiting;
            (ended, lasted)
        });
        (
            ended.join().expect("joined"),
            lasted.join().expect("joined"),
        )
    });
    refused_for(
        &ended.expect_err("the JWT ended while its issue waited"),
        codes::iam::ASSERTION_EXPIRED,
    );
    let lasted = lasted.expect("a token");
    let token = claims_of(&lasted.answer.access_token);
    assert_eq!(
        (token["iat"].as_u64(), token["exp"].as_u64()),
        (
            Some(start + WAITED),
            Some(start + WAITED + crate::authority::DEFAULT_LIFETIME)
        ),
        "dated at its turn"
    );
    assert_eq!(lasted.answer.expires_in, crate::authority::DEFAULT_LIFETIME);
}

#[test]
fn sec_064_an_issue_judges_by_the_time_of_its_turn_on_a_volume() {
    sec_064_an_issue_judges_by_the_time_of_its_turn();
}

#[test]
fn sec_064_an_issue_judges_by_the_time_of_its_turn_on_postgresql() {
    on_postgresql(
        "sec_064_an_issue_judges_by_the_time_of_its_turn_on_postgresql",
        sec_064_an_issue_judges_by_the_time_of_its_turn,
    );
}

/// SEC-064 on `postgresql-s3`: a source holding 100 000 unexpired `jti`s is refused
/// `rate_limited`, never admitted unchecked, while another source of the same issuer, another
/// tenant's for another audience, is served (WP-20 security review 2).
#[test]
fn sec_064_a_full_source_is_refused_rate_limited_and_another_of_its_issuer_served_on_postgresql() {
    on_postgresql(
        "sec_064_a_full_source_is_refused_rate_limited_and_another_of_its_issuer_served_on_postgresql",
        || {
            let key = IssuerKey::new("k-2026-12", "ES256");
            let bench = issuing("oidc-full", AssuranceProfile::Development, &[&key]);
            let partner = "https://partner.example/token";
            let mut copied = source(
                Tenant::Platform,
                "copied-idp",
                serde_json::json!([{
                    "subject": "user/{name}",
                    "permguard": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/{name}",
                }]),
                held(&[&key], now()),
            );
            copied
                .settings
                .insert("audience".to_owned(), serde_json::json!(partner));
            bench.trust(&copied);
            let database = bench
                .backend
                .as_ref()
                .expect("on postgresql")
                .database
                .clone();
            let until = i64::try_from(now() + 600).expect("a time");
            database
                .write(|unit| {
                    unit.execute(
                        "INSERT INTO permguard_authority_assertions
                             (plane_id, issuer, jti, until, source)
                         SELECT $1::bytea, $4, 'seeded-' || n, $2::bigint, $5
                         FROM generate_series(1, $3::bigint) AS n",
                        &[
                            &crate::state::postgres::space(&database)
                                .as_bytes()
                                .as_slice(),
                            &until,
                            &i64::try_from(crate::tokens::MAX_SPENT_PER_SOURCE).expect("a count"),
                            &ISSUER,
                            &"platform/copied-idp",
                        ],
                    )?;
                    Ok(())
                })
                .expect("seeded");
            let mut theirs = claims("user/lucia", "j-full", now(), 300);
            theirs["aud"] = serde_json::json!(partner);
            let refused = present(
                &bench,
                &Prover::new(),
                &key.signed(
                    &serde_json::json!({ "alg": "ES256", "kid": "k-2026-12" }),
                    &theirs,
                ),
                DP,
            )
            .expect_err("its source full");
            assert_eq!(
                (refused.error(), refused.status()),
                (codes::host::RATE_LIMITED, 429)
            );
            present(
                &bench,
                &Prover::new(),
                &key.jwt("user/lucia", "j-ours", now(), 300),
                DP,
            )
            .expect("corp-idp, of the same issuer, is served");
        },
    );
}

/// The JWKS: fetched and refreshed: one fetch for a `kid` the JWKS lacks, at most once a minute
/// a source, taken once by the fetcher.
#[test]
fn a_kid_not_yet_held_asks_one_fetch_a_minute() {
    let key = IssuerKey::new("k-2026-12", "ES256");
    let bench = issuing("oidc-wanted", AssuranceProfile::Development, &[&key]);
    let reference = SourceRef {
        tenant: Tenant::Platform,
        name: CORP_IDP.to_owned(),
    };
    let at = 1_000;
    bench.authority.want_jwks(&reference, at);
    assert_eq!(
        bench
            .authority
            .wanted_jwks()
            .into_iter()
            .collect::<Vec<_>>(),
        ["platform/corp-idp"]
    );
    assert!(bench.authority.wanted_jwks().is_empty(), "taken once");
    bench.authority.want_jwks(&reference, at + 30);
    assert!(bench.authority.wanted_jwks().is_empty(), "once a minute");
    bench.authority.want_jwks(&reference, at + 61);
    assert_eq!(bench.authority.wanted_jwks().len(), 1);
}

/// Discovery: without `jwks.url` the issuer's discovery document is read first, through the
/// fetcher, its `issuer` the source's and its `jwks_uri` `https`, and the JWKS from it; the keys
/// that count are kept with the URL discovery gave; the JWKS is read again on its `max-age`, held
/// between 5 minutes and one hour.
#[test]
fn a_jwks_is_read_through_the_issuers_discovery_document_and_refreshed_on_its_max_age() {
    use crate::fetcher::tests::Answers;
    use crate::fetcher::{Due, Material as Fetching, next_read};
    let key = IssuerKey::new("k-2026-12", "ES256");
    let unread = source(Tenant::Platform, CORP_IDP, rules(), None);
    let [due] = Due::of(&unread)
        .expect("planned")
        .try_into()
        .expect("one fetch");
    assert_eq!(due.kind, Fetching::Discovery);
    assert_eq!(
        due.url,
        format!("{ISSUER}/.well-known/openid-configuration")
    );
    assert_eq!(next_read(&due, None), 0, "at once while none is held");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a runtime");
    let mut answers = Answers::default();
    answers.0.insert(
        due.url.clone(),
        Ok(
            serde_json::json!({ "issuer": ISSUER, "jwks_uri": "https://idp.acme.com/keys" })
                .to_string()
                .into_bytes(),
        ),
    );
    answers
        .0
        .insert("https://idp.acme.com/keys".to_owned(), Ok(jwks(&[&key])));
    answers.1 = Some(120);
    match runtime.block_on(due.read(&answers)).expect("read") {
        Read::Jwks {
            keys,
            max_age,
            discovered,
        } => {
            assert_eq!(keys, vec![key.jwk()]);
            assert_eq!(max_age, Some(120));
            assert_eq!(discovered.as_deref(), Some("https://idp.acme.com/keys"));
        }
        other => panic!("a JWKS: {other:?}"),
    }
    answers.0.insert(
        due.url.clone(),
        Ok(serde_json::json!({ "issuer": "https://elsewhere.acme.com", "jwks_uri": "https://idp.acme.com/keys" })
            .to_string()
            .into_bytes()),
    );
    assert!(
        runtime.block_on(due.read(&answers)).is_err(),
        "another issuer"
    );

    let at = 10_000;
    let pacing = |hint: Option<u64>, max_age: &str| {
        let mut source = source(
            Tenant::Platform,
            CORP_IDP,
            rules(),
            crate::identity_sources::settings::Material {
                jwks_at: Some(at),
                keys: vec![key.jwk()],
                jwks_max_age: hint,
                ..Default::default()
            }
            .kept()
            .expect("kept"),
        );
        source.settings.insert(
            "jwks".to_owned(),
            serde_json::json!({ "url": "https://idp.acme.com/keys", "max_age": max_age }),
        );
        let [due] = Due::of(&source)
            .expect("planned")
            .try_into()
            .expect("one fetch");
        assert_eq!(due.kind, Fetching::Jwks);
        next_read(&due, Some(at)) - at
    };
    assert_eq!(pacing(Some(120), "24h"), 300, "never below 5 minutes");
    assert_eq!(pacing(Some(900), "24h"), 900, "its max-age");
    assert_eq!(pacing(Some(7_200), "24h"), 3_600, "never past one hour");
    assert_eq!(pacing(None, "24h"), 3_600, "one hour without one");
    assert_eq!(pacing(Some(3_600), "30m"), 900, "half its max_age");
}

/// SEC-060 for `oidc`, Register an `oidc` issuer as an Identity Source (An exact identity, Never
/// the infrastructure): an exact identity of an `oidc` source names a value of its claim, which
/// its rules map to its Permguard ID, else `subject_outside_source`; no identity that covers a
/// Host or a Plane admits an `oidc` source; Permguard makes no key or secret for it.
#[test]
fn sec_060_an_oidc_identity_names_a_claim_its_rules_map_and_never_a_host_or_plane() {
    let key = IssuerKey::new("k-2026-12", "ES256");
    let bench = issuing("oidc-identities", AssuranceProfile::Development, &[&key]);
    let admin = bench.administrator();
    let create = |name: &str, subject: Option<&str>, prefix: Option<&str>| {
        crate::authority::CreateIdentity {
            idempotency: permguard_core::idempotency::Idempotency::none(),
            name: name.to_owned(),
            description: String::new(),
            sources: vec![CORP_IDP.to_owned()],
            r#type: crate::identities::test_type_named(subject, prefix),
            subject: subject.map(str::to_owned),
            identifier: prefix.map(str::to_owned),
        }
    };
    let code = |result: Result<
        permguard_authority_contract::management::IdentityAnswer,
        Refusal,
    >| match result {
        Err(refusal) => refusal.code().to_owned(),
        Ok(answer) => panic!("refused, not answered: {answer:?}"),
    };
    let created = bench
        .authority
        .create_identity(
            &admin,
            Tenant::Platform,
            create("anna", Some("user/anna"), None),
        )
        .expect("a value its rules map");
    assert_eq!(
        created.identity.identifier,
        LUCIA.replace("/lucia", "/anna")
    );
    assert_eq!(created.identity.sources, [CORP_IDP]);
    for outside in ["robot/r2", "user/Anna", "user/a.b"] {
        assert_eq!(
            code(bench.authority.create_identity(
                &admin,
                Tenant::Platform,
                create("stranger", Some(outside), None),
            )),
            codes::iam::SUBJECT_OUTSIDE_SOURCE,
            "{outside}"
        );
    }
    for prefix in [
        "permguard://acme.com/global/eu-west-1/platform/data-plane/",
        "permguard://acme.com/global/eu-west-1/platform/host/",
    ] {
        assert_eq!(
            code(bench.authority.create_identity(
                &admin,
                Tenant::Platform,
                create("planes", None, Some(prefix)),
            )),
            codes::common::INVALID_ARGUMENT,
            "{prefix}"
        );
    }
}

/// Register an `oidc` issuer as an Identity Source (`identity-sources get`): its settings, the JWKS
/// URL its discovery document gave, each key in force by its `kid`, type and thumbprint, when it
/// was read and until when it serves, `fresh` then `stale`.
#[test]
fn get_shows_the_jwks_in_force_fresh_or_stale() {
    let ec = IssuerKey::new("k-2026-12", "ES256");
    let ed = IssuerKey::new("k-2026-11", "EdDSA");
    let bench = issuing("oidc-get", AssuranceProfile::Development, &[&ec, &ed]);
    let got = bench
        .authority
        .get_identity_source(&operator(), "platform", CORP_IDP)
        .expect("got");
    assert_eq!(got.identity_source.kind, "oidc");
    assert_eq!(got.identity_source.settings["issuer"], ISSUER);
    let jwks = got.jwks.expect("an oidc source's JWKS");
    assert!(jwks.fresh && jwks.from_discovery && jwks.url.is_none());
    assert_eq!(
        jwks.keys
            .iter()
            .map(|key| (key.kid.as_str(), key.kty.as_str(), key.thumbprint.clone()))
            .collect::<Vec<_>>(),
        [
            ("k-2026-12", "EC", ec.thumbprint()),
            ("k-2026-11", "OKP", ed.thumbprint())
        ]
    );
    let fetched = jwks.fetched_at.expect("read");
    assert_eq!(jwks.serves_until, Some(fetched + 86_400));
    bench.trust(&corp_idp(&[&ec], 2 * 86_400));
    let stale = bench
        .authority
        .get_identity_source(&operator(), "platform", CORP_IDP)
        .expect("got")
        .jwks
        .expect("its JWKS");
    assert!(!stale.fresh);
    let x509 = bench
        .authority
        .get_identity_source(&operator(), "platform", "acme-ca")
        .expect("got");
    assert_eq!(x509.jwks, None);
}

/// Register an `oidc` issuer as an Identity Source (`create`): a create of an `oidc` source is
/// followed, after its commit, by one fetch of its JWKS, kept as the fetcher keeps one, and
/// answers it `fresh` with its keys; a fetch that fails answers why and never the create, the
/// source committed and holding no JWKS; an update that keeps where the JWKS is read reads
/// nothing and answers the JWKS in force, one of its JWKS URL reads it again; a disabled source
/// reads nothing; a source of another kind answers none.
#[test]
fn a_create_of_an_oidc_source_reads_its_jwks_once_and_answers_what_it_found() {
    use crate::authority::FirstJwks;
    use crate::fetcher::read_once;
    use crate::fetcher::tests::Answers;
    use crate::identity_sources::OIDC;
    use crate::identity_sources::oidc::tests::jwks as jwks_of;
    use permguard_authority_contract::management::{IdentitySourceAnswer, Jwks};

    const KEYS: &str = "https://idp.acme.com/keys";
    let ec = IssuerKey::new("k-2026-12", "ES256");
    let ed = IssuerKey::new("k-2026-11", "EdDSA");
    let bench = bench("oidc-create-jwks");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("a runtime");
    let body = |name: &str, url: &str| {
        let mut source = source(Tenant::Platform, name, rules(), None);
        source.settings.remove("issuer");
        source.settings.insert(
            "issuer".to_owned(),
            serde_json::json!(format!("https://{name}.acme.com")),
        );
        source
            .settings
            .insert("jwks".to_owned(), serde_json::json!({ "url": url }));
        write(source_body(
            name,
            OIDC,
            serde_json::Value::Object(source.settings),
        ))
    };
    // What the route does after the commit: the step the source asks, its one fetch through
    // `answers`, and what is kept.
    let after = |answer: &IdentitySourceAnswer, answers: &Answers| -> (bool, Option<Jwks>) {
        match bench.authority.first_jwks("platform", answer) {
            FirstJwks::Answered(jwks) => (false, jwks),
            FirstJwks::Read(due) => {
                let read = runtime.block_on(read_once(&due, answers));
                (true, bench.authority.kept_first_jwks(&due, read))
            }
        }
    };
    let mut answers = Answers::default();
    answers.0.insert(KEYS.to_owned(), Ok(jwks_of(&[&ec, &ed])));

    let created = bench
        .authority
        .create_identity_source(&operator(), "platform", body("corp-idp", KEYS))
        .expect("created");
    assert_eq!(created.jwks, None, "the commit answers no JWKS by itself");
    let (fetched, jwks) = after(&created, &answers);
    let jwks = jwks.expect("an oidc source's JWKS");
    assert!(fetched, "one fetch after the commit");
    assert!(jwks.fresh, "{jwks:?}");
    assert_eq!(jwks.not_fetched, None);
    assert_eq!(jwks.url.as_deref(), Some(KEYS));
    assert_eq!(
        jwks.keys
            .iter()
            .map(|key| (key.kid.as_str(), key.thumbprint.clone()))
            .collect::<Vec<_>>(),
        [
            ("k-2026-12", ec.thumbprint()),
            ("k-2026-11", ed.thumbprint())
        ]
    );
    let at = jwks.fetched_at.expect("when it was read");
    assert_eq!(jwks.serves_until, Some(at + 86_400), "24 hours by default");
    let got = bench
        .authority
        .get_identity_source(&operator(), "platform", "corp-idp")
        .expect("got")
        .jwks
        .expect("its JWKS");
    assert_eq!(got.keys, jwks.keys, "kept as the fetcher keeps one");

    // The JWKS's address unreachable: the create stands, the source holds no JWKS, and the
    // answer says why.
    let created = bench
        .authority
        .create_identity_source(
            &operator(),
            "platform",
            body("other-idp", "https://other-idp.acme.com/keys"),
        )
        .expect("created whatever the network");
    let (fetched, jwks) = after(&created, &answers);
    let jwks = jwks.expect("an oidc source's JWKS");
    assert!(fetched);
    assert!(!jwks.fresh && jwks.keys.is_empty() && jwks.fetched_at.is_none());
    assert_eq!(
        jwks.not_fetched.as_deref(),
        Some("https://other-idp.acme.com/keys: no address of its host accepted a connection")
    );
    let held = bench
        .authority
        .get_identity_source(&operator(), "platform", "other-idp")
        .expect("committed");
    assert_eq!(held.identity_source.state.as_deref(), Some("active"));
    assert!(held.jwks.expect("its JWKS").keys.is_empty());

    // An update that keeps the JWKS's address reads nothing and answers the one in force.
    let mut kept = body("corp-idp", KEYS);
    kept.identity_source
        .settings
        .insert("max_lifetime".to_owned(), serde_json::json!("5m"));
    let updated = bench
        .authority
        .update_identity_source(&operator(), "platform", "corp-idp", kept)
        .expect("updated");
    let (fetched, in_force) = after(&updated, &Answers::default());
    assert!(!fetched, "the JWKS in force answers");
    assert_eq!(in_force.expect("its JWKS").fetched_at, Some(at));
    // One of its JWKS URL reads the new address once.
    answers.0.insert(
        "https://idp.acme.com/keys-2".to_owned(),
        Ok(jwks_of(&[&ec])),
    );
    let updated = bench
        .authority
        .update_identity_source(
            &operator(),
            "platform",
            "corp-idp",
            body("corp-idp", "https://idp.acme.com/keys-2"),
        )
        .expect("updated");
    let (fetched, jwks) = after(&updated, &answers);
    let jwks = jwks.expect("its JWKS");
    assert!(fetched && jwks.fresh);
    assert_eq!(jwks.url.as_deref(), Some("https://idp.acme.com/keys-2"));
    assert_eq!(jwks.keys.len(), 1);

    // Disabled, it reads nothing until enabled.
    bench
        .authority
        .set_identity_source_state(
            &operator(),
            "platform",
            "other-idp",
            false,
            crate::authority::IdentitySourceAction::default(),
        )
        .expect("disabled");
    let updated = bench
        .authority
        .update_identity_source(
            &operator(),
            "platform",
            "other-idp",
            body("other-idp", KEYS),
        )
        .expect("updated");
    let (fetched, jwks) = after(&updated, &answers);
    assert!(!fetched);
    assert_eq!(
        jwks.expect("its JWKS").not_fetched.as_deref(),
        Some("the source is disabled: its JWKS is read once it is enabled")
    );

    // Another kind: no JWKS at all.
    let x509 = bench
        .authority
        .update_identity_source(
            &operator(),
            "platform",
            "acme-ca",
            write(
                bench
                    .authority
                    .get_identity_source(&operator(), "platform", "acme-ca")
                    .expect("acme-ca")
                    .identity_source,
            ),
        )
        .expect("updated");
    assert!(matches!(
        bench.authority.first_jwks("platform", &x509),
        FirstJwks::Answered(None)
    ));
}

/// A CA's certificate in the one armour a source holds certificates in (`armoured_again`): what
/// a source the bench trusts directly must hold, and what an accepted one is compared with.
/// `Ca::pem` writes the platform's line ends, CRLF on Windows, which a source never holds.
fn held_armour(ca: &Ca) -> String {
    ca.pem().replace("\r\n", "\n")
}

/// SEC-069, `req3-oidc-private-issuers.md` Content and Change, on a whole Authority: an `oidc`
/// source's `tls.anchor` that is not a CA, is expired, holds 17 certificates, or carries a key
/// `tls` does not name is refused `invalid_argument` at a create and at an update, the source
/// unchanged and no revision raised; one accepted is held in the one armour a source holds
/// certificates in, so the same certificates in another armour change nothing. An anchor held
/// already is judged by its fetches once it expires (Expiry later): a disable, or an update that
/// keeps it, is never refused for its dates, and only an anchor given or changed is.
#[test]
fn sec_069_a_tls_anchor_refused_leaves_the_source_unchanged() {
    use crate::identity_sources::OIDC;
    use crate::identity_sources::settings::pem_of;
    use permguard_authority_contract::management::IdentitySourceAnswer;

    let bench = bench("oidc-tls-anchor");
    let private = Ca::new("corp private CA", None);
    let body = |tls: Option<serde_json::Value>| {
        let mut source = source(Tenant::Platform, CORP_IDP, rules(), None);
        if let Some(tls) = tls {
            source.settings.insert("tls".to_owned(), tls);
        }
        write(source_body(
            CORP_IDP,
            OIDC,
            serde_json::Value::Object(source.settings),
        ))
    };
    let anchored = |pem: String| Some(serde_json::json!({ "anchor": { "pem": pem } }));
    let invalid_argument = |result: Result<IdentitySourceAnswer, Refusal>, why: &str| match result {
        Err(Refusal::Api(error)) => {
            assert_eq!(
                error.code(),
                codes::common::INVALID_ARGUMENT,
                "{why}: {error:?}"
            );
        }
        other => panic!("{why}: refused invalid_argument, not {other:?}"),
    };
    let (leaf, _) = private.issue_server_dns(&["idp.acme.com"]);
    let mut skipping = body(anchored(private.pem()));
    skipping
        .identity_source
        .settings
        .insert("tls_skip_verify".to_owned(), serde_json::json!(true));
    let refused = || {
        vec![
            ("not a CA", body(anchored(pem_of(&leaf)))),
            ("expired", body(anchored(Ca::expired("corp old CA").pem()))),
            (
                "17 certificates",
                body(anchored((0..17).map(|_| private.pem()).collect())),
            ),
            (
                "tls.skip_verify",
                body(Some(serde_json::json!({
                    "anchor": { "pem": private.pem() },
                    "skip_verify": true,
                }))),
            ),
            ("tls_skip_verify", skipping.clone()),
        ]
    };
    let revision = || bench.authority.identity_sources().revision().expect("read");

    // At a create: refused, and nothing is held.
    let before = revision();
    for (why, write) in refused() {
        invalid_argument(
            bench
                .authority
                .create_identity_source(&operator(), "platform", write),
            why,
        );
        assert!(
            bench
                .authority
                .identity_sources()
                .get(&SourceRef {
                    tenant: Tenant::Platform,
                    name: CORP_IDP.to_owned(),
                })
                .expect("read")
                .is_none(),
            "{why}: no source"
        );
    }
    assert_eq!(revision(), before, "no revision raised");

    // Accepted, sent in another armour: held in the one armour, and the canonical armour sent
    // again is no change.
    let created = bench
        .authority
        .create_identity_source(
            &operator(),
            "platform",
            body(anchored(rewrapped(&private.pem()))),
        )
        .expect("a CA in force");
    assert_eq!(
        created.identity_source.settings["tls"]["anchor"]["pem"],
        held_armour(&private).as_str(),
        "re-armoured"
    );
    let accepted = held_source(&bench);
    let before = revision();
    bench
        .authority
        .update_identity_source(
            &operator(),
            "platform",
            CORP_IDP,
            body(anchored(private.pem())),
        )
        .expect("the same certificates");
    assert_eq!(revision(), before, "the same certificates are no change");
    assert_eq!(held_source(&bench), accepted);

    // At an update: refused, the source unchanged.
    for (why, write) in refused() {
        invalid_argument(
            bench
                .authority
                .update_identity_source(&operator(), "platform", CORP_IDP, write),
            why,
        );
        assert_eq!(held_source(&bench), accepted, "{why}: unchanged");
    }
    assert_eq!(revision(), before, "no revision raised");

    // An anchor held that has expired since: a disable and an update that keeps it pass, one
    // that changes it to another expired CA does not.
    let old = Ca::expired("corp old CA");
    let mut expired = accepted.clone();
    expired.settings.insert(
        "tls".to_owned(),
        serde_json::json!({ "anchor": { "pem": held_armour(&old) } }),
    );
    bench.trust(&expired);
    let mut keeping = body(anchored(old.pem()));
    keeping
        .identity_source
        .settings
        .insert("max_lifetime".to_owned(), serde_json::json!("5m"));
    bench
        .authority
        .update_identity_source(&operator(), "platform", CORP_IDP, keeping)
        .expect("the anchor held, kept");
    bench
        .authority
        .set_identity_source_state(
            &operator(),
            "platform",
            CORP_IDP,
            false,
            crate::authority::IdentitySourceAction::default(),
        )
        .expect("disabled whatever its anchor's dates");
    invalid_argument(
        bench.authority.update_identity_source(
            &operator(),
            "platform",
            CORP_IDP,
            body(anchored(Ca::expired("corp older CA").pem())),
        ),
        "another expired anchor",
    );
}

/// `req3-oidc-private-issuers.md` Change: changing or taking out an `oidc` source's `tls.anchor`
/// is a change of the Identity Sources, its revision raised, and the JWKS read under the old
/// trust is not kept: the one fetch after the commit, and the fetcher's loop, read it again under
/// the new one. An update that keeps the anchor keeps the JWKS.
#[test]
fn a_changed_tls_anchor_reads_the_jwks_again_under_the_new_trust() {
    use crate::authority::FirstJwks;
    use crate::fetcher::Endpoint;
    use crate::identity_sources::OIDC;

    let bench = bench("oidc-tls-anchor-change");
    let key = IssuerKey::new("k-2026-12", "ES256");
    let private = Ca::new("corp private CA", None);
    let rotated = Ca::new("corp private CA 2", None);
    let settings = |anchor: Option<&Ca>| {
        let mut source = source(Tenant::Platform, CORP_IDP, rules(), None);
        if let Some(ca) = anchor {
            source.settings.insert(
                "tls".to_owned(),
                serde_json::json!({ "anchor": { "pem": held_armour(ca) } }),
            );
        }
        source.settings
    };
    let mut held = corp_idp(&[&key], 60);
    held.settings = settings(Some(&private));
    bench.trust(&held);
    let update = |anchor: Option<&Ca>| {
        bench
            .authority
            .update_identity_source(
                &operator(),
                "platform",
                CORP_IDP,
                write(source_body(
                    CORP_IDP,
                    OIDC,
                    serde_json::Value::Object(settings(anchor)),
                )),
            )
            .expect("updated")
    };
    let revision = || bench.authority.identity_sources().revision().expect("read");

    let before = revision();
    let kept = update(Some(&private));
    assert_eq!(revision(), before, "the same anchor is no change");
    assert!(matches!(
        bench.authority.first_jwks("platform", &kept),
        FirstJwks::Answered(Some(_))
    ));
    assert!(held_source(&bench).material.is_some(), "its JWKS kept");

    for (anchor, roots) in [
        (Some(&rotated), Some(vec![rotated.der()])),
        (None, None),
        (Some(&private), Some(vec![private.der()])),
    ] {
        let before = revision();
        let changed = update(anchor);
        assert!(revision() > before, "a change, its revision raised");
        assert_eq!(
            held_source(&bench).material,
            None,
            "no JWKS of the old trust"
        );
        let FirstJwks::Read(due) = bench.authority.first_jwks("platform", &changed) else {
            panic!("read again after the commit");
        };
        match (&due.endpoint, roots) {
            (Endpoint::Anchored { roots: read }, Some(roots)) => assert_eq!(*read, roots),
            (Endpoint::Web, None) => {}
            (endpoint, roots) => panic!("{endpoint:?}, not under {roots:?}"),
        }
        assert_eq!(
            bench.authority.fetch_due().expect("due").len(),
            1,
            "the fetcher's loop reads it too"
        );
    }
}
