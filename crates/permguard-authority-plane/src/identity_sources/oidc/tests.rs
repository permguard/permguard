// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An `oidc` source against the specification (`req1-iam-community.md` Authority Plane and OIDC):
//! its settings, the keys of a JWKS that count, and every check a JWT passes against its source,
//! each refusal by the reason it records. [`Issuer`] is a local issuer of JWTs: its keys, its JWKS
//! and the JWTs it signs, in process, no network.

#![allow(clippy::expect_used, clippy::panic)]

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::codes::iam;
use permguard_core::identifier::Tenant;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair,
    KeyPair as _,
};

use super::*;
use crate::identity_sources::{OIDC, SourceState};

/// The specification's `corp-idp`: its issuer and its audience.
pub(crate) const ISSUER: &str = "https://idp.acme.com";
pub(crate) const AUDIENCE: &str = "https://ap.acme.com:8443/authority/v1/token";

enum Signer {
    Ecdsa(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
}

/// One signing key of the issuer, by its `kid`.
pub(crate) struct IssuerKey {
    pub kid: String,
    pub alg: &'static str,
    signer: Signer,
}

impl IssuerKey {
    /// A new key of `alg`, `ES256`, `ES384` or `EdDSA`, named `kid`.
    pub(crate) fn new(kid: &str, alg: &'static str) -> Self {
        let random = SystemRandom::new();
        let signer = match alg {
            "ES256" | "ES384" => {
                let algorithm = if alg == "ES256" {
                    &ECDSA_P256_SHA256_FIXED_SIGNING
                } else {
                    &ECDSA_P384_SHA384_FIXED_SIGNING
                };
                let pkcs8 = EcdsaKeyPair::generate_pkcs8(algorithm, &random).expect("a key");
                Signer::Ecdsa(
                    EcdsaKeyPair::from_pkcs8(algorithm, pkcs8.as_ref(), &random).expect("a key"),
                )
            }
            "EdDSA" => {
                let pkcs8 = Ed25519KeyPair::generate_pkcs8(&random).expect("a key");
                Signer::Ed25519(Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("a key"))
            }
            other => panic!("no test key of {other}"),
        };
        Self {
            kid: kid.to_owned(),
            alg,
            signer,
        }
    }

    /// Its public JWK, as the issuer's JWKS publishes it.
    pub(crate) fn jwk(&self) -> serde_json::Value {
        match &self.signer {
            Signer::Ecdsa(pair) => {
                let point = pair.public_key().as_ref();
                let size = (point.len() - 1) / 2;
                serde_json::json!({
                    "kty": "EC", "use": "sig", "kid": self.kid,
                    "crv": if size == 32 { "P-256" } else { "P-384" },
                    "x": URL_SAFE_NO_PAD.encode(&point[1..=size]),
                    "y": URL_SAFE_NO_PAD.encode(&point[size + 1..]),
                })
            }
            Signer::Ed25519(pair) => serde_json::json!({
                "kty": "OKP", "use": "sig", "kid": self.kid, "crv": "Ed25519",
                "x": URL_SAFE_NO_PAD.encode(pair.public_key().as_ref()),
            }),
        }
    }

    /// The RFC 7638 thumbprint of its public key.
    pub(crate) fn thumbprint(&self) -> String {
        permguard_host_core::token::thumbprint(&self.jwk()).expect("a thumbprint")
    }

    /// `claims` signed under `header`.
    pub(crate) fn signed(&self, header: &serde_json::Value, claims: &serde_json::Value) -> String {
        let signing = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = match &self.signer {
            Signer::Ecdsa(pair) => pair
                .sign(&SystemRandom::new(), signing.as_bytes())
                .expect("signed")
                .as_ref()
                .to_vec(),
            Signer::Ed25519(pair) => pair.sign(signing.as_bytes()).as_ref().to_vec(),
        };
        format!("{signing}.{}", URL_SAFE_NO_PAD.encode(signature))
    }

    /// A JWT of `subject` the issuer gives at `now`, its `jti` `jti`, living `lifetime` seconds.
    pub(crate) fn jwt(&self, subject: &str, jti: &str, now: u64, lifetime: u64) -> String {
        self.signed(
            &serde_json::json!({ "alg": self.alg, "kid": self.kid, "typ": "JWT" }),
            &claims(subject, jti, now, lifetime),
        )
    }
}

/// The claims of a JWT of `subject` the issuer gives at `now`.
pub(crate) fn claims(subject: &str, jti: &str, now: u64, lifetime: u64) -> serde_json::Value {
    serde_json::json!({
        "iss": ISSUER, "aud": AUDIENCE, "sub": subject, "jti": jti,
        "iat": now, "nbf": now, "exp": now + lifetime,
    })
}

/// A JWKS of `keys`, as an issuer publishes it.
pub(crate) fn jwks(keys: &[&IssuerKey]) -> Vec<u8> {
    serde_json::json!({ "keys": keys.iter().map(|key| key.jwk()).collect::<Vec<_>>() })
        .to_string()
        .into_bytes()
}

/// The material of a source holding `keys`, read at `at`.
pub(crate) fn held(keys: &[&IssuerKey], at: u64) -> Option<serde_json::Value> {
    Material {
        jwks_at: Some(at),
        keys: keys.iter().map(|key| key.jwk()).collect(),
        ..Material::default()
    }
    .kept()
    .expect("kept")
}

/// The source `name` of `tenant`, of the issuer, mapping by `map`, holding `material`.
pub(crate) fn source(
    tenant: Tenant,
    name: &str,
    map: serde_json::Value,
    material: Option<serde_json::Value>,
) -> IdentitySource {
    let serde_json::Value::Object(settings) = serde_json::json!({
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "algorithms": ["ES256", "ES384", "EdDSA", "RS256", "PS256"],
        "max_lifetime": "10m",
        "map": map,
    }) else {
        panic!("an object")
    };
    IdentitySource {
        tenant,
        r#type: crate::identity_sources::test_type(tenant),
        name: name.to_owned(),
        kind: OIDC.to_owned(),
        state: SourceState::Active,
        settings,
        material,
    }
}

fn settings_of(json: serde_json::Value) -> Settings {
    match json {
        serde_json::Value::Object(settings) => settings,
        _ => panic!("an object"),
    }
}

const NOW: u64 = 1_800_000_000;

fn users() -> serde_json::Value {
    serde_json::json!([{
        "subject": "user/{name}",
        "permguard": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/{name}",
    }])
}

/// `req1-iam-community.md` Register an `oidc` issuer as an Identity Source: the specification's
/// `corp-idp.yml` is a source; an issuer or a JWKS URL not `https`, `none`, an `HS*` or an
/// algorithm outside the nine, one named twice, a `max_lifetime` past one hour, a duration of
/// another form and a source without rules are refused, each naming why.
#[test]
fn the_settings_are_checked_as_the_specification_writes_them() {
    let corp_idp = serde_json::json!({
        "issuer": "https://idp.acme.com",
        "audience": "https://ap.acme.com:8443/authority/v1/token",
        "jwks": { "url": "https://idp.acme.com/keys", "max_age": "24h" },
        "algorithms": ["ES256", "RS256"],
        "claim": "sub",
        "max_lifetime": "10m",
        "map": users(),
    });
    let held = check(&settings_of(corp_idp.clone())).expect("corp-idp");
    assert_eq!(held.max_age(), Ok(86_400));
    assert_eq!(held.max_lifetime(), Ok(600));
    assert_eq!(held.claim(), "sub");
    let defaults = check(&settings_of(serde_json::json!({
        "issuer": ISSUER, "audience": AUDIENCE, "algorithms": ["EdDSA"], "map": users(),
    })))
    .expect("the optional settings left out");
    assert_eq!(
        (
            defaults.max_age(),
            defaults.max_lifetime(),
            defaults.claim(),
            defaults.jwks_url()
        ),
        (Ok(86_400), Ok(600), "sub", None)
    );
    let refusing = |change: serde_json::Value, why: &str| {
        let mut settings = settings_of(corp_idp.clone());
        for (member, value) in settings_of(change) {
            settings.insert(member, value);
        }
        let message = check(&settings).expect_err(why);
        assert!(message.contains(why), "{why}: {message}");
    };
    refusing(
        serde_json::json!({ "issuer": "http://idp.acme.com" }),
        "is not https",
    );
    refusing(
        serde_json::json!({ "jwks": { "url": "http://idp.acme.com/keys" } }),
        "is not https",
    );
    for symmetric in ["none", "HS256", "HS512"] {
        refusing(
            serde_json::json!({ "algorithms": ["ES256", symmetric] }),
            "is never admitted",
        );
    }
    refusing(
        serde_json::json!({ "algorithms": ["ES512"] }),
        "is not an algorithm an `oidc` source admits",
    );
    refusing(
        serde_json::json!({ "algorithms": ["ES256", "ES256"] }),
        "twice",
    );
    refusing(serde_json::json!({ "algorithms": [] }), "1 to 9");
    refusing(serde_json::json!({ "max_lifetime": "2h" }), "past one hour");
    refusing(
        serde_json::json!({ "max_lifetime": "600" }),
        "a duration such as",
    );
    refusing(
        serde_json::json!({ "jwks": { "max_age": "0h" } }),
        "a duration such as",
    );
    refusing(serde_json::json!({ "map": [] }), "1 to 64 rules");
    refusing(serde_json::json!({ "audience": "" }), "audience");
    refusing(serde_json::json!({ "secret": "x" }), "do not read");
}

/// The JWKS: fetched and refreshed (Keys that count): of `use` `sig` or none, naming a `kid`, of a
/// type an admitted algorithm needs and of an admitted `alg`; a key holding a private member
/// counts for nothing; at most 100 keys an answer, and one key of a type a `kid`.
#[test]
fn only_the_public_signing_keys_of_an_admitted_type_count() {
    let es256 = IssuerKey::new("k-2026-12", "ES256");
    let ed = IssuerKey::new("k-ed", "EdDSA");
    let admitted = ["ES256".to_owned()];
    let mut private = es256.jwk();
    private["d"] = serde_json::json!("c2VjcmV0");
    let mut encrypting = es256.jwk();
    encrypting["use"] = serde_json::json!("enc");
    encrypting["kid"] = serde_json::json!("k-enc");
    let mut nameless = es256.jwk();
    nameless.as_object_mut().expect("a key").remove("kid");
    let mut other_alg = es256.jwk();
    other_alg["kid"] = serde_json::json!("k-other");
    other_alg["alg"] = serde_json::json!("ES384");
    let answer = serde_json::json!({
        "keys": [es256.jwk(), ed.jwk(), private, encrypting, nameless, other_alg,
                 { "kty": "oct", "kid": "k-hmac", "k": "c2VjcmV0" }],
    });
    let counted = counted_keys(answer.to_string().as_bytes(), &admitted).expect("read");
    assert_eq!(
        counted,
        vec![es256.jwk()],
        "only the ES256 signing key named"
    );
    assert!(counted[0].get("d").is_none());
    let both = counted_keys(
        &jwks(&[&es256, &ed]),
        &["ES256".to_owned(), "EdDSA".to_owned()],
    )
    .expect("read");
    assert_eq!(both.len(), 2);
    let many = serde_json::json!({ "keys": vec![es256.jwk(); 101] }).to_string();
    assert!(
        counted_keys(many.as_bytes(), &admitted)
            .expect_err("101 keys")
            .contains("past 100")
    );
    let twice = serde_json::json!({ "keys": [es256.jwk(), es256.jwk()] }).to_string();
    assert!(
        counted_keys(twice.as_bytes(), &admitted)
            .expect_err("one kid twice")
            .contains("two keys of one type")
    );
    assert!(counted_keys(b"{}", &admitted).is_err());
}

/// Discovery: the issuer's document names the JWKS URL, its `issuer` the source's byte for byte,
/// its `jwks_uri` `https`.
#[test]
fn the_discovery_document_names_the_jwks_of_its_own_issuer_only() {
    let document = |issuer: &str, uri: &str| {
        serde_json::json!({ "issuer": issuer, "jwks_uri": uri })
            .to_string()
            .into_bytes()
    };
    assert_eq!(
        discovery_url("https://idp.acme.com/"),
        "https://idp.acme.com/.well-known/openid-configuration"
    );
    assert_eq!(
        jwks_uri(&document(ISSUER, "https://idp.acme.com/keys"), ISSUER),
        Ok("https://idp.acme.com/keys".to_owned())
    );
    assert!(
        jwks_uri(
            &document("https://idp.acme.com/", "https://idp.acme.com/keys"),
            ISSUER
        )
        .expect_err("another issuer")
        .contains("is not the source's")
    );
    assert!(
        jwks_uri(&document(ISSUER, "http://idp.acme.com/keys"), ISSUER)
            .expect_err("not https")
            .contains("is not https")
    );
}

/// SEC-069, `req3-oidc-private-issuers.md` Content: `tls.anchor.pem` holds one to 16 CA
/// certificates, PEM, each a CA and, when it is given or changed, within its validity; a
/// certificate that is not a CA, 17 of them, an empty `tls`, and any key `tls` or the settings do
/// not name, a `skip_verify` above all, are refused, each naming why.
#[test]
fn sec_069_a_tls_anchor_is_ca_certificates_within_their_validity() {
    use permguard_host_core::x509::testing::Ca;

    let with_tls = |tls: serde_json::Value| {
        let mut settings = settings_of(serde_json::json!({
            "issuer": ISSUER, "audience": AUDIENCE, "algorithms": ["ES256"], "map": users(),
        }));
        settings.insert("tls".to_owned(), tls);
        settings
    };
    let anchored = |pem: String| with_tls(serde_json::json!({ "anchor": { "pem": pem } }));
    let private = Ca::new("corp private CA", None);
    let rotated = Ca::new("corp private CA 2", None);
    let held = check(&anchored(format!("{}{}", rotated.pem(), private.pem())))
        .expect("two CA certificates");
    assert_eq!(
        held.anchor().expect("an anchor").der(),
        Ok(vec![rotated.der(), private.der()])
    );
    check_anchor_in_force(&anchored(private.pem()), NOW).expect("in force");
    assert_eq!(
        check(&settings_of(serde_json::json!({
            "issuer": ISSUER, "audience": AUDIENCE, "algorithms": ["ES256"], "map": users(),
        })))
        .expect("no anchor")
        .anchor(),
        None,
        "the platform's roots"
    );

    let refusing = |settings: Settings, why: &str| {
        let message = check(&settings).expect_err(why);
        assert!(message.contains(why), "{why}: {message}");
    };
    let (leaf, _) = private.issue_server_dns(&["idp.acme.com"]);
    refusing(anchored(settings::pem_of(&leaf)), "is not a CA certificate");
    refusing(
        anchored((0..17).map(|_| private.pem()).collect()),
        "an anchor holds 1 to 16 CA certificates",
    );
    check(&anchored((0..16).map(|_| private.pem()).collect())).expect("16 at most");
    refusing(anchored("not a PEM".to_owned()), "`tls.anchor`");
    refusing(with_tls(serde_json::json!({})), "missing field `anchor`");
    for unknown in [
        serde_json::json!({ "anchor": { "pem": private.pem() }, "skip_verify": true }),
        serde_json::json!({ "anchor": { "pem": private.pem(), "skip_verify": true } }),
        serde_json::json!({ "anchor": { "pem": private.pem(), "file": "ca.pem" } }),
        serde_json::json!({ "anchor": { "pem": private.pem() }, "roots": "platform" }),
    ] {
        refusing(with_tls(unknown), "unknown field");
    }
    let mut skipping = anchored(private.pem());
    skipping.insert("tls_skip_verify".to_owned(), serde_json::json!(true));
    refusing(skipping, "unknown field `tls_skip_verify`");

    // Its validity, at the time it is given.
    let expired = Ca::expired("corp old CA");
    check(&anchored(expired.pem())).expect("a CA, whatever its dates");
    let refused = check_anchor_in_force(
        &anchored(format!("{}{}", private.pem(), expired.pem())),
        NOW,
    )
    .expect_err("one certificate expired");
    assert!(
        refused.starts_with("`tls.anchor`: ")
            && refused.contains("corp old CA")
            && refused.contains("outside its validity"),
        "{refused}"
    );
    let not_yet = Ca::new("corp future CA", None);
    let starts = u64::try_from(not_yet.params.not_before.unix_timestamp()).expect("after 1970");
    assert!(check_anchor_in_force(&anchored(not_yet.pem()), starts - 1).is_err());
}

fn malformed(text: &str) {
    match Assertion::read(text) {
        Err(refused) => assert_eq!(refused.code, iam::ASSERTION_MALFORMED, "{text}"),
        Ok(_) => panic!("read: {text}"),
    }
}

/// Step 2: a compact JWS naming an algorithm, never `none` or an `HS*`, and a `kid`, holding
/// `iss`, `aud`, `exp` and a `jti` of 1 to 256 characters; anything else `assertion_malformed`.
#[test]
fn step_2_a_jwt_that_does_not_read_is_malformed() {
    let key = IssuerKey::new("k-1", "ES256");
    let good = claims("user/mario", "j-1", NOW, 300);
    let header = serde_json::json!({ "alg": "ES256", "kid": "k-1" });
    Assertion::read(&key.signed(&header, &good)).expect("a JWT");
    malformed("not.a.jwt.at-all");
    malformed("only-one-part");
    malformed(&format!("{}.e30.", URL_SAFE_NO_PAD.encode("[]")));
    for header in [
        serde_json::json!({ "alg": "none", "kid": "k-1" }),
        serde_json::json!({ "alg": "HS256", "kid": "k-1" }),
        serde_json::json!({ "alg": "ES256" }),
        serde_json::json!({ "alg": "ES256", "kid": "" }),
        serde_json::json!({ "kid": "k-1" }),
        serde_json::json!({ "alg": "ES256", "kid": "k-1", "crit": ["exp"] }),
    ] {
        malformed(&key.signed(&header, &good));
    }
    for member in ["iss", "aud", "exp", "jti"] {
        let mut claims = good.clone();
        claims.as_object_mut().expect("claims").remove(member);
        malformed(&key.signed(&header, &claims));
    }
    for (member, value) in [
        ("jti", serde_json::json!("")),
        ("jti", serde_json::json!("j".repeat(257))),
        ("exp", serde_json::json!("soon")),
        ("nbf", serde_json::json!("now")),
        ("aud", serde_json::json!(7)),
    ] {
        let mut claims = good.clone();
        claims[member] = value;
        malformed(&key.signed(&header, &claims));
    }
    let mut longest = good.clone();
    longest["jti"] = serde_json::json!("j".repeat(256));
    Assertion::read(&key.signed(&header, &longest)).expect("a jti of 256 characters");
    malformed(&"a".repeat(MAX_ASSERTION_BYTES + 1));
}

fn checked(
    source: &IdentitySource,
    jwt: &str,
    now: u64,
) -> Result<Checked, (Refused, Option<String>)> {
    Checked::of(source, &Assertion::read(jwt).expect("it reads"), now)
}

fn refused_by(result: Result<Checked, (Refused, Option<String>)>) -> &'static str {
    match result {
        Err((refused, _)) => refused.code,
        Ok(checked) => panic!("admitted: {checked:?}"),
    }
}

/// Steps 4 to 7 against one source, each refusal by its reason: the JWKS within `jwks.max_age`;
/// the `kid` a key of the JWKS in force of the algorithm's type, which verifies it; `aud` the
/// audience alone; `exp` ahead by no more than `max_lifetime`, `nbf` and `iat` not ahead, each
/// with 60 seconds of leeway; and what it proves: its claim's value and the key's thumbprint.
#[test]
fn steps_4_to_7_each_refuse_by_their_reason() {
    let key = IssuerKey::new("k-2026-12", "ES256");
    let ed = IssuerKey::new("k-ed", "EdDSA");
    let p384 = IssuerKey::new("k-384", "ES384");
    let corp_idp = source(
        Tenant::Platform,
        "corp-idp",
        users(),
        held(&[&key, &ed, &p384], NOW - 60),
    );
    let jwt = key.jwt("user/mario", "j-1", NOW, 300);
    let proved = checked(&corp_idp, &jwt, NOW).expect("admitted");
    assert_eq!(proved.subject, "user/mario");
    assert_eq!(proved.key, key.thumbprint());
    checked(&corp_idp, &ed.jwt("user/mario", "j-2", NOW, 300), NOW).expect("EdDSA");
    checked(&corp_idp, &p384.jwt("user/mario", "j-3", NOW, 300), NOW).expect("ES384");

    // Step 4: never read, or past its max_age.
    let unread = source(Tenant::Platform, "corp-idp", users(), None);
    assert_eq!(refused_by(checked(&unread, &jwt, NOW)), iam::JWKS_STALE);
    let stale = source(
        Tenant::Platform,
        "corp-idp",
        users(),
        held(&[&key], NOW - 86_400),
    );
    assert_eq!(refused_by(checked(&stale, &jwt, NOW)), iam::JWKS_STALE);

    // Step 5: a key the JWKS lacks asks one fetch; another type, or a signature of another key.
    let outsider = IssuerKey::new("k-outside", "ES256");
    let (refused, unknown) = checked(&corp_idp, &outsider.jwt("user/mario", "j", NOW, 300), NOW)
        .expect_err("a key outside the JWKS");
    assert_eq!(
        (refused.code, unknown.as_deref()),
        (iam::ASSERTION_SIGNATURE, Some("k-outside"))
    );
    let forged = outsider.signed(
        &serde_json::json!({ "alg": "ES256", "kid": "k-2026-12" }),
        &claims("user/mario", "j", NOW, 300),
    );
    let (refused, unknown) = checked(&corp_idp, &forged, NOW).expect_err("another key signed");
    assert_eq!((refused.code, unknown), (iam::ASSERTION_SIGNATURE, None));
    let wrong_type = ed.signed(
        &serde_json::json!({ "alg": "EdDSA", "kid": "k-2026-12" }),
        &claims("user/mario", "j", NOW, 300),
    );
    assert_eq!(
        refused_by(checked(&corp_idp, &wrong_type, NOW)),
        iam::ASSERTION_SIGNATURE
    );

    // Step 2 of this source: an algorithm it does not admit, a claim that is no string.
    let mut es256_only = corp_idp.clone();
    es256_only
        .settings
        .insert("algorithms".to_owned(), serde_json::json!(["ES256"]));
    assert_eq!(
        refused_by(checked(
            &es256_only,
            &ed.jwt("user/mario", "j", NOW, 300),
            NOW
        )),
        iam::ASSERTION_MALFORMED
    );
    let mut numbered = claims("user/mario", "j", NOW, 300);
    numbered["sub"] = serde_json::json!(7);
    let header = serde_json::json!({ "alg": "ES256", "kid": "k-2026-12" });
    assert_eq!(
        refused_by(checked(&corp_idp, &key.signed(&header, &numbered), NOW)),
        iam::ASSERTION_MALFORMED
    );
    let mut by_email = corp_idp.clone();
    by_email
        .settings
        .insert("claim".to_owned(), serde_json::json!("email"));
    let mut mailed = claims("user/mario", "j", NOW, 300);
    mailed["email"] = serde_json::json!("user/lucia");
    assert_eq!(
        checked(&by_email, &key.signed(&header, &mailed), NOW)
            .expect("the claim the source names")
            .subject,
        "user/lucia"
    );

    // Step 6: another audience, or this one beside another.
    for aud in [
        serde_json::json!("https://other.acme.com/token"),
        serde_json::json!([AUDIENCE, "https://other.acme.com/token"]),
        serde_json::json!([]),
    ] {
        let mut other = claims("user/mario", "j", NOW, 300);
        other["aud"] = aud;
        assert_eq!(
            refused_by(checked(&corp_idp, &key.signed(&header, &other), NOW)),
            iam::ASSERTION_AUDIENCE
        );
    }
    let mut alone = claims("user/mario", "j", NOW, 300);
    alone["aud"] = serde_json::json!([AUDIENCE]);
    checked(&corp_idp, &key.signed(&header, &alone), NOW).expect("an array of the one audience");

    // Step 7: expired, past max_lifetime, not yet valid or issued ahead; the leeway.
    assert_eq!(
        refused_by(checked(
            &corp_idp,
            &key.jwt("user/mario", "j", NOW - 400, 300),
            NOW
        )),
        iam::ASSERTION_EXPIRED
    );
    checked(&corp_idp, &key.jwt("user/mario", "j", NOW - 330, 300), NOW)
        .expect("within the leeway");
    assert_eq!(
        refused_by(checked(
            &corp_idp,
            &key.jwt("user/mario", "j", NOW, 700),
            NOW
        )),
        iam::ASSERTION_EXPIRED,
        "past max_lifetime"
    );
    for member in ["nbf", "iat"] {
        let mut ahead = claims("user/mario", "j", NOW, 300);
        ahead[member] = serde_json::json!(NOW + 120);
        assert_eq!(
            refused_by(checked(&corp_idp, &key.signed(&header, &ahead), NOW)),
            iam::ASSERTION_EXPIRED,
            "{member}"
        );
    }

    // A source that is not active proves nothing.
    let mut disabled = corp_idp.clone();
    disabled.state = SourceState::Disabled;
    assert!(checked(&disabled, &jwt, NOW).is_err());
}

/// RS256 and PS256 verify by an RSA key of the JWKS, from JWTs an issuer signed once: its private
/// key never kept; one byte of the payload changed, and the signature no longer verifies.
#[test]
fn an_rsa_key_verifies_rs256_and_ps256() {
    let vector: serde_json::Value =
        serde_json::from_str(include_str!("rsa.json")).expect("the vector reads");
    let counted = counted_keys(
        serde_json::json!({ "keys": [vector["jwk"]] })
            .to_string()
            .as_bytes(),
        &["RS256".to_owned(), "PS256".to_owned()],
    )
    .expect("an RSA key counts");
    let material = Material {
        jwks_at: Some(4_102_444_500),
        keys: counted,
        ..Material::default()
    }
    .kept()
    .expect("kept");
    let mut corp_idp = source(Tenant::Platform, "corp-idp", users(), material);
    corp_idp
        .settings
        .insert("max_lifetime".to_owned(), serde_json::json!("10m"));
    let at = 4_102_444_500;
    for alg in ["RS256", "PS256"] {
        let jwt = vector[alg].as_str().expect("a JWT");
        assert_eq!(
            checked(&corp_idp, jwt, at).expect(alg).subject,
            "user/mario"
        );
        let (head, rest) = jwt.split_once('.').expect("a JWS");
        let (payload, signature) = rest.split_once('.').expect("a JWS");
        let mut changed = URL_SAFE_NO_PAD.decode(payload).expect("a payload");
        let at_byte = changed.len() - 3;
        changed[at_byte] ^= 1;
        let tampered = format!("{head}.{}.{signature}", URL_SAFE_NO_PAD.encode(changed));
        if let Ok(assertion) = Assertion::read(&tampered) {
            assert!(Checked::of(&corp_idp, &assertion, at).is_err(), "{alg}");
        }
    }
}
