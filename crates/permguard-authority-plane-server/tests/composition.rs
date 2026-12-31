// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An Authority Plane of another product (`req1-iam-community.md` An Authority Plane of another
//! product; ARCH-012): this crate, apart from the Authority Plane's, brings backends of its own for
//! the three ports and an Identity Source kind of its own, and composes them with
//! `module_with(Backends)` in a server of the Permguard Host, as such a product does.
//!
//! The backends and the kind are [`support`]'s, shared with the test target of the slow identity
//! directory, which runs in a process of its own.
//!
//! The composition serves, declares its kind in discovery with the schema of its settings, and
//! issues at `/token` a token to an identity of its own directory proved by a source of its own
//! kind, refusing one whose identity does not admit that source; a kind it names twice,
//! Community's included, refuses the start.

#![allow(clippy::expect_used)]

mod support;

use std::sync::Arc;

use permguard_authority_plane::identities::Identity;
use permguard_authority_plane::identity_sources::{IdentitySource, SourceState};
use permguard_authority_plane::ports::{IdentitiesChange, IdentitySourcesChange};
use permguard_authority_plane::subject;
use permguard_core::identifier::{Tenant, TenantType};

use support::{
    AUTHORITY_PLANE, CONTROL_PLANE, Example, POOL, backends, claims, configure, discovery,
    free_port, issued, person, serve, token,
};

/// ARCH-012: an Authority Plane composed with `module_with(Backends)`, backends of this crate for
/// the three ports and a kind of source of this crate, serves; its discovery document declares
/// Community's kinds and this crate's, with the schema of its settings; `/token` issues a token to
/// lucia, an identity of this crate's directory proved by a source of this crate's kind, bound to
/// the certificate she showed, carrying what the permission this crate's catalogue adds gives
/// her, and refuses mario, whose identity does not admit that source
/// (SEC-053), and lucia's name on mario's certificate, both `invalid_client`.
#[tokio::test(flavor = "multi_thread")]
async fn arch_012_a_composition_of_backends_and_a_kind_of_its_own_serves() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-authority-composition-{}",
        std::process::id()
    ));
    let port = free_port();
    let path = configure(&dir, port);
    let issuer = permguard_host_core::x509::testing::Ca::new("example issuer", None);
    for name in ["lucia", "mario"] {
        issued(&issuer, &dir, name);
    }
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let (ended, (document, lucia, browsing, mario, wrong)) = tokio::join!(
        serve(
            &path,
            backends(
                vec![Arc::new(Example::named("example", issuer.der()))],
                &issuer.pem(),
            ),
            stopped,
        ),
        async {
            let document = discovery(&dir, port).await;
            let lucia = token(&dir, port, "lucia", "lucia", None).await;
            let browsing = token(&dir, port, "lucia", "lucia", Some(CONTROL_PLANE)).await;
            let mario = token(&dir, port, "mario", "mario", None).await;
            let wrong = token(&dir, port, "lucia", "mario", None).await;
            let _ = stop.send(());
            (document, lucia, browsing, mario, wrong)
        }
    );
    let _ = std::fs::remove_dir_all(&dir);
    let document = document.expect("the composition serves its discovery document");
    ended.expect("the composition stops cleanly");
    let (status, answer) = lucia;
    assert_eq!(status, 200, "{answer}");
    let issued = claims(answer["access_token"].as_str().expect("a token"));
    assert_eq!(issued["sub"], format!("{POOL}/identity/lucia"));
    assert_eq!(issued["aud"], AUTHORITY_PLANE);
    assert_eq!(
        issued["permguard_identity_source"],
        serde_json::json!({
            "name": "example-idp",
            "tenant": "platform",
            "method": "tls_client_auth",
            "subject": "example://idp/lucia",
        })
    );
    assert!(
        issued["cnf"]["x5t#S256"].is_string(),
        "bound to the certificate shown: {issued}"
    );
    assert_eq!(
        issued["permguard_tenant"],
        serde_json::json!({"id": "platform", "type": "application"})
    );
    let (status, answer) = browsing;
    assert_eq!(status, 200, "{answer}");
    let browsing = claims(answer["access_token"].as_str().expect("a token"));
    assert_eq!(browsing["aud"], CONTROL_PLANE);
    assert_eq!(
        browsing["authorization_details"],
        serde_json::json!([{
            "type": "https://permguard.com/authorization-details/scope",
            "selector": "plane/control/tenant/platform/profile/native/*",
            "actions": ["catalog.read"],
        }]),
        "the permission this crate's catalogue adds resolves into its operations"
    );
    for (status, answer) in [mario, wrong] {
        assert_eq!(status, 401, "{answer}");
        assert_eq!(answer["error"], "invalid_client", "{answer}");
    }
    let kinds: Vec<&str> = document["identity_source_kinds"]
        .as_array()
        .expect("kinds")
        .iter()
        .map(|kind| kind["kind"].as_str().expect("a name"))
        .collect();
    assert_eq!(kinds, ["x509", "spiffe", "oidc", "example"]);
    assert_eq!(
        document["identity_source_kinds"][3]["settings_schema"]["required"],
        serde_json::json!(["issuer"])
    );
}

/// A composition that serves a kind twice, here one named as Community's `x509`, refuses the
/// start and names the kind.
#[tokio::test(flavor = "multi_thread")]
async fn a_kind_served_twice_refuses_the_start() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-authority-composition-twice-{}",
        std::process::id()
    ));
    let port = free_port();
    let path = configure(&dir, port);
    let (_stop, stopped) = tokio::sync::oneshot::channel();
    let refused = tokio::time::timeout(
        std::time::Duration::from_secs(60),
        serve(
            &path,
            backends(vec![Arc::new(Example::named("x509", Vec::new()))], ""),
            stopped,
        ),
    )
    .await
    .expect("the start ends")
    .expect_err("refused");
    let _ = std::fs::remove_dir_all(&dir);
    let said = format!("{refused:#}");
    assert!(
        said.contains("the Identity Source kind `x509` is served twice"),
        "{said}"
    );
}

/// A local issuer of JWTs: one ES256 key, its JWK, and the JWTs it signs.
struct Issuer(ring::signature::EcdsaKeyPair);

impl Issuer {
    fn new() -> Self {
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
        let random = ring::rand::SystemRandom::new();
        let pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &random).expect("a key");
        Self(
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &random)
                .expect("a key"),
        )
    }

    fn jwk(&self) -> serde_json::Value {
        use base64::Engine as _;
        use ring::signature::KeyPair as _;
        let point = self.0.public_key().as_ref();
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        serde_json::json!({
            "kty": "EC", "crv": "P-256", "use": "sig", "kid": "k-1",
            "x": encode(&point[1..33]), "y": encode(&point[33..]),
        })
    }

    /// A JWT of `subject` with `jti`, for five minutes.
    fn jwt(&self, subject: &str, jti: &str) -> String {
        use base64::Engine as _;
        let encode = |text: String| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text);
        let now = permguard_core::time::unix_now();
        let signing = format!(
            "{}.{}",
            encode(serde_json::json!({ "alg": "ES256", "kid": "k-1" }).to_string()),
            encode(
                serde_json::json!({
                    "iss": "https://idp.acme.com", "aud": "permguard-token-endpoint",
                    "sub": subject, "jti": jti, "iat": now, "exp": now + 300,
                })
                .to_string()
            )
        );
        let signature = self
            .0
            .sign(&ring::rand::SystemRandom::new(), signing.as_bytes())
            .expect("signed");
        format!(
            "{signing}.{}",
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.as_ref())
        )
    }
}

/// `req1-iam-community.md` Present the JWT at `/token`, CLI (`credential.jwt.file`): a client
/// whose credential is a JWT of an `oidc` source in a file, read again for every token, gets over
/// HTTPS a token bound by DPoP to the key it holds, the JWT a client assertion; the same JWT again
/// is refused as spent, which the client reports as a JWT to replace; a new JWT in the file gets
/// the next token.
#[tokio::test(flavor = "multi_thread")]
async fn a_jwt_in_a_file_gets_a_dpop_bound_token_end_to_end() {
    use permguard_peer_client::credentials::Listener;
    use permguard_peer_client::dpop::ProofKey;
    use permguard_peer_client::tls::TlsOptions;
    use permguard_peer_client::token_source::{
        AuthorityPlane, Credential, Jwt, Profile, Renewal, TokenSource,
    };

    let dir = std::env::temp_dir().join(format!(
        "permguard-authority-composition-jwt-{}",
        std::process::id()
    ));
    let port = free_port();
    let path = configure(&dir, port);
    let issuer = Issuer::new();
    let backends = backends(Vec::new(), "");
    let serde_json::Value::Object(settings) = serde_json::json!({
        "issuer": "https://idp.acme.com",
        "audience": "permguard-token-endpoint",
        "algorithms": ["ES256"],
        "map": [{
            "subject": "pipeline/{name}",
            "permguard": format!("{POOL}/workload/{{name}}"),
        }],
    }) else {
        unreachable!("an object")
    };
    let corp_idp = IdentitySource {
        tenant: Tenant::Platform,
        name: "corp-idp".to_owned(),
        r#type: Some(TenantType::Administration),
        kind: "oidc".to_owned(),
        state: SourceState::Active,
        settings,
        material: Some(serde_json::json!({
            "jwks_at": permguard_core::time::unix_now(),
            "keys": [issuer.jwk()],
        })),
    };
    backends
        .identity_sources
        .change(
            None,
            IdentitySourcesChange {
                written: vec![corp_idp],
                removed: Vec::new(),
            },
            "test",
            1,
        )
        .expect("corp-idp");
    // billing, a pipeline of `platform`, of type `application`: a workload, its credential the JWT its
    // issuer's agent writes (`req1-iam-community.md` A tenant's workloads).
    let billing = Identity {
        name: "billing".to_owned(),
        identifier: subject::Subject::parse(&format!("{POOL}/workload/billing")).expect("a key"),
        subject: Some("pipeline/billing".to_owned()),
        ..person("billing", "corp-idp")
    };
    backends
        .identities
        .change(
            None,
            IdentitiesChange {
                written: vec![billing],
                removed: Vec::new(),
            },
            "test",
            1,
        )
        .expect("billing");
    let jwt_file = dir.join("billing.jwt");
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let tls = TlsOptions {
        ca_file: Some(dir.join("tls").join("ca.pem")),
        ..TlsOptions::default()
    };
    let key = ProofKey::new_p256().expect("a key");
    let (ended, outcome) = tokio::join!(serve(&path, backends, stopped), async {
        discovery(&dir, port)
            .await
            .expect("the Authority Plane serves");
        std::fs::write(&jwt_file, issuer.jwt("pipeline/billing", "jti-1")).expect("the JWT file");
        let read_from = jwt_file.clone();
        let source = TokenSource::new(
            AuthorityPlane::at(&format!("https://localhost:{port}")),
            Credential::Jwt(Jwt::provider(move || {
                std::fs::read_to_string(&read_from)
                    .map(zeroize::Zeroizing::new)
                    .map_err(|error| error.to_string())
            })),
            None,
            Renewal::Cli,
            tls,
        )
        .expect("a source")
        .bound_to(ProofKey::p256(&key).expect("the key"))
        .expect("bound");
        let jkt = ProofKey::p256(&key).expect("the key").jkt().to_owned();
        let outcome = tokio::task::spawn_blocking(move || {
            let first = source.issue(None, Listener::Tls, None);
            let replayed = source.issue(None, Listener::Tls, None);
            std::fs::write(&jwt_file, issuer.jwt("pipeline/billing", "jti-2")).expect("a new JWT");
            let renewed = source.issue(None, Listener::Tls, None);
            let mtls = source.profile(Listener::Mtls).map(drop);
            (first, replayed, renewed, mtls, jkt)
        })
        .await
        .expect("the client's task");
        let _ = stop.send(());
        outcome
    });
    let _ = std::fs::remove_dir_all(&dir);
    ended.expect("the composition stops cleanly");
    let (first, replayed, renewed, mtls, jkt) = outcome;
    let first = first.expect("a token for the JWT");
    assert_eq!(first.profile, Profile::Dpop);
    let token = claims(std::str::from_utf8(first.token.expose()).expect("text"));
    assert_eq!(token["sub"], format!("{POOL}/workload/billing"));
    assert_eq!(token["cnf"], serde_json::json!({ "jkt": jkt }));
    assert_eq!(
        token["permguard_identity_source"]["method"],
        "private_key_jwt"
    );
    // A workload's token carries its tenant and lives ten minutes (SEC-066).
    assert_eq!(token["permguard_tenant"]["id"], "platform", "{token}");
    assert!(
        token["exp"].as_u64().expect("exp") - token["iat"].as_u64().expect("iat") <= 600,
        "{token}"
    );
    let replayed = replayed.expect_err("a JWT is spent at /token");
    assert_eq!(replayed.reason, "invalid_client");
    assert!(
        replayed.detail.contains("replace it with a new one"),
        "{}",
        replayed.detail
    );
    renewed.expect("a new JWT in the file gets the next token");
    assert!(mtls.is_err(), "a JWT reaches TLS listeners only");
}
