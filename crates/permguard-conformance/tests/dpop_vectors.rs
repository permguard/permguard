// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The DPoP vectors (`contracts/vectors/dpop.json`, iteration 1, WP-78; D-781, D-1167), computed by
//! an independent generator and judged here by the Planes' own verifier,
//! `permguard_host::authz::dpop`, so the file cannot drift from the code. The SDKs read the same
//! file.
//!
//! | Section       | What the Planes do with it                                                      |
//! | ------------- | ------------------------------------------------------------------------------- |
//! | `keys`        | a proof key's RFC 7638 thumbprint, the `cnf.jkt` a token binds                  |
//! | `thumbprints` | the same, for every key type a proof may carry, and none for another             |
//! | `ath`         | the SHA-256 of an access token a proof names                                    |
//! | `htu`         | the URL a listener expects for an operation, and how a proof's `htu` compares    |
//! | `proofs`      | each proof judged as the Data Plane judges a request and the Authority Plane a token request, every answer the vector's |
//!
//! A Data Plane's request is judged as the Host's `TokenAuthenticator` judges every Plane's: its
//! method, its listener's public URL joined to the operation's path, the access token it carries
//! and the token's `cnf.jkt`. A token request is judged as the Authority Plane's token endpoint
//! judges it: `POST`, the token endpoint's URL, no token and no key to match. Both run the one
//! verifier, [`Replica::check`], on a replica whose nonce in force is the vectors'.

#![allow(clippy::expect_used)]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_authority_contract::dpop::ALGORITHMS;
use permguard_core::{Metrics, codes};
use permguard_host::authz::dpop::{
    Expected, IAT_WINDOW, Proved, Refusal, Replica, Settings, url_of,
};
use permguard_host_core::token::{thumbprint, token_hash};
use serde_json::{Value, json};

fn vectors() -> Value {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contracts/vectors/dpop.json"
    ))
    .expect("the vectors read");
    serde_json::from_str(&text).expect("the vectors parse")
}

fn list<'a>(value: &'a Value, what: &str) -> &'a [Value] {
    let list = value[what]
        .as_array()
        .unwrap_or_else(|| panic!("{what} is a list"));
    assert!(!list.is_empty(), "{what} holds vectors");
    list
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or_else(|| panic!("{value} is text"))
}

/// A replica of the vectors: its nonce in force at their time is theirs.
fn replica(vectors: &Value) -> Replica {
    Replica::with_nonce(
        Settings::default(),
        Metrics::none(),
        vectors["now"].as_u64().expect("a time"),
        text(&vectors["nonce"]),
    )
}

/// What a sentence of the verifier names, for each check a vector says refused a proof.
fn named_by(check: &str) -> &'static [&'static str] {
    match check {
        "compact" => &["compact JWS", "does not read", "do not read"],
        "typ" => &["typ"],
        "alg" => &["alg"],
        "jwk" => &["carries no jwk"],
        "private_key" => &["private key"],
        "signature" => &["signature does not verify", "not a key of its alg"],
        "htm" => &["htm"],
        "htu" => &["htu"],
        "iat" => &["iat"],
        "jti" => &["jti"],
        "ath" => &["ath"],
        "nonce_type" => &["nonce is not a string"],
        "key_type" => &["key type"],
        "jkt" => &["bound to"],
        other => panic!("the vectors name a check the test does not know: {other}"),
    }
}

/// D-1167: the file names the Planes' own rules: their algorithms, the minute `iat` may be off by,
/// and the codes of the catalog a refusal is answered with.
#[test]
fn the_vectors_name_the_planes_algorithms_window_and_codes() {
    let vectors = vectors();
    assert_eq!(vectors["version"], 1);
    let algorithms: Vec<&str> = list(&vectors, "algorithms").iter().map(text).collect();
    assert_eq!(algorithms, ALGORITHMS);
    assert_eq!(vectors["iat_window"].as_u64(), Some(IAT_WINDOW));
    let mut answered: Vec<&str> = list(&vectors, "codes").iter().map(text).collect();
    answered.sort_unstable();
    let mut catalog = vec![
        codes::iam::DPOP_PROOF_REPLAYED,
        codes::iam::INVALID_DPOP_PROOF,
        codes::iam::USE_DPOP_NONCE,
    ];
    catalog.sort_unstable();
    assert_eq!(answered, catalog);
}

/// RFC 7638 (What a Plane checks: the thumbprint of `jwk` = `cnf.jkt`): every key's thumbprint is
/// the one the Planes compute, the RFC's own example among them, members beyond the required ones
/// change nothing, and a key of no type a proof may carry has none. Each test key's private JWK is
/// its public one with the private members, named a test key.
#[test]
fn every_thumbprint_is_the_one_the_planes_compute() {
    let vectors = vectors();
    for entry in list(&vectors, "thumbprints") {
        assert_eq!(
            thumbprint(&entry["jwk"]).as_deref(),
            entry["thumbprint"].as_str(),
            "{}",
            entry["name"]
        );
    }
    for key in list(&vectors, "keys") {
        let name = &key["name"];
        assert_eq!(key["test_key"], true, "{name}");
        assert_eq!(
            thumbprint(&key["public_jwk"]).as_deref(),
            Some(text(&key["thumbprint"])),
            "{name}"
        );
        let public = key["public_jwk"].as_object().expect("an object");
        let private = key["private_jwk"].as_object().expect("an object");
        for (member, value) in public {
            assert_eq!(private.get(member), Some(value), "{name}: {member}");
        }
        assert!(private.contains_key("d"), "{name}: its private member");
    }
}

/// What a Plane checks (`ath`): the SHA-256 of the access token, unpadded base64url.
#[test]
fn every_ath_is_the_sha_256_of_its_token() {
    let vectors = vectors();
    for entry in list(&vectors, "ath") {
        assert_eq!(
            token_hash(text(&entry["access_token"])),
            text(&entry["ath"]),
            "{}",
            entry["access_token"]
        );
    }
}

/// What a Plane checks (`htu`): the URL a listener expects is its public URL joined to the
/// operation's path, never what the request says.
#[test]
fn every_htu_a_listener_expects_is_its_public_url_and_the_path() {
    let vectors = vectors();
    for entry in list(&vectors["htu"], "url_of") {
        assert_eq!(
            url_of(text(&entry["public_url"]), text(&entry["path"])),
            text(&entry["htu"]),
            "{entry}"
        );
    }
}

/// What a Plane checks (`htu`, RFC 9449 section 4.3): each `htu` compared with the URL a listener
/// expects as the vector says, by the verifier itself, on a proof otherwise valid signed with the
/// vectors' Ed25519 test key: accepted when the two match, refused for its `htu` otherwise.
#[test]
fn every_htu_compares_as_the_vector_says() {
    let vectors = vectors();
    let key = list(&vectors, "keys")
        .iter()
        .find(|key| key["alg"] == "EdDSA")
        .expect("the Ed25519 test key");
    let seed = URL_SAFE_NO_PAD
        .decode(text(&key["private_jwk"]["d"]))
        .expect("the seed");
    let pair = ring::signature::Ed25519KeyPair::from_seed_unchecked(&seed).expect("the test key");
    let now = vectors["now"].as_u64().expect("a time");
    for (index, entry) in list(&vectors["htu"], "compare").iter().enumerate() {
        let encode =
            |value: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(value).expect("JSON"));
        let header =
            encode(&json!({ "typ": "dpop+jwt", "alg": "EdDSA", "jwk": key["public_jwk"] }));
        let claims = encode(&json!({
            "jti": format!("htu-{index}"),
            "htm": "POST",
            "htu": entry["htu"],
            "iat": now,
            "nonce": vectors["nonce"],
        }));
        let signed = format!("{header}.{claims}");
        let proof = format!(
            "{signed}.{}",
            URL_SAFE_NO_PAD.encode(pair.sign(signed.as_bytes()))
        );
        let judged = replica(&vectors).check(
            &proof,
            &Expected {
                method: "POST",
                url: text(&entry["expected"]),
                access_token: None,
                jkt: None,
                principal: "vectors",
            },
            now,
        );
        if entry["matches"] == true {
            assert!(judged.is_ok(), "{entry}: {judged:?}");
        } else {
            assert!(
                matches!(judged, Err(Refusal::Invalid(reason)) if reason.contains("htu")),
                "{entry}: {judged:?}"
            );
        }
    }
}

/// What a Plane checks, step 4, and the token endpoint's proof (D-203): every proof judged by the
/// Planes' verifier answers as the vector says, presentation after presentation on one replica,
/// a refusal with its code and for the check the vector names, an acceptance with the thumbprint
/// of the key it proved; and the header and claims the vector shows are the proof's own.
#[test]
fn every_proof_is_answered_by_the_planes_verifier_as_the_vector_says() {
    let vectors = vectors();
    let now = vectors["now"].as_u64().expect("a time");
    let mut planes = std::collections::BTreeSet::new();
    let mut refused = std::collections::BTreeSet::new();
    for entry in list(&vectors, "proofs") {
        let name = text(&entry["name"]);
        let proof = text(&entry["proof"]);
        let mut parts = proof.split('.');
        for shown in ["header", "claims"] {
            let decoded: Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD
                    .decode(parts.next().expect("a part"))
                    .expect("base64url"),
            )
            .expect("JSON");
            assert_eq!(
                decoded, entry[shown],
                "{name}: the {shown} shown is the proof's"
            );
        }
        let url = url_of(text(&entry["public_url"]), text(&entry["path"]));
        assert_eq!(url, text(&entry["request"]["url"]), "{name}");
        let method = text(&entry["request"]["method"]);
        let plane = text(&entry["plane"]);
        planes.insert(plane.to_owned());
        let (access_token, jkt) = match plane {
            // A Data Plane's request: the access token it carries and that token's `cnf.jkt`.
            "data-plane" => (
                Some(text(&entry["access_token"])),
                Some(text(&entry["jkt"])),
            ),
            // The Authority Plane's token endpoint: no token yet, no key to match.
            "authority-plane" => {
                assert!(entry["access_token"].is_null() && entry["jkt"].is_null());
                (None, None)
            }
            other => panic!("{name}: no Plane `{other}`"),
        };
        let expected = Expected {
            method,
            url: &url,
            access_token,
            jkt,
            principal: "vectors",
        };
        let replica = replica(&vectors);
        for (presented, outcome) in list(entry, "outcomes").iter().enumerate() {
            let at = format!("{name}, presented {}", presented + 1);
            let judged = replica.check(proof, &expected, now);
            if outcome["accepted"] == true {
                assert_eq!(
                    judged,
                    Ok(Proved {
                        jkt: text(&outcome["jkt"]).to_owned()
                    }),
                    "{at}"
                );
                continue;
            }
            let refusal = judged.expect_err(&at);
            let check = text(&outcome["check"]);
            refused.insert(check.to_owned());
            assert_eq!(refusal.code(), text(&outcome["code"]), "{at}: {refusal:?}");
            match refusal {
                Refusal::Invalid(reason) => assert!(
                    named_by(check).iter().any(|named| reason.contains(named)),
                    "{at}: refused for `{reason}`, the vector says `{check}`"
                ),
                Refusal::UseNonce => assert_eq!(check, "nonce", "{at}"),
                Refusal::Replayed => assert_eq!(check, "jti_replayed", "{at}"),
                other => panic!("{at}: {other:?}"),
            }
        }
    }
    assert_eq!(
        planes.into_iter().collect::<Vec<_>>(),
        ["authority-plane", "data-plane"]
    );
    for check in [
        "htm",
        "htu",
        "ath",
        "jkt",
        "iat",
        "typ",
        "alg",
        "signature",
        "nonce",
        "jti_replayed",
    ] {
        assert!(
            refused.contains(check),
            "no vector is refused for its {check}"
        );
    }
}
