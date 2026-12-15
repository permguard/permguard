// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The client's trust boundary, attacked one lie at a time.
//!
//! `verify_statement` is what stands between a workspace and a compromised
//! or impersonated server: every test here presents one specific forgery —
//! a foreign key, a swapped kid, a tampered byte, a replayed counter, a
//! statement for somebody else's ledger — and asserts the refusal, with the
//! words an operator would read. The one happy path at the top is the
//! baseline that proves the refusals are refusals, not breakage.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use base64::Engine as _;
use permguard_client::checkpoint::Checkpoint;
use permguard_client::verify::verify_statement;
use permguard_objects::digest::Digest;
use permguard_objects::statement::{HeadStatement, SignedHead};
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair as _};

const ZONE: &str = "zone-guid";
const LEDGER: &str = "ledger-guid";
const REF: &str = "main";

fn keypair() -> Ed25519KeyPair {
    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("a key generates");
    Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect("the key loads")
}

/// The `kid` `key` is published under in the `control.attest` ring: its thumbprint.
fn kid(key: &Ed25519KeyPair) -> String {
    let thumbprint = permguard_objects::crypto::thumbprint::jwk_thumbprint(
        permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
        key.public_key().as_ref(),
    )
    .expect("a thumbprint");
    format!("0198f2aa-0000-7000-8000-000000000001.control.attest:{thumbprint}")
}

/// The JWK of `key` as the `control.attest` ring publishes it.
fn jwk(key: &Ed25519KeyPair) -> String {
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.public_key().as_ref());
    format!(
        r#"{{"kid":"{}","kty":"OKP","crv":"Ed25519","x":"{x}","alg":"EdDSA","use":"sig"}}"#,
        kid(key)
    )
}

/// The `control.attest` set of the one key `key`.
fn jwks_for(key: &Ed25519KeyPair) -> Vec<u8> {
    format!(r#"{{"keys":[{}]}}"#, jwk(key)).into_bytes()
}

/// The digest the set of `key` takes at `epoch`: what a statement signed under it names.
fn set_of(key: &Ed25519KeyPair, epoch: u64) -> Digest {
    permguard_client::verify::key_set_digest_of(&jwks_for(key), epoch).expect("the set digests")
}

/// The ref digest of the state at `counter` whose head is `content`'s; the client never computes
/// one, it compares them.
fn ref_digest(counter: u64, content: &[u8]) -> Digest {
    Digest::compute(&[&counter.to_be_bytes()[..], content].concat())
}

fn statement(counter: u64, content: &[u8]) -> HeadStatement {
    HeadStatement {
        zone: ZONE.into(),
        ledger: LEDGER.into(),
        r#ref: REF.into(),
        digest: Digest::compute(content),
        counter,
        signed_at: 1_700_000_000,
        authority_host_id: [7; 16],
        ref_digest: ref_digest(counter, content),
        ring_epoch: 1,
        key_set_digest: Digest::compute(b"key set"),
    }
}

/// `statement` signed by `key` under `kid`, naming the set of `key` at its epoch when it names
/// no set of its own: the statement an honest Control Plane holding `key` signs.
fn signed(statement: &HeadStatement, kid: &[u8], key: &Ed25519KeyPair) -> Vec<u8> {
    let mut statement = statement.clone();
    if statement.key_set_digest == Digest::compute(b"key set") {
        statement.key_set_digest = set_of(key, statement.ring_epoch);
    }
    SignedHead::sign(&statement, key, kid)
        .expect("the statement signs")
        .encode()
        .expect("it encodes")
}

fn checkpoint(counter: u64, content: &[u8]) -> Checkpoint {
    Checkpoint {
        head: Digest::compute(content).to_string(),
        counter,
        ref_digest: Some(ref_digest(counter, content).to_string()),
        ..Checkpoint::default()
    }
}

/// A checkpoint written before the ref digest existed.
fn legacy_checkpoint(counter: u64, content: &[u8]) -> Checkpoint {
    Checkpoint {
        ref_digest: None,
        ..checkpoint(counter, content)
    }
}

/// Runs the verification against the standard identity, returning the error.
fn refused(jwks: &[u8], envelope: &[u8], checkpoint: Option<&Checkpoint>) -> String {
    verify_statement(jwks, envelope, ZONE, LEDGER, REF, checkpoint)
        .expect_err("the forgery must be refused")
}

#[test]
fn the_honest_case_verifies_and_advances() {
    let key = keypair();
    let envelope = signed(&statement(2, b"new"), kid(&key).as_bytes(), &key);

    let verified = verify_statement(
        &jwks_for(&key),
        &envelope,
        ZONE,
        LEDGER,
        REF,
        Some(&checkpoint(1, b"old")),
    )
    .expect("an honest statement verifies");

    assert_eq!(verified.counter, 2);
    assert_eq!(verified.digest, Digest::compute(b"new"));
}

#[test]
fn seeing_the_same_head_again_is_not_an_attack() {
    // A retried pull presents the counter the checkpoint already holds, with
    // the same digest: idempotence, not equivocation.
    let key = keypair();
    let envelope = signed(&statement(2, b"same"), kid(&key).as_bytes(), &key);

    verify_statement(
        &jwks_for(&key),
        &envelope,
        ZONE,
        LEDGER,
        REF,
        Some(&checkpoint(2, b"same")),
    )
    .expect("the same head twice is fine");
}

#[test]
fn a_kid_the_ring_never_published_is_refused() {
    let key = keypair();
    let envelope = signed(&statement(1, b"x"), b"rogue-key", &key);

    let error = refused(&jwks_for(&key), &envelope, None);
    assert!(error.contains("no key `rogue-key`"), "{error}");
}

#[test]
fn a_signature_from_the_wrong_key_is_refused_even_under_the_right_kid() {
    // The impersonation case: the attacker knows a published kid but not its
    // private half, so they sign with their own key and borrow the name.
    let ring_key = keypair();
    let attacker = keypair();
    let envelope = signed(&statement(1, b"x"), kid(&ring_key).as_bytes(), &attacker);

    let error = refused(&jwks_for(&ring_key), &envelope, None);
    assert!(error.contains("does not verify"), "{error}");
}

#[test]
fn a_key_outside_the_pinned_profile_is_refused_before_any_crypto_runs() {
    let key = keypair();
    let envelope = signed(&statement(1, b"x"), kid(&key).as_bytes(), &key);
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.public_key().as_ref());
    let k1 = kid(&key);

    // The right key material presented under the wrong profile: refused on
    // the profile, so nothing downstream ever depends on a lax ring.
    for wrong in [
        format!(r#"{{"keys":[{{"kid":"{k1}","kty":"RSA","x":"{x}","alg":"EdDSA"}}]}}"#),
        format!(
            r#"{{"keys":[{{"kid":"{k1}","kty":"OKP","crv":"X25519","x":"{x}","alg":"EdDSA"}}]}}"#
        ),
        format!(
            r#"{{"keys":[{{"kid":"{k1}","kty":"OKP","crv":"Ed25519","x":"{x}","alg":"none"}}]}}"#
        ),
    ] {
        let error = refused(wrong.as_bytes(), &envelope, None);
        assert!(error.contains("not a pinned profile"), "{error}");
    }
}

#[test]
fn a_tampered_envelope_is_refused() {
    let key = keypair();
    let mut envelope = signed(&statement(1, b"x"), kid(&key).as_bytes(), &key);
    // Flip one bit near the end — inside the signature or the payload,
    // either way the envelope no longer attests what it claims.
    let last = envelope.len() - 1;
    envelope[last] ^= 0x01;

    let error = refused(&jwks_for(&key), &envelope, None);
    assert!(
        error.contains("does not verify") || error.contains("does not parse"),
        "{error}"
    );
}

#[test]
fn a_statement_for_somebody_elses_ledger_is_refused() {
    let key = keypair();
    let jwks = jwks_for(&key);

    let mut foreign = statement(1, b"x");
    foreign.ledger = "other-ledger".into();
    let error = refused(&jwks, &signed(&foreign, kid(&key).as_bytes(), &key), None);
    assert!(error.contains("not the tracked ledger"), "{error}");

    let mut foreign = statement(1, b"x");
    foreign.zone = "other-zone".into();
    let error = refused(&jwks, &signed(&foreign, kid(&key).as_bytes(), &key), None);
    assert!(error.contains("not the tracked ledger"), "{error}");
}

#[test]
fn a_statement_for_another_ref_is_refused() {
    let key = keypair();
    let mut foreign = statement(1, b"x");
    foreign.r#ref = "feature/other".into();

    let error = refused(
        &jwks_for(&key),
        &signed(&foreign, kid(&key).as_bytes(), &key),
        None,
    );
    assert!(error.contains("attests the ref `feature/other`"), "{error}");
}

#[test]
fn a_replayed_older_head_is_rollback() {
    // The signature is genuine — an old statement replayed by a compromised
    // server is exactly the attack the counter exists to catch.
    let key = keypair();
    let envelope = signed(&statement(3, b"old"), kid(&key).as_bytes(), &key);

    let error = refused(
        &jwks_for(&key),
        &envelope,
        Some(&checkpoint(5, b"accepted")),
    );
    assert!(error.contains("rollback"), "{error}");
    assert!(error.contains("counter 3 below the accepted 5"), "{error}");
}

#[test]
fn two_heads_for_one_counter_is_equivocation() {
    let key = keypair();
    let envelope = signed(&statement(5, b"forked"), kid(&key).as_bytes(), &key);

    let error = refused(
        &jwks_for(&key),
        &envelope,
        Some(&checkpoint(5, b"accepted")),
    );
    assert!(error.contains("equivocation"), "{error}");
}

/// WP-7.1: the verdict is over the ref digest. The same head at the same counter under another
/// ref state — another history arriving at it — is an equivocation the head alone cannot see.
#[test]
fn another_ref_state_at_one_counter_is_equivocation_even_with_the_same_head() {
    let key = keypair();
    let mut forked = statement(5, b"accepted");
    forked.ref_digest = Digest::compute(b"another history");
    let error = refused(
        &jwks_for(&key),
        &signed(&forked, kid(&key).as_bytes(), &key),
        Some(&checkpoint(5, b"accepted")),
    );
    assert!(error.contains("equivocation"), "{error}");
}

/// A checkpoint written before the ref digest falls back to its head: the same head again is a
/// retry, another head at its counter an equivocation, a lower counter a rollback.
#[test]
fn a_checkpoint_without_a_ref_digest_is_judged_on_its_head() {
    let key = keypair();
    let jwks = jwks_for(&key);
    verify_statement(
        &jwks,
        &signed(&statement(5, b"accepted"), kid(&key).as_bytes(), &key),
        ZONE,
        LEDGER,
        REF,
        Some(&legacy_checkpoint(5, b"accepted")),
    )
    .expect("the head it holds is a retry");
    let error = refused(
        &jwks,
        &signed(&statement(5, b"forked"), kid(&key).as_bytes(), &key),
        Some(&legacy_checkpoint(5, b"accepted")),
    );
    assert!(error.contains("equivocation"), "{error}");
    let error = refused(
        &jwks,
        &signed(&statement(4, b"old"), kid(&key).as_bytes(), &key),
        Some(&legacy_checkpoint(5, b"accepted")),
    );
    assert!(error.contains("rollback"), "{error}");
}

#[test]
fn malformed_inputs_are_parse_errors_never_panics() {
    let key = keypair();
    let envelope = signed(&statement(1, b"x"), kid(&key).as_bytes(), &key);

    let error = refused(b"not json", &envelope, None);
    assert!(error.contains("key ring does not parse"), "{error}");

    let error = refused(&jwks_for(&key), b"not cose", None);
    assert!(error.contains("does not parse"), "{error}");

    let x = "@@not-base64@@";
    let k1 = kid(&key);
    let bad_x = format!(
        r#"{{"keys":[{{"kid":"{k1}","kty":"OKP","crv":"Ed25519","x":"{x}","alg":"EdDSA"}}]}}"#
    );
    let error = refused(bad_x.as_bytes(), &envelope, None);
    assert!(error.contains("does not decode"), "{error}");

    let corrupt = Checkpoint {
        head: "not-a-digest".into(),
        counter: 1,
        ref_digest: None,
        ..Checkpoint::default()
    };
    let error = refused(&jwks_for(&key), &envelope, Some(&corrupt));
    assert!(error.contains("checkpoint is corrupt"), "{error}");
    let corrupt = Checkpoint {
        ref_digest: Some("not-a-digest".into()),
        ..checkpoint(1, b"x")
    };
    let error = refused(&jwks_for(&key), &envelope, Some(&corrupt));
    assert!(error.contains("checkpoint is corrupt"), "{error}");
}

/// WP-3.1: a statement signed under the bare thumbprint verifies against the ring published as
/// `control.attest:<thumbprint>`, and only under the key that thumbprint names.
#[test]
fn a_bare_thumbprint_kid_selects_only_the_key_it_is_the_thumbprint_of() {
    let key = keypair();
    let thumbprint = permguard_objects::crypto::thumbprint::jwk_thumbprint(
        permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
        key.public_key().as_ref(),
    )
    .expect("a thumbprint");
    let envelope = signed(&statement(1, b"new"), thumbprint.as_bytes(), &key);
    verify_statement(&jwks_for(&key), &envelope, ZONE, LEDGER, REF, None)
        .expect("the legacy kid selects its key");

    let other = keypair();
    let error = refused(&jwks_for(&other), &envelope, None);
    assert!(error.contains("has no key"), "{error}");
}

/// WP-7.1: a head statement is signed in the ring's suite, so a P-256 ring's statement verifies
/// against its published `EC` key, and a P-256 key published under `EdDSA` does not.
#[test]
fn a_p256_ring_statement_verifies_against_its_ec_key() {
    use permguard_objects::crypto::suite::{SigningKey, Suite};

    let pkcs8 = SigningKey::generate_pkcs8(Suite::P256Sha256V1).expect("a key is minted");
    let key = SigningKey::from_pkcs8(Suite::P256Sha256V1, &pkcs8).expect("the key reads back");
    let point = key.public_key().to_vec();
    let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let (x, y) = (encode(&point[1..33]), encode(&point[33..]));
    let p1 = format!(
        "0198f2aa-0000-7000-8000-000000000001.control.attest:{}",
        permguard_objects::crypto::thumbprint::jwk_thumbprint(Suite::P256Sha256V1, &point)
            .expect("a thumbprint")
    );
    let jwks = format!(
        r#"{{"keys":[{{"kid":"{p1}","kty":"EC","crv":"P-256","x":"{x}","y":"{y}","alg":"ES256"}}]}}"#
    );
    let mut named = statement(1, b"x");
    named.key_set_digest = permguard_client::verify::key_set_digest_of(jwks.as_bytes(), 1)
        .expect("the P-256 set digests");
    let envelope = SignedHead::sign_with(&named, Suite::P256Sha256V1, p1.as_bytes(), |bytes| {
        key.sign(bytes)
            .map(|signature| signature.to_vec())
            .map_err(|error| {
                permguard_objects::statement::StatementError::Signer(error.to_string())
            })
    })
    .expect("signs")
    .encode()
    .expect("encodes");

    verify_statement(jwks.as_bytes(), &envelope, ZONE, LEDGER, REF, None)
        .expect("the P-256 statement verifies");

    let mislabelled = format!(
        r#"{{"keys":[{{"kid":"{p1}","kty":"EC","crv":"P-256","x":"{x}","y":"{y}","alg":"EdDSA"}}]}}"#
    );
    let error = refused(mislabelled.as_bytes(), &envelope, None);
    assert!(error.contains("not a pinned profile"), "{error}");
}

/// Iteration 06, D7: a server that serves a ring of its own beside the honest key, and signs a
/// statement naming the honest set, is refused: the ring that verifies is never the named set.
#[test]
fn a_ring_that_is_not_the_named_set_is_refused() {
    let key = keypair();
    let extra = keypair();
    let envelope = signed(&statement(1, b"x"), kid(&key).as_bytes(), &key);
    let widened = format!(r#"{{"keys":[{},{}]}}"#, jwk(&key), jwk(&extra));

    let error = refused(widened.as_bytes(), &envelope, None);
    assert!(
        error.contains("not the `control.attest` set the head statement names"),
        "{error}"
    );

    // And a statement naming the widened set is refused when only the honest key is served.
    let mut claimed = statement(1, b"x");
    claimed.key_set_digest = permguard_client::verify::key_set_digest_of(widened.as_bytes(), 1)
        .expect("the widened set digests");
    let error = refused(
        &jwks_for(&key),
        &signed(&claimed, kid(&key).as_bytes(), &key),
        None,
    );
    assert!(error.contains("not the `control.attest` set"), "{error}");
}

/// D-612 (Keys: a key set is bound to the Host identity, naming the space): one `control.attest`
/// set is one Control Plane's space. A ring that serves, beside the honest key, a key of another
/// space of the same kind is no set at all: it digests to nothing, and a statement verified against
/// it is refused, whatever set it names.
#[test]
fn a_set_mixing_two_spaces_keys_is_refused() {
    let key = keypair();
    let other = keypair();
    let other_space = jwk(&other).replace(
        "0198f2aa-0000-7000-8000-000000000001.control.attest:",
        "0198f2aa-0000-7000-8000-000000000002.control.attest:",
    );
    let mixed = format!(r#"{{"keys":[{},{other_space}]}}"#, jwk(&key));

    let error = permguard_client::verify::key_set_digest_of(mixed.as_bytes(), 1)
        .expect_err("two spaces in one set");
    assert!(error.contains("mixes two spaces' keys"), "{error}");
    let envelope = signed(&statement(1, b"x"), kid(&key).as_bytes(), &key);
    let error = refused(mixed.as_bytes(), &envelope, None);
    assert!(error.contains("mixes two spaces' keys"), "{error}");
}

/// D7: a ring key published under another name than its thumbprint is no key of the set.
#[test]
fn a_key_not_published_under_its_thumbprint_is_refused() {
    let key = keypair();
    let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.public_key().as_ref());
    let envelope = signed(&statement(1, b"x"), b"k1", &key);
    let jwks = format!(
        r#"{{"keys":[{{"kid":"k1","kty":"OKP","crv":"Ed25519","x":"{x}","alg":"EdDSA"}}]}}"#
    );
    let error = refused(jwks.as_bytes(), &envelope, None);
    assert!(
        error.contains("not published under its thumbprint"),
        "{error}"
    );
}

/// D7: the ring never goes back, nor forks at one epoch, against the checkpoint, on every
/// verification and not only under a pinned expectation.
#[test]
fn a_ring_older_than_the_checkpoint_or_forked_at_its_epoch_is_refused() {
    let key = keypair();
    let held = Checkpoint {
        ring_epoch: Some(2),
        key_set_digest: Some(set_of(&key, 2).to_string()),
        ..checkpoint(1, b"old")
    };
    let error = refused(
        &jwks_for(&key),
        &signed(&statement(2, b"new"), kid(&key).as_bytes(), &key),
        Some(&held),
    );
    assert!(error.contains("ring rollback"), "{error}");

    let forked = Checkpoint {
        ring_epoch: Some(1),
        key_set_digest: Some(Digest::compute(b"another set").to_string()),
        ..checkpoint(1, b"old")
    };
    let error = refused(
        &jwks_for(&key),
        &signed(&statement(2, b"new"), kid(&key).as_bytes(), &key),
        Some(&forked),
    );
    assert!(error.contains("ring equivocation"), "{error}");

    let mut next = statement(2, b"new");
    next.ring_epoch = 3;
    verify_statement(
        &jwks_for(&key),
        &signed(&next, kid(&key).as_bytes(), &key),
        ZONE,
        LEDGER,
        REF,
        Some(&held),
    )
    .expect("a later epoch follows");
}
