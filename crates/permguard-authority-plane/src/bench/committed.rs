// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! SEC-006 on a volume (`req1-iam-community.md` One identifier, one writer): nothing is signed for
//! a state not yet durable. A token is signed only once the transaction that records it commits,
//! and a status list states only what the token store committed: a store that does not commit
//! leaves no signature of what it would have made true.

#![allow(clippy::expect_used)]

use base64::Engine as _;
use permguard_core::idempotency::Idempotency;

use super::*;
use crate::authority::RevokeToken;

/// The bits a signed status list states.
fn bits(compact: &str) -> serde_json::Value {
    let payload = compact.split('.').nth(1).expect("a payload");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url");
    let payload: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
    payload["status_list"]["lst"].clone()
}

/// The status list `claims` names, by its id.
fn list_of(claims: &serde_json::Value) -> String {
    claims["status"]["status_list"]["uri"]
        .as_str()
        .and_then(|uri| uri.rsplit('/').next())
        .expect("a status list")
        .to_owned()
}

/// SEC-006, a token: when the transaction that records it does not commit, no token is signed nor
/// returned, and the store holds none; once it commits, the token signed is the one recorded.
#[test]
fn sec_006_a_token_whose_record_does_not_commit_is_never_signed_nor_returned() {
    let bench = bench("sec-006-token");
    bench.seed(identity(
        "permguard://acme.com/global/eu-west-1/platform/data-plane/",
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let asked = Bench::certified(&bench.ca, DP, Some(CP));
    bench.commits.fail(true);
    assert!(
        matches!(bench.issue(&asked), Err(TokenRefusal::Unavailable(_))),
        "no token leaves"
    );
    assert!(
        bench.tokens.live_tokens(now()).expect("read").is_empty(),
        "nothing recorded"
    );
    bench.commits.fail(false);
    let claims = bench.issue(&asked).expect("issued once its record commits");
    let jti = crate::tokens::parse_id(claims["jti"].as_str().expect("a jti")).expect("an id");
    assert!(
        bench.tokens.token(&jti).expect("read").is_some(),
        "the token signed is the one the store committed"
    );
}

/// SEC-006, a status list: a revocation that commits is in the next list signed; one whose
/// transaction does not commit is in no list signed after it.
#[test]
fn sec_006_a_status_list_states_only_what_the_store_committed() {
    let bench = bench("sec-006-list");
    bench.seed(identity(
        "permguard://acme.com/global/eu-west-1/platform/data-plane/",
        &[(CP, &["data-plane-member@plane/control/*"])],
    ));
    let issue = || {
        bench
            .authority
            .issue_token(&Bench::certified(&bench.ca, DP, Some(CP)), "192.0.2.1")
            .expect("issued")
    };
    let revoke = |jti: &str| {
        bench.authority.revoke_token(
            &operator(),
            jti,
            RevokeToken {
                idempotency: Idempotency::none(),
            },
        )
    };
    let first = issue();
    let list = list_of(&claims(&first.answer.access_token));
    // A second token of the same list: several are open at once, each drawn from at random.
    let second = (0..200)
        .map(|_| issue())
        .find(|issued| list_of(&claims(&issued.answer.access_token)) == list)
        .expect("a second token in the first list");
    let before = bits(&bench.authority.list_token(&list).expect("signed"));
    revoke(&first.jti).expect("revoked");
    let revoked = bits(&bench.authority.list_token(&list).expect("signed"));
    assert_ne!(
        revoked, before,
        "the committed revocation is in the next list"
    );
    bench.commits.fail(true);
    revoke(&second.jti).expect_err("the revocation does not commit");
    assert_eq!(
        bits(&bench.authority.list_token(&list).expect("signed")),
        revoked,
        "no list states a revocation the store did not commit"
    );
}

/// SEC-042 (`req1-iam-community.md` One semantics on both backends): these security tests again,
/// unchanged, with the bench's state on `postgresql-s3`.
mod sec_042_on_postgresql {
    #[test]
    fn sec_006_a_token_whose_record_does_not_commit_is_never_signed_nor_returned_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_006_a_token_whose_record_does_not_commit_is_never_signed_nor_returned_on_postgresql",
            super::sec_006_a_token_whose_record_does_not_commit_is_never_signed_nor_returned,
        );
    }

    #[test]
    fn sec_006_a_status_list_states_only_what_the_store_committed_on_postgresql() {
        crate::bench::on_postgresql(
            "sec_006_a_status_list_states_only_what_the_store_committed_on_postgresql",
            super::sec_006_a_status_list_states_only_what_the_store_committed,
        );
    }
}
