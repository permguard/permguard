// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The conformance suite of [`TokenStore`]: what every backend of the contract does the same
//! way (`1-architecture/8` Store contracts).
//!
//! [`run`] takes how a backend makes one empty store and runs every case on a store of its own.
//! A case panics with what it expected, as a test does. A backend proves what only it can, that
//! its tokens survive its own restart, in its own tests.
//!
//! | Case                            | Rule of the contract                                       |
//! | ------------------------------- | ---------------------------------------------------------- |
//! | `an_empty_store`                | nothing held, revision 0                                   |
//! | `a_token_draws_an_entry`        | an issue opens a list while fewer than [`OPEN_LISTS`](super::OPEN_LISTS) are, and draws the next of a list's counter |
//! | `the_invalid_is_refused`        | a token expires after it is issued and carries an element  |
//! | `a_status_changes_and_ends`     | a change is counted and shown in the list; `INVALID` ends  |
//! | `an_expired_token_is_left`      | past a clock skew after its expiry a token is not changed  |
//! | `the_open_list_never_retires`   | an open list never retires, whatever expired in it         |
//! | `the_newest_token_reads_first`  | live tokens newest first; a key's last use                 |
//! | `an_operation_is_found`         | a status changed in an operation is found by it            |
//! | `a_jti_is_spent_once`           | a JWT's `jti` spent with its token, once a source, until its end |
//! | `a_jti_is_kept_for_a_clock_behind` | forgotten a clock skew past its end, never before       |
//! | `a_certificate_is_kept_once`    | a certificate recorded with its first token, once a source, past its tokens, found by its CA and its serial |
//! | `a_certificate_is_forgotten_at_its_end` | and no earlier                                     |
//! | `a_certificate_outlives_the_tenant_and_the_lists` | neither a tenant deleted nor the lists retired forget one |
//! | `a_full_source_refuses_a_new_certificate_alone` | a recorded one and another source are served |
//!
//! The suite does not retire a closed list: closing one takes every entry of a list drawn.

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use permguard_authority_contract::published::RuleForm;
use permguard_core::authz::{AuthorizationDetail, Selector};
use permguard_core::identifier::Uuid;
use permguard_host::authz::access_tokens::CLOCK_SKEW;
use permguard_host::operations::mutation::Applying;
use permguard_host_core::ids::OperationId;
use permguard_objects::status_list::ENTRIES;

use super::{
    IssuedToken, Listed, MAX_CERTIFICATES_PER_SOURCE, SeenCertificate, Spending, Spent, TokenDraft,
    TokenError, TokenStore, status, test_id,
};
use crate::identity_sources::Subject;

const NOW: u64 = 1_800_000_000;
/// How long a `jti` is kept past its end with a Host's `time.max_clock_skew` at its default.
const KEPT: u64 = super::spent_kept(permguard_core::config::DEFAULT_TIME_MAX_CLOCK_SKEW.as_secs());

fn draft(name: &str) -> TokenDraft {
    TokenDraft {
        subject: test_id(name),
        audience: test_id(
            "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
        ),
        details: vec![AuthorizationDetail {
            actions: std::iter::once("decision.evaluate".to_owned()).collect(),
            selector: Selector::parse("plane/data/*").expect("a selector"),
        }],
        identity_source: Some("platform/acme-ca".to_owned()),
        anchor: Some("ab".repeat(32)),
        certificate: Some("x5t".to_owned()),
        key: Some("jkt".to_owned()),
        serial: Some("0a1b2c".to_owned()),
        source_subject: Some(Subject {
            form: RuleForm::Spiffe,
            value: "spiffe://acme.com/ns/billing/sa/billing".to_owned(),
        }),
        expires_at: NOW + 3_600,
        spent: None,
        seen: None,
    }
}

fn revision<S: TokenStore + ?Sized>(store: &S) -> u64 {
    store.revision().expect("the revision reads")
}

fn held<S: TokenStore + ?Sized>(store: &S, token: &IssuedToken) -> IssuedToken {
    store
        .token(&token.jti)
        .expect("the token reads")
        .expect("the token is held")
}

/// The value of the list entry `token` reads its status from.
fn entry<S: TokenStore + ?Sized>(store: &S, token: &IssuedToken) -> u8 {
    store
        .list(&token.list_id)
        .expect("the list reads")
        .expect("the list is held")
        .list
        .get(usize::try_from(token.index).expect("an index"))
        .expect("the entry is in the list")
}

fn of(name: &str) -> impl Fn(&IssuedToken) -> bool {
    let subject = test_id(name);
    move |token| token.subject == subject
}

/// How a suite runs something inside one operation of the mutation engine: the token it is
/// given is one the engine built, a new operation at every call.
pub type Operate<'a> = &'a dyn Fn(&mut dyn FnMut(&Applying<'_>));

/// Runs every case, each on a store `make` has just made empty; `operate` runs what it is given
/// inside one operation of the tokens' domain.
pub fn run<S: TokenStore + ?Sized>(make: &dyn Fn() -> Arc<S>, operate: Operate<'_>) {
    an_operation_is_found(&*make(), operate);
    an_empty_store(&*make());
    a_token_draws_an_entry(&*make());
    the_invalid_is_refused(&*make());
    a_status_changes_and_ends(&*make());
    an_expired_token_is_left(&*make());
    the_open_list_never_retires(&*make());
    the_newest_token_reads_first(&*make());
    a_dr_retires_every_list(&*make());
    a_deleted_tenant_is_forgotten(&*make());
    a_jti_is_spent_once(&*make());
    a_jti_is_kept_for_a_clock_behind(&*make());
    a_certificate_is_kept_once(&*make());
    a_certificate_is_forgotten_at_its_end(&*make());
    a_certificate_outlives_the_tenant_and_the_lists(&*make());
    a_full_source_refuses_a_new_certificate_alone(&*make());
}

/// The source, and the SHA-256 of the public key of the CA, the certificates of a case are of.
const ACME_CA: &str = "platform/acme-ca";
const ACME_KEY: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";

/// The certificate numbered `serial` of `acme-ca`, which ends in ninety days.
fn seen(source: &str, serial: &str) -> SeenCertificate {
    SeenCertificate {
        source: source.to_owned(),
        certificate: format!("x5t-{serial}"),
        issuer_key: ACME_KEY.to_owned(),
        serial: serial.to_owned(),
        key: Some(format!("jkt-{serial}")),
        until: NOW + 90 * 86_400,
    }
}

fn certified(name: &str, seen: &SeenCertificate) -> TokenDraft {
    TokenDraft {
        identity_source: Some(seen.source.clone()),
        certificate: Some(seen.certificate.clone()),
        key: seen.key.clone(),
        serial: Some(seen.serial.clone()),
        seen: Some(seen.clone()),
        ..draft(name)
    }
}

/// What a CRL of the CA `issuer_key` that lists `serials` finds in `store` at `now`.
fn found<S: TokenStore + ?Sized>(
    store: &S,
    issuer_key: &str,
    serials: &[&str],
    now: u64,
) -> Vec<SeenCertificate> {
    let listed = Listed::from([(
        issuer_key.to_owned(),
        serials.iter().map(|serial| (*serial).to_owned()).collect(),
    )]);
    store
        .certificates(&listed, now)
        .expect("the certificates read")
}

/// A certificate is recorded with the first token given on it, and no other with the next ones; a
/// second source that proves it records it too. It is found by its CA and its serial, never
/// by one of the two, and it stays when its tokens are revoked and when they expire. A token
/// obtained with no certificate a CRL may revoke records none.
fn a_certificate_is_kept_once<S: TokenStore + ?Sized>(store: &S) {
    let theirs = "1048293746102938/acme-ca";
    let first = seen(ACME_CA, "05");
    store
        .issue(certified("billing", &first), NOW)
        .expect("issued");
    store
        .issue(certified("billing", &first), NOW + 1)
        .expect("issued");
    assert_eq!(
        found(store, ACME_KEY, &["05"], NOW),
        vec![first.clone()],
        "one record, whole"
    );
    let second = seen(theirs, "05");
    store
        .issue(certified("payroll", &second), NOW)
        .expect("issued");
    assert_eq!(
        found(store, ACME_KEY, &["04", "05"], NOW),
        vec![second.clone(), first.clone()],
        "a source each"
    );
    let other_ca = "b2".repeat(32);
    assert!(found(store, &other_ca, &["05"], NOW).is_empty());
    assert!(found(store, ACME_KEY, &["5", "06"], NOW).is_empty());
    assert!(
        store
            .certificates(&Listed::new(), NOW)
            .expect("the certificates read")
            .is_empty()
    );

    let of_other_ca = SeenCertificate {
        issuer_key: other_ca.clone(),
        certificate: "x5t-other".to_owned(),
        key: None,
        ..first.clone()
    };
    store
        .issue(certified("billing", &of_other_ca), NOW)
        .expect("issued");
    assert_eq!(found(store, &other_ca, &["05"], NOW), vec![of_other_ca]);

    store.issue(draft("lucia"), NOW).expect("issued");
    assert!(
        found(store, ACME_KEY, &["0a1b2c"], NOW).is_empty(),
        "no CRL may revoke it"
    );

    store
        .invalidate(None, &|_| true, "t", NOW)
        .expect("revoked");
    let later = NOW + 30 * 86_400;
    store.retire_expired("t", later, KEPT).expect("retired");
    assert!(store.live_tokens(later).expect("read").is_empty());
    assert_eq!(
        found(store, ACME_KEY, &["05"], later),
        vec![second, first],
        "past its tokens"
    );
}

/// A certificate is recorded until its end, and found by no CRL from it; it is forgotten then, and
/// not at the pass before.
fn a_certificate_is_forgotten_at_its_end<S: TokenStore + ?Sized>(store: &S) {
    let ending = SeenCertificate {
        until: NOW + 3_600 + CLOCK_SKEW,
        ..seen(ACME_CA, "05")
    };
    let staying = seen(ACME_CA, "06");
    store
        .issue(certified("billing", &ending), NOW)
        .expect("issued");
    store
        .issue(certified("billing", &staying), NOW)
        .expect("issued");
    let both = ["05", "06"];
    let end = ending.until;
    assert_eq!(
        found(store, ACME_KEY, &both, end - 1),
        vec![ending.clone(), staying.clone()]
    );
    assert_eq!(found(store, ACME_KEY, &both, end), vec![staying.clone()]);
    store.retire_expired("t", end - 1, KEPT).expect("retired");
    assert_eq!(
        found(store, ACME_KEY, &both, NOW),
        vec![ending, staying.clone()],
        "not before its end"
    );
    store.retire_expired("t", end, KEPT).expect("retired");
    assert_eq!(
        found(store, ACME_KEY, &both, NOW),
        vec![staying],
        "no longer held"
    );
}

/// The certificates are the space's own: a tenant deleted, and every list retired as a `dr` does,
/// forget the tokens and no certificate.
fn a_certificate_outlives_the_tenant_and_the_lists<S: TokenStore + ?Sized>(store: &S) {
    let tenant = "5048293746102938";
    let theirs = seen(&format!("{tenant}/acme-ca"), "05");
    let token = store
        .issue(
            certified(
                &format!(
                    "permguard://acme.com/global/eu-west-1/{tenant}/identity-pool/default/workload/payroll"
                ),
                &theirs,
            ),
            NOW,
        )
        .expect("issued");
    let gone = permguard_core::identifier::Tenant::parse(tenant).expect("a tenant");
    assert_eq!(
        store
            .remove_tenant(gone, token.expires_at + 2 * CLOCK_SKEW)
            .expect("forgotten"),
        1
    );
    assert_eq!(found(store, ACME_KEY, &["05"], NOW), vec![theirs.clone()]);
    store.retire_every_list("restore", NOW).expect("retired");
    assert_eq!(found(store, ACME_KEY, &["05"], NOW), vec![theirs]);
}

/// A source that records as many certificates as it may gives a token on one recorded already, and
/// refuses a new one with nothing written, while another source records; once its records end it
/// records again.
fn a_full_source_refuses_a_new_certificate_alone<S: TokenStore + ?Sized>(store: &S) {
    let recorded = seen(ACME_CA, "05");
    store
        .issue(certified("billing", &recorded), NOW)
        .expect("issued");
    store.seed(
        (0..MAX_CERTIFICATES_PER_SOURCE - 2)
            .map(|at| SeenCertificate {
                certificate: format!("filled-{at}"),
                serial: format!("f{at:x}"),
                ..recorded.clone()
            })
            .collect(),
    );
    store
        .issue(certified("billing", &seen(ACME_CA, "06")), NOW)
        .expect("the last one it may record");
    let held = (revision(store), store.live_tokens(NOW).expect("read").len());
    let new = seen(ACME_CA, "07");
    assert!(matches!(
        store.issue(certified("billing", &new), NOW),
        Err(TokenError::CertificatesSaturated)
    ));
    assert_eq!(
        (revision(store), store.live_tokens(NOW).expect("read").len()),
        held,
        "nothing written"
    );
    assert!(found(store, ACME_KEY, &["07"], NOW).is_empty());
    store
        .issue(certified("billing", &recorded), NOW)
        .expect("one recorded already is served");
    let elsewhere = seen("1048293746102938/acme-ca", "07");
    store
        .issue(certified("payroll", &elsewhere), NOW)
        .expect("another source is not touched");
    assert_eq!(found(store, ACME_KEY, &["07"], NOW), vec![elsewhere]);
    let after = recorded.until;
    let renewed = SeenCertificate {
        until: after + 3_600,
        ..new
    };
    store
        .issue(
            TokenDraft {
                expires_at: after + 600,
                ..certified("billing", &renewed)
            },
            after,
        )
        .expect("once its records end");
    assert_eq!(found(store, ACME_KEY, &["07"], after), vec![renewed]);
}

/// The `jti` replay cache (SEC-064): a JWT's `jti` is spent with the token it obtains, by its
/// issuer, refused `Replayed` while unexpired with nothing written, whichever source admits it,
/// read as spent by [`TokenStore::spending`], spent again once its end has passed; another
/// issuer's `jti` of the same text is its own.
fn a_jti_is_spent_once<S: TokenStore + ?Sized>(store: &S) {
    let corp = "https://idp.acme.com";
    let (ours, theirs) = ("platform/corp-idp", "1048293746102938/corp-idp");
    let asserted = |source: &str, issuer: &str, jti: &str, until: u64| TokenDraft {
        spent: Some(Spent {
            source: source.to_owned(),
            issuer: issuer.to_owned(),
            jti: jti.to_owned(),
            until,
        }),
        ..draft("lucia")
    };
    assert_eq!(
        store.spending(ours, corp, "j-1", NOW).expect("read"),
        Spending::Unspent
    );
    store
        .issue(asserted(ours, corp, "j-1", NOW + 360), NOW)
        .expect("spent with its token");
    for source in [ours, theirs] {
        assert_eq!(
            store.spending(source, corp, "j-1", NOW).expect("read"),
            Spending::Spent,
            "{source}"
        );
    }
    let before = store.live_tokens(NOW).expect("read").len();
    assert!(matches!(
        store.issue(asserted(theirs, corp, "j-1", NOW + 360), NOW + 10),
        Err(TokenError::Replayed)
    ));
    assert_eq!(
        store.live_tokens(NOW).expect("read").len(),
        before,
        "nothing written"
    );
    store
        .issue(
            asserted(
                "1048293746102938/partner-idp",
                "https://idp.partner.example",
                "j-1",
                NOW + 360,
            ),
            NOW,
        )
        .expect("another issuer's jti is its own");
    assert_eq!(
        store.spending(ours, corp, "j-1", NOW + 360).expect("read"),
        Spending::Unspent,
        "past its end"
    );
    store
        .issue(asserted(ours, corp, "j-1", NOW + 720), NOW + 360)
        .expect("spent again past its end");
    assert!(matches!(
        store.issue(asserted(ours, corp, "j-1", NOW + 720), NOW + 361),
        Err(TokenError::Replayed)
    ));
}

/// SEC-064 where clocks differ (D-053): a `jti` is kept past its end for the clock skew, for the 60
/// seconds of wall time a Host may not have kept and for its 30 of `time.max_clock_skew`, so an
/// instance whose clock is behind, or one started again under a clock set back as far as nothing
/// notices, still refuses the JWT it would admit. Another issue forgets none.
fn a_jti_is_kept_for_a_clock_behind<S: TokenStore + ?Sized>(store: &S) {
    let (source, corp) = ("platform/corp-idp", "https://idp.acme.com");
    let end = NOW + 360;
    let asserted = |jti: &str, until: u64| TokenDraft {
        spent: Some(Spent {
            source: source.to_owned(),
            issuer: corp.to_owned(),
            jti: jti.to_owned(),
            until,
        }),
        ..draft("lucia")
    };
    store
        .issue(asserted("j-1", end), NOW)
        .expect("spent with its token");
    // By a clock ahead, the periodic pass, which forgets, and another issue.
    let pass = |jti: &str, ahead: u64| {
        store.retire_expired("t", ahead, KEPT).expect("retired");
        store
            .issue(asserted(jti, ahead + 360), ahead)
            .expect("another jti spends");
    };
    let forgotten = end + CLOCK_SKEW + 60 + 30;
    pass("j-2", forgotten - 1);
    assert!(
        matches!(
            store.issue(asserted("j-1", end), end - 1),
            Err(TokenError::Replayed)
        ),
        "a clock behind still admits the JWT, whose jti is kept"
    );
    pass("j-3", forgotten);
    assert_eq!(
        store.spending(source, corp, "j-1", NOW).expect("read"),
        Spending::Unspent,
        "then forgotten"
    );
}

/// Tenants on the volume, deleting a tenant (D-885): a tenant's tokens are refused forgetting
/// while one is live, kept while a revoked one has not expired, since its list entry must keep
/// saying so, and forgotten once every one has expired; the lists keep every entry's status, so
/// no entry is drawn again, and another tenant's tokens stay.
fn a_deleted_tenant_is_forgotten<S: TokenStore + ?Sized>(store: &S) {
    let tenant = "5048293746102938";
    let theirs = format!(
        "permguard://acme.com/global/eu-west-1/{tenant}/identity-pool/default/workload/payroll"
    );
    let gone = permguard_core::identifier::Tenant::parse(tenant).expect("a tenant");
    let token = store.issue(draft(&theirs), NOW).expect("issued");
    let kept = store.issue(draft("billing"), NOW).expect("issued");
    assert!(
        matches!(store.remove_tenant(gone, NOW), Err(TokenError::Invalid(_))),
        "a live token of the tenant is revoked before it is forgotten"
    );
    store
        .invalidate(None, &of(&theirs), "t", NOW)
        .expect("revoked");
    assert_eq!(
        store.remove_tenant(gone, NOW).expect("kept"),
        0,
        "a revoked token not yet expired is kept"
    );
    assert_eq!(entry(store, &token), status::INVALID);
    let past = token.expires_at + 2 * CLOCK_SKEW;
    assert_eq!(
        store.remove_tenant(gone, past - 1).expect("kept"),
        0,
        "a Plane whose clock is behind accepts it until then: its entry still refuses it"
    );
    assert_eq!(entry(store, &token), status::INVALID);
    assert_eq!(store.remove_tenant(gone, past).expect("forgotten"), 1);
    assert!(store.token(&token.jti).expect("the token reads").is_none());
    assert_eq!(held(store, &kept).status, status::VALID);
    assert_eq!(store.remove_tenant(gone, past).expect("nothing more"), 0);
    let next = store.issue(draft("billing"), NOW).expect("issued");
    assert_ne!(
        (next.list_id, next.index),
        (token.list_id, token.index),
        "no entry is drawn twice"
    );
}

/// Restore and clone: a `dr` of the Authority Plane opens new status lists and no list entry is
/// drawn twice: every list is retired, the open ones too, with the tokens they hold, and the next
/// token opens a new list at its first entry; a run again retires nothing.
fn a_dr_retires_every_list<S: TokenStore + ?Sized>(store: &S) {
    let before = store.issue(draft("billing"), NOW).expect("issued");
    store.issue(draft("payroll"), NOW).expect("issued");
    let open = store.list_ids().expect("the lists read").len();
    assert!(open >= 1, "open lists");
    let revision_before = revision(store);
    assert_eq!(
        store.retire_every_list("restore", NOW).expect("retired"),
        open
    );
    assert!(revision(store) > revision_before, "a change");
    assert!(store.list_ids().expect("the lists read").is_empty());
    assert_eq!(store.token(&before.jti).expect("the token reads"), None);
    assert_eq!(store.retire_every_list("restore", NOW).expect("again"), 0);
    let after = store.issue(draft("billing"), NOW).expect("issued");
    assert_ne!(after.list_id, before.list_id, "a new list");
    assert_eq!(after.index, 0, "from its first entry");
}

fn an_empty_store<S: TokenStore + ?Sized>(store: &S) {
    assert_eq!(revision(store), 0);
    assert!(store.list_ids().expect("the lists read").is_empty());
    assert!(store.live_tokens(NOW).expect("the tokens read").is_empty());
    assert!(store.token(&[1; 16]).expect("the token reads").is_none());
    assert!(store.list(&[1; 16]).expect("the list reads").is_none());
    assert!(
        store
            .changed_at(&[1; 16])
            .expect("the list reads")
            .is_none()
    );
    assert!(
        store
            .operation(&OperationId::from_bytes([7; 16]))
            .expect("the operation reads")
            .is_none()
    );
}

fn a_token_draws_an_entry<S: TokenStore + ?Sized>(store: &S) {
    let first = store.issue(draft("billing"), NOW).expect("issued");
    let second = store.issue(draft("payroll"), NOW).expect("issued");
    assert_ne!(first.list_id, second.list_id, "several lists open at once");
    assert_eq!(
        (first.index, second.index),
        (0, 0),
        "each list's counter, from its first entry"
    );
    assert_ne!(first.jti, second.jti);
    let mut drawn = vec![(first.list_id, first.index), (second.list_id, second.index)];
    for _ in 0..super::OPEN_LISTS * 2 {
        let token = store.issue(draft("more"), NOW).expect("issued");
        drawn.push((token.list_id, token.index));
    }
    let lists: std::collections::BTreeSet<_> = drawn.iter().map(|(list, _)| *list).collect();
    assert_eq!(
        lists.len(),
        super::OPEN_LISTS,
        "no more lists than open at once"
    );
    let mut unique = drawn.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(
        unique.len(),
        drawn.len(),
        "an entry is drawn once in its list"
    );
    for token in [&first, &second] {
        assert!(usize::try_from(token.index).expect("an index") < ENTRIES);
        assert_eq!(token.status, status::VALID);
        assert_eq!(token.issued_at, NOW);
        assert_eq!(token.expires_at, NOW + 3_600);
        assert_eq!(&held(store, token), token);
        assert_eq!(entry(store, token), status::VALID);
    }
    assert_eq!(first.subject, test_id("billing"));
    assert_eq!(first.identity_source.as_deref(), Some("platform/acme-ca"));
    assert_eq!(first.certificate.as_deref(), Some("x5t"));
    assert_eq!(
        first.source_subject,
        Some(Subject {
            form: RuleForm::Spiffe,
            value: "spiffe://acme.com/ns/billing/sa/billing".to_owned(),
        }),
        "the subject is kept with its form"
    );
    assert_eq!(
        store.list_ids().expect("the lists read").len(),
        super::OPEN_LISTS
    );
    assert!(
        store
            .changed_at(&first.list_id)
            .expect("the list reads")
            .is_some()
    );
}

fn the_invalid_is_refused<S: TokenStore + ?Sized>(store: &S) {
    let mut expired = draft("billing");
    expired.expires_at = NOW;
    assert!(matches!(
        store.issue(expired, NOW),
        Err(TokenError::Invalid(_))
    ));
    let mut bare = draft("billing");
    bare.details.clear();
    assert!(matches!(
        store.issue(bare, NOW),
        Err(TokenError::Invalid(_))
    ));
    assert_eq!(revision(store), 0, "a refusal writes nothing");
    assert!(store.list_ids().expect("the lists read").is_empty());
}

fn a_status_changes_and_ends<S: TokenStore + ?Sized>(store: &S) {
    let billing = store.issue(draft("billing"), NOW).expect("issued");
    let payroll = store.issue(draft("payroll"), NOW).expect("issued");
    let before = revision(store);
    let listed = store
        .changed_at(&billing.list_id)
        .expect("the list reads")
        .expect("the list is held");

    let invalidate = || store.invalidate(None, &of("billing"), "t", NOW);
    assert_eq!(invalidate().expect("invalidated"), 1);
    let ended = revision(store);
    assert!(ended > before, "a status changed is a change");
    assert_eq!(held(store, &billing).status, status::INVALID);
    assert_eq!(entry(store, &billing), status::INVALID);
    assert!(
        store
            .changed_at(&billing.list_id)
            .expect("the list reads")
            .expect("the list is held")
            > listed,
        "a status change is a change of its list"
    );
    assert_eq!(invalidate().expect("nothing"), 0, "INVALID is terminal");
    assert_eq!(held(store, &billing).status, status::INVALID);

    // The other identity's token was never selected.
    assert_eq!(held(store, &payroll).status, status::VALID);
    assert_eq!(entry(store, &payroll), status::VALID);
    assert_eq!(
        store
            .invalidate(None, &of("nobody"), "t", NOW)
            .expect("nothing"),
        0
    );
    assert_eq!(
        revision(store),
        ended,
        "what changes nothing leaves the revision"
    );
}

fn an_expired_token_is_left<S: TokenStore + ?Sized>(store: &S) {
    let token = store.issue(draft("billing"), NOW).expect("issued");
    let before = revision(store);
    // A Plane accepts a token until a clock skew past its expiry: until then it is revocable.
    let past = token.expires_at + CLOCK_SKEW;
    assert_eq!(
        store
            .invalidate(None, &of("billing"), "t", past)
            .expect("nothing"),
        0
    );
    assert_eq!(revision(store), before);
    assert_eq!(
        store
            .invalidate(None, &of("billing"), "t", past - 1)
            .expect("set"),
        1
    );
    assert_eq!(held(store, &token).status, status::INVALID);
}

fn the_open_list_never_retires<S: TokenStore + ?Sized>(store: &S) {
    let token = store.issue(draft("billing"), NOW).expect("issued");
    let later = token.expires_at + CLOCK_SKEW + 1;
    let before = revision(store);
    assert_eq!(store.retire_expired("t", later, KEPT).expect("retired"), 0);
    assert_eq!(revision(store), before);
    assert_eq!(
        store.list_ids().expect("the lists read"),
        vec![token.list_id]
    );
    assert!(
        store
            .live_tokens(later)
            .expect("the tokens read")
            .is_empty()
    );
    // Expired, and still held with its list.
    assert_eq!(held(store, &token).status, status::VALID);
}

fn the_newest_token_reads_first<S: TokenStore + ?Sized>(store: &S) {
    let first = store.issue(draft("billing"), NOW).expect("issued");
    let mut later = draft("payroll");
    later.expires_at = NOW + 7_200;
    let second = store.issue(later, NOW + 10).expect("issued");
    let live: Vec<[u8; 16]> = store
        .live_tokens(NOW + 10)
        .expect("the tokens read")
        .into_iter()
        .map(|token| token.jti)
        .collect();
    assert_eq!(live, vec![second.jti, first.jti]);
    // Not yet expired is live; at its expiry a token is not.
    let live = store
        .live_tokens(first.expires_at)
        .expect("the tokens read");
    assert_eq!(live.len(), 1);
    assert_eq!(live[0].jti, second.jti);
}

fn an_operation_is_found<S: TokenStore + ?Sized>(store: &S, operate: Operate<'_>) {
    let billing = store.issue(draft("billing"), NOW).expect("issued");
    let payroll = store.issue(draft("payroll"), NOW).expect("issued");
    let mut seen = None;
    operate(&mut |applying| {
        assert_eq!(
            store
                .invalidate(Some(applying), &of("billing"), "t", NOW)
                .expect("set in the operation"),
            1
        );
        seen = Some(applying.operation_id());
    });
    let operation = seen.expect("the operation ran");
    // Found with the revision it produced and the token it named: what recovery reads.
    let (at, named) = store
        .operation(&operation)
        .expect("the operation reads")
        .expect("the operation is held");
    assert_eq!(named, Uuid::from_bytes(billing.jti).to_string());
    assert!(at > 0 && at <= revision(store));
    assert_eq!(held(store, &billing).status, status::INVALID);
    assert_eq!(held(store, &payroll).status, status::VALID);

    // An operation that changes no token leaves nothing to find.
    let mut idle = None;
    operate(&mut |applying| {
        assert_eq!(
            store
                .invalidate(Some(applying), &of("nobody"), "t", NOW)
                .expect("nothing"),
            0
        );
        idle = Some(applying.operation_id());
    });
    assert!(
        store
            .operation(&idle.expect("the operation ran"))
            .expect("the operation reads")
            .is_none()
    );
}
