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
//!
//! The suite does not retire a closed list: closing one takes every entry of a list drawn.

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use permguard_authority_contract::published::RuleForm;
use permguard_core::authz::{AuthorizationDetail, Selector};
use permguard_host::authz::access_tokens::CLOCK_SKEW;
use permguard_host::identity::record::uuid_text;
use permguard_host::operations::journal::OperationId;
use permguard_host::operations::mutation::Applying;
use permguard_objects::status_list::ENTRIES;

use super::{IssuedToken, Spending, Spent, TokenDraft, TokenError, TokenStore, status};
use crate::identity_sources::Subject;

const NOW: u64 = 1_800_000_000;

fn draft(subject: &str) -> TokenDraft {
    TokenDraft {
        subject: subject.to_owned(),
        audience: "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01".to_owned(),
        details: vec![AuthorizationDetail {
            actions: std::iter::once("decision.evaluate".to_owned()).collect(),
            selector: Selector::parse("plane/data/*").expect("a selector"),
        }],
        identity_source: Some("administration/acme-ca".to_owned()),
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

fn of<'a>(subject: &'a str) -> impl Fn(&IssuedToken) -> bool + 'a {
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
}

/// The `jti` replay cache (SEC-064): a JWT's `jti` is spent with the token it obtains, by its
/// issuer, refused `Replayed` while unexpired with nothing written, whichever source admitted it,
/// read as spent by [`TokenStore::spending`], spent again once its end has passed; another
/// issuer's `jti` of the same text is its own.
fn a_jti_is_spent_once<S: TokenStore + ?Sized>(store: &S) {
    let corp = "https://idp.acme.com";
    let asserted = |issuer: &str, jti: &str, until: u64| TokenDraft {
        spent: Some(Spent {
            issuer: issuer.to_owned(),
            jti: jti.to_owned(),
            until,
        }),
        ..draft("lucia")
    };
    assert_eq!(
        store.spending(corp, "j-1", NOW).expect("read"),
        Spending::Unspent
    );
    store
        .issue(asserted(corp, "j-1", NOW + 360), NOW)
        .expect("spent with its token");
    assert_eq!(
        store.spending(corp, "j-1", NOW).expect("read"),
        Spending::Spent
    );
    let before = store.live_tokens(NOW).expect("read").len();
    assert!(matches!(
        store.issue(asserted(corp, "j-1", NOW + 360), NOW + 10),
        Err(TokenError::Replayed)
    ));
    assert_eq!(
        store.live_tokens(NOW).expect("read").len(),
        before,
        "nothing written"
    );
    store
        .issue(
            asserted("https://idp.partner.example", "j-1", NOW + 360),
            NOW,
        )
        .expect("another issuer's jti is its own");
    assert_eq!(
        store.spending(corp, "j-1", NOW + 360).expect("read"),
        Spending::Unspent,
        "past its end"
    );
    store
        .issue(asserted(corp, "j-1", NOW + 720), NOW + 360)
        .expect("spent again past its end");
    assert!(matches!(
        store.issue(asserted(corp, "j-1", NOW + 720), NOW + 361),
        Err(TokenError::Replayed)
    ));
}

/// Tenants on the volume, deleting a tenant (D-885): a tenant's tokens are refused forgetting
/// while one is live, kept while a revoked one has not expired, since its list entry must keep
/// saying so, and forgotten once every one has expired; the lists keep every entry's status, so
/// no entry is drawn again, and another tenant's tokens stay.
fn a_deleted_tenant_is_forgotten<S: TokenStore + ?Sized>(store: &S) {
    let tenant = "0198f2aa-0000-7000-8000-0000000000d1";
    let theirs = format!(
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/{tenant}/workload/payroll"
    );
    let gone = permguard_core::identifier::Tenant::parse(tenant).expect("a tenant");
    let token = store.issue(draft(&theirs), NOW).expect("issued");
    let kept = store.issue(draft("billing"), NOW).expect("issued");
    assert!(
        matches!(store.remove_tenant(gone, NOW), Err(TokenError::Invalid(_))),
        "a live token of the tenant is revoked before it is forgotten"
    );
    store
        .set_status(None, &of(&theirs), status::INVALID, "t", NOW)
        .expect("revoked");
    assert_eq!(
        store.remove_tenant(gone, NOW).expect("kept"),
        0,
        "a revoked token not yet expired is kept"
    );
    assert_eq!(entry(store, &token), status::INVALID);
    let past = token.expires_at;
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
    assert_eq!(first.subject, "billing");
    assert_eq!(
        first.identity_source.as_deref(),
        Some("administration/acme-ca")
    );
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

    let set = |value: u8| store.set_status(None, &of("billing"), value, "t", NOW);
    assert_eq!(set(status::INVALID).expect("set"), 1);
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
    assert_eq!(
        set(status::INVALID).expect("nothing"),
        0,
        "the status it holds"
    );
    assert_eq!(
        set(status::VALID).expect("nothing"),
        0,
        "INVALID is terminal"
    );
    assert_eq!(held(store, &billing).status, status::INVALID);

    // The other identity's token was never selected.
    assert_eq!(held(store, &payroll).status, status::VALID);
    assert_eq!(entry(store, &payroll), status::VALID);
    assert_eq!(
        store
            .set_status(None, &of("nobody"), status::INVALID, "t", NOW)
            .expect("nothing"),
        0
    );
    // Valid and revoked are the only values written: a suspended identity's tokens are revoked.
    for value in [2, 9] {
        assert!(
            matches!(
                store.set_status(None, &of("payroll"), value, "t", NOW),
                Err(TokenError::Invalid(ref said)) if said == &format!("{value} is not a token status")
            ),
            "{value}"
        );
    }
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
            .set_status(None, &of("billing"), status::INVALID, "t", past)
            .expect("nothing"),
        0
    );
    assert_eq!(revision(store), before);
    assert_eq!(
        store
            .set_status(None, &of("billing"), status::INVALID, "t", past - 1)
            .expect("set"),
        1
    );
    assert_eq!(held(store, &token).status, status::INVALID);
}

fn the_open_list_never_retires<S: TokenStore + ?Sized>(store: &S) {
    let token = store.issue(draft("billing"), NOW).expect("issued");
    let later = token.expires_at + CLOCK_SKEW + 1;
    let before = revision(store);
    assert_eq!(store.retire_expired("t", later).expect("retired"), 0);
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
                .set_status(Some(applying), &of("billing"), status::INVALID, "t", NOW)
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
    assert_eq!(named, uuid_text(&billing.jti));
    assert!(at > 0 && at <= revision(store));
    assert_eq!(held(store, &billing).status, status::INVALID);
    assert_eq!(held(store, &payroll).status, status::VALID);

    // An operation that changes no token leaves nothing to find.
    let mut idle = None;
    operate(&mut |applying| {
        assert_eq!(
            store
                .set_status(Some(applying), &of("nobody"), status::INVALID, "t", NOW)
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
