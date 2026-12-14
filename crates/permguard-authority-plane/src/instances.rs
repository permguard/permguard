// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Two Authority Planes over one database (iteration 03, WP-28.2): what one instance signs, the
//! other signs past, and a revocation either commits is in every list signed after it.
//!
//! The tests need a server, as `permguard-postgres`'s `foundations.rs` says, and are skipped
//! without one.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use base64::Engine as _;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::{AuthorizationDetail, Selector};
use permguard_host::authz::Authorization;
use permguard_host::authz::testing::AuthorityRings;
use permguard_host::composition::{
    AUTHORITY_TOKENS, AUTHORITY_TRUST, AccessTokenV1, AuthoritiesV1, Declaration, Host, Presenter,
    StatusListTokenV1,
};
use permguard_host::identity::record::uuid_text;
use permguard_host::time::TimeGuard;
use permguard_postgres::testing::{Cases, server};

use crate::PLANE;
use crate::accounts::postgres::PostgresAccounts;
use crate::authority::{Authority, Parts};
use crate::marks::MarkStore;
use crate::state::postgres::PostgresTable;
use crate::tokens::postgres::{PostgresMarks, PostgresTokens};
use crate::tokens::{TokenDraft, TokenStore, status};

/// An Authority Plane of one instance over `database`, signing with `rings`, the Host's.
fn instance(database: &permguard_postgres::Database, rings: &AuthorityRings) -> Authority {
    instance_feeding(database, rings, None, None)
}

/// [`instance`], its changes run by a mutation engine over `database`: one that writes.
fn writer(database: &permguard_postgres::Database, rings: &AuthorityRings) -> Authority {
    let engine = Arc::new(permguard_postgres::testing::engine(database.clone()));
    instance_feeding(
        database,
        rings,
        None,
        Some(
            permguard_host::composition::MutationHandle::over(engine, crate::accounts::DOMAIN)
                .in_subsystem(PLANE),
        ),
    )
}

/// [`instance`], feeding the trust `trust` of its Host when one is given.
fn instance_feeding(
    database: &permguard_postgres::Database,
    rings: &AuthorityRings,
    trust: Option<Arc<permguard_host::authz::authority::AuthorityTrust>>,
    mutations: Option<permguard_host::composition::MutationHandle>,
) -> Authority {
    let registration = Host::builder()
        .ring(
            AUTHORITY_TOKENS,
            Arc::clone(&rings.tokens) as Arc<dyn permguard_core::KeyManager>,
        )
        .ring(
            AUTHORITY_TRUST,
            Arc::clone(&rings.trust) as Arc<dyn permguard_core::KeyManager>,
        )
        .presenter(Arc::clone(&rings.presenter) as Arc<dyn Presenter>)
        .build()
        .register(
            Declaration::new(PLANE)
                .signs::<AccessTokenV1>()
                .signs::<StatusListTokenV1>()
                .signs::<AuthoritiesV1>()
                .presents_ring(AUTHORITY_TOKENS)
                .presents_ring(AUTHORITY_TRUST),
        )
        .expect("the declaration registers");
    let lists = registration
        .signer::<StatusListTokenV1>()
        .expect("a signer")
        .expect("the ring is composed");
    let tokens = registration
        .signer::<AccessTokenV1>()
        .expect("a signer")
        .expect("the ring is composed");
    let publishing = crate::authority::Publishing {
        published: Arc::new(PostgresTable::new(
            database.clone(),
            crate::authority::PUBLISHED_STORE,
        )),
        signer: registration
            .signer::<AuthoritiesV1>()
            .expect("a signer")
            .expect("the trust ring is composed"),
        tokens: registration
            .ring_presentation(AUTHORITY_TOKENS)
            .expect("declared")
            .expect("presented"),
        trust: registration
            .ring_presentation(AUTHORITY_TRUST)
            .expect("declared")
            .expect("presented"),
    };
    Authority::new(Parts {
        own: permguard_core::identifier::Identifier::parse(
            "permguard://acme.com/global/eu-west-1/authority-plane",
        )
        .expect("an identifier"),
        accounts: Arc::new(PostgresAccounts::new(database.clone())),
        registry: Arc::new(PostgresTokens::new(database.clone())),
        rights: Arc::new(PostgresTable::new(database.clone(), crate::rights::STORE)),
        moves: Arc::new(PostgresTable::new(database.clone(), crate::rights::MOVES)),
        security: Arc::new(PostgresTable::new(database.clone(), crate::security::STORE)),
        plans: Arc::new(PostgresTable::new(
            database.clone(),
            crate::authority::PLANS_STORE,
        )),
        authorities: Arc::new(PostgresTable::new(
            database.clone(),
            crate::authorities::STORE,
        )),
        issuing: crate::issuing::Issuing::Database(database.clone()),
        tokens: Some(tokens),
        lists: Some(lists),
        publishing: Some(publishing),
        issuer: "https://authority.example:8443".to_owned(),
        profile: AssuranceProfile::Development,
        authorization: Arc::new(Authorization::permissive()),
        mutations,
        audit: None,
        trust,
        time: Arc::new(TimeGuard::system(std::time::Duration::from_secs(30))),
        marks: Some(Arc::new(PostgresMarks::new(database.clone())) as Arc<dyn MarkStore>),
        plane_operations: std::collections::BTreeSet::new(),
        directory: Arc::new(permguard_core::extension::FixedTenants),
        policy: Arc::new(permguard_core::extension::TenantBound),
        admission: Arc::new(permguard_core::extension::AdmitAll),
        platform: None,
        max_clock_skew: 30,
        dual_control: false,
        max_staleness: 300,
    })
    .expect("the Authority is made")
}

/// What a signed list says: its `iat` and its bits.
fn read(compact: &str) -> (u64, serde_json::Value) {
    let payload = compact.split('.').nth(1).expect("a payload");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url");
    let payload: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
    (
        payload["iat"].as_u64().expect("an iat"),
        payload["status_list"]["lst"].clone(),
    )
}

/// An instance that read the marks before another signed past them signs past that one (X84),
/// and the revocation the other instance committed is in what it signs.
#[test]
fn instances_sign_one_list_past_each_other_and_lose_no_revocation_on_postgresql() {
    let Some(server) =
        server("instances_sign_one_list_past_each_other_and_lose_no_revocation_on_postgresql")
    else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let rings = AuthorityRings::new(
        &std::env::temp_dir().join(format!("pg-authority-instances-{}", std::process::id())),
    );
    // Both made before either signs: each read the marks as they were then, none.
    let (one, other) = (instance(&database, &rings), instance(&database, &rings));
    let registry = PostgresTokens::new(database.clone());
    let now = permguard_core::time::unix_now();
    let draft = || TokenDraft {
        subject: "billing".to_owned(),
        access_key: "pgak_AAAAAAAAAAAAAAAAAAAA".to_owned(),
        audience: "permguard://acme.com/global/eu-west-1/data-plane/x".to_owned(),
        details: vec![AuthorizationDetail {
            actions: std::iter::once("decision.evaluate".to_owned()).collect(),
            selector: Selector::parse("plane/data/*").expect("a selector"),
        }],
        expires_at: now + 3_600,
        ..TokenDraft::default()
    };
    let first = registry.issue(draft(), now).expect("issued");
    // A second token in the same list: several are open at once, each drawn from at random.
    let second = (0..200)
        .map(|_| registry.issue(draft(), now).expect("issued"))
        .find(|token| token.list_id == first.list_id)
        .expect("a second token in the first list");
    let list = uuid_text(&first.list_id);

    let (signed, _) = read(&one.list_token(&list).expect("signed"));
    // Revoked, then signed again by the same instance: its `iat` strictly after.
    registry
        .set_status(
            None,
            &|token| token.jti == first.jti,
            status::INVALID,
            "operator",
            now,
        )
        .expect("revoked");
    let (revoked_at, revoked) = read(&one.list_token(&list).expect("signed"));
    assert!(revoked_at > signed);
    // The other instance, behind on the mark, signs past it and with the revocation in.
    let (later, bits) = read(&other.list_token(&list).expect("signed past the mark"));
    assert!(later > revoked_at, "{later} after {revoked_at}");
    assert_eq!(
        bits, revoked,
        "the revocation is in what the other instance signs"
    );
    // A second revocation, committed through the other instance's store, reaches the first.
    registry
        .set_status(
            None,
            &|token| token.jti == second.jti,
            status::INVALID,
            "operator",
            now,
        )
        .expect("revoked");
    let (last, both) = read(&one.list_token(&list).expect("signed"));
    assert!(last > later);
    assert_ne!(both, bits, "the second revocation is in the list");
}

/// An instance that read the marks at its start signs a list after another instance signed
/// another list past what it read: the marks it keeps are every list's as the store holds them,
/// not the ones it read (X84, the reviewer's finding of WP-28.2).
#[test]
fn an_instance_behind_on_another_list_still_signs_on_postgresql() {
    let Some(server) = server("an_instance_behind_on_another_list_still_signs_on_postgresql")
    else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let rings = AuthorityRings::new(
        &std::env::temp_dir().join(format!("pg-authority-behind-{}", std::process::id())),
    );
    // Another list the tokens hold, signed up to 10 when this instance starts.
    let other_list = [9_u8; 16];
    database
        .write(|unit| {
            unit.execute(
                "INSERT INTO permguard_authority_lists
                     (list_id, open, drawn, latest_expiry, changed_at)
                 VALUES ($1, false, 0, 0, 0)",
                &[&other_list.as_slice()],
            )
        })
        .expect("a list");
    let marks = PostgresMarks::new(database.clone());
    marks
        .keep(&std::collections::BTreeMap::from([(other_list, 10)]))
        .expect("kept");
    let behind = instance(&database, &rings);
    // Another instance signs that list past it.
    marks
        .keep(&std::collections::BTreeMap::from([(other_list, 20)]))
        .expect("kept");
    let registry = PostgresTokens::new(database.clone());
    let now = permguard_core::time::unix_now();
    let issued = registry
        .issue(
            TokenDraft {
                subject: "billing".to_owned(),
                access_key: "pgak_AAAAAAAAAAAAAAAAAAAA".to_owned(),
                audience: "permguard://acme.com/global/eu-west-1/data-plane/x".to_owned(),
                details: vec![AuthorizationDetail {
                    actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                    selector: Selector::parse("plane/data/*").expect("a selector"),
                }],
                expires_at: now + 3_600,
                ..TokenDraft::default()
            },
            now,
        )
        .expect("issued");
    behind
        .list_token(&uuid_text(&issued.list_id))
        .expect("signed, the other list's mark taken as the store holds it");
    assert_eq!(
        marks.held().get(&other_list),
        Some(&20),
        "and never lowered"
    );
}

/// WP-28.7: a token another instance issued names a list it opened a moment ago. This instance's
/// Host does not hold it, and the token's want of it makes the feed due at once: what the feed
/// hands over is the list, from the store both instances keep.
#[test]
fn a_list_another_instance_opened_is_fed_when_a_token_wants_it_on_postgresql() {
    use permguard_host::authz::access_tokens::Trust as _;

    let Some(server) =
        server("a_list_another_instance_opened_is_fed_when_a_token_wants_it_on_postgresql")
    else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let rings = AuthorityRings::new(
        &std::env::temp_dir().join(format!("pg-authority-instances-fed-{}", std::process::id())),
    );
    let issuer = "https://authority.example:8443";
    let trust = Arc::new(permguard_host::authz::authority::AuthorityTrust::in_memory(
        Some(issuer),
        "permguard",
    ));
    let this = instance_feeding(&database, &rings, Some(Arc::clone(&trust)), None);
    this.feed_trust();
    assert!(!this.trust_wanted(), "nothing wanted yet");
    // Another instance issues, through the store both keep, from a list it opens.
    let now = permguard_core::time::unix_now();
    let issued = PostgresTokens::new(database.clone())
        .issue(
            TokenDraft {
                subject: "billing".to_owned(),
                access_key: "pgak_AAAAAAAAAAAAAAAAAAAA".to_owned(),
                audience: "permguard://acme.com/global/eu-west-1/data-plane/x".to_owned(),
                details: vec![AuthorizationDetail {
                    actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                    selector: Selector::parse("plane/data/*").expect("a selector"),
                }],
                expires_at: now + 3_600,
                ..TokenDraft::default()
            },
            now,
        )
        .expect("issued");
    let uri = this.list_uri(&issued.list_id);
    assert!(trust.lists().list(issuer, &uri).is_none(), "not held here");
    // The token names it: the verifier asks, and the feed is due at once, once.
    trust.unknown_list(&uri);
    assert!(this.trust_wanted(), "a token wants the list");
    assert!(!this.trust_wanted(), "taken once");
    this.feed_trust();
    assert!(
        trust.lists().list(issuer, &uri).is_some(),
        "the feed hands the list over"
    );
}

/// The authorities' document as it says it: its revision and `issued_at`.
fn document(compact: &str) -> (u64, u64) {
    let payload = compact.split('.').nth(1).expect("a payload");
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url");
    let payload: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
    (
        payload["revision"].as_u64().expect("a revision"),
        payload["issued_at"].as_u64().expect("an issued_at"),
    )
}

/// Who the server is (SEC-013): two replicas over one database serve one authorities' document,
/// signed once for both whichever asks first, even both at once, and the same again after a
/// change of the authorities: a Plane reading from either never meets one revision issued twice.
#[test]
fn two_replicas_serve_one_authorities_document_on_postgresql() {
    let Some(server) = server("two_replicas_serve_one_authorities_document_on_postgresql") else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let rings = AuthorityRings::new(
        &std::env::temp_dir().join(format!("pg-authority-published-{}", std::process::id())),
    );
    let (one, other) = (instance(&database, &rings), instance(&database, &rings));
    let both = || {
        std::thread::scope(|scope| {
            let first = scope.spawn(|| one.authorities_document().expect("served"));
            let second = scope.spawn(|| other.authorities_document().expect("served"));
            (
                first.join().expect("the first replica answered"),
                second.join().expect("the second replica answered"),
            )
        })
    };
    let (first, second) = both();
    assert_eq!(first, second, "one document, signed once for both replicas");
    assert_eq!(one.authorities_document().expect("served"), first);
    assert_eq!(other.authorities_document().expect("served"), first);
    let (revision, issued_at) = document(&first);

    // A change of the authorities, committed by either: both serve the one new document.
    let authorities: PostgresTable<crate::authorities::Trusted> =
        PostgresTable::new(database.clone(), crate::authorities::STORE);
    let ca = crate::x509::testing::Ca::new("acme CA", None);
    crate::state::Table::change(
        &authorities,
        None,
        vec![crate::state::Written::put(crate::authorities::Trusted {
            owner: crate::state::PLATFORM.to_owned(),
            id: "acme-ca".to_owned(),
            state: crate::authorities::State::Active,
            format: crate::authorities::X509.to_owned(),
            anchors: vec![ca.pem()],
            crl: None,
            prefixes: vec![
                crate::key::Key::parse("permguard://acme.com/global/eu-west-1/").expect("a prefix"),
            ],
        })],
        "test",
        permguard_core::time::unix_now(),
    )
    .expect("an authority");
    let (first, second) = both();
    assert_eq!(first, second);
    let (changed, changed_at) = document(&first);
    assert!(changed > revision);
    assert!(changed_at >= issued_at);
}

/// The rights' write path on PostgreSQL (Manage the rights, One check; SEC-028): the one check
/// runs at commit under the revision row, so two writers giving one Data Plane two Control Planes
/// at once leave it one, the other refused `cluster_conflict`; its removal records the move in the
/// shared state, and the next `rights set` meets the barrier.
#[test]
fn sec_028_two_writers_racing_leave_one_control_plane_on_postgresql() {
    use permguard_core::authz::operations;

    use crate::authority::{DeleteGrant, Refusal, SetGrant};

    let Some(server) = server("sec_028_two_writers_racing_leave_one_control_plane_on_postgresql")
    else {
        return;
    };
    let cases = Cases::new(server);
    let database = cases.next();
    let rings = AuthorityRings::new(
        &std::env::temp_dir().join(format!("pg-authority-racing-{}", std::process::id())),
    );
    let (one, other) = (writer(&database, &rings), writer(&database, &rings));
    let admin = crate::bench::bearer(
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/service-account/admin",
        &[(
            &[operations::RIGHTS_READ, operations::RIGHTS_WRITE],
            "plane/authority",
        )],
    );
    let dp = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01";
    let member = "data-plane-member@plane/control/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";
    let toward = |resource: &str| SetGrant {
        identifier: dp.to_owned(),
        resource: resource.to_owned(),
        scopes: vec![member.to_owned()],
        ..SetGrant::default()
    };
    let billing = "permguard://acme.com/global/eu-west-1/control-plane/billing";
    let payments = "permguard://acme.com/global/eu-west-1/control-plane/payments";
    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(|| one.set_grant(&admin, toward(billing)));
        let second = scope.spawn(|| other.set_grant(&admin, toward(payments)));
        (
            first.join().expect("the first writer answered"),
            second.join().expect("the second writer answered"),
        )
    });
    let code = |result: &Result<_, Refusal>| match result {
        Err(Refusal::Api(error)) => error.code().to_owned(),
        Err(Refusal::Denied(denial)) => denial.code().to_owned(),
        Ok(_) => "ok".to_owned(),
    };
    let mut codes = [code(&first), code(&second)];
    codes.sort();
    assert_eq!(
        codes,
        [
            permguard_core::codes::iam::CLUSTER_CONFLICT.to_owned(),
            "ok".to_owned()
        ],
        "one writer wins, the other is refused at commit"
    );
    let held = one
        .rights()
        .table()
        .get(dp)
        .expect("read")
        .expect("the entry");
    assert_eq!(held.grants.len(), 1, "one Control Plane");
    let kept = held.grants[0].resource.to_string();

    // Its removal records the move in the shared state: the other replica meets the barrier.
    one.delete_grant(
        &admin,
        DeleteGrant {
            identifier: dp.to_owned(),
            resource: Some(kept.clone()),
            ..DeleteGrant::default()
        },
    )
    .expect("step 2");
    let moved = other.moves().get(dp).expect("read").expect("the move");
    assert_eq!(moved.control_plane.to_string(), kept);
    let next = if kept == billing { payments } else { billing };
    assert_eq!(
        code(&other.set_grant(&admin, toward(next))),
        permguard_core::codes::iam::BARRIER_UNMET
    );
}
