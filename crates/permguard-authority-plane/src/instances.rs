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
use permguard_core::identifier::Uuid;
use permguard_host::authz::Authorization;
use permguard_host::authz::testing::AuthorityRings;
use permguard_host::composition::{
    AUTHORITY_TOKENS, AUTHORITY_TRUST, AccessTokenV1, Declaration, Host, IdentitySourcesV1,
    Presenter, RingCustody, StatusListTokenV1,
};
use permguard_host::time::TimeGuard;
use permguard_host_postgres::testing::{Cases, server};

use crate::PLANE;
use crate::authority::{Authority, Parts};
use crate::identities::local::LocalDirectory;
use crate::marks::MarkStore;
use crate::state::postgres::PostgresTable;
use crate::tokens::postgres::{PostgresMarks, PostgresTokens};
use crate::tokens::{TokenDraft, TokenStore, status};

// Each marked as this file is, which is how the checks that read the sources know test code.
#[cfg(test)]
mod certificates;
#[cfg(test)]
mod issues;
#[cfg(test)]
mod turns;

/// An issue under way, as another replica's: its turn beside the others, held until it is dropped.
pub(crate) fn issue_under_way(
    database: &permguard_postgres::Database,
) -> Arc<permguard_postgres::Unit> {
    database
        .begin_in_turn(crate::issuing::ISSUE)
        .expect("the turn of an issue")
}

/// Waits until `many` sessions of the server wait for what the unit `held` holds, each for it or
/// for a session that waits for it in turn: of two that wait for one row, the second waits for the
/// first.
pub(crate) fn waiting_for(
    database: &permguard_postgres::Database,
    held: &permguard_postgres::Unit,
    many: i64,
) {
    let holder: i32 = held
        .query_one("SELECT pg_backend_pid()", &[])
        .expect("the session's id")
        .get(0);
    let started = std::time::Instant::now();
    loop {
        let waiting = database
            .write(|unit| {
                unit.query_one(
                    "WITH RECURSIVE waiting(pid) AS (
                         SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))
                         UNION
                         SELECT a.pid FROM pg_stat_activity a, waiting w
                         WHERE w.pid = ANY(pg_blocking_pids(a.pid)))
                     SELECT count(*) FROM waiting",
                    &[&holder],
                )
                .map(|row| row.get::<_, i64>(0))
            })
            .expect("the sessions read");
        if waiting >= many {
            return;
        }
        assert!(
            started.elapsed() < std::time::Duration::from_secs(120),
            "{waiting} of {many} sessions wait"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// How many sessions of the server wait for their turn among the tokens.
pub(crate) fn turns_awaited(database: &permguard_postgres::Database) -> i64 {
    database
        .write(|unit| {
            unit.query_one(
                "SELECT count(*) FROM pg_locks WHERE relation = $1::text::regclass AND NOT granted",
                &[&crate::issuing::TABLE],
            )
            .map(|row| row.get::<_, i64>(0))
        })
        .expect("the locks read")
}

/// Waits until a session of the server waits for its turn among the tokens.
pub(crate) fn waiting_a_turn(database: &permguard_postgres::Database) {
    let started = std::time::Instant::now();
    while turns_awaited(database) == 0 {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(120),
            "no session waits for its turn"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

/// Seeds `identity` in the identities `authority` reads, as bootstrap does: an identity of its
/// identifier held already keeps its name and its sources, and takes its assignments.
fn seed(authority: &Authority, identity: crate::identities::Identity) {
    let held = authority
        .identities()
        .all()
        .expect("read")
        .into_iter()
        .find(|held| held.identifier == identity.identifier);
    let written = match held {
        Some(held) => crate::identities::Identity {
            assignments: identity.assignments,
            ..held
        },
        None => identity,
    };
    authority
        .identities()
        .change(
            None,
            crate::ports::IdentitiesChange {
                written: vec![written],
                removed: Vec::new(),
            },
            "test",
            permguard_core::time::unix_now(),
        )
        .expect("seeded");
}

/// Seeds the platform's root in `authority`'s identities, a person of type `administration`: the giver
/// the tests' administrator bearer names.
fn seed_admin(authority: &Authority) {
    seed(authority, crate::bench::root());
}

/// Holds the platform's `acme-ca`, of `ca`, in `authority`'s Identity Sources.
fn trust(authority: &Authority, ca: &permguard_host_core::x509::testing::Ca) {
    authority
        .identity_sources()
        .change(
            None,
            crate::ports::IdentitySourcesChange {
                written: vec![crate::bench::x509_source(
                    permguard_core::identifier::Tenant::Platform,
                    "acme-ca",
                    ca,
                )],
                removed: Vec::new(),
            },
            "t",
            1,
        )
        .expect("the platform's source");
}

/// A token request with a certificate `ca` signed for `uri`, toward `resource`.
fn certified(
    ca: &permguard_host_core::x509::testing::Ca,
    uri: &str,
    resource: &str,
) -> crate::authority::TokenRequest {
    crate::authority::TokenRequest {
        grant_type: permguard_authority_contract::token::CLIENT_CREDENTIALS.to_owned(),
        client_id: uri.to_owned(),
        resource: Some(resource.to_owned()),
        chain: vec![ca.issue(uri).0],
        ..crate::authority::TokenRequest::default()
    }
}

/// An Authority Plane of one instance over `database`, signing with `rings`, the Host's.
fn instance(database: &permguard_postgres::Database, rings: &AuthorityRings) -> Authority {
    instance_feeding(database, rings, None, None)
}

/// [`writer`], keeping the successions of the partition's Audit and Inventory Plane in the state.
fn following(database: &permguard_postgres::Database, rings: &AuthorityRings) -> Authority {
    let engine = Arc::new(permguard_host_postgres::testing::engine(database.clone()));
    let mut parts = parts(
        database,
        rings,
        None,
        Some(
            permguard_host::composition::MutationHandle::over(engine, crate::successions::DOMAIN)
                .in_subsystem(PLANE),
        ),
    );
    parts.successions = Some(Arc::new(PostgresTable::new(
        database.clone(),
        crate::state::postgres::space(database),
        crate::successions::STORE,
    )));
    holding_the_record(Authority::new(parts).expect("the Authority is made"))
}

/// [`instance`], its changes run by a mutation engine over `database`: one that writes.
fn writer(database: &permguard_postgres::Database, rings: &AuthorityRings) -> Authority {
    let engine = Arc::new(permguard_host_postgres::testing::engine(database.clone()));
    instance_feeding(
        database,
        rings,
        None,
        Some(
            permguard_host::composition::MutationHandle::over(engine, crate::identities::DOMAIN)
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
    holding_the_record(
        Authority::new(parts(database, rings, trust, mutations)).expect("the Authority is made"),
    )
}

/// `authority`, its Host holding the platform record whose infrastructure's sources the tests
/// prove Hosts and Planes by.
fn holding_the_record(mut authority: Authority) -> Authority {
    authority.read_platform(crate::bench::record_naming(crate::bench::INFRASTRUCTURE));
    authority
}

/// What [`instance_feeding`] makes its Authority Plane of.
fn parts(
    database: &permguard_postgres::Database,
    rings: &AuthorityRings,
    trust: Option<Arc<permguard_host::authz::authority::AuthorityTrust>>,
    mutations: Option<permguard_host::composition::MutationHandle>,
) -> Parts {
    // The Authority Plane runs in the space whose sets the rings are.
    let space = permguard_host::authz::testing::AUTHORITY_SPACE;
    let registration = Host::builder()
        .space(
            PLANE,
            permguard_host::spaces::Space::new(
                space,
                permguard_core::identifier::PermguardId::parse(
                    "permguard://cluster.local/global/local-region/platform/authority-plane",
                )
                .expect("an identifier"),
            )
            .expect("a space"),
        )
        .space_ring(
            space,
            AUTHORITY_TOKENS,
            Arc::clone(&rings.tokens) as Arc<dyn permguard_core::KeyManager>,
        )
        .space_ring(
            space,
            AUTHORITY_TRUST,
            Arc::clone(&rings.trust) as Arc<dyn permguard_core::KeyManager>,
        )
        .presenter(Arc::clone(&rings.presenter) as Arc<dyn Presenter>)
        .build()
        .register(
            Declaration::new(PLANE)
                .keeps_ring(AUTHORITY_TOKENS, RingCustody::Default)
                .signs::<AccessTokenV1>()
                .signs::<StatusListTokenV1>()
                .keeps_ring(AUTHORITY_TRUST, RingCustody::Default)
                .signs::<IdentitySourcesV1>()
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
    // The Authority Plane's space: its stores and its `security_seq` are the space's.
    let space = crate::state::postgres::space(database);
    let publishing = crate::authority::Publishing {
        above: 0,
        published: Arc::new(PostgresTable::new(
            database.clone(),
            space,
            crate::authority::PUBLISHED_STORE,
        )),
        signer: registration
            .signer::<IdentitySourcesV1>()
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
    Parts {
        own: permguard_core::identifier::PermguardId::parse(
            "permguard://acme.com/global/eu-west-1/platform/authority-plane",
        )
        .expect("an identifier"),
        registry: Arc::new(PostgresTokens::new(database.clone(), space)),
        identities: Arc::new(LocalDirectory::new(Arc::new(
            PostgresTable::of_tenants(
                database.clone(),
                space,
                crate::identities::STORE,
                crate::layout::tables::IDENTITIES,
            )
            .expect("a table of the tenants' data"),
        ))),
        identity_sources: Arc::new(crate::identity_sources::local::LocalSources::new(Arc::new(
            PostgresTable::of_tenants(
                database.clone(),
                space,
                crate::identity_sources::STORE,
                crate::layout::tables::IDENTITY_SOURCES,
            )
            .expect("a table of the tenants' data"),
        ))),
        permissions: Arc::new(crate::permissions::LocalCatalog),
        moves: Arc::new(PostgresTable::new(
            database.clone(),
            space,
            crate::identities::MOVES,
        )),
        // The space's row of the Host's shared state, raised by the database's mutation engine.
        security: crate::security::Counter(permguard_host::spaces::SecurityCounter::new(
            Arc::new(permguard_host_postgres::testing::engine(database.clone())),
            space,
        )),
        plans: Arc::new(PostgresTable::new(
            database.clone(),
            space,
            crate::authority::PLANS_STORE,
        )),
        revocations: Arc::new(PostgresTable::new(
            database.clone(),
            space,
            crate::revocations::STORE,
        )),
        dpop: Arc::new(permguard_host::authz::dpop::Replica::new(
            permguard_host::authz::dpop::Settings::default(),
            permguard_core::Metrics::none(),
            permguard_core::time::unix_now(),
        )),
        issuing: crate::issuing::Issuing::Database(database.clone(), space),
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
        marks: Some(Arc::new(PostgresMarks::new(database.clone(), space)) as Arc<dyn MarkStore>),
        plane_operations: std::collections::BTreeSet::new(),
        directory: Arc::new(permguard_core::extension::FixedTenants),
        policy: Arc::new(permguard_core::extension::TenantBound),
        admission: Arc::new(permguard_core::extension::AdmitAll),
        kinds: Vec::new(),
        platform: None,
        successions: None,
        restored: None,
        max_clock_skew: 30,
        dual_control: false,
        platform_anchor: None,
        max_staleness: 300,
    }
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
    let cases = Cases::with(server, &[crate::database::SCHEMA]);
    let database = cases.next();
    let rings = AuthorityRings::new(
        &std::env::temp_dir().join(format!("pg-authority-instances-{}", std::process::id())),
    );
    // Both made before either signs: each read the marks as they were then, none.
    let (one, other) = (instance(&database, &rings), instance(&database, &rings));
    let registry = PostgresTokens::new(database.clone(), crate::state::postgres::space(&database));
    let now = permguard_core::time::unix_now();
    let draft = || TokenDraft {
        subject: crate::tokens::test_id("billing"),
        audience: crate::tokens::test_id(
            "permguard://acme.com/global/eu-west-1/platform/data-plane/x",
        ),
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
    let list = Uuid::from_bytes(first.list_id).to_string();

    let (signed, _) = read(&one.list_token(&list).expect("signed"));
    // Revoked, then signed again by the same instance: its `iat` strictly after.
    registry
        .invalidate(None, &|token| token.jti == first.jti, "operator", now)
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
        .invalidate(None, &|token| token.jti == second.jti, "operator", now)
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
    let cases = Cases::with(server, &[crate::database::SCHEMA]);
    let database = cases.next();
    let rings = AuthorityRings::new(
        &std::env::temp_dir().join(format!("pg-authority-behind-{}", std::process::id())),
    );
    // Another list the tokens hold, signed up to 10 when this instance starts.
    let other_list = [9_u8; 16];
    let space = crate::state::postgres::space(&database);
    database
        .write(|unit| {
            unit.execute(
                "INSERT INTO permguard_authority_lists
                     (plane_id, list_id, open, drawn, latest_expiry, changed_at)
                 VALUES ($1, $2, false, 0, 0, 0)",
                &[&space.as_bytes().as_slice(), &other_list.as_slice()],
            )
        })
        .expect("a list");
    let marks = PostgresMarks::new(database.clone(), space);
    marks
        .keep(&std::collections::BTreeMap::from([(other_list, 10)]))
        .expect("kept");
    let behind = instance(&database, &rings);
    // Another instance signs that list past it.
    marks
        .keep(&std::collections::BTreeMap::from([(other_list, 20)]))
        .expect("kept");
    let registry = PostgresTokens::new(database.clone(), crate::state::postgres::space(&database));
    let now = permguard_core::time::unix_now();
    let issued = registry
        .issue(
            TokenDraft {
                subject: crate::tokens::test_id("billing"),
                audience: crate::tokens::test_id(
                    "permguard://acme.com/global/eu-west-1/platform/data-plane/x",
                ),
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
        .list_token(&Uuid::from_bytes(issued.list_id).to_string())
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
    let cases = Cases::with(server, &[crate::database::SCHEMA]);
    let database = cases.next();
    let rings = AuthorityRings::new(
        &std::env::temp_dir().join(format!("pg-authority-instances-fed-{}", std::process::id())),
    );
    let issuer = "https://authority.example:8443";
    let trust = Arc::new(permguard_host::authz::authority::AuthorityTrust::in_memory(
        Some(issuer),
    ));
    let this = instance_feeding(&database, &rings, Some(Arc::clone(&trust)), None);
    this.feed_trust();
    assert!(!this.trust_wanted(), "nothing wanted yet");
    // Another instance issues, through the store both keep, from a list it opens.
    let now = permguard_core::time::unix_now();
    let issued = PostgresTokens::new(database.clone(), crate::state::postgres::space(&database))
        .issue(
            TokenDraft {
                subject: crate::tokens::test_id("billing"),
                audience: crate::tokens::test_id(
                    "permguard://acme.com/global/eu-west-1/platform/data-plane/x",
                ),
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

/// The Identity Sources' document as it says it: its revision and `issued_at`.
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

/// Who the server is (SEC-013): two replicas over one database serve one sources' document,
/// signed once for both whichever asks first, even both at once, and the same again after a
/// change of the sources: a Plane reading from either never meets one revision issued twice.
#[test]
fn two_replicas_serve_one_identity_sources_document_on_postgresql() {
    let Some(server) = server("two_replicas_serve_one_identity_sources_document_on_postgresql")
    else {
        return;
    };
    let cases = Cases::with(server, &[crate::database::SCHEMA]);
    let database = cases.next();
    let rings = AuthorityRings::new(
        &std::env::temp_dir().join(format!("pg-authority-published-{}", std::process::id())),
    );
    let (one, other) = (instance(&database, &rings), instance(&database, &rings));
    let both = || {
        std::thread::scope(|scope| {
            let first = scope.spawn(|| one.identity_sources_document().expect("served"));
            let second = scope.spawn(|| other.identity_sources_document().expect("served"));
            (
                first.join().expect("the first replica answered"),
                second.join().expect("the second replica answered"),
            )
        })
    };
    let (first, second) = both();
    assert_eq!(first, second, "one document, signed once for both replicas");
    assert_eq!(one.identity_sources_document().expect("served"), first);
    assert_eq!(other.identity_sources_document().expect("served"), first);
    let (revision, issued_at) = document(&first);

    // A change of the sources, committed by either: both serve the one new document.
    let sources = crate::identity_sources::local::LocalSources::new(Arc::new(
        PostgresTable::of_tenants(
            database.clone(),
            crate::state::postgres::space(&database),
            crate::identity_sources::STORE,
            crate::layout::tables::IDENTITY_SOURCES,
        )
        .expect("a table of the tenants' data"),
    ));
    let ca = permguard_host_core::x509::testing::Ca::new("acme CA", None);
    crate::ports::IdentitySourceRegistry::change(
        &sources,
        None,
        crate::ports::IdentitySourcesChange {
            removed: Vec::new(),
            written: vec![crate::identity_sources::IdentitySource {
                tenant: permguard_core::identifier::Tenant::Platform,
                r#type: crate::identity_sources::test_type(
                    permguard_core::identifier::Tenant::Platform,
                ),
                name: "acme-ca".to_owned(),
                kind: crate::identity_sources::X509.to_owned(),
                state: crate::identity_sources::SourceState::Active,
                settings: match serde_json::json!({ "anchor": { "pem": ca.pem() } }) {
                    serde_json::Value::Object(settings) => settings,
                    _ => unreachable!("an object"),
                },
                material: None,
            }],
        },
        "test",
        permguard_core::time::unix_now(),
    )
    .expect("a source");
    let (first, second) = both();
    assert_eq!(first, second);
    let (changed, changed_at) = document(&first);
    assert!(changed > revision);
    assert!(changed_at >= issued_at);
}

/// The identities' write path on PostgreSQL (Manage identities and permissions, One check;
/// SEC-028): the one check runs at commit in the turn of the change, so two writers attaching to one
/// Data Plane two Control Planes at once leave it one, the other refused `cluster_conflict`; its
/// detaching records the move in the shared state, and the next attach meets the barrier.
#[test]
fn sec_028_two_writers_racing_leave_one_control_plane_on_postgresql() {
    use permguard_core::authz::operations;

    use crate::authority::{AttachPermission, DetachPermission};
    use permguard_core::Refusal;
    use permguard_core::identifier::Tenant;

    let Some(server) = server("sec_028_two_writers_racing_leave_one_control_plane_on_postgresql")
    else {
        return;
    };
    let cases = Cases::with(server, &[crate::database::SCHEMA]);
    let database = cases.next();
    let rings = AuthorityRings::new(
        &std::env::temp_dir().join(format!("pg-authority-racing-{}", std::process::id())),
    );
    let (one, other) = (writer(&database, &rings), writer(&database, &rings));
    let admin = crate::bench::bearer(
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/root",
        &[(
            &[operations::IDENTITIES_READ, operations::IDENTITIES_WRITE],
            "plane/authority",
        )],
    );
    let dp = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
    let member = "data-plane-member@plane/control/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";
    seed_admin(&one);
    one.identity_sources()
        .change(
            None,
            crate::ports::IdentitySourcesChange {
                written: vec![crate::bench::x509_source(
                    Tenant::Platform,
                    "acme-ca",
                    &permguard_host_core::x509::testing::Ca::new("acme CA", None),
                )],
                removed: Vec::new(),
            },
            "t",
            1,
        )
        .expect("the source the Data Plane's identity admits");
    seed(&one, crate::bench::identity(dp, &[]));
    let name = crate::bench::name_of(&crate::subject::Subject::parse(dp).expect("a key"));
    let toward = |resource: &str| AttachPermission {
        idempotency: permguard_core::idempotency::Idempotency::none(),
        resource: resource.to_owned(),
        assignments: vec![member.to_owned()],
        expected_revision: None,
        barrier: None,
        expire_after: None,
        max_session: None,
        plan: None,
    };
    let billing = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
    let payments = "permguard://acme.com/global/eu-west-1/platform/control-plane/payments";
    let (first, second) = std::thread::scope(|scope| {
        let first =
            scope.spawn(|| one.attach_permission(&admin, Tenant::Platform, &name, toward(billing)));
        let second = scope
            .spawn(|| other.attach_permission(&admin, Tenant::Platform, &name, toward(payments)));
        (
            first.join().expect("the first writer answered"),
            second.join().expect("the second writer answered"),
        )
    });
    let code = |result: &Result<_, Refusal>| match result {
        Err(refusal) => refusal.code().to_owned(),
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
        .identities()
        .get(&crate::identities::IdentityRef {
            tenant: Tenant::Platform,
            name: name.clone(),
        })
        .expect("read")
        .expect("the identity");
    assert_eq!(held.destinations().len(), 1, "one Control Plane");
    let kept = held.assignments[0].resource.to_string();

    // Its detaching records the move in the shared state: the other replica meets the barrier.
    one.detach_permission(
        &admin,
        Tenant::Platform,
        &name,
        DetachPermission {
            idempotency: permguard_core::idempotency::Idempotency::none(),
            id: None,
            resource: Some(kept.clone()),
            expected_revision: None,
            allow_widen: false,
        },
    )
    .expect("step 2");
    let moved = other.moves().get(dp).expect("read").expect("the move");
    assert_eq!(moved.control_plane.to_string(), kept);
    let next = if kept == billing { payments } else { billing };
    assert_eq!(
        code(&other.attach_permission(&admin, Tenant::Platform, &name, toward(next))),
        permguard_core::codes::iam::BARRIER_UNMET
    );
}

/// SEC-008 and SEC-042 on PostgreSQL: a Host one instance revoked gets no token from the other,
/// which reads the revocations in the token's own transaction, and a start of either completes
/// the tokens the revocation left; each token keeps its certificate's serial and key.
#[test]
fn a_host_revoked_gets_no_token_from_any_instance_on_postgresql() {
    use permguard_authority_contract::token::CLIENT_CREDENTIALS;

    use crate::authority::{TokenRefusal, TokenRequest};
    use crate::revocations::Revoked;

    let Some(server) = server("a_host_revoked_gets_no_token_from_any_instance_on_postgresql")
    else {
        return;
    };
    let cases = Cases::with(server, &[crate::database::SCHEMA]);
    let database = cases.next();
    let rings = AuthorityRings::new(&std::env::temp_dir().join(format!(
        "pg-authority-instances-revoked-{}",
        std::process::id()
    )));
    let (one, other) = (instance(&database, &rings), instance(&database, &rings));
    let now = permguard_core::time::unix_now();
    const HOST: &str =
        "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf";
    let ca = permguard_host_core::x509::testing::Ca::new("acme CA", None);
    one.identity_sources()
        .change(
            None,
            crate::ports::IdentitySourcesChange {
                removed: Vec::new(),
                written: vec![crate::identity_sources::IdentitySource {
                    tenant: permguard_core::identifier::Tenant::Platform,
                    r#type: crate::identity_sources::test_type(
                        permguard_core::identifier::Tenant::Platform,
                    ),
                    name: "acme-ca".to_owned(),
                    kind: crate::identity_sources::X509.to_owned(),
                    state: crate::identity_sources::SourceState::Active,
                    settings: match serde_json::json!({ "anchor": { "pem": ca.pem() } }) {
                        serde_json::Value::Object(settings) => settings,
                        _ => unreachable!("an object"),
                    },
                    material: None,
                }],
            },
            "test",
            now,
        )
        .expect("trusted");
    seed(
        &one,
        crate::bench::identity(
            "permguard://acme.com/global/eu-west-1/platform/host/",
            &[(
                "permguard://acme.com/global/eu-west-1/platform/control-plane/billing",
                &["hosts.enroll@plane/control/*"],
            )],
        ),
    );
    let (certificate, _) = ca.issue(HOST);
    let asked = TokenRequest {
        grant_type: CLIENT_CREDENTIALS.to_owned(),
        client_id: HOST.to_owned(),
        resource: Some(
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing".to_owned(),
        ),
        chain: vec![certificate],
        ..TokenRequest::default()
    };
    let issued = other.issue_token(&asked, "192.0.2.1").expect("issued");
    let registry = PostgresTokens::new(database.clone(), crate::state::postgres::space(&database));
    let jti = crate::tokens::parse_id(&issued.jti).expect("a jti");
    let kept = registry.token(&jti).expect("read").expect("held");
    assert!(
        kept.serial.is_some() && kept.key.is_some(),
        "kept with the token"
    );

    // The revocation alone, committed by one instance.
    one.revocations()
        .change(
            None,
            vec![crate::state::Written::put(Revoked::Host {
                identifier: permguard_core::identifier::PermguardId::parse(HOST)
                    .expect("an identifier"),
                at: now,
            })],
            "test",
            now,
        )
        .expect("revoked");
    assert!(matches!(
        other.issue_token(&asked, "192.0.2.1"),
        Err(TokenRefusal::InvalidClient)
    ));
    let completed = crate::completion::complete_revocations(
        &registry,
        &**other.identity_sources(),
        &**other.revocations(),
        other.kinds(),
        now,
    )
    .expect("completed");
    assert_eq!(completed, 1);
    assert_eq!(
        registry.token(&jti).expect("read").expect("held").status,
        status::INVALID
    );
}

/// SEC-008 and SEC-042 on PostgreSQL, Revocation, an identity suspended: a workload suspended on
/// one instance ends every token the other issued it, and gets no token from either again; a token
/// of another workload stays valid.
#[test]
fn sec_008_a_suspended_identity_ends_every_token_it_got_on_postgresql() {
    use permguard_core::authz::operations;
    use permguard_core::identifier::Tenant;

    use crate::authority::{ChangeIdentity, TokenRefusal};
    use crate::identities::IdentityState;

    let Some(server) = server("sec_008_a_suspended_identity_ends_every_token_it_got_on_postgresql")
    else {
        return;
    };
    let cases = Cases::with(server, &[crate::database::SCHEMA]);
    let database = cases.next();
    let rings = AuthorityRings::new(
        &std::env::temp_dir().join(format!("pg-authority-instances-key-{}", std::process::id())),
    );
    let (one, other) = (writer(&database, &rings), instance(&database, &rings));
    let ca = permguard_host_core::x509::testing::Ca::new("acme CA", None);
    trust(&one, &ca);
    seed_admin(&one);
    const BILLING: &str =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing";
    let payroll = BILLING.replace("/billing", "/payroll");
    for workload in [BILLING, payroll.as_str()] {
        seed(
            &one,
            crate::bench::identity(
                workload,
                &[(
                    "permguard://acme.com/global/eu-west-1/platform/data-plane/",
                    &[
                        "evaluator@plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*",
                    ],
                )],
            ),
        );
    }
    let dp = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
    let asked = certified(&ca, BILLING, dp);
    let ended = [
        other.issue_token(&asked, "192.0.2.1").expect("issued"),
        one.issue_token(&asked, "192.0.2.1").expect("issued"),
    ];
    let untouched = other
        .issue_token(&certified(&ca, &payroll, dp), "192.0.2.1")
        .expect("issued");

    let admin = crate::bench::bearer(
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/root",
        &[(&[operations::IDENTITIES_WRITE], "plane/authority")],
    );
    let suspended = one
        .set_identity_state(
            &admin,
            Tenant::Platform,
            "billing",
            IdentityState::Suspended,
            ChangeIdentity {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "pg-suspend".to_owned(),
                ),
                expected_revision: None,
                allow_widen: false,
            },
        )
        .expect("suspended");
    assert_eq!(suspended.answer.tokens_revoked, 2);
    let registry = PostgresTokens::new(database.clone(), crate::state::postgres::space(&database));
    let status_of = |jti: &str| {
        registry
            .token(&crate::tokens::parse_id(jti).expect("a jti"))
            .expect("read")
            .expect("held")
            .status
    };
    for issued in &ended {
        assert_eq!(status_of(&issued.jti), status::INVALID, "{}", issued.jti);
    }
    assert_eq!(status_of(&untouched.jti), status::VALID);
    for instance in [&one, &other] {
        assert!(matches!(
            instance.issue_token(&asked, "192.0.2.1"),
            Err(TokenRefusal::InvalidClient)
        ));
    }
}

/// SEC-023 and SEC-042 on `postgresql-s3`: the Authority Plane's state is kept by its space, as a
/// volume keeps it under `spaces/<plane_id>/data/` (`req1-iam-community.md` Tenants on the volume,
/// Every backend; CL Storage backends): two spaces over one database share no identity, token,
/// list, table item or revision; a token is kept under the tenant its `sub` names, a Plane's
/// under `platform`; and a tenant's listing reads that tenant's rows only.
#[test]
fn sec_042_two_spaces_of_one_database_keep_the_authority_state_apart_on_postgresql() {
    use permguard_core::identifier::Tenant;
    use permguard_host_core::ids::PlaneId;

    use crate::identities::local::LocalDirectory;
    use crate::ports::{IdentitiesChange, IdentityDirectory as _};
    use crate::state::Table as _;
    use crate::state::postgres::open_space;
    use crate::state::suite::Thing;

    let Some(server) =
        server("sec_042_two_spaces_of_one_database_keep_the_authority_state_apart_on_postgresql")
    else {
        return;
    };
    let cases = Cases::with(server, &[crate::database::SCHEMA]);
    let database = cases.next();
    let (one, other) = (PlaneId::from_bytes([1; 16]), PlaneId::from_bytes([2; 16]));
    for space in [&one, &other] {
        open_space(&database, space).expect("the space's rows");
    }
    open_space(&database, &one).expect("made again, nothing changes");

    let directory = |space| {
        LocalDirectory::new(Arc::new(
            PostgresTable::of_tenants(
                database.clone(),
                space,
                crate::identities::STORE,
                crate::layout::tables::IDENTITIES,
            )
            .expect("a table of the tenants' data"),
        ))
    };
    let (identities, elsewhere) = (directory(one), directory(other));
    let billing = |tenant: Tenant| {
        let identifier = format!(
            "permguard://acme.com/global/eu-west-1/{tenant}/identity-pool/default/workload/billing"
        );
        IdentitiesChange {
            written: vec![crate::bench::identity(&identifier.to_string(), &[])],
            removed: Vec::new(),
        }
    };
    let another = crate::test_account();
    identities
        .change(None, billing(Tenant::Platform), "t", 1)
        .expect("created");
    elsewhere
        .change(None, billing(another), "t", 1)
        .expect("one name in each space");
    assert!(identities.of_tenant(another).expect("read").is_empty());
    assert_eq!(
        elsewhere
            .all()
            .expect("read")
            .iter()
            .map(|identity| identity.tenant)
            .collect::<Vec<_>>(),
        [another]
    );
    assert_eq!(
        (
            identities.revision().expect("read"),
            identities.all().expect("read").len()
        ),
        (1, 1)
    );

    let tokens = PostgresTokens::new(database.clone(), one);
    let now = permguard_core::time::unix_now();
    let draft = |subject: &str| TokenDraft {
        subject: crate::tokens::test_id(subject),
        audience: crate::tokens::test_id(
            "permguard://acme.com/global/eu-west-1/platform/data-plane/x",
        ),
        details: vec![AuthorizationDetail {
            actions: std::iter::once("decision.evaluate".to_owned()).collect(),
            selector: Selector::parse("plane/data/*").expect("a selector"),
        }],
        expires_at: now + 600,
        ..TokenDraft::default()
    };
    let principal = tokens
        .issue(
            draft(&format!(
                "permguard://acme.com/global/eu-west-1/{another}/identity-pool/default/identity/lucia"
            )),
            now,
        )
        .expect("issued");
    let workload = tokens
        .issue(
            draft("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"),
            now,
        )
        .expect("issued");
    let filed: Vec<(Vec<u8>, String)> = database
        .write(|unit| {
            Ok(unit
                .query(
                    "SELECT jti, tenant FROM permguard_authority_tokens ORDER BY tenant",
                    &[],
                )?
                .into_iter()
                .map(|row| (row.get(0), row.get(1)))
                .collect())
        })
        .expect("read");
    assert_eq!(
        filed,
        [
            (principal.jti.to_vec(), another.to_string()),
            (workload.jti.to_vec(), "platform".to_owned()),
        ]
    );
    let apart = PostgresTokens::new(database.clone(), other);
    assert_eq!(apart.token(&principal.jti).expect("read"), None);
    assert!(apart.list_ids().expect("read").is_empty());
    assert!(apart.live_tokens(now).expect("read").is_empty());
    assert_eq!(tokens.live_tokens(now).expect("read").len(), 2);

    let table = PostgresTable::<Thing>::new(database.clone(), one, crate::authority::PLANS_STORE);
    table
        .change(
            None,
            vec![crate::state::Written::put(Thing::new("a", None, &["x"]))],
            "t",
            1,
        )
        .expect("written");
    let beside =
        PostgresTable::<Thing>::new(database.clone(), other, crate::authority::PLANS_STORE);
    assert!(beside.all().expect("read").is_empty());
    assert!(beside.matching(&["x".to_owned()]).expect("read").is_empty());
    assert_eq!(
        (
            table.revision().expect("read"),
            beside.revision().expect("read")
        ),
        (1, 0)
    );
}

/// Changing the Audit Plane, step 4, on `postgresql-s3` (D-448): the succession rows are written
/// and read back. The first record read names the active Audit and Inventory Plane; a successor
/// the record declares is one row more, from the Plane the state held; another instance over the
/// same database reads the same rows and, following the same record, writes none.
#[test]
fn a_succession_is_written_and_read_back_on_postgresql() {
    use crate::state::Table as _;
    use crate::successions::Held;
    use permguard_core::identifier::PermguardId;
    use permguard_core::platform::{AuthorityPlane, PlatformRecord, Predecessor, SharedPlane};

    let Some(server) = server("a_succession_is_written_and_read_back_on_postgresql") else {
        return;
    };
    let cases = Cases::with(server, &[crate::database::SCHEMA]);
    let database = cases.next();
    let rings = AuthorityRings::new(
        &std::env::temp_dir().join(format!("pg-authority-successions-{}", std::process::id())),
    );
    let planes = "permguard://acme.com/global/eu-west-1/platform";
    let id = |text: &str| PermguardId::parse(text).expect("an identifier");
    let record = |active: &str, history: &[&str]| -> PlatformRecord {
        let shared = |active: &str, history: &[&str]| SharedPlane {
            identifier: id(active),
            peer: "https://peer.acme.internal:5445".to_owned(),
            url: "https://audit.acme.com".to_owned(),
            history: history
                .iter()
                .map(|before| Predecessor {
                    identifier: id(before),
                    url: "https://audit-old.acme.com".to_owned(),
                })
                .collect(),
        };
        permguard_host::platform::document::sealed(
            id(&format!("{planes}/platform-plane")),
            permguard_core::platform::development_infrastructure(),
            AuthorityPlane {
                identifier: id(&format!("{planes}/authority-plane")),
                url: "https://authority.example:8443".to_owned(),
                issuer: "https://authority.example:8443".to_owned(),
            },
            shared(active, history),
            shared(&format!("{planes}/inventory-plane/default"), &[]),
        )
        .expect("a record")
    };
    let audit = format!("{planes}/audit-plane/default");
    let successor = format!("{planes}/audit-plane/2027");
    let one = following(&database, &rings);
    one.follow_platform(&record(&audit, &[]), true)
        .expect("the first record");
    one.follow_platform(&record(&successor, &[&audit]), true)
        .expect("the succession");

    let table = PostgresTable::<Held>::new(
        database.clone(),
        crate::state::postgres::space(&database),
        crate::successions::STORE,
    );
    let read = || -> Vec<(String, Option<String>, String)> {
        let mut rows: Vec<_> = table
            .all()
            .expect("read")
            .iter()
            .filter_map(Held::succession)
            .map(|row| {
                (
                    row.kind.clone(),
                    row.from.as_ref().map(ToString::to_string),
                    row.to.to_string(),
                )
            })
            .collect();
        rows.sort();
        rows
    };
    let expected = vec![
        ("audit-plane".to_owned(), None, audit.clone()),
        (
            "audit-plane".to_owned(),
            Some(audit.clone()),
            successor.clone(),
        ),
        (
            "inventory-plane".to_owned(),
            None,
            format!("{planes}/inventory-plane/default"),
        ),
    ];
    assert_eq!(read(), expected);
    let revision = table.revision().expect("the table's revision row");
    assert_eq!(revision, 2, "one change a record that declared something");

    // Another instance of the Host: the same rows, and the same record writes nothing more.
    let other = following(&database, &rings);
    other
        .follow_platform(&record(&successor, &[&audit]), true)
        .expect("read again");
    assert_eq!(read(), expected);
    assert_eq!(table.revision().expect("read"), revision);
}

/// SEC-006 on `postgresql-s3` (`req1-iam-community.md` One identifier, one writer): a token whose
/// record does not commit is never signed nor returned, and a status list states only what the
/// store committed: a revocation that does not commit is in no list signed after it.
#[test]
fn sec_006_nothing_is_signed_for_a_token_or_a_list_the_store_did_not_commit_on_postgresql() {
    use permguard_authority_contract::token::CLIENT_CREDENTIALS;

    use crate::authority::{RevokeToken, TokenRefusal, TokenRequest};

    use crate::tokens::uncommitted::Uncommitted;

    let Some(server) = server(
        "sec_006_nothing_is_signed_for_a_token_or_a_list_the_store_did_not_commit_on_postgresql",
    ) else {
        return;
    };
    let cases = Cases::with(server, &[crate::database::SCHEMA]);
    let database = cases.next();
    let rings = AuthorityRings::new(&std::env::temp_dir().join(format!(
        "pg-authority-instances-committed-{}",
        std::process::id()
    )));
    let space = crate::state::postgres::space(&database);
    let store = Arc::new(PostgresTokens::new(database.clone(), space));
    let commits = Arc::new(Uncommitted::new(Arc::clone(&store) as Arc<dyn TokenStore>));
    // Its changes, the revocation among them, run in the database's mutation transaction.
    let engine = Arc::new(permguard_host_postgres::testing::engine(database.clone()));
    let mut built = parts(
        &database,
        &rings,
        None,
        Some(
            permguard_host::composition::MutationHandle::over(engine, crate::identities::DOMAIN)
                .in_subsystem(PLANE),
        ),
    );
    built.registry = Arc::clone(&commits) as Arc<dyn TokenStore>;
    let authority = holding_the_record(Authority::new(built).expect("the Authority is made"));
    let now = permguard_core::time::unix_now();
    const DP: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
    const CP: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
    let ca = permguard_host_core::x509::testing::Ca::new("acme CA", None);
    authority
        .identity_sources()
        .change(
            None,
            crate::ports::IdentitySourcesChange {
                removed: Vec::new(),
                written: vec![crate::identity_sources::IdentitySource {
                    tenant: permguard_core::identifier::Tenant::Platform,
                    r#type: crate::identity_sources::test_type(
                        permguard_core::identifier::Tenant::Platform,
                    ),
                    name: "acme-ca".to_owned(),
                    kind: crate::identity_sources::X509.to_owned(),
                    state: crate::identity_sources::SourceState::Active,
                    settings: match serde_json::json!({ "anchor": { "pem": ca.pem() } }) {
                        serde_json::Value::Object(settings) => settings,
                        _ => unreachable!("an object"),
                    },
                    material: None,
                }],
            },
            "test",
            now,
        )
        .expect("trusted");
    seed(
        &authority,
        crate::bench::identity(
            "permguard://acme.com/global/eu-west-1/platform/data-plane/",
            &[(CP, &["data-plane-member@plane/control/*"])],
        ),
    );
    let (certificate, _) = ca.issue(DP);
    let asked = TokenRequest {
        grant_type: CLIENT_CREDENTIALS.to_owned(),
        client_id: DP.to_owned(),
        resource: Some(CP.to_owned()),
        chain: vec![certificate],
        ..TokenRequest::default()
    };

    // A token: no commit, no token.
    commits.fail(true);
    assert!(
        matches!(
            authority.issue_token(&asked, "192.0.2.1"),
            Err(TokenRefusal::Unavailable(_))
        ),
        "no token leaves"
    );
    assert!(
        store.live_tokens(now).expect("read").is_empty(),
        "nothing recorded"
    );
    commits.fail(false);
    let issued = authority
        .issue_token(&asked, "192.0.2.1")
        .expect("issued once its record commits");
    let jti = crate::tokens::parse_id(&issued.jti).expect("a jti");
    let held = store
        .token(&jti)
        .expect("read")
        .expect("the token signed is committed");

    // A list: the committed revocation is in the next list signed, one that does not commit in
    // none.
    let list = Uuid::from_bytes(held.list_id).to_string();
    let second = (0..200)
        .map(|_| authority.issue_token(&asked, "192.0.2.1").expect("issued"))
        .find(|other| {
            let id = crate::tokens::parse_id(&other.jti).expect("a jti");
            store
                .token(&id)
                .expect("read")
                .is_some_and(|token| token.list_id == held.list_id)
        })
        .expect("a second token in the first list");
    let operator =
        permguard_core::authz::Actor::Authenticated(permguard_core::authz::ActorContext::new(
            permguard_core::authz::Principal::bootstrap(&"ab".repeat(32)).expect("a principal"),
            permguard_core::authz::Authentication::Certificate,
            None,
        ));
    let revoke = |jti: &str| {
        authority.revoke_token(
            &operator,
            jti,
            RevokeToken {
                idempotency: permguard_core::idempotency::Idempotency::none(),
            },
        )
    };
    let (_, before) = read(&authority.list_token(&list).expect("signed"));
    revoke(&issued.jti).expect("revoked");
    let (_, revoked) = read(&authority.list_token(&list).expect("signed"));
    assert_ne!(
        revoked, before,
        "the committed revocation is in the next list"
    );
    commits.fail(true);
    revoke(&second.jti).expect_err("the revocation does not commit");
    assert_eq!(
        read(&authority.list_token(&list).expect("signed")).1,
        revoked,
        "no list states a revocation the store did not commit"
    );
}

/// SEC-044 and SEC-042 on PostgreSQL (`req1-iam-community.md` Identities and permissions; Verification: several
/// Authority Plane replicas issue tokens concurrently while what they issue changes): two
/// replicas, each with a pool of its own over one database, issue side by side, and a change that
/// alters what `/token` issues orders against every issue. Many issues run at once on both, each
/// drawing its own list entry. While a transaction holds its turn beside the others, as an issue
/// under way does, both replicas still issue, so no issue waits for another; an
/// identity suspended on one replica waits for it, and once it commits no token either replica
/// issued for the identity, before it or beside it, is left valid, and neither issues one again.
#[test]
fn sec_044_two_replicas_issue_side_by_side_and_a_change_orders_against_them_on_postgresql() {
    use std::sync::mpsc;
    use std::time::Duration;

    use permguard_core::authz::operations;
    use permguard_core::identifier::Tenant;

    use crate::authority::{ChangeIdentity, TokenRefusal};
    use crate::identities::{IdentityRef, IdentityState};

    const BILLING: &str =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing";
    let test =
        "sec_044_two_replicas_issue_side_by_side_and_a_change_orders_against_them_on_postgresql";
    let Some(server) = server(test) else {
        return;
    };
    let case =
        permguard_host_postgres::testing::scratch_for(&server, 8, &[crate::database::SCHEMA]);
    let first = (*case.database).clone();
    let second = permguard_postgres::Database::connect(permguard_host_postgres::testing::config(
        &server,
        Some(case.schema.clone()),
        4,
    ))
    .expect("the second replica connects");
    let rings = AuthorityRings::new(&std::env::temp_dir().join(format!(
        "pg-authority-instances-side-by-side-{}",
        std::process::id()
    )));
    let replicas = [writer(&first, &rings), instance(&second, &rings)];

    let ca = permguard_host_core::x509::testing::Ca::new("acme CA", None);
    trust(&replicas[0], &ca);
    seed_admin(&replicas[0]);
    seed(
        &replicas[0],
        crate::bench::identity(
            BILLING,
            &[(
                "permguard://acme.com/global/eu-west-1/platform/data-plane/",
                &["evaluator@plane/data/tenant/platform/profile/native/*"],
            )],
        ),
    );
    let request = certified(
        &ca,
        BILLING,
        "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
    );
    let registry = PostgresTokens::new(first.clone(), crate::state::postgres::space(&first));
    let of_billing = || -> Vec<crate::tokens::IssuedToken> {
        registry
            .live_tokens(0)
            .expect("the tokens read")
            .into_iter()
            .filter(|token| token.subject.to_string() == BILLING)
            .collect()
    };

    // Many issues at once, on both replicas: each its own entry of an open list.
    std::thread::scope(|scope| {
        let issues: Vec<_> = (0..12)
            .map(|at| {
                let (replica, request) = (&replicas[at % 2], &request);
                scope.spawn(move || replica.issue_token(request, "192.0.2.1"))
            })
            .collect();
        for issue in issues {
            issue.join().expect("an issue ends").expect("issued");
        }
    });
    let issued = of_billing();
    assert_eq!(issued.len(), 12);
    let mut entries: Vec<_> = issued
        .iter()
        .map(|token| (token.list_id, token.index))
        .collect();
    entries.sort_unstable();
    entries.dedup();
    assert_eq!(entries.len(), 12, "no list entry drawn twice");

    // An issue under way, as a third replica's: its turn held until it ends.
    let held = issue_under_way(&first);
    std::thread::scope(|scope| {
        // Both replicas issue beside it: no issue waits for another.
        let (beside, issued_beside) = mpsc::channel();
        for replica in &replicas {
            let (beside, request) = (beside.clone(), &request);
            scope.spawn(move || {
                let _ = beside.send(replica.issue_token(request, "192.0.2.1"));
            });
        }
        for _ in &replicas {
            issued_beside
                .recv_timeout(Duration::from_secs(30))
                .expect("an issue beside the one under way does not wait for it")
                .expect("issued");
        }

        // A suspension, on one replica, waits for the issue under way.
        let (ended, suspension) = mpsc::channel();
        let replica = &replicas[0];
        scope.spawn(move || {
            let admin = crate::bench::bearer(
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/root",
                &[(&[operations::IDENTITIES_WRITE], "plane/authority")],
            );
            let _ = ended.send(replica.set_identity_state(
                &admin,
                Tenant::Platform,
                "billing",
                IdentityState::Suspended,
                ChangeIdentity {
                    idempotency: permguard_core::idempotency::Idempotency::keyed(
                        "pg-side-by-side-suspend".to_owned(),
                    ),
                    expected_revision: None,
                    allow_widen: false,
                },
            ));
        });
        assert!(
            suspension.recv_timeout(Duration::from_secs(2)).is_err(),
            "the change waits for the issue under way"
        );
        drop(held);
        suspension
            .recv_timeout(Duration::from_secs(60))
            .expect("the change runs once the issue under way ends")
            .expect("suspended");
    });

    let held = replicas[1]
        .identities()
        .get(&IdentityRef {
            tenant: Tenant::Platform,
            name: "billing".to_owned(),
        })
        .expect("read")
        .expect("held");
    assert_eq!(held.state, IdentityState::Suspended);
    let after = of_billing();
    assert_eq!(after.len(), 14, "every token either replica issued");
    assert!(
        after.iter().all(|token| token.status != status::VALID),
        "no token issued before the change or beside it is left valid"
    );
    for replica in &replicas {
        assert!(matches!(
            replica.issue_token(&request, "192.0.2.1"),
            Err(TokenRefusal::InvalidClient)
        ));
    }
}
