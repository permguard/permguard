// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Tokens asked beside each other on two replicas (`req1-iam-community.md` Identities and
//! permissions, SEC-008, SEC-044, SEC-064): none loses to another, so none is run again, and what
//! two of them must agree on holds, the entries of a list, the lists open, a `jti` and the bounds
//! of a source. Then the rule that makes it so ([`crate::issuing`]): whatever else writes a table a
//! token reads waits for the tokens under way.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use permguard_core::identifier::Tenant;
use permguard_core::{Metrics, codes};
use permguard_host_core::x509::testing::Ca;
use permguard_objects::status_list::ENTRIES;
use permguard_postgres::{Database, Unit};

use super::turns::{
    CP, DP, Replicas, Retries, address, follow_the_platform, give_a_crl, middle_and_longest,
    revoke_a_host, revoke_a_token, suspend_the_host,
};
use super::*;
use crate::authority::{TokenRefusal, TokenRequest};
use crate::bench::revocations::Prover;
use crate::identity_sources::oidc::tests::{self as oidc, IssuerKey};
use crate::issuing;
use crate::tokens::{
    IssuedToken, MAX_CERTIFICATES_PER_SOURCE, MAX_SPENT_PER_SOURCE, OPEN_LISTS, SeenCertificate,
    Spent, TokenError,
};

/// The zone the people of the tests evaluate on.
const ZONE: &str = "26a95137-4af8-7cdf-a862-9ef8d58f9ab0";

/// Two replicas over one database, each counting what it runs again, and what proves their
/// callers: as many X.509 CAs and as many issuers as there are sources.
struct Beside {
    _case: permguard_host_postgres::testing::Scratch,
    _rings: AuthorityRings,
    databases: [Database; 2],
    replicas: [Authority; 2],
    retries: Arc<Retries>,
    /// A session of no replica's.
    third: Database,
    cas: Vec<Ca>,
    keys: Vec<IssuerKey>,
}

/// How a caller proves itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum By {
    Certificate,
    Jwt,
}

/// The issuer of the source `corp-idp-<at>`.
fn issuer(at: usize) -> String {
    format!("https://idp-{at}.acme.com")
}

impl Beside {
    /// `None`, with a line saying so, when the run names no server.
    fn new(test: &str, sources: usize) -> Option<Self> {
        let server = server(test)?;
        let case =
            permguard_host_postgres::testing::scratch_for(&server, 8, &[crate::database::SCHEMA]);
        let retries = Arc::new(Retries::default());
        let connected = || {
            Database::connect(permguard_host_postgres::testing::config(
                &server,
                Some(case.schema.clone()),
                8,
            ))
            .expect("a replica connects")
            .with_metrics(Metrics::new(Arc::<Retries>::clone(&retries)))
        };
        let rings = AuthorityRings::new(
            &std::env::temp_dir().join(format!("pg-authority-{test}-{}", std::process::id())),
        );
        let databases = [connected(), connected()];
        // A certificate proves a Data Plane here, so the record names each CA's source.
        let named: Vec<String> = (0..sources).map(|at| format!("acme-ca-{at}")).collect();
        let named: Vec<_> = named
            .iter()
            .map(|name| (name.as_str(), permguard_core::platform::SourceKind::X509))
            .collect();
        let replicas = [0, 1].map(|at: usize| {
            let mut replica = writer(&databases[at], &rings);
            replica.read_platform(crate::bench::record_naming(&named));
            replica
        });
        let (cas, keys): (Vec<Ca>, Vec<IssuerKey>) = (0..sources)
            .map(|at| {
                (
                    Ca::new(&format!("acme CA {at}"), None),
                    IssuerKey::new("k-2026-12", "ES256"),
                )
            })
            .unzip();
        let now = permguard_core::time::unix_now();
        let mut written = Vec::new();
        for (at, (ca, key)) in cas.iter().zip(&keys).enumerate() {
            written.push(crate::bench::x509_source(
                Tenant::Platform,
                &format!("acme-ca-{at}"),
                ca,
            ));
            let mut idp = oidc::source(
                Tenant::Platform,
                &format!("corp-idp-{at}"),
                serde_json::json!([{
                    "subject": "user/{name}",
                    "permguard": format!("{PEOPLE}{{name}}"),
                }]),
                oidc::held(&[key], now),
            );
            idp.settings
                .insert("issuer".to_owned(), serde_json::json!(issuer(at)));
            written.push(idp);
            seed(
                &replicas[0],
                crate::bench::identity_admitting(
                    &host(at),
                    &format!("acme-ca-{at}"),
                    &[(CP, &["data-plane-member@plane/control/*"])],
                ),
            );
            seed(
                &replicas[0],
                crate::identities::Identity {
                    subject: Some(format!("user/lucia-{at}")),
                    ..crate::bench::identity_admitting(
                        &format!("{PEOPLE}lucia-{at}"),
                        &format!("corp-idp-{at}"),
                        &[(
                            DP,
                            &[&format!(
                                "evaluator@plane/data/tenant/platform/profile/native/zone/{ZONE}/*"
                            )],
                        )],
                    )
                },
            );
        }
        replicas[0]
            .identity_sources()
            .change(
                None,
                crate::ports::IdentitySourcesChange {
                    written,
                    removed: Vec::new(),
                },
                "t",
                1,
            )
            .expect("the sources");
        Some(Self {
            third: (*case.database).clone(),
            _case: case,
            _rings: rings,
            databases,
            replicas,
            retries,
            cas,
            keys,
        })
    }

    /// A request on `replica` by a credential of the source `source` no request presented before,
    /// its `jti` `jti` when it is a JWT.
    fn request(&self, replica: usize, by: By, source: usize, jti: &str) -> TokenRequest {
        match by {
            By::Certificate => certified(&self.cas[source], &host(source), CP),
            By::Jwt => {
                let now = permguard_core::time::unix_now();
                let mut claims = oidc::claims(&format!("user/lucia-{source}"), jti, now, 300);
                claims["iss"] = serde_json::json!(issuer(source));
                let key = &self.keys[source];
                let jwt = key.signed(
                    &serde_json::json!({ "alg": key.alg, "kid": key.kid, "typ": "JWT" }),
                    &claims,
                );
                Prover::new().proving_to(
                    &self.replicas[replica],
                    &TokenRequest {
                        grant_type: permguard_authority_contract::token::CLIENT_CREDENTIALS
                            .to_owned(),
                        resource: Some(DP.to_owned()),
                        client_assertion_type: Some(
                            permguard_authority_contract::token::JWT_BEARER.to_owned(),
                        ),
                        client_assertion: zeroize::Zeroizing::new(jwt),
                        ..TokenRequest::default()
                    },
                )
            }
        }
    }

    fn store(&self, replica: usize) -> PostgresTokens {
        let database = self.databases[replica].clone();
        let space = crate::state::postgres::space(&self.third);
        PostgresTokens::new(database, space)
    }

    fn tokens(&self) -> Vec<IssuedToken> {
        self.store(0).live_tokens(0).expect("the tokens read")
    }

    /// How many lists are open, as another session sees them.
    fn open_lists(&self) -> usize {
        let open: i64 = self
            .third
            .write(|unit| {
                unit.query_one(
                    "SELECT count(*) FROM permguard_authority_lists WHERE open",
                    &[],
                )
                .map(|row| row.get(0))
            })
            .expect("the lists read");
        usize::try_from(open).expect("a count")
    }

    fn retried(&self) -> u64 {
        self.retries.0.load(Ordering::SeqCst)
    }
}

/// The people of the tests, under the pool of the platform.
const PEOPLE: &str =
    "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/";

/// The Data Plane a certificate of `acme-ca-<at>` is given to.
fn host(at: usize) -> String {
    format!("permguard://acme.com/global/eu-west-1/platform/data-plane/beside-dp-{at}")
}

/// Every entry of `tokens` is one token's.
fn entries_never_repeat(tokens: &[IssuedToken]) {
    let entries: BTreeSet<_> = tokens
        .iter()
        .map(|token| (token.list_id, token.index))
        .collect();
    assert_eq!(entries.len(), tokens.len(), "an entry given twice");
}

/// Asks a replica, the client `client`'s, for a token by a new credential of the source `source`,
/// again and again until `ended`: how long each took, and what it was refused with.
fn ask_without_a_pause(
    beside: &Beside,
    client: usize,
    by: By,
    source: usize,
    ended: &AtomicBool,
) -> Vec<(Duration, Option<String>)> {
    let replica = client % 2;
    let mut asked = Vec::new();
    while !ended.load(Ordering::SeqCst) {
        let at = asked.len();
        let request = beside.request(replica, by, source, &format!("j-{client}-{at}"));
        let started = Instant::now();
        let refused = beside.replicas[replica]
            .issue_token(&request, &address((client * 10_000 + at) as u64))
            .err()
            .map(|refusal| format!("{refusal:?}"));
        asked.push((started.elapsed(), refused));
    }
    asked
}

/// D-048: eight clients ask two replicas for tokens without a pause, each request by a credential
/// presented once, through `sources` Identity Sources. None is refused and none is run again, no
/// entry is given twice, and never more than [`OPEN_LISTS`] lists are open. What it took is printed.
fn tokens_asked_without_a_pause_lose_to_no_other(test: &str, by: By, sources: usize) {
    const CLIENTS: usize = 8;
    const FOR: Duration = Duration::from_secs(4);
    let Some(beside) = Beside::new(test, sources) else {
        return;
    };
    let ended = AtomicBool::new(false);
    let (asked, most_open) = std::thread::scope(|scope| {
        let clients: Vec<_> = (0..CLIENTS)
            .map(|client| {
                let (beside, ended) = (&beside, &ended);
                scope
                    .spawn(move || ask_without_a_pause(beside, client, by, client % sources, ended))
            })
            .collect();
        let (started, mut most) = (Instant::now(), 0);
        while started.elapsed() < FOR {
            most = most.max(beside.open_lists());
            std::thread::sleep(Duration::from_millis(20));
        }
        ended.store(true, Ordering::SeqCst);
        let asked: Vec<_> = clients
            .into_iter()
            .flat_map(|client| client.join().expect("a client ends"))
            .collect();
        (asked, most)
    });
    let refused: Vec<_> = asked.iter().filter_map(|(_, why)| why.as_ref()).collect();
    println!(
        "/token by {by:?} through {sources} sources: {} asked in {FOR:?}, {} refused, {} run again, \
         the middle and the longest {:?}",
        asked.len(),
        refused.len(),
        beside.retried(),
        middle_and_longest(asked.iter().map(|(took, _)| *took).collect())
    );
    assert!(
        refused.is_empty(),
        "{} refused: {}",
        refused.len(),
        refused[0]
    );
    assert_eq!(beside.retried(), 0, "a token is never run again");
    let tokens = beside.tokens();
    assert_eq!(tokens.len(), asked.len(), "each answer is a token recorded");
    entries_never_repeat(&tokens);
    assert!(
        most_open.max(beside.open_lists()) <= OPEN_LISTS,
        "{most_open} lists open"
    );
}

#[test]
fn tokens_by_certificate_through_several_sources_lose_to_no_other_on_postgresql() {
    tokens_asked_without_a_pause_lose_to_no_other(
        "tokens_by_certificate_through_several_sources_lose_to_no_other_on_postgresql",
        By::Certificate,
        4,
    );
}

#[test]
fn tokens_by_certificate_through_one_source_lose_to_no_other_on_postgresql() {
    tokens_asked_without_a_pause_lose_to_no_other(
        "tokens_by_certificate_through_one_source_lose_to_no_other_on_postgresql",
        By::Certificate,
        1,
    );
}

#[test]
fn tokens_by_jwt_through_several_sources_lose_to_no_other_on_postgresql() {
    tokens_asked_without_a_pause_lose_to_no_other(
        "tokens_by_jwt_through_several_sources_lose_to_no_other_on_postgresql",
        By::Jwt,
        4,
    );
}

#[test]
fn tokens_by_jwt_through_one_source_lose_to_no_other_on_postgresql() {
    tokens_asked_without_a_pause_lose_to_no_other(
        "tokens_by_jwt_through_one_source_lose_to_no_other_on_postgresql",
        By::Jwt,
        1,
    );
}

/// SEC-064, D-048: what a JWT source that holds nearly as many spent `jti`s as it may costs, to its
/// own tokens and to another source's: six clients ask by its JWTs and two by certificates of the
/// other. What each took is printed, the two alone first, then beside the source while it is empty,
/// then while it is nearly full. None is refused and none is run again.
#[test]
fn a_jwt_source_near_its_bound_is_measured_beside_another_source_on_postgresql() {
    const FOR: Duration = Duration::from_secs(5);
    const ROOM: usize = 20_000;
    for (holding, jwts) in [(0, 0), (0, 6), (MAX_SPENT_PER_SOURCE - ROOM, 6)] {
        let Some(beside) = Beside::new(
            "a_jwt_source_near_its_bound_is_measured_beside_another_source_on_postgresql",
            2,
        ) else {
            return;
        };
        let until = permguard_core::time::unix_now() + 600;
        beside
            .third
            .write(|unit| {
                unit.execute(
                    "INSERT INTO permguard_authority_assertions
                         (plane_id, issuer, jti, until, source)
                     SELECT $1::bytea, $2, 'seeded-' || n, $3::bigint, 'platform/corp-idp-0'
                     FROM generate_series(1, $4::bigint) AS n",
                    &[
                        &crate::state::postgres::space(&beside.third)
                            .as_bytes()
                            .as_slice(),
                        &issuer(0),
                        &(until as i64),
                        &(holding as i64),
                    ],
                )?;
                unit.batch_execute("ANALYZE permguard_authority_assertions")
            })
            .expect("seeded");
        let ended = AtomicBool::new(false);
        let (by_jwt, by_certificate) = std::thread::scope(|scope| {
            let asking = |clients: std::ops::Range<usize>, by: By, source: usize| {
                let (beside, ended) = (&beside, &ended);
                clients
                    .map(|client| {
                        scope.spawn(move || ask_without_a_pause(beside, client, by, source, ended))
                    })
                    .collect::<Vec<_>>()
            };
            let (jwt, other) = (
                asking(0..jwts, By::Jwt, 0),
                asking(6..8, By::Certificate, 1),
            );
            std::thread::sleep(FOR);
            ended.store(true, Ordering::SeqCst);
            [jwt, other]
                .map(|clients| {
                    clients
                        .into_iter()
                        .flat_map(|client| client.join().expect("a client ends"))
                        .collect::<Vec<_>>()
                })
                .into()
        });
        for (what, asked) in [("its JWTs", &by_jwt), ("the other source", &by_certificate)] {
            let refused = asked.iter().find_map(|(_, why)| why.as_ref());
            assert!(refused.is_none(), "{what}: {refused:?}");
            if asked.is_empty() {
                continue;
            }
            println!(
                "a JWT source holding {holding} jtis, {jwts} clients on it: {what}: {:.0} tokens \
                 a second, the middle and the longest {:?}",
                asked.len() as f64 / FOR.as_secs_f64(),
                middle_and_longest(asked.iter().map(|(took, _)| *took).collect())
            );
        }
        assert_eq!(beside.retried(), 0, "a token is never run again");
    }
}

/// SEC-064, D-048: one `jti` presented to both replicas at once, again and again, gets one token each
/// time; the other request is told it is a replay, by its rule and not by losing a race.
#[test]
fn sec_064_a_jwt_presented_to_both_replicas_at_once_gets_one_token_on_postgresql() {
    const ROUNDS: usize = 12;
    let Some(beside) = Beside::new(
        "sec_064_a_jwt_presented_to_both_replicas_at_once_gets_one_token_on_postgresql",
        1,
    ) else {
        return;
    };
    for round in 0..ROUNDS {
        let asked =
            [0, 1].map(|replica| beside.request(replica, By::Jwt, 0, &format!("j-{round}")));
        let barrier = std::sync::Barrier::new(2);
        let answers: Vec<Result<(), TokenRefusal>> = std::thread::scope(|scope| {
            let clients: Vec<_> = asked
                .into_iter()
                .enumerate()
                .map(|(replica, asked)| {
                    let (beside, barrier) = (&beside, &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        beside.replicas[replica]
                            .issue_token(&asked, &address((round * 2 + replica) as u64))
                            .map(drop)
                    })
                })
                .collect();
            clients
                .into_iter()
                .map(|client| client.join().expect("a client ends"))
                .collect()
        });
        let given = answers.iter().filter(|answer| answer.is_ok()).count();
        assert_eq!(given, 1, "round {round}: {answers:?}");
        assert!(
            answers.iter().any(|answer| matches!(answer, Err(refusal)
                if refusal.reason() == codes::iam::ASSERTION_REPLAYED)),
            "round {round}: {answers:?}"
        );
    }
    assert_eq!(beside.tokens().len(), ROUNDS);
    assert_eq!(beside.retried(), 0, "a token is never run again");
}

const NOW: u64 = 1_800_000_000;

/// A token for `billing` at [`NOW`], as the store is asked for it.
fn draft() -> TokenDraft {
    TokenDraft {
        subject: crate::tokens::test_id("billing"),
        audience: crate::tokens::test_id(DP),
        details: vec![AuthorizationDetail {
            actions: std::iter::once("decision.evaluate".to_owned()).collect(),
            selector: Selector::parse("plane/data/*").expect("a selector"),
        }],
        expires_at: NOW + 600,
        ..TokenDraft::default()
    }
}

/// Issues each of `drafts` at once, one on each replica in turn.
fn at_once(beside: &Beside, drafts: Vec<TokenDraft>) -> Vec<Result<IssuedToken, TokenError>> {
    let barrier = std::sync::Barrier::new(drafts.len());
    std::thread::scope(|scope| {
        let issues: Vec<_> = drafts
            .into_iter()
            .enumerate()
            .map(|(at, draft)| {
                let (store, barrier) = (beside.store(at % 2), &barrier);
                scope.spawn(move || {
                    barrier.wait();
                    store.issue(draft, NOW)
                })
            })
            .collect();
        issues
            .into_iter()
            .map(|issue| issue.join().expect("an issue ends"))
            .collect()
    })
}

/// SEC-008, SEC-064, D-048: a source with room for three takes three of the eight asked at once on
/// two replicas, whether they are JWTs or certificates, and refuses the others as full.
#[test]
fn a_source_near_its_bound_takes_what_it_has_room_for_on_postgresql() {
    const ROOM: usize = 3;
    const ASKED: usize = 8;
    let Some(beside) = Beside::new(
        "a_source_near_its_bound_takes_what_it_has_room_for_on_postgresql",
        1,
    ) else {
        return;
    };
    let plane = crate::state::postgres::space(&beside.third);
    let seen = |at: usize| SeenCertificate {
        source: "platform/acme-ca-0".to_owned(),
        certificate: format!("x5t-{at}"),
        issuer_key: "a1".repeat(32),
        serial: format!("{at:08x}"),
        key: Some(format!("jkt-{at}")),
        until: NOW + 90 * 86_400,
    };
    beside.store(0).seed(
        (0..MAX_CERTIFICATES_PER_SOURCE - ROOM)
            .map(|at| seen(at + ASKED))
            .collect(),
    );
    beside
        .third
        .write(|unit| {
            unit.execute(
                "INSERT INTO permguard_authority_assertions (plane_id, issuer, jti, until, source)
                 SELECT $1::bytea, 'https://idp-0.acme.com', 'seeded-' || n, $2::bigint,
                        'platform/corp-idp-0'
                 FROM generate_series(1, $3::bigint) AS n",
                &[
                    &plane.as_bytes().as_slice(),
                    &((NOW + 600) as i64),
                    &((MAX_SPENT_PER_SOURCE - ROOM) as i64),
                ],
            )
        })
        .expect("seeded");
    let by_certificate = (0..ASKED)
        .map(|at| TokenDraft {
            seen: Some(seen(at)),
            ..draft()
        })
        .collect();
    let by_jwt = (0..ASKED)
        .map(|at| TokenDraft {
            spent: Some(Spent {
                source: "platform/corp-idp-0".to_owned(),
                // Each of an issuer of its own, so only the source's lock orders them.
                issuer: issuer(at),
                jti: "j".to_owned(),
                until: NOW + 360,
            }),
            ..draft()
        })
        .collect();
    for (drafts, by) in [(by_certificate, By::Certificate), (by_jwt, By::Jwt)] {
        let answers = at_once(&beside, drafts);
        let full = |answer: &&Result<IssuedToken, TokenError>| match by {
            By::Certificate => matches!(answer, Err(TokenError::CertificatesSaturated)),
            By::Jwt => matches!(answer, Err(TokenError::Saturated)),
        };
        assert_eq!(
            (
                answers.iter().filter(|answer| answer.is_ok()).count(),
                answers.iter().filter(full).count()
            ),
            (ROOM, ASKED - ROOM),
            "{by:?}: {answers:?}"
        );
    }
    assert_eq!(beside.retried(), 0, "a token is never run again");
}

/// Locks `many` open lists of the space in a unit of its own, as the issues that drew from them.
fn holding_lists(beside: &Beside, many: i64) -> Arc<Unit> {
    let held = beside
        .third
        .begin_in_turn(issuing::ISSUE)
        .expect("the turn of an issue");
    let locked = held
        .query(
            "SELECT list_id FROM permguard_authority_lists WHERE open
             ORDER BY list_id LIMIT $1 FOR UPDATE",
            &[&many],
        )
        .expect("the lists held");
    assert_eq!(locked.len() as i64, many);
    held
}

/// D-048: a token draws from a list nobody holds while there is one, and waits only when every one
/// is held. The list it waited for filled meanwhile, it draws from another, and opens one in the
/// place of each that filled: never past [`OPEN_LISTS`], and no answer without an entry.
#[test]
fn a_token_waits_for_a_list_only_when_every_one_is_held_on_postgresql() {
    let Some(beside) = Beside::new(
        "a_token_waits_for_a_list_only_when_every_one_is_held_on_postgresql",
        1,
    ) else {
        return;
    };
    for _ in 0..OPEN_LISTS {
        beside.store(0).issue(draft(), NOW).expect("a token");
    }
    assert_eq!(beside.open_lists(), OPEN_LISTS);

    let held = holding_lists(&beside, OPEN_LISTS as i64 - 1);
    for replica in [0, 1, 0, 1] {
        permguard_core::statement_bound::within(Duration::from_secs(20), || {
            beside.store(replica).issue(draft(), NOW)
        })
        .expect("from the list nobody holds");
    }
    drop(held);

    let before = beside.tokens().len();
    issued_while_every_list_fills(&beside, 2);
    assert_eq!(beside.tokens().len(), before + 2);
    assert!(beside.open_lists() <= OPEN_LISTS);
    entries_never_repeat(&beside.tokens());
    assert_eq!(beside.retried(), 0, "a token is never run again");
}

/// Issues `many` tokens at once on the two replicas, each of which waits for a list while every open
/// one is held, then has each list filled by who held it. Each is bounded, so a test that fails ends.
fn issued_while_every_list_fills(beside: &Beside, many: usize) {
    let held = holding_lists(beside, OPEN_LISTS as i64);
    std::thread::scope(|scope| {
        let issues: Vec<_> = (0..many)
            .map(|at| {
                let store = beside.store(at % 2);
                scope.spawn(move || {
                    permguard_core::statement_bound::within(Duration::from_secs(60), || {
                        store.issue(draft(), NOW)
                    })
                })
            })
            .collect();
        waiting_for(&beside.third, &held, many as i64);
        held.execute(
            "UPDATE permguard_authority_lists SET drawn = $1, open = false WHERE open",
            &[&(ENTRIES as i32)],
        )
        .expect("filled");
        held.commit().expect("committed");
        for issue in issues {
            let token = issue.join().expect("an issue ends").expect("a token");
            assert!(token.index < ENTRIES as u64, "{token:?}");
        }
    });
}

/// D-048: tokens that waited for lists filled meanwhile wait for each other at no time. A list found
/// closed once it is locked would stay locked while the next is waited for, and two tokens would
/// each hold what the other waits for: the database would end one, to be run again.
#[test]
fn tokens_that_waited_for_lists_filled_meanwhile_hold_none_of_them_on_postgresql() {
    const ROUNDS: usize = 6;
    const ASKED: usize = 6;
    let Some(beside) = Beside::new(
        "tokens_that_waited_for_lists_filled_meanwhile_hold_none_of_them_on_postgresql",
        1,
    ) else {
        return;
    };
    for round in 0..ROUNDS {
        while beside.open_lists() < OPEN_LISTS {
            beside.store(0).issue(draft(), NOW).expect("a token");
        }
        issued_while_every_list_fills(&beside, ASKED);
        assert_eq!(beside.retried(), 0, "round {round}: a token is run again");
    }
    entries_never_repeat(&beside.tokens());
}

/// D-048: the last entry of every open list, asked for by many at once, is given once, and the
/// others draw from the lists opened in their place, [`OPEN_LISTS`] at most.
#[test]
fn the_last_entries_of_the_open_lists_are_given_once_on_postgresql() {
    const ASKED: usize = 12;
    let Some(beside) = Beside::new(
        "the_last_entries_of_the_open_lists_are_given_once_on_postgresql",
        1,
    ) else {
        return;
    };
    for _ in 0..OPEN_LISTS {
        beside.store(0).issue(draft(), NOW).expect("a token");
    }
    beside
        .third
        .write(|unit| {
            unit.execute(
                "UPDATE permguard_authority_lists SET drawn = $1",
                &[&(ENTRIES as i32 - 1)],
            )
        })
        .expect("one entry left in each");
    let given: Vec<IssuedToken> = at_once(&beside, (0..ASKED).map(|_| draft()).collect())
        .into_iter()
        .collect::<Result<_, _>>()
        .expect("every one a token");
    let last = given
        .iter()
        .filter(|token| token.index == ENTRIES as u64 - 1)
        .count();
    assert_eq!(last, OPEN_LISTS, "each last entry once");
    entries_never_repeat(&beside.tokens());
    assert!(beside.open_lists() <= OPEN_LISTS);
    assert_eq!(beside.retried(), 0, "a token is never run again");
}

/// What writes a table a token reads, in no issue's turn, and the tables it writes.
type Writer = (
    &'static str,
    &'static [&'static str],
    fn(&Replicas) -> Result<(), String>,
);

const IDENTITIES: &str = "permguard_authority_identities";
const SOURCES: &str = "permguard_authority_identity_sources";
const LISTS: &str = "permguard_authority_lists";
const REVISIONS: &str = "permguard_authority_revisions";
const STATE: &str = "permguard_authority_state";
const TERMS: &str = "permguard_authority_state_terms";
const ASSERTIONS: &str = "permguard_authority_assertions";
const CERTIFICATES: &str = "permguard_authority_certificates";

/// A space of the database that no replica serves, its revision rows made: what an import fills.
fn another_space(replicas: &Replicas) -> permguard_host_core::ids::PlaneId {
    let other = permguard_host_core::ids::PlaneId::from_bytes([0x5a; 16]);
    crate::state::postgres::open_space(&replicas.third, &other).expect("another space");
    other
}

/// A table of a volume holding `item`, as it is exported.
fn exported<T: crate::state::Item>(item: T) -> crate::state::Exported<T> {
    crate::state::Exported {
        revision: 1,
        tenants: std::collections::BTreeMap::new(),
        items: vec![item],
        operations: Vec::new(),
    }
}

/// Writes back an identity's suspension, as `restore reconcile` does of its record.
fn reconcile_an_identity(replicas: &Replicas) -> Result<(), String> {
    let space = crate::state::postgres::space(&replicas.third);
    fn of_tenants<T: crate::state::Item + 'static>(
        replicas: &Replicas,
        space: permguard_host_core::ids::PlaneId,
        store: &'static str,
        table: &'static str,
    ) -> Arc<PostgresTable<T>> {
        let held = PostgresTable::of_tenants(replicas.third.clone(), space, store, table);
        Arc::new(held.expect("a table of the tenants' data"))
    }
    let state = crate::replay::State {
        identities: Arc::new(LocalDirectory::new(of_tenants(
            replicas,
            space,
            crate::identities::STORE,
            crate::layout::tables::IDENTITIES,
        ))),
        moves: Arc::new(PostgresTable::new(
            replicas.third.clone(),
            space,
            crate::identities::MOVES,
        )),
        identity_sources: Arc::new(crate::identity_sources::local::LocalSources::new(
            of_tenants(
                replicas,
                space,
                crate::identity_sources::STORE,
                crate::layout::tables::IDENTITY_SOURCES,
            ),
        )),
        revocations: Arc::new(PostgresTable::new(
            replicas.third.clone(),
            space,
            crate::revocations::STORE,
        )),
        successions: Arc::new(PostgresTable::new(
            replicas.third.clone(),
            space,
            crate::successions::STORE,
        )),
    };
    let suspended = crate::identities::Identity {
        state: crate::identities::IdentityState::Suspended,
        ..crate::bench::identity(DP, &[])
    };
    let mutation = crate::security::Mutation::Identity {
        identity: suspended.reference(),
        identifier: suspended.identifier.clone(),
        r#type: suspended.r#type,
        after: Some(Box::new(suspended)),
        moved: None,
        move_ended: false,
    };
    crate::replay::apply(&state, mutation, NOW)
}

/// Every writer there is, by what an operator or a pass of the Authority Plane does, but two that
/// run from the command line, a whole operation each in the turn its handle takes, and are proved
/// there (`crates/permguard-cli/tests/restore_shared.rs`): the removal of a space, and
/// `restore reconcile`, whose writes are here each in a turn of its own.
const WRITERS: [Writer; 18] = [
    (
        "an identity changed",
        &[IDENTITIES, REVISIONS],
        suspend_the_host,
    ),
    ("a source changed", &[SOURCES, REVISIONS], give_a_crl),
    ("a Host revoked", &[STATE, TERMS, REVISIONS], revoke_a_host),
    (
        "a succession recorded",
        &[STATE, TERMS],
        follow_the_platform,
    ),
    ("a token revoked", &[LISTS, REVISIONS], revoke_a_token),
    (
        "a token past its size ended",
        &[LISTS, REVISIONS],
        |replicas| {
            let jti = replicas.tokens()[0].jti;
            said(
                replicas
                    .registry()
                    .invalidate(None, &|token| token.jti == jti, "t", 1),
            )
        },
    ),
    (
        "what expired retired",
        &[LISTS, REVISIONS, ASSERTIONS, CERTIFICATES],
        |replicas| said(replicas.registry().retire_expired("t", 1, 0)),
    ),
    (
        "every list retired by a restore",
        &[LISTS, REVISIONS],
        |replicas| said(replicas.registry().retire_every_list("t", 1)),
    ),
    ("a tenant's identities removed", &[IDENTITIES], |replicas| {
        said(
            replicas
                .changing()
                .identities()
                .remove_tenant(crate::test_account()),
        )
    }),
    ("a tenant's sources removed", &[SOURCES], |replicas| {
        said(
            replicas
                .changing()
                .identity_sources()
                .remove_tenant(crate::test_account()),
        )
    }),
    ("a tenant's tokens forgotten", &[LISTS], |replicas| {
        said(replicas.registry().remove_tenant(crate::test_account(), 1))
    }),
    (
        "a tenant deleted",
        &[IDENTITIES, SOURCES, LISTS, REVISIONS],
        |replicas| {
            replicas
                .changing()
                .delete_tenant(crate::test_account(), "t")
                .map(drop)
                .map_err(|refusal| format!("{refusal:?}"))
        },
    ),
    (
        "a volume's identities imported",
        &[IDENTITIES, REVISIONS],
        |replicas| {
            let table = PostgresTable::of_tenants(
                replicas.third.clone(),
                another_space(replicas),
                crate::identities::STORE,
                crate::layout::tables::IDENTITIES,
            )
            .expect("a table of the tenants' data");
            said(table.import(&exported(crate::bench::identity(DP, &[]))))
        },
    ),
    (
        "a volume's sources imported",
        &[SOURCES, REVISIONS],
        |replicas| {
            let table = PostgresTable::of_tenants(
                replicas.third.clone(),
                another_space(replicas),
                crate::identity_sources::STORE,
                crate::layout::tables::IDENTITY_SOURCES,
            )
            .expect("a table of the tenants' data");
            let ca = Ca::new("imported CA", None);
            let source = crate::bench::x509_source(Tenant::Platform, "imported-ca", &ca);
            said(table.import(&exported(source)))
        },
    ),
    (
        "a volume's revocations imported",
        &[STATE, TERMS, REVISIONS],
        |replicas| {
            let table = PostgresTable::new(
                replicas.third.clone(),
                another_space(replicas),
                crate::revocations::STORE,
            );
            said(table.import(&exported(crate::revocations::Revoked::Host {
                identifier: crate::tokens::test_id(
                    "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9ab0",
                ),
                at: NOW,
            })))
        },
    ),
    (
        "a volume's tokens imported",
        &[LISTS, ASSERTIONS, CERTIFICATES, REVISIONS],
        |replicas| {
            let store = PostgresTokens::new(replicas.third.clone(), another_space(replicas));
            said(store.import(&crate::tokens::Exported {
                revision: 1,
                spent: vec![Spent {
                    source: "platform/corp-idp".to_owned(),
                    issuer: "https://idp.acme.com".to_owned(),
                    jti: "j-imported".to_owned(),
                    until: NOW + 360,
                }],
                ..crate::tokens::Exported::default()
            }))
        },
    ),
    (
        "an identity reconciled by a restore",
        &[IDENTITIES, REVISIONS],
        reconcile_an_identity,
    ),
    ("what a start completes", &[LISTS, REVISIONS], |replicas| {
        said(crate::completion::in_its_turn(
            Some(&replicas.third),
            || Ok(crate::completion::Completed::default()),
        ))
    }),
];

fn said<T>(answer: Result<T, impl std::fmt::Display>) -> Result<(), String> {
    answer.map(drop).map_err(|error| error.to_string())
}

/// The tables of Permguard's that `waiting`, a token stopped at its last statement by `held`, has
/// read or written: each keeps its lock to the end of the transaction that read it. A session also
/// keeps what a `SERIALIZABLE` transaction of it read before, for as long as another overlaps it:
/// a token's reads nothing so.
fn touched(third: &Database, held: &Unit) -> BTreeSet<String> {
    let holder: i32 = held
        .query_one("SELECT pg_backend_pid()", &[])
        .expect("the session's id")
        .get(0);
    third
        .write(|unit| {
            unit.query(
                "SELECT DISTINCT c.relname::text
                 FROM pg_stat_activity a
                 JOIN pg_locks l ON l.pid = a.pid AND l.locktype = 'relation' AND l.granted
                      AND l.mode <> 'SIReadLock'
                 JOIN pg_class c ON c.oid = l.relation AND c.relkind = 'r'
                 JOIN pg_namespace n ON n.oid = c.relnamespace AND n.nspname = current_schema()
                 WHERE $1 = ANY(pg_blocking_pids(a.pid))",
                &[&holder],
            )
        })
        .expect("the locks read")
        .iter()
        .map(|row| row.get(0))
        .collect()
}

/// D-048: what a token reads is what [`issuing::READ`] names and nothing else, a certificate's and
/// a JWT's together, as the server says the tables a token under way has locked. A table read and
/// not named there fails here.
#[test]
fn every_table_a_token_reads_is_named_with_its_order_on_postgresql() {
    let Some(beside) = Beside::new(
        "every_table_a_token_reads_is_named_with_its_order_on_postgresql",
        1,
    ) else {
        return;
    };
    let mut read = BTreeSet::new();
    for by in [By::Certificate, By::Jwt] {
        // The last thing a token writes is its elements: one waits there, all its reads behind it.
        let held = beside.third.begin().expect("a unit of work");
        held.batch_execute("LOCK TABLE permguard_authority_token_details IN SHARE MODE")
            .expect("the table held");
        let request = beside.request(0, by, 0, "j-read");
        std::thread::scope(|scope| {
            let issue = scope.spawn(|| beside.replicas[0].issue_token(&request, &address(1)));
            waiting_for(&beside.third, &held, 1);
            read.extend(touched(&beside.third, &held));
            drop(held);
            issue.join().expect("the issue ends").expect("a token");
        });
    }
    // What it writes and no other token reads: its own row, and the turn it holds.
    for own in [issuing::TABLE, crate::layout::tables::TOKENS] {
        assert!(read.remove(own), "{own}: {read:?}");
    }
    let named: BTreeSet<String> = issuing::READ.map(str::to_owned).into();
    assert_eq!(read, named, "the tables a token reads, and those named");
}

/// SEC-044, D-048: whatever writes a table a token reads waits while a token is under way, and is
/// made once it ended. Every table of [`issuing::READ`] has its writers here.
#[test]
fn sec_044_whatever_writes_what_a_token_reads_waits_for_it_on_postgresql() {
    let test = "sec_044_whatever_writes_what_a_token_reads_waits_for_it_on_postgresql";
    let written: BTreeSet<&str> = WRITERS
        .iter()
        .flat_map(|(_, tables, _)| tables.iter().copied())
        .collect();
    assert_eq!(
        written,
        BTreeSet::from(issuing::READ),
        "each table with its writers"
    );
    for (at, (what, _, write)) in WRITERS.into_iter().enumerate() {
        let Some(replicas) = Replicas::new(&format!("{test}-{at}")) else {
            return;
        };
        replicas.give_a_token();
        let held = issue_under_way(&replicas.third);
        std::thread::scope(|scope| {
            let made = scope.spawn(|| write(&replicas));
            while !made.is_finished() && turns_awaited(&replicas.third) == 0 {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                !made.is_finished(),
                "{what}, beside a token under way: {:?}",
                made.join()
            );
            drop(held);
            assert_eq!(made.join().expect("the writer ends"), Ok(()), "{what}");
        });
    }
}

/// D-048: a store writes what a token reads in the turn of a change or not at all. In a transaction
/// that holds no turn, as in one that holds an issue's, it refuses, and nothing is written.
#[test]
fn a_store_writes_nothing_a_token_reads_out_of_its_turn_on_postgresql() {
    let Some(replicas) =
        Replicas::new("a_store_writes_nothing_a_token_reads_out_of_its_turn_on_postgresql")
    else {
        return;
    };
    replicas.give_a_token();
    let directory = PostgresTable::<crate::identities::Identity>::of_tenants(
        replicas.third.clone(),
        crate::state::postgres::space(&replicas.third),
        crate::identities::STORE,
        crate::layout::tables::IDENTITIES,
    )
    .expect("a table of the tenants' data");
    for held in [
        replicas.third.begin().expect("a unit of work"),
        issue_under_way(&replicas.third),
    ] {
        let inside = replicas.third.enter(&held);
        let refused = [
            said(replicas.registry().retire_every_list("t", 1)),
            said(crate::state::Table::change(
                &directory,
                None,
                vec![crate::state::Written::put(crate::bench::identity(DP, &[]))],
                "t",
                1,
            )),
        ];
        drop(inside);
        for refused in refused {
            let why = refused.expect_err("out of its turn");
            assert!(why.contains("a turn is not taken inside a unit"), "{why}");
        }
    }
    assert_eq!(replicas.tokens().len(), 1, "the token is there still");
}
