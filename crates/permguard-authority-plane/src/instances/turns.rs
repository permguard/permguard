// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The turn of a change among the tokens asked without a pause (`req1-iam-community.md`
//! Identities and permissions, SEC-044): a change waits for the tokens under way before it reads
//! anything, so it runs once, whatever the domain it changes, and is never passed over.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use permguard_authority_contract::management;
use permguard_core::authz::operations;
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::Tenant;
use permguard_core::{Label, Metric, Metrics, Recorder, Sample, codes};
use permguard_host_core::x509::testing::Ca;
use permguard_postgres::Database;

use super::*;
use crate::authority::{ChangeIdentity, TokenRequest, WriteIdentitySource};
use crate::identities::IdentityState;

pub(super) const DP: &str =
    "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
const OTHER: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/orders-dp-01";
pub(super) const CP: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";

/// How many times a unit of work of one pool was run again.
#[derive(Debug, Default)]
pub(super) struct Retries(pub(super) AtomicU64);

impl Recorder for Retries {
    fn record(&self, metric: &Metric, _: &[Label<'_>], value: f64) {
        if metric.name() == permguard_postgres::database::RETRIES.name() {
            self.0.fetch_add(value as u64, Ordering::SeqCst);
        }
    }

    fn snapshot(&self) -> Vec<Sample> {
        Vec::new()
    }
}

/// Replicas over one database: two that give tokens, and one that makes the changes, whose
/// attempts are counted apart.
pub(super) struct Replicas {
    _case: permguard_host_postgres::testing::Scratch,
    _rings: AuthorityRings,
    issuing: [Authority; 2],
    changing: Authority,
    retries: Arc<Retries>,
    /// A session of no replica's.
    pub(super) third: Database,
    ca: Ca,
    /// Another CA of the platform's, whose source the changes write.
    corporate: Ca,
}

impl Replicas {
    /// `None`, with a line saying so, when the run names no server.
    pub(super) fn new(test: &str) -> Option<Self> {
        Self::made(test, false)
    }

    /// [`Replicas::new`], the changes held for a second principal's approval when `dual_control`.
    fn made(test: &str, dual_control: bool) -> Option<Self> {
        let server = server(test)?;
        let case =
            permguard_host_postgres::testing::scratch_for(&server, 8, &[crate::database::SCHEMA]);
        let connected = || {
            Database::connect(permguard_host_postgres::testing::config(
                &server,
                Some(case.schema.clone()),
                8,
            ))
            .expect("a replica connects")
        };
        let rings = AuthorityRings::new(
            &std::env::temp_dir().join(format!("pg-authority-{test}-{}", std::process::id())),
        );
        let retries = Arc::new(Retries::default());
        let changing = connected().with_metrics(Metrics::new(Arc::<Retries>::clone(&retries)));
        let engine = Arc::new(permguard_host_postgres::testing::engine(changing.clone()));
        let mut parts = parts(
            &changing,
            &rings,
            None,
            Some(
                permguard_host::composition::MutationHandle::over(
                    engine,
                    crate::identities::DOMAIN,
                )
                .in_subsystem(PLANE),
            ),
        );
        parts.dual_control = dual_control;
        parts.successions = Some(Arc::new(PostgresTable::new(
            changing.clone(),
            crate::state::postgres::space(&changing),
            crate::successions::STORE,
        )));
        let changing = holding_the_record(Authority::new(parts).expect("the Authority is made"));
        let issuing = [writer(&connected(), &rings), writer(&connected(), &rings)];
        let (ca, corporate) = (Ca::new("acme CA", None), Ca::new("corporate CA", None));
        trust(&changing, &ca);
        changing
            .identity_sources()
            .change(
                None,
                crate::ports::IdentitySourcesChange {
                    written: vec![crate::bench::x509_source(
                        Tenant::Platform,
                        "corporate-ca",
                        &corporate,
                    )],
                    removed: Vec::new(),
                },
                "t",
                1,
            )
            .expect("a source");
        seed_admin(&changing);
        for host in [DP, OTHER] {
            seed(
                &changing,
                crate::bench::identity(host, &[(CP, &["data-plane-member@plane/control/*"])]),
            );
        }
        Some(Self {
            third: (*case.database).clone(),
            _case: case,
            _rings: rings,
            issuing,
            changing,
            retries,
            ca,
            corporate,
        })
    }

    /// Gives `corporate-ca` a CRL of its CA that lists `entries` certificates.
    fn give_a_crl(
        &self,
        entries: u64,
    ) -> Result<management::IdentitySourceAnswer, permguard_core::Refusal> {
        self.changing.update_identity_source(
            &crate::bench::operator(),
            "platform",
            "corporate-ca",
            WriteIdentitySource {
                identity_source: crate::bench::source_body(
                    "corporate-ca",
                    "x509",
                    serde_json::json!({
                        "anchor": { "pem": self.corporate.pem() },
                        "crl": [{ "pem": self.corporate.crl_pem_listing(entries) }],
                    }),
                ),
                expected_revision: None,
                plan: None,
                idempotency: Idempotency::none(),
            },
        )
    }

    fn retried(&self) -> u64 {
        self.retries.0.load(Ordering::SeqCst)
    }
}

/// The address the `at`th request comes from: past its rate, one address is told to slow down.
pub(super) fn address(at: u64) -> String {
    format!("198.18.{}.{}", at / 250, at % 250 + 1)
}

pub(super) fn middle_and_longest(mut took: Vec<Duration>) -> (Duration, Duration) {
    took.sort_unstable();
    (took[took.len() / 2], *took.last().expect("one"))
}

/// SEC-044, D-047: four clients ask two replicas for tokens without a pause, and a third replica
/// changes a source meanwhile. Each change is made, within the attempts a unit makes before it
/// queues, and no token is refused. How long `/token` takes alone and beside the changes is
/// printed.
#[test]
fn sec_044_a_change_gets_its_turn_while_tokens_are_asked_without_a_pause_on_postgresql() {
    const CHANGES: u64 = 8;
    const CLIENTS: u64 = 4;
    let Some(replicas) = Replicas::new(
        "sec_044_a_change_gets_its_turn_while_tokens_are_asked_without_a_pause_on_postgresql",
    ) else {
        return;
    };
    let asked: Vec<TokenRequest> = (0..CLIENTS)
        .map(|_| certified(&replicas.ca, DP, CP))
        .collect();
    let ended = AtomicBool::new(false);
    let changing = AtomicBool::new(false);
    let (alone, beside, changes) = std::thread::scope(|scope| {
        let clients: Vec<_> = asked
            .iter()
            .enumerate()
            .map(|(client, request)| {
                let (replica, ended, changing) = (&replicas.issuing[client % 2], &ended, &changing);
                scope.spawn(move || {
                    let (mut alone, mut beside) = (Vec::new(), Vec::new());
                    let mut at = client as u64 * 10_000;
                    while !ended.load(Ordering::SeqCst) {
                        let started = Instant::now();
                        let during = changing.load(Ordering::SeqCst);
                        let refused = replica.issue_token(request, &address(at)).err();
                        at += 1;
                        if during { &mut beside } else { &mut alone }
                            .push((started.elapsed(), refused.map(|why| format!("{why:?}"))));
                    }
                    (alone, beside)
                })
            })
            .collect();
        std::thread::sleep(Duration::from_secs(2));
        changing.store(true, Ordering::SeqCst);
        let changes: Vec<_> = (1..=CHANGES)
            .map(|entries| {
                let (started, before) = (Instant::now(), replicas.retried());
                let answer = replicas
                    .give_a_crl(entries)
                    .map(drop)
                    .map_err(|refusal| format!("{refusal:?}"));
                (answer, started.elapsed(), replicas.retried() - before)
            })
            .collect();
        ended.store(true, Ordering::SeqCst);
        let (mut alone, mut beside) = (Vec::new(), Vec::new());
        for client in clients {
            let (one, two) = client.join().expect("a client ends");
            alone.extend(one);
            beside.extend(two);
        }
        (alone, beside, changes)
    });
    for (when, asked) in [("alone", &alone), ("beside the changes", &beside)] {
        let refused: Vec<_> = asked.iter().filter_map(|(_, why)| why.as_ref()).collect();
        println!(
            "/token {when}: {} asked, {} refused, the middle and the longest {:?}",
            asked.len(),
            refused.len(),
            middle_and_longest(asked.iter().map(|(took, _)| *took).collect())
        );
    }
    for (answer, took, retries) in &changes {
        println!("a change in {took:?}, run again {retries} times: {answer:?}");
    }
    for (answer, _, retries) in &changes {
        assert_eq!(answer, &Ok(()), "{changes:?}");
        assert!(
            *retries < u64::from(permguard_postgres::database::OPTIMISTIC),
            "{changes:?}"
        );
    }
    let refused: Vec<_> = alone
        .iter()
        .chain(&beside)
        .filter_map(|(_, why)| why.as_ref())
        .collect();
    assert!(
        refused.is_empty(),
        "a token waits its turn and gets it: {refused:?}"
    );
}

/// A change of each domain a change of the Authority Plane is made in, as its caller asks it.
type Change = (&'static str, fn(&Replicas) -> Result<(), String>);

fn said(refusal: permguard_core::Refusal) -> String {
    format!("{refusal:?}")
}

/// One change of every domain, each in the order of the domain's name.
const CHANGES: [Change; 6] = [
    (crate::identities::DOMAIN, suspend_the_host),
    (crate::identity_sources::DOMAIN, give_a_crl),
    (crate::authority::PLANS_DOMAIN, |replicas| {
        // Held for an approval, the change is planned: the plan is what is written.
        match replicas.give_a_crl(1).map_err(said) {
            Err(why) if why.contains(codes::host::PLAN_APPROVALS_MISSING) => Ok(()),
            other => Err(format!("{other:?}")),
        }
    }),
    (crate::revocations::DOMAIN, revoke_a_host),
    (crate::successions::DOMAIN, follow_the_platform),
    (crate::tokens::DOMAIN, revoke_a_token),
];

pub(super) fn give_a_crl(replicas: &Replicas) -> Result<(), String> {
    replicas.give_a_crl(1).map(drop).map_err(said)
}

pub(super) fn revoke_a_host(replicas: &Replicas) -> Result<(), String> {
    let revoke = crate::authority::RevokeHost {
        idempotency: Idempotency::none(),
        identifier: "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9ab0"
            .to_owned(),
    };
    replicas
        .changing
        .revoke_host(&administrator(&[operations::TOKENS_REVOKE]), revoke)
        .map(drop)
        .map_err(said)
}

pub(super) fn follow_the_platform(replicas: &Replicas) -> Result<(), String> {
    let record = replicas.changing.platform_record().expect("a record");
    replicas
        .changing
        .follow_platform(&record, true)
        .map_err(said)
}

pub(super) fn revoke_a_token(replicas: &Replicas) -> Result<(), String> {
    let jti = replicas.tokens()[0].jti;
    replicas
        .changing
        .revoke_token(
            &administrator(&[operations::TOKENS_REVOKE]),
            &permguard_core::identifier::Uuid::from_bytes(jti).to_string(),
            crate::authority::RevokeToken {
                idempotency: Idempotency::none(),
            },
        )
        .map(drop)
        .map_err(said)
}

fn administrator(actions: &[&str]) -> permguard_core::authz::Actor {
    crate::bench::bearer(
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/root",
        &[(actions, "plane/authority")],
    )
}

pub(super) fn suspend_the_host(replicas: &Replicas) -> Result<(), String> {
    replicas
        .changing
        .set_identity_state(
            &administrator(&[operations::IDENTITIES_WRITE]),
            Tenant::Platform,
            &crate::bench::identity(DP, &[]).name,
            IdentityState::Suspended,
            ChangeIdentity {
                idempotency: Idempotency::none(),
                expected_revision: None,
                allow_widen: false,
            },
        )
        .map(drop)
        .map_err(said)
}

impl Replicas {
    pub(super) fn changing(&self) -> &Authority {
        &self.changing
    }

    /// Gives [`DP`] a token, as a replica answers it.
    pub(super) fn give_a_token(&self) {
        self.issuing[0]
            .issue_token(&certified(&self.ca, DP, CP), &address(0))
            .expect("a token");
    }

    pub(super) fn registry(&self) -> PostgresTokens {
        PostgresTokens::new(
            self.third.clone(),
            crate::state::postgres::space(&self.third),
        )
    }

    pub(super) fn tokens(&self) -> Vec<crate::tokens::IssuedToken> {
        self.registry().live_tokens(0).expect("the tokens read")
    }

    /// The domains the operations applied so far were made in, in their order.
    fn changed(&self) -> Vec<String> {
        self.third
            .write(|unit| {
                unit.query(
                    "SELECT domain FROM permguard_mutations WHERE state = 'applied'
                     ORDER BY at, operation_id",
                    &[],
                )
            })
            .expect("the operations read")
            .iter()
            .map(|row| row.get(0))
            .collect()
    }

    /// A token for [`DP`] written in the turn `held`, which then ends.
    fn give_a_token_in(&self, held: Arc<permguard_postgres::Unit>) {
        let now = permguard_core::time::unix_now();
        let inside = self.third.enter(&held);
        self.registry()
            .issue(
                crate::tokens::TokenDraft {
                    subject: crate::tokens::test_id(DP),
                    audience: crate::tokens::test_id(CP),
                    details: vec![permguard_core::authz::AuthorizationDetail {
                        actions: [operations::DECISION_EVALUATE.to_owned()].into(),
                        selector: permguard_core::authz::Selector::parse("plane/data/*")
                            .expect("a selector"),
                    }],
                    expires_at: now + 600,
                    ..Default::default()
                },
                now,
            )
            .expect("the token of the issue under way");
        drop(inside);
        held.commit().expect("the issue under way ends");
    }
}

/// SEC-044, D-047: a change of every domain waits for the issue under way, and what it then reads
/// holds the token that issue wrote while it waited, so it is made at its first attempt.
#[test]
fn sec_044_a_change_of_every_domain_is_made_once_after_the_issues_under_way_on_postgresql() {
    let test =
        "sec_044_a_change_of_every_domain_is_made_once_after_the_issues_under_way_on_postgresql";
    for (at, (domain, change)) in CHANGES.into_iter().enumerate() {
        let Some(replicas) = Replicas::made(
            &format!("{test}-{at}"),
            domain == crate::authority::PLANS_DOMAIN,
        ) else {
            return;
        };
        replicas.give_a_token();
        let (before, retried) = (replicas.changed(), replicas.retried());
        let held = issue_under_way(&replicas.third);
        std::thread::scope(|scope| {
            let made = scope.spawn(|| change(&replicas));
            while !made.is_finished() && turns_awaited(&replicas.third) == 0 {
                std::thread::sleep(Duration::from_millis(20));
            }
            assert!(
                !made.is_finished(),
                "{domain}: {:?}, with no turn",
                made.join()
            );
            assert_eq!(replicas.changed(), before, "{domain}: nothing is made yet");
            replicas.give_a_token_in(held);
            assert_eq!(made.join().expect("the change ends"), Ok(()), "{domain}");
        });
        assert_eq!(replicas.retried(), retried, "{domain}: made once");
        assert_eq!(
            replicas.changed()[before.len()..],
            [domain.to_owned()],
            "the change is made in its domain"
        );
        let valid = replicas
            .tokens()
            .iter()
            .filter(|token| token.status == status::VALID)
            .count();
        // A Host suspended loses both its tokens, the one written while the change waited too; a
        // token revoked is one of the two.
        let left = match domain {
            crate::identities::DOMAIN => 0,
            crate::tokens::DOMAIN => 1,
            _ => 2,
        };
        assert_eq!(valid, left, "{domain}");
    }
}

/// D-047: a turn is waited for within the request's bound. A change that waits for an issue that
/// does not end, and a token that waits for a change that does not, are refused before the
/// request ends, unavailable, saying that nothing was done; once the turn is free both go on.
#[test]
fn a_turn_not_given_in_time_is_refused_within_the_request_on_postgresql() {
    let Some(replicas) =
        Replicas::new("a_turn_not_given_in_time_is_refused_within_the_request_on_postgresql")
    else {
        return;
    };
    const BOUND: Duration = Duration::from_secs(4);
    let before = replicas.changed();
    let held = issue_under_way(&replicas.third);
    let started = Instant::now();
    let refused = permguard_core::statement_bound::within(BOUND, || replicas.give_a_crl(1))
        .expect_err("an issue is under way");
    assert!(started.elapsed() < BOUND, "{:?}", started.elapsed());
    let permguard_core::Refusal::Api(refused) = refused else {
        panic!("{refused:?}");
    };
    assert_eq!(refused.class(), permguard_core::ErrorClass::Unavailable);
    assert!(
        refused
            .to_string()
            .contains("did not end within 2s: nothing was read or written"),
        "{refused}"
    );
    assert_eq!(replicas.changed(), before, "nothing of the change is kept");
    drop(held);
    replicas.give_a_crl(1).expect("the same change, made");

    let changing = replicas
        .third
        .begin_in_turn(crate::issuing::CHANGE)
        .expect("the turn of a change");
    let request = certified(&replicas.ca, DP, CP);
    let issue = || replicas.issuing[0].issue_token(&request, &address(1));
    let refused = permguard_core::statement_bound::within(BOUND, issue).expect_err("no turn");
    assert!(
        matches!(&refused, crate::authority::TokenRefusal::Unavailable(why)
            if why.contains("did not end within 2s")),
        "{refused:?}"
    );
    drop(changing);
    issue().expect("the same request, answered");
}

/// D-047: what else a change or an issue waits for never closes a ring with its turn. Each is
/// held by another session while a change waits or works, and the tokens go on: the queue of the
/// change's domain, whose holder is waited for out of the turn, and the row the sources' document
/// is published under, which the change takes once it is made. A backup raises its barrier over a
/// change that waits for its turn, and that change is then refused.
#[test]
fn a_turn_closes_no_ring_with_the_queue_the_barrier_or_the_publication_on_postgresql() {
    let Some(replicas) = Replicas::new(
        "a_turn_closes_no_ring_with_the_queue_the_barrier_or_the_publication_on_postgresql",
    ) else {
        return;
    };
    let request = certified(&replicas.ca, DP, CP);
    let mut at = 0;
    let mut given = || {
        at += 1;
        permguard_core::statement_bound::within(Duration::from_secs(20), || {
            replicas.issuing[at % 2].issue_token(&request, &address(at as u64))
        })
        .expect("a token beside it");
    };

    // The queue of the domain, held by another instance's change that keeps losing.
    let queue = replicas
        .third
        .hold(&format!("mutation/{}", crate::identity_sources::DOMAIN))
        .expect("the domain's queue");
    std::thread::scope(|scope| {
        let change = scope.spawn(|| replicas.give_a_crl(1).map(drop));
        let before = replicas.retried();
        while replicas.retried() < before + u64::from(permguard_postgres::database::OPTIMISTIC) {
            std::thread::sleep(Duration::from_millis(20));
        }
        given();
        drop(queue);
        change.join().expect("the change ends").expect("made");
    });

    // The row of the sources' document, held by another replica that publishes.
    let publishing = replicas.third.begin().expect("a unit of work");
    publishing
        .execute(
            "SELECT revision FROM permguard_authority_revisions
             WHERE plane_id = $1 AND store = 'published' FOR UPDATE",
            &[&crate::state::postgres::space(&replicas.third)
                .as_bytes()
                .as_slice()],
        )
        .expect("the row held");
    std::thread::scope(|scope| {
        let change = scope.spawn(|| replicas.give_a_crl(2).map(drop));
        waiting_for(&replicas.third, &publishing, 1);
        given();
        drop(publishing);
        change.join().expect("the change ends").expect("made");
    });

    // A backup's barrier, raised while a change waits for its turn.
    let before = replicas.changed();
    let held = issue_under_way(&replicas.third);
    std::thread::scope(|scope| {
        let change = scope.spawn(|| replicas.give_a_crl(3).map(drop));
        waiting_a_turn(&replicas.third);
        permguard_host_postgres::backups::raise(
            &replicas.third,
            Duration::from_secs(60),
            Duration::from_secs(5),
        )
        .expect("no operation is under way");
        drop(held);
        let refused = change.join().expect("the change ends").expect_err("held");
        assert!(format!("{refused:?}").contains("backup"), "{refused:?}");
    });
    given();
    assert_eq!(replicas.changed(), before, "nothing of the change is kept");
}

/// Ends, at the server, the one session stopped by `held`: a connection lost in the middle of its
/// work.
fn lose_who_waits_for(third: &Database, held: &permguard_postgres::Unit) {
    let holder: i32 = held
        .query_one("SELECT pg_backend_pid()", &[])
        .expect("the session's id")
        .get(0);
    let ended = third
        .write(|unit| {
            unit.query(
                "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                 WHERE $1 = ANY(pg_blocking_pids(pid))",
                &[&holder],
            )
        })
        .expect("the sessions read");
    assert_eq!(ended.len(), 1, "one waits for it");
}

/// SEC-044, D-047: a connection lost while it holds a turn gives it back, and keeps nothing. A
/// token's, lost before its last statement: no token is written, its caller is refused unavailable,
/// and the change that waited for it is made. A change's, lost as it writes: nothing of it is kept,
/// and the token that waited for it is given. Each replica then goes on with another connection.
#[test]
fn a_connection_lost_in_its_turn_gives_it_back_and_keeps_nothing_on_postgresql() {
    let Some(replicas) = Replicas::new(
        "a_connection_lost_in_its_turn_gives_it_back_and_keeps_nothing_on_postgresql",
    ) else {
        return;
    };
    let stopped_at = |table: &str| {
        let held = replicas.third.begin().expect("a unit of work");
        held.batch_execute(&format!("LOCK TABLE {table} IN SHARE MODE"))
            .expect("the table held");
        held
    };
    let request = certified(&replicas.ca, DP, CP);
    let issue = |at: u64| replicas.issuing[0].issue_token(&request, &address(at));

    let held = stopped_at("permguard_authority_token_details");
    std::thread::scope(|scope| {
        let token = scope.spawn(|| issue(1));
        waiting_for(&replicas.third, &held, 1);
        let change = scope.spawn(|| replicas.give_a_crl(1).map(drop));
        waiting_a_turn(&replicas.third);
        lose_who_waits_for(&replicas.third, &held);
        let refused = token.join().expect("the issue ends").expect_err("lost");
        assert!(
            matches!(refused, crate::authority::TokenRefusal::Unavailable(_)),
            "{refused:?}"
        );
        change.join().expect("the change ends").expect("made");
    });
    drop(held);
    assert!(replicas.tokens().is_empty(), "no token is kept");
    let changed = replicas.changed();
    assert_eq!(changed, [crate::identity_sources::DOMAIN]);

    let held = stopped_at(crate::layout::tables::IDENTITY_SOURCES);
    std::thread::scope(|scope| {
        let change = scope.spawn(|| replicas.give_a_crl(2).map(drop));
        waiting_for(&replicas.third, &held, 1);
        let token = scope.spawn(|| issue(2));
        waiting_a_turn(&replicas.third);
        lose_who_waits_for(&replicas.third, &held);
        change.join().expect("the change ends").expect_err("lost");
        token.join().expect("the issue ends").expect("a token");
    });
    drop(held);
    assert_eq!(replicas.changed(), changed, "nothing of the change is kept");
    replicas.give_a_crl(2).expect("the same change, made");
    issue(3).expect("and a token");
}

/// Two Authority Planes in one database take their turns together, and share nothing else: a change
/// of one waits for a token of the other under way, and neither reads, refuses or retires what the
/// other holds, one `jti` of one issuer, the lists and the tokens among them.
#[test]
fn two_authority_planes_in_one_database_share_their_turns_alone_on_postgresql() {
    let Some(replicas) =
        Replicas::new("two_authority_planes_in_one_database_share_their_turns_alone_on_postgresql")
    else {
        return;
    };
    let other = permguard_host_core::ids::PlaneId::from_bytes([0x5a; 16]);
    crate::state::postgres::open_space(&replicas.third, &other).expect("another space");
    let ours = replicas.registry();
    let theirs = PostgresTokens::new(replicas.third.clone(), other);
    let now = permguard_core::time::unix_now();
    let draft = || TokenDraft {
        subject: crate::tokens::test_id(DP),
        audience: crate::tokens::test_id(CP),
        details: vec![AuthorizationDetail {
            actions: [operations::DECISION_EVALUATE.to_owned()].into(),
            selector: Selector::parse("plane/data/*").expect("a selector"),
        }],
        expires_at: now + 600,
        spent: Some(crate::tokens::Spent {
            source: "platform/corp-idp".to_owned(),
            issuer: "https://idp.acme.com".to_owned(),
            jti: "j-one".to_owned(),
            until: now + 360,
        }),
        ..TokenDraft::default()
    };

    // A token of the other under way: a change of ours waits for it, and then is made.
    let under_way = issue_under_way(&replicas.third);
    std::thread::scope(|scope| {
        let change = scope.spawn(|| replicas.give_a_crl(1).map(drop));
        waiting_a_turn(&replicas.third);
        let inside = replicas.third.enter(&under_way);
        theirs.issue(draft(), now).expect("theirs");
        drop(inside);
        under_way.commit().expect("the token is given");
        change.join().expect("the change ends").expect("made");
    });
    drop(under_way);

    ours.issue(draft(), now).expect("the jti is ours to spend");
    for store in [&ours, &theirs] {
        assert!(
            matches!(
                store.issue(draft(), now),
                Err(crate::tokens::TokenError::Replayed)
            ),
            "spent once in each"
        );
        assert_eq!(store.live_tokens(now).expect("read").len(), 1);
    }
    let held = theirs.list_ids().expect("read");
    assert_eq!((held.len(), ours.list_ids().expect("read").len()), (1, 1));
    let revision = theirs.revision().expect("read");
    assert_eq!(ours.retire_every_list("t", now).expect("retired"), 1);
    assert!(ours.live_tokens(now).expect("read").is_empty());
    assert_eq!(theirs.list_ids().expect("read"), held);
    assert_eq!(theirs.live_tokens(now).expect("read").len(), 1);
    assert_eq!(theirs.revision().expect("read"), revision, "none of theirs");
}
