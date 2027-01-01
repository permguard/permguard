// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A CRL written on one replica of the Authority Plane while another gives a token on the
//! certificate it lists (`req1-iam-community.md` Revocation, Certificate revoked): whichever comes
//! first, no token of the certificate stays valid and its key is denied; and a replica that stops
//! inside the change leaves all of it or none.
//!
//! Two replicas each have a pool of their own over one database, and a session beside them holds a
//! row, so that what is under way stays so for as long as the test needs.

use std::sync::mpsc;
use std::time::Duration;

use permguard_authority_contract::management;
use permguard_core::Refusal;
use permguard_host_core::x509::testing::Ca;
use permguard_postgres::Database;

use super::*;
use crate::authority::{TokenRefusal, TokenRequest, WriteIdentitySource};

const DP: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
const CP: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";

/// Two replicas over one database, the source `acme-ca` with no CRL, and a request on the one
/// certificate of `DP`.
struct Beside {
    _case: permguard_host_postgres::testing::Scratch,
    /// The keys the replicas sign with: their files go when this does.
    _rings: AuthorityRings,
    replicas: [Authority; 2],
    /// A session of no replica's.
    third: Database,
    ca: Ca,
    asked: TokenRequest,
}

impl Beside {
    /// `None`, with a line saying so, when the run names no server.
    fn new(test: &str) -> Option<Self> {
        let server = server(test)?;
        let case =
            permguard_host_postgres::testing::scratch_for(&server, 8, &[crate::database::SCHEMA]);
        let replica = || {
            Database::connect(permguard_host_postgres::testing::config(
                &server,
                Some(case.schema.clone()),
                4,
            ))
            .expect("a replica connects")
        };
        let third = (*case.database).clone();
        let rings = AuthorityRings::new(
            &std::env::temp_dir().join(format!("pg-authority-{test}-{}", std::process::id())),
        );
        let replicas = [writer(&replica(), &rings), writer(&replica(), &rings)];
        let ca = Ca::new("acme CA", None);
        trust(&replicas[0], &ca);
        seed_admin(&replicas[0]);
        seed(
            &replicas[0],
            crate::bench::identity(DP, &[(CP, &["data-plane-member@plane/control/*"])]),
        );
        let asked = certified(&ca, DP, CP);
        Some(Self {
            _case: case,
            _rings: rings,
            replicas,
            third,
            ca,
            asked,
        })
    }

    /// Gives `acme-ca` the CRL of its CA that lists the certificate, on `replica`.
    fn revoke(&self, replica: &Authority) -> Result<management::IdentitySourceAnswer, Refusal> {
        let crl = self.ca.crl_pem(&[&self.asked.chain[0]]);
        replica.update_identity_source(
            &crate::bench::operator(),
            "platform",
            "acme-ca",
            WriteIdentitySource {
                identity_source: crate::bench::source_body(
                    "acme-ca",
                    "x509",
                    serde_json::json!({ "anchor": { "pem": self.ca.pem() }, "crl": [{ "pem": crl }] }),
                ),
                expected_revision: None,
                plan: None,
                idempotency: permguard_core::idempotency::Idempotency::none(),
            },
        )
    }

    fn issue(&self, replica: &Authority) -> Result<(), TokenRefusal> {
        replica.issue_token(&self.asked, "192.0.2.1").map(drop)
    }

    /// How many keys are denied, and how many tokens of the certificate are valid.
    fn state(&self) -> (usize, usize) {
        let denied = self.replicas[0].revocations().all().expect("read").len();
        let registry = PostgresTokens::new(
            self.third.clone(),
            crate::state::postgres::space(&self.third),
        );
        let valid = registry
            .live_tokens(0)
            .expect("read")
            .into_iter()
            .filter(|token| token.status == status::VALID)
            .count();
        (denied, valid)
    }

    /// Neither replica gives a token on the certificate.
    fn refused_by_both(&self) {
        for replica in &self.replicas {
            assert!(matches!(
                self.issue(replica),
                Err(TokenRefusal::InvalidClient)
            ));
        }
    }

    /// Holds the source's row, as a session that reads it to write it: a change of the source stops
    /// there, past the keys it denies and short of the source itself.
    fn holding_the_source(&self) -> Arc<permguard_postgres::Unit> {
        let held = self.third.begin().expect("a unit of work");
        let rows = held
            .execute(
                "SELECT key FROM permguard_authority_identity_sources WHERE plane_id = $1 FOR UPDATE",
                &[&crate::state::postgres::space(&self.third)
                    .as_bytes()
                    .as_slice()],
            )
            .expect("the row held");
        assert_eq!(rows, 1);
        held
    }
}

/// SEC-008: a CRL written on one replica while the other gives the certificate its first token
/// waits for it, denies its key and ends the token.
#[test]
fn sec_008_a_crl_on_one_replica_ends_what_another_issues_beside_it_on_postgresql() {
    let Some(beside) = Beside::new(
        "sec_008_a_crl_on_one_replica_ends_what_another_issues_beside_it_on_postgresql",
    ) else {
        return;
    };
    // An issue under way, as a third replica's: the row held in share mode until it ends.
    let held = beside.third.begin().expect("a unit of work");
    held.execute(
        "SELECT revision FROM permguard_authority_revisions
         WHERE plane_id = $1 AND store = 'issuing' FOR SHARE",
        &[&crate::state::postgres::space(&beside.third)
            .as_bytes()
            .as_slice()],
    )
    .expect("the row held in share mode");
    std::thread::scope(|scope| {
        let change = scope.spawn(|| beside.revoke(&beside.replicas[1]));
        waiting_for(&beside.third, &held, 1);
        // The change is under way, and waits; the other replica does not wait for it to end.
        beside.issue(&beside.replicas[0]).expect("the first token");
        assert_eq!(beside.state(), (0, 1));
        drop(held);
        change.join().expect("the change ends").expect("written");
    });
    assert_eq!(beside.state(), (1, 0), "the key denied, the token ended");
    beside.refused_by_both();
}

/// SEC-008: a token asked on one replica while a CRL that lists its certificate is being written on
/// the other waits for it, and is refused.
#[test]
fn sec_008_a_token_asked_while_a_crl_is_written_elsewhere_is_refused_on_postgresql() {
    let Some(beside) = Beside::new(
        "sec_008_a_token_asked_while_a_crl_is_written_elsewhere_is_refused_on_postgresql",
    ) else {
        return;
    };
    let held = beside.holding_the_source();
    std::thread::scope(|scope| {
        let change = scope.spawn(|| beside.revoke(&beside.replicas[1]));
        waiting_for(&beside.third, &held, 1);
        let (answered, answer) = mpsc::channel();
        let (replica, asking) = (&beside.replicas[0], &beside);
        scope.spawn(move || {
            let _ = answered.send(asking.issue(replica));
        });
        assert!(
            answer.recv_timeout(Duration::from_secs(2)).is_err(),
            "the issue waits for the change under way"
        );
        drop(held);
        change.join().expect("the change ends").expect("written");
        assert!(matches!(
            answer
                .recv_timeout(Duration::from_secs(120))
                .expect("the issue ends"),
            Err(TokenRefusal::InvalidClient)
        ));
    });
    assert_eq!(beside.state(), (0, 0), "no token, so no key to deny");
    beside.refused_by_both();
}

/// SEC-008: a replica that stops inside a CRL's change, its session ended by the server past the
/// keys it denied and short of the source, leaves nothing of it: the key not denied, the source
/// without the CRL, the token valid. The change made again leaves all of it.
#[test]
fn sec_008_a_replica_that_stops_inside_a_crl_s_change_leaves_none_of_it_on_postgresql() {
    let Some(beside) = Beside::new(
        "sec_008_a_replica_that_stops_inside_a_crl_s_change_leaves_none_of_it_on_postgresql",
    ) else {
        return;
    };
    beside.issue(&beside.replicas[0]).expect("a token");
    let held = beside.holding_the_source();
    let holder: i32 = held
        .query_one("SELECT pg_backend_pid()", &[])
        .expect("the session's id")
        .get(0);
    std::thread::scope(|scope| {
        let change = scope.spawn(|| beside.revoke(&beside.replicas[1]));
        waiting_for(&beside.third, &held, 1);
        let ended = beside
            .third
            .write(|unit| {
                unit.query(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity
                     WHERE $1 = ANY(pg_blocking_pids(pid))",
                    &[&holder],
                )
            })
            .expect("the session ended");
        assert_eq!(ended.len(), 1);
        change
            .join()
            .expect("the change ends")
            .expect_err("its session is gone");
        drop(held);
    });
    assert_eq!(beside.state(), (0, 1), "none of it");
    beside
        .issue(&beside.replicas[0])
        .expect("no CRL is in force");
    beside.revoke(&beside.replicas[1]).expect("made again");
    assert_eq!(beside.state(), (1, 0), "all of it");
    beside.refused_by_both();
}
