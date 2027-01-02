// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The order of the tokens and of what changes them (`req1-iam-community.md` Identities and
//! permissions, SEC-044): every token is issued in a turn beside the others, in which it reads the
//! identities, their assignments and the Identity Sources; every change that can alter what
//! `/token` issues is made in a turn alone.
//! So tokens are issued side by side, a change waits for the issues under way and those asked
//! after it wait for the change, and a token is issued before a change, and revoked by it, or
//! after it, under the new state.
//!
//! | Backend    | The turn of an issue                   | The turn of a change                             |
//! | ---------- | -------------------------------------- | ------------------------------------------------ |
//! | a volume   | a read lock of the process, its writer | the write lock, around the whole change          |
//! | PostgreSQL | [`TABLE`] locked in `ROW SHARE` mode   | [`TABLE`] locked in `EXCLUSIVE` mode             |
//!
//! On PostgreSQL both locks are the first statement of their transaction and read nothing
//! ([`permguard_postgres::database::Turn`]): a change reads what the issues it waited for
//! committed, so it is made once, and the turns are given in the order they are asked, so tokens
//! asked without a pause never pass it over. The transaction's end gives the turn back. A
//! connection closed ends it at once; an instance whose host is lost keeps its turn until the
//! server notices, within half a minute, and one that is stopped while it answers a request, for
//! that request's `limits.request_timeout` at most. Meanwhile, and for any other reason, a turn not
//! given in time is refused, and nothing is read or written.
//!
//! [`TABLE`] holds no row and nothing else locks it. It is the database's, so the Authority
//! Planes of two spaces in one database take their turns together.
//!
//! An issue on PostgreSQL is one transaction at `READ COMMITTED`: each of its statements reads what
//! was committed when it began, so what it reads stays one state only if nothing else writes it
//! meanwhile. Hence one rule for every table it reads ([`READ`]): **a row an issue reads is written
//! by a change, in a turn alone, or by an issue, under a lock taken before the statement that
//! judges it**.
//!
//! | Table of `permguard_authority_…` | What an issue reads of it         | Written by an issue, and under which lock   |
//! | -------------------------------- | --------------------------------- | ------------------------------------------- |
//! | `identity_sources`               | every source                      | never                                       |
//! | `identities`                     | the identities covering a name    | never                                       |
//! | `state`, `state_terms`           | the revocations and successions   | never                                       |
//! | `revisions`                      | the tokens' revision              | never                                       |
//! | `certificates`                   | a source's certificates           | a certificate's first token, the source's   |
//! | `assertions`                     | a source's and an issuer's `jti`s | a JWT's token, the issuer's and the source's |
//! | `lists`                          | the open lists                    | a token, the list's row; one opened, its own |
//!
//! The stores keep the rule themselves: what they write they write in the turn [`CHANGE`], the one
//! their caller's transaction holds or one of their own, and refuse a transaction that holds none.
//! Two writers of these tables take no turn, and neither can change what an issue reads: the rows a
//! start makes of a space that has none ([`crate::state::postgres::open_space`]), and the
//! publication, which writes the sources' signed document, a row of `state` no issue reads, in the
//! order [`Issuing::alone`] gives it. The removal of a whole space is the Host's, of the tables of
//! every Plane, so the command that asks for it has its operation take the turn when the space is an
//! Authority Plane's: no issue is under way while its tables are emptied.
//!
//! What a build's own port answers an issue ([`crate::ports`]) is under the same rule when it reads
//! rows: its changes are made inside the operations of the Authority Plane, which hold the turn, or
//! take [`CHANGE`] themselves.

use std::sync::{PoisonError, RwLock, RwLockWriteGuard};

use permguard_host::composition::MutationHandle;
use permguard_host_core::ids::PlaneId;
use permguard_postgres::database::Turn;
use permguard_postgres::{Database, Failure};

/// The table every issue and every change take their turn at, on a shared database.
pub const TABLE: &str = "permguard_authority_issuing";

/// The turn of an issue: beside every other, never beside a change.
pub const ISSUE: Turn = Turn::side_by_side(TABLE);

/// The turn of a change of what an issue reads: beside nothing.
pub const CHANGE: Turn = Turn::alone(TABLE);

/// Every table an issue reads on a shared database, in the order of their names: whatever writes
/// one is ordered as the table of this module says.
pub const READ: [&str; 8] = [
    "permguard_authority_assertions",
    "permguard_authority_certificates",
    "permguard_authority_identities",
    "permguard_authority_identity_sources",
    "permguard_authority_lists",
    "permguard_authority_revisions",
    "permguard_authority_state",
    "permguard_authority_state_terms",
];

/// Where every issue and every change of what `/token` issues meet.
pub enum Issuing {
    /// A volume: one writer, so a lock of the process orders them.
    Volume(RwLock<()>),
    /// A shared database: [`TABLE`] orders them, whatever the instance. The Authority Plane's
    /// space is named for [`Self::alone`].
    Database(Database, PlaneId),
}

impl std::fmt::Debug for Issuing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Volume(_) => "Issuing::Volume",
            Self::Database(..) => "Issuing::Database",
        })
    }
}

/// The turn of a change on a volume, held until this is dropped; nothing on a database, where the
/// turn is the change's transaction's.
pub struct Exclusive<'a> {
    _held: Option<RwLockWriteGuard<'a, ()>>,
}

impl Issuing {
    /// The order of a volume.
    pub fn volume() -> Self {
        Self::Volume(RwLock::new(()))
    }

    /// Runs `issue` in a turn beside every other issue, never beside a change. On a database
    /// `issue` runs in one transaction at `READ COMMITTED`, its stores' reads and writes in it: no
    /// change is made while it runs, and what two issues must agree on the tokens' store judges
    /// under a lock, so an issue loses to no other. Its refusal keeps nothing. `Err` when the
    /// database did not answer, or did not give the turn in time.
    pub fn share<T, E>(&self, issue: impl Fn() -> Result<T, E>) -> Result<Result<T, E>, String> {
        match self {
            Self::Volume(lock) => {
                let _shared = lock.read().unwrap_or_else(PoisonError::into_inner);
                Ok(issue())
            }
            Self::Database(database, _) => database
                .transaction_in_turn(ISSUE, |_| issue().map_err(Failure::Refused))
                .map_err(|error| error.to_string()),
        }
    }

    /// Takes the turn of a change about to run, on a volume: held until the answer is dropped,
    /// around the whole change. On a database [`Self::ordering`] gave it to the change's handle.
    pub fn exclusive(&self) -> Exclusive<'_> {
        match self {
            Self::Volume(lock) => Exclusive {
                _held: Some(lock.write().unwrap_or_else(PoisonError::into_inner)),
            },
            Self::Database(..) => Exclusive { _held: None },
        }
    }

    /// `changes`, each operation run on it made in a turn alone: on a database the first thing its
    /// transaction takes, on a volume [`Self::exclusive`]'s. `Err` when its engine gives no turn
    /// on a database: a change would be made beside the tokens.
    pub fn ordering(&self, changes: MutationHandle) -> Result<MutationHandle, String> {
        match self {
            Self::Volume(_) => Ok(changes),
            Self::Database(..) => changes.in_turn(TABLE),
        }
    }

    /// Runs `publish` alone among the replicas: on a database in one serializable transaction
    /// that first takes the row `published` of `permguard_authority_revisions` exclusively, its
    /// stores' reads and writes in it, run again when the database could not serialize it; on a
    /// volume, whose one writer orders it, as it comes. What the Identity Sources' document is signed
    /// under, once for every replica. `Err` when the database did not answer.
    pub fn alone<T, E>(&self, publish: impl Fn() -> Result<T, E>) -> Result<Result<T, E>, String> {
        match self {
            Self::Volume(_) => Ok(publish()),
            Self::Database(database, plane) => database
                .transaction(|unit| {
                    unit.execute(
                        "SELECT revision FROM permguard_authority_revisions
                         WHERE plane_id = $1 AND store = 'published' FOR UPDATE",
                        &[&plane.as_bytes().as_slice()],
                    )?;
                    publish().map_err(Failure::Refused)
                })
                .map_err(|error| error.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    /// SEC-044 on a volume: issues run side by side, and a change waits for every issue under
    /// way, and every issue after it waits for the change.
    #[test]
    fn sec_044_issues_run_side_by_side_and_a_change_orders_against_them() {
        let issuing = Arc::new(Issuing::volume());
        let inside = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let issues: Vec<_> = (0..4)
            .map(|_| {
                let (issuing, inside, most) =
                    (Arc::clone(&issuing), Arc::clone(&inside), Arc::clone(&most));
                std::thread::spawn(move || {
                    issuing
                        .share(|| {
                            let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
                            most.fetch_max(now, Ordering::SeqCst);
                            std::thread::sleep(Duration::from_millis(100));
                            inside.fetch_sub(1, Ordering::SeqCst);
                            Ok::<(), ()>(())
                        })
                        .unwrap_or_else(|_| unreachable!("a volume always answers"))
                })
            })
            .collect();
        for issue in issues {
            issue
                .join()
                .unwrap_or_else(|_| unreachable!("an issue ends"))
                .unwrap_or_else(|()| unreachable!("issued"));
        }
        assert!(most.load(Ordering::SeqCst) > 1, "issues ran side by side");

        let change = issuing.exclusive();
        let waited = Arc::new(AtomicUsize::new(0));
        let issue = {
            let (issuing, waited) = (Arc::clone(&issuing), Arc::clone(&waited));
            std::thread::spawn(move || {
                let _ = issuing.share(|| {
                    waited.store(1, Ordering::SeqCst);
                    Ok::<(), ()>(())
                });
            })
        };
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(
            waited.load(Ordering::SeqCst),
            0,
            "an issue waits for the change"
        );
        drop(change);
        issue
            .join()
            .unwrap_or_else(|_| unreachable!("the issue ends"));
        assert_eq!(waited.load(Ordering::SeqCst), 1, "and runs after it");
    }
}
