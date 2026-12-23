// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tokens' revision row (`req1-iam-community.md` Identities and permissions): every token is
//! issued in a transaction that first takes it in share mode, then reads the identities, their
//! assignments and the Identity Sources; every change that can alter what `/token` issues takes it
//! exclusively and raises it.
//! So tokens are issued side by side, a change waits for the issues under way and they for it,
//! and a token is issued before a change, and revoked by it, or after it, under the new state.
//!
//! | Backend      | Share                                         | Exclusive                                  |
//! | ------------ | --------------------------------------------- | ------------------------------------------ |
//! | a volume     | a read lock of the process, its one writer    | the write lock, around the whole change    |
//! | PostgreSQL   | `FOR SHARE` on the row, first in the token's serializable transaction | the row raised in the change's transaction |

use std::sync::{PoisonError, RwLock, RwLockWriteGuard};

use permguard_host::spaces::PlaneId;
use permguard_postgres::{Database, Failure};

/// The row every issue and every change of what `/token` issues meet on.
pub enum Issuing {
    /// A volume: one writer, so a lock of the process orders them.
    Volume(RwLock<()>),
    /// A shared database: the row `issuing` of `permguard_authority_revisions` of the Authority
    /// Plane's space.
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

/// What a change holds of the row on a volume until it ends; nothing on a database, where the
/// row is the change's transaction's.
pub struct Exclusive<'a> {
    _held: Option<RwLockWriteGuard<'a, ()>>,
}

impl Issuing {
    /// The row of a volume.
    pub fn volume() -> Self {
        Self::Volume(RwLock::new(()))
    }

    /// Runs `issue` holding the row in share mode: beside every other issue, never beside a
    /// change. On a database `issue` runs in one serializable transaction, its stores' reads and
    /// writes in it, and runs again when the database could not serialize it; its refusal keeps
    /// nothing. `Err` when the database did not answer.
    pub fn share<T, E>(&self, issue: impl Fn() -> Result<T, E>) -> Result<Result<T, E>, String> {
        match self {
            Self::Volume(lock) => {
                let _shared = lock.read().unwrap_or_else(PoisonError::into_inner);
                Ok(issue())
            }
            Self::Database(database, plane) => database
                .transaction(|unit| {
                    unit.execute(
                        "SELECT revision FROM permguard_authority_revisions
                         WHERE plane_id = $1 AND store = 'issuing' FOR SHARE",
                        &[&plane.as_bytes().as_slice()],
                    )?;
                    issue().map_err(Failure::Refused)
                })
                .map_err(|error| error.to_string()),
        }
    }

    /// Takes the row exclusively for a change about to run: on a volume until the answer is
    /// dropped, around the whole change.
    pub fn exclusive(&self) -> Exclusive<'_> {
        match self {
            Self::Volume(lock) => Exclusive {
                _held: Some(lock.write().unwrap_or_else(PoisonError::into_inner)),
            },
            Self::Database(..) => Exclusive { _held: None },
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

    /// Runs `change` holding the row exclusively, outside the mutation engine: what the first start
    /// writes of the built-in `admin`. On a database in one transaction that first raises the row,
    /// its stores' reads and writes in it, so the instances starting together run it one after
    /// the other and each reads what the one before it committed; on a volume, whose one writer
    /// orders it, under the write lock. `Err` when the database did not answer.
    pub fn changing<T, E>(
        &self,
        change: impl Fn() -> Result<T, E>,
    ) -> Result<Result<T, E>, String> {
        match self {
            Self::Volume(lock) => {
                let _held = lock.write().unwrap_or_else(PoisonError::into_inner);
                Ok(change())
            }
            Self::Database(database, plane) => database
                .transaction(|unit| {
                    unit.execute(
                        "UPDATE permguard_authority_revisions SET revision = revision + 1
                         WHERE plane_id = $1 AND store = 'issuing'",
                        &[&plane.as_bytes().as_slice()],
                    )?;
                    change().map_err(Failure::Refused)
                })
                .map_err(|error| error.to_string()),
        }
    }

    /// Raises the row inside the change's own transaction, on a database: the change then waits
    /// for every issue under way, and every issue after it reads what it committed. Nothing on a
    /// volume, where [`Self::exclusive`] holds it.
    pub fn raise(&self) -> Result<(), String> {
        match self {
            Self::Volume(_) => Ok(()),
            Self::Database(database, plane) => database
                .write(|unit| {
                    unit.execute(
                        "UPDATE permguard_authority_revisions SET revision = revision + 1
                         WHERE plane_id = $1 AND store = 'issuing'",
                        &[&plane.as_bytes().as_slice()],
                    )
                    .map(|_| ())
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

    /// SEC-044 on a volume: issues hold the row side by side, and a change waits for every issue
    /// under way, and every issue after it waits for the change.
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
