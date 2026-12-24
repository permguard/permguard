// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `restore reconcile` at the Authority Plane (`req1-iam-community.md` Restore and clone): each
//! security mutation past the snapshot, as its record carries it whole, written back into the
//! stopped Authority Plane's state.
//!
//! | Mutation                     | Written back                                                       |
//! | ---------------------------- | ------------------------------------------------------------------ |
//! | an identity                  | the identity as the change left it, its assignments with it, or removed; its Data Plane's move recorded or ended |
//! | an Identity Source           | the source as the change left it, its certificates whole           |
//! | a revocation                 | a Host or a key revoked or reported; a token by `jti` needs nothing: a `dr` retired every key that signed one |
//! | a succession, a document read | the row, with its T                                              |
//!
//! Each write states the result, never a step from the state before: a replay a crash interrupted
//! runs again from the snapshot's watermark and leaves the same state, so every record is applied
//! once. No replayed change takes a number of `security_seq` or writes a record of its own: the
//! numbers are the records', and reconcile raises the counter to their watermark.

use std::sync::Arc;

use permguard_host::operations::mutation::Applying;

use crate::identities::Move;
use crate::ports::{
    IdentitiesChange, IdentityDirectory, IdentitySourceRegistry, IdentitySourcesChange,
};
use crate::revocations::{Revocation, Revoked};
use crate::security::Mutation;
use crate::state::{Table, Written};
use crate::successions::Held;

/// Who the replayed changes are recorded by in each table's journal.
pub const BY: &str = "restore reconcile";

/// The stopped Authority Plane's state a replay writes.
pub struct State {
    pub identities: Arc<dyn IdentityDirectory>,
    pub moves: Arc<dyn Table<Move>>,
    pub identity_sources: Arc<dyn IdentitySourceRegistry>,
    pub revocations: Arc<dyn Table<Revoked>>,
    pub successions: Arc<dyn Table<Held>>,
}

/// Writes `mutation` back into `state`, inside the operation `applying` names, at `now`.
pub fn apply(
    state: &State,
    applying: Option<&Applying<'_>>,
    mutation: Mutation,
    now: u64,
) -> Result<(), String> {
    let failed = |what: &str, error: &dyn std::fmt::Display| format!("replaying {what}: {error}");
    match mutation {
        Mutation::Identity {
            identity,
            identifier,
            after,
            moved,
            move_ended,
        } => {
            let key = identifier;
            let change = match after {
                Some(after) => Some(IdentitiesChange {
                    written: vec![*after],
                    removed: Vec::new(),
                }),
                // Removed: written only while the state still holds it.
                None => state
                    .identities
                    .get(&identity)
                    .map_err(|error| failed("an identity", &error))?
                    .map(|_| IdentitiesChange {
                        written: Vec::new(),
                        removed: vec![identity],
                    }),
            };
            if let Some(change) = change {
                state
                    .identities
                    .change(applying, change, BY, now)
                    .map_err(|error| failed("an identity", &error))?;
            }
            if let Some(moved) = moved {
                state
                    .moves
                    .change(applying, vec![Written::put(*moved)], BY, now)
                    .map_err(|error| failed("a move", &error))?;
            } else if move_ended
                && let Some(held) = state
                    .moves
                    .get(&key)
                    .map_err(|error| failed("a move", &error))?
            {
                state
                    .moves
                    .change(
                        applying,
                        vec![Written::removed(key, crate::state::Item::tenant(&held))],
                        BY,
                        now,
                    )
                    .map_err(|error| failed("the end of a move", &error))?;
            }
        }
        Mutation::IdentitySource(source) => {
            state
                .identity_sources
                .change(
                    applying,
                    IdentitySourcesChange {
                        written: vec![source],
                        removed: Vec::new(),
                    },
                    BY,
                    now,
                )
                .map_err(|error| failed("an Identity Source", &error))?;
        }
        Mutation::Revocation(revocation) => {
            let revoked = match revocation {
                Revocation::Host { identifier, at } => Revoked::Host { identifier, at },
                Revocation::Key {
                    thumbprint,
                    identity_source,
                    serial,
                    at,
                } => Revoked::Key {
                    thumbprint,
                    identity_source,
                    serial,
                    at,
                },
                Revocation::Reported {
                    thumbprint,
                    host,
                    at,
                } => Revoked::Reported {
                    thumbprint,
                    host,
                    at,
                },
                // A `dr` retired the `tokens` key set and every status list: a token issued
                // before the restore verifies nowhere, so its revocation has nothing left to do.
                Revocation::Token { .. } => return Ok(()),
            };
            state
                .revocations
                .change(applying, vec![Written::put(revoked)], BY, now)
                .map_err(|error| failed("a revocation", &error))?;
        }
        Mutation::Succession(held) => {
            state
                .successions
                .change(applying, vec![Written::put(held)], BY, now)
                .map_err(|error| failed("a succession", &error))?;
        }
    }
    Ok(())
}
