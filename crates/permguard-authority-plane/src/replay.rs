// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `restore reconcile` at the Authority Plane (`req1-iam-community.md` Restore and clone): each
//! security mutation past the snapshot, as its record carries it whole, written back into the
//! stopped Authority Plane's state.
//!
//! | Mutation                     | Written back                                                       |
//! | ---------------------------- | ------------------------------------------------------------------ |
//! | a rights entry               | the entry as the change left it, or removed; its Data Plane's move recorded or ended |
//! | an authority                 | the authority as the change left it, its certificates whole        |
//! | a revocation                 | a Host or a key revoked or reported; a token by `jti` needs nothing: a `dr` retired every key that signed one |
//! | a change under `identities.write` | the account, its description, state and keys as the change left them |
//! | a succession, a document read | the row, with its T                                              |
//!
//! Each write states the result, never a step from the state before: a replay a crash interrupted
//! runs again from the snapshot's watermark and leaves the same state, so every record is applied
//! once. No replayed change takes a number of `security_seq` or writes a record of its own: the
//! numbers are the records', and reconcile raises the counter to their watermark.

use std::sync::Arc;

use permguard_core::identifier::Tenant;
use permguard_host::operations::mutation::Applying;

use crate::accounts::recorded::AccountMutation;
use crate::accounts::{AccessKey, Account, AccountStore, AccountsError, Status};
use crate::authorities::Trusted;
use crate::revocations::{Revocation, Revoked};
use crate::rights::{Entry, Move};
use crate::security::Mutation;
use crate::state::{Table, Written};
use crate::successions::Held;

/// Who the replayed changes are recorded by in each table's journal.
pub const BY: &str = "restore reconcile";

/// The stopped Authority Plane's state a replay writes.
pub struct State {
    pub rights: Arc<dyn Table<Entry>>,
    pub moves: Arc<dyn Table<Move>>,
    pub authorities: Arc<dyn Table<Trusted>>,
    pub revocations: Arc<dyn Table<Revoked>>,
    pub accounts: Arc<dyn AccountStore>,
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
        Mutation::Rights {
            identifier,
            after,
            moved,
            move_ended,
        } => {
            let key = identifier.to_string();
            let written = match after {
                Some(entry) => Some(Written::put(entry)),
                // Removed: written only while the state still holds it.
                None => state
                    .rights
                    .get(&key)
                    .map_err(|error| failed("a rights entry", &error))?
                    .map(|held| Written {
                        owner: crate::state::Item::owner(&held),
                        key: key.clone(),
                        item: None,
                    }),
            };
            if let Some(written) = written {
                state
                    .rights
                    .change(applying, vec![written], BY, now)
                    .map_err(|error| failed("a rights entry", &error))?;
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
                        vec![Written {
                            key,
                            owner: crate::state::Item::owner(&held),
                            item: None,
                        }],
                        BY,
                        now,
                    )
                    .map_err(|error| failed("the end of a move", &error))?;
            }
        }
        Mutation::Authority(trusted) => {
            state
                .authorities
                .change(applying, vec![Written::put(trusted)], BY, now)
                .map_err(|error| failed("an authority", &error))?;
        }
        Mutation::Revocation(revocation) => {
            let revoked = match revocation {
                Revocation::Host { identifier, at } => Revoked::Host { identifier, at },
                Revocation::Key {
                    thumbprint,
                    authority,
                    serial,
                    at,
                } => Revoked::Key {
                    thumbprint,
                    authority,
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
        Mutation::Account(change) => account(state.accounts.as_ref(), applying, change, now)?,
        Mutation::Succession(held) => {
            state
                .successions
                .change(applying, vec![Written::put(held)], BY, now)
                .map_err(|error| failed("a succession", &error))?;
        }
    }
    Ok(())
}

fn tenant_of(text: &str) -> Result<Tenant, String> {
    Tenant::parse(text).ok_or_else(|| format!("`{text}` is not a tenant"))
}

/// A change under `identities.write`, stated as its result.
fn account(
    store: &dyn AccountStore,
    applying: Option<&Applying<'_>>,
    change: AccountMutation,
    now: u64,
) -> Result<(), String> {
    let failed = |error: AccountsError| format!("replaying an account change: {error}");
    let (tenant, name) = change.account();
    let tenant = tenant_of(tenant)?;
    let name = name.to_owned();
    let held = store.get(tenant, &name).map_err(failed)?;
    let update = |edit: &dyn Fn(&mut Account)| -> Result<(), String> {
        if held.is_none() {
            return Err(format!(
                "the account `{name}` of `{tenant}` is changed by a record, and the state holds \
                 no such account: the record before it is missing"
            ));
        }
        store
            .update(
                applying,
                tenant,
                &name,
                &|account| {
                    let mut account = account.clone();
                    edit(&mut account);
                    Ok(account)
                },
                BY,
                now,
            )
            .map(|_| ())
            .map_err(failed)
    };
    match change {
        AccountMutation::Created {
            description,
            created_at,
            ..
        } => {
            if held.is_none() {
                let mut account = Account::new(tenant, &name, &description, created_at);
                account.updated_at = created_at;
                store.create(applying, account, BY, now).map_err(failed)?;
            }
            Ok(())
        }
        AccountMutation::Updated { description, .. } => {
            update(&|account| account.description.clone_from(&description))
        }
        AccountMutation::Suspended { .. } => update(&|account| account.status = Status::Suspended),
        AccountMutation::Resumed { .. } => update(&|account| account.status = Status::Active),
        AccountMutation::Deleted { .. } => {
            if held.is_some() {
                store
                    .delete(applying, tenant, &name, &|_| Ok(()), BY, now)
                    .map_err(failed)?;
            }
            Ok(())
        }
        AccountMutation::KeyCreated {
            access_key,
            verifier,
            created_at,
            expires_at,
            ..
        } => update(&|account| {
            if !account.keys.iter().any(|key| key.access_key == access_key) {
                account.keys.push(AccessKey {
                    access_key: access_key.clone(),
                    secret_hash: verifier.0.clone(),
                    created_at,
                    expires_at,
                });
            }
        }),
        AccountMutation::KeyDeleted { access_key, .. } => {
            update(&|account| account.keys.retain(|key| key.access_key != access_key))
        }
    }
}
