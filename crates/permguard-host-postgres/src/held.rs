// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend of [`HeldStore`]: what a Host holds of the Authority Plane, the key
//! sets, the published Identity Sources and the status list tokens it verified.
//!
//! A list is kept only when it is newer than the one held, by the statement that keeps it, and
//! key sets only when they are bound to the Host identity held and do not go back from the ones
//! held, read in the transaction that keeps them: whichever instance fetched them, what is
//! fetched late never puts an older one back, nor another identity than an operator trusted.

use permguard_host::authz::held::{HeldError, HeldStore, KeptKeys, Named};

use permguard_postgres::database::{Database, DbError};

/// A database that did not answer, or answered what this store cannot read, as the contract
/// says it: the orphan rule keeps a `From` here, since neither type is this crate's.
fn unanswered(error: DbError) -> HeldError {
    HeldError(Box::new(error))
}

/// What one database holds of the Authority Plane.
#[derive(Debug, Clone)]
pub struct PostgresHeld {
    database: Database,
}

impl PostgresHeld {
    /// The held store of `database`, whose schema is this build's.
    pub fn new(database: Database) -> Self {
        Self { database }
    }
}

fn kept(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

impl HeldStore for PostgresHeld {
    fn keys(&self) -> Result<Option<KeptKeys>, HeldError> {
        let held: Option<String> = self
            .database
            .write(|unit| unit.query_opt("SELECT key_set FROM permguard_held_keys", &[]))
            .map_err(unanswered)?
            .map(|row| row.get(0));
        // What does not read as a key set is fetched again.
        Ok(held.and_then(|text| serde_json::from_str(&text).ok()))
    }

    fn keep_keys(&self, keys: &KeptKeys) -> Result<bool, HeldError> {
        let text = serde_json::to_string(keys).map_err(|error| HeldError(Box::new(error)))?;
        self.database
            .write(|unit| {
                // Read in the transaction that keeps: `SERIALIZABLE` orders two keeps of two
                // instances, the later one reading what the first kept.
                let held: Option<KeptKeys> = unit
                    .query_opt("SELECT key_set FROM permguard_held_keys", &[])?
                    .and_then(|row| serde_json::from_str(&row.get::<_, String>(0)).ok());
                if held.is_some_and(|held| !keys.replaces(&held)) {
                    return Ok(false);
                }
                unit.execute(
                    "INSERT INTO permguard_held_keys (key_set) VALUES ($1)
                 ON CONFLICT (only_one) DO UPDATE SET key_set = EXCLUDED.key_set",
                    &[&text],
                )?;
                Ok(true)
            })
            .map_err(unanswered)
    }

    fn trust_identity(&self, identity: &str, issuer: &str) -> Result<bool, HeldError> {
        let text = serde_json::to_string(&KeptKeys {
            issuer: issuer.to_owned(),
            identity: identity.to_owned(),
            sets: None,
        })
        .map_err(|error| HeldError(Box::new(error)))?;
        self.database
            .write(|unit| {
                // Read in the transaction that trusts, as a keep reads: an instance that keeps the
                // sets of the identity it held meanwhile is ordered with it, never after it.
                let held: Option<KeptKeys> = unit
                    .query_opt("SELECT key_set FROM permguard_held_keys", &[])?
                    .and_then(|row| serde_json::from_str(&row.get::<_, String>(0)).ok());
                if held.is_some_and(|held| held.identity == identity) {
                    return Ok(false);
                }
                unit.execute(
                    "INSERT INTO permguard_held_keys (key_set) VALUES ($1)
                 ON CONFLICT (only_one) DO UPDATE SET key_set = EXCLUDED.key_set",
                    &[&text],
                )?;
                Ok(true)
            })
            .map_err(unanswered)
    }

    fn restore(&self, verify: &dyn Fn(&str) -> Option<Named>) -> Result<Vec<String>, HeldError> {
        self.database
            .write(|unit| {
                let mut restored = Vec::new();
                for row in unit.query(
                    "SELECT issuer, uri, token FROM permguard_held_lists ORDER BY issuer, uri",
                    &[],
                )? {
                    let (issuer, uri, token): (String, String, String) =
                        (row.get(0), row.get(1), row.get(2));
                    match verify(&token) {
                        Some(named) if named.issuer == issuer && named.uri == uri => {
                            unit.execute(
                                "UPDATE permguard_held_lists SET iat = $3
                             WHERE issuer = $1 AND uri = $2",
                                &[&issuer, &uri, &kept(named.iat)],
                            )?;
                            restored.push(token);
                        }
                        // Not a list any more, or another list than the one it is kept as.
                        _ => {
                            unit.execute(
                                "DELETE FROM permguard_held_lists WHERE issuer = $1 AND uri = $2",
                                &[&issuer, &uri],
                            )?;
                        }
                    }
                }
                Ok(restored)
            })
            .map_err(unanswered)
    }

    fn keep_list(&self, named: &Named, token: &str) -> Result<bool, HeldError> {
        let written = self
            .database
            .write(|unit| {
                unit.execute(
                    "INSERT INTO permguard_held_lists AS held (issuer, uri, iat, token)
                 VALUES ($1, $2, $3, $4)
                 ON CONFLICT (issuer, uri) DO UPDATE SET iat = EXCLUDED.iat, token = EXCLUDED.token
                 WHERE held.iat < EXCLUDED.iat",
                    &[&named.issuer, &named.uri, &kept(named.iat), &token],
                )
            })
            .map_err(unanswered)?;
        Ok(written == 1)
    }

    fn drop_list(&self, issuer: &str, uri: &str) -> Result<(), HeldError> {
        self.database
            .write(|unit| {
                unit.execute(
                    "DELETE FROM permguard_held_lists WHERE issuer = $1 AND uri = $2",
                    &[&issuer, &uri],
                )
            })
            .map_err(unanswered)?;
        Ok(())
    }
}
