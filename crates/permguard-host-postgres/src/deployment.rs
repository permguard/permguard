// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The deployment a database keeps (iteration 03, WP-28.1): the id its Host identity is
//! provisioned and opened under, `permguard_deployment`, one row.
//!
//! On files the identity is bound to the volume's id; here it is bound to the deployment's, the
//! same for every instance. It is minted once, by the first start, or written by the import of a
//! volume, which keeps the volume's own: the identity it carries names it.
//!
//! The row keeps the layout version the shared state was made at, the volume's
//! [`LAYOUT_VERSION`]: a database made at another is refused at every start, never read or
//! converted, and made again.
//!
//! | Writer       | Writes                                                                     |
//! | ------------ | -------------------------------------------------------------------------- |
//! | a start      | a fresh id, when the database holds none                                   |
//! | an import    | the volume's id, importing, into a database that holds none; cleared last |

use permguard_host_core::storage::volume::LAYOUT_VERSION;
use permguard_postgres::database::{Database, DbError};

/// The deployment a database keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deployment {
    /// The id the Host identity is provisioned and opened under.
    pub id: [u8; 16],
    /// Whether an import of a volume began on the database and did not complete: no start
    /// serves it, and the database is emptied before the import runs again.
    pub importing: bool,
    /// Whether it has claimed a bucket prefix: a deployment that has not is new, and adopts no
    /// objects it finds (BUG-0483).
    pub claimed: bool,
}

fn id_of(held: Vec<u8>) -> Result<[u8; 16], DbError> {
    <[u8; 16]>::try_from(held)
        .map_err(|_| DbError::Record("the deployment's id is not 16 bytes".to_owned()))
}

/// The layout version the database's shared state was made at, refused unless it is this build's.
fn layout_of(held: i64) -> Result<(), DbError> {
    if u64::try_from(held) == Ok(LAYOUT_VERSION) {
        return Ok(());
    }
    Err(DbError::Record(format!(
        "the Host's shared state is laid out by version {held}; this build reads version \
         {LAYOUT_VERSION} only and converts nothing: make the database again, empty"
    )))
}

/// [`LAYOUT_VERSION`] as the row keeps it.
fn layout() -> i64 {
    i64::try_from(LAYOUT_VERSION).unwrap_or(i64::MAX)
}

/// The deployment, its id minted by the first caller when the database holds none: of the
/// callers that find none together, on any instance, one writes it and every caller is answered
/// it. A deployment of another layout version is refused.
pub fn home(database: &Database) -> Result<Deployment, DbError> {
    let (held, importing, claimed, laid_out): (Vec<u8>, bool, bool, i64) =
        database.write(|unit| {
            unit.execute(
                "INSERT INTO permguard_deployment (id, layout)
                 VALUES (uuid_send(gen_random_uuid()), $1)
                 ON CONFLICT (only_one) DO NOTHING",
                &[&layout()],
            )?;
            let row = unit.query_one(
                "SELECT id, importing, claimed, layout FROM permguard_deployment",
                &[],
            )?;
            Ok((row.get(0), row.get(1), row.get(2), row.get(3)))
        })?;
    layout_of(laid_out)?;
    Ok(Deployment {
        id: id_of(held)?,
        importing,
        claimed,
    })
}

/// Records that the deployment claimed its bucket prefix: from here, objects found on it with no
/// `deployment` object are its own, adopted (BUG-0483).
pub fn record_claim(database: &Database) -> Result<(), DbError> {
    database.write(|unit| {
        unit.execute(
            "UPDATE permguard_deployment SET claimed = true WHERE NOT claimed",
            &[],
        )
        .map(|_| ())
    })
}

/// Begins the import of the volume whose id is `id`: the deployment written as `id`, importing.
/// Answers `false`, writing nothing, when the database already keeps a deployment: a server
/// started on it, or another import began. An import writes into a database that holds nothing.
pub fn begin_import(database: &Database, id: &[u8; 16]) -> Result<bool, DbError> {
    let written = database.write(|unit| {
        unit.execute(
            "INSERT INTO permguard_deployment (id, layout, importing) VALUES ($1, $2, true)
             ON CONFLICT (only_one) DO NOTHING",
            &[&id.as_slice(), &layout()],
        )
    })?;
    Ok(written == 1)
}

/// Completes the import [`begin_import`] began for `id`: from here a start serves the database.
/// Answers `false` when the database keeps no import of `id` under way.
pub fn complete_import(database: &Database, id: &[u8; 16]) -> Result<bool, DbError> {
    let cleared = database.write(|unit| {
        unit.execute(
            "UPDATE permguard_deployment SET importing = false WHERE id = $1 AND importing",
            &[&id.as_slice()],
        )
    })?;
    Ok(cleared == 1)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::testing::{Cases, server};

    /// The id is minted once and answered to every caller after; an import into a database that
    /// keeps a deployment writes nothing.
    #[test]
    fn the_deployment_is_minted_once_on_postgresql() {
        let Some(server) = server("the_deployment_is_minted_once_on_postgresql") else {
            return;
        };
        let cases = Cases::new(server);
        let database = cases.next();
        let first = home(&database).expect("minted");
        assert!(!first.importing);
        assert!(
            !first.claimed,
            "a deployment minted now has claimed no prefix"
        );
        assert_eq!(home(&database).expect("read"), first);
        // Its claim recorded, every later read has it.
        record_claim(&database).expect("recorded");
        let read = Deployment {
            claimed: true,
            ..first
        };
        assert_eq!(home(&database).expect("read"), read);
        assert!(!begin_import(&database, &[7; 16]).expect("answered"));
        assert!(!begin_import(&database, &first.id).expect("answered"));
        assert!(!complete_import(&database, &first.id).expect("answered"));
        assert_eq!(home(&database).expect("read"), read);
    }

    /// The shared state of a layout version of before, or of a later one, is refused at every
    /// start, naming that it is made again; this build's is read.
    #[test]
    fn a_layout_version_other_than_this_build_s_is_refused() {
        assert!(layout_of(layout()).is_ok());
        for other in [1, layout() + 1] {
            let refused = layout_of(other).expect_err("another layout");
            assert!(
                refused.to_string().contains("make the database again"),
                "{refused}"
            );
        }
    }

    /// A database whose deployment was made at a layout version of before is refused by every
    /// start after.
    #[test]
    fn a_deployment_of_another_layout_is_refused_on_postgresql() {
        let Some(server) = server("a_deployment_of_another_layout_is_refused_on_postgresql") else {
            return;
        };
        let cases = Cases::new(server);
        let database = cases.next();
        home(&database).expect("minted");
        database
            .write(|unit| {
                unit.execute("UPDATE permguard_deployment SET layout = 1", &[])
                    .map(|_| ())
            })
            .expect("as a release before wrote it");
        let refused = home(&database).expect_err("another layout");
        assert!(
            refused.to_string().contains("laid out by version 1"),
            "{refused}"
        );
    }

    /// An import is under way from its beginning to its completion, and the deployment is the
    /// volume's: a second import does not begin over it, and a start reads it as importing.
    #[test]
    fn an_import_is_under_way_until_it_completes_on_postgresql() {
        let Some(server) = server("an_import_is_under_way_until_it_completes_on_postgresql") else {
            return;
        };
        let cases = Cases::new(server);
        let database = cases.next();
        assert!(begin_import(&database, &[7; 16]).expect("begun"));
        assert!(!begin_import(&database, &[7; 16]).expect("answered"));
        assert_eq!(
            home(&database).expect("read"),
            Deployment {
                id: [7; 16],
                importing: true,
                claimed: false
            }
        );
        assert!(!complete_import(&database, &[8; 16]).expect("answered"));
        assert!(complete_import(&database, &[7; 16]).expect("completed"));
        assert!(!complete_import(&database, &[7; 16]).expect("answered"));
        assert_eq!(
            home(&database).expect("read"),
            Deployment {
                id: [7; 16],
                importing: false,
                claimed: false
            }
        );
    }
}
