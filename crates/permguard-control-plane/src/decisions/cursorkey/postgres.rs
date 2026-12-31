// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend of [`CursorRoots`]: the root of one evidence store's cursor keys,
//! sealed, a row a store of a space (iteration 03, WP-27.5): the Control Plane's space's, as a
//! volume keeps it under `spaces/<plane_id>/data/cursors/<api>/`. The Host keeps the root of its
//! audit queries in a table of its own (`permguard_host_postgres::audit_cursors`).
//!
//! The root is a secret every instance shares, so an offset one instance issued verifies at
//! another: a row holds it sealed by the key-encryption key of the `file` custody, held outside
//! the database, bound to this Host, to the space and to the store, so a row copied to another
//! store or another space, or edited, does not open. A rotation moves the issuing root to the previous one, in one
//! statement: the next ask mints a new root, and the previous is still accepted while the row
//! keeps it.

use std::sync::Arc;

use anyhow::{Result, anyhow};
use permguard_host::secrets::sealed::{Sealed, Sealer};
use permguard_host_core::ids::PlaneId;
use permguard_postgres::{Database, Failure, Row, Unit};
use zeroize::Zeroizing;

use super::{CursorRoots, KEY_BYTES, Roots};

/// What the seal of a cursor root names it for.
const PURPOSE: &str = permguard_core::domains::kdf::STREAM_CURSOR;

/// The cursor root of one evidence store of one space, in one database.
#[derive(Debug, Clone)]
pub struct PostgresCursorRoots {
    database: Database,
    sealer: Arc<Sealer>,
    space: PlaneId,
    store: String,
}

/// The root sealed in the columns from `at` of `row`, when there is one.
fn sealed_at(row: &Row, at: usize) -> Result<Option<Sealed>> {
    let Some(kek_ref) = row.get::<_, Option<String>>(at) else {
        return Ok(None);
    };
    Ok(Some(Sealed {
        kek_ref,
        kek_version: u64::try_from(row.get::<_, i64>(at + 1))
            .map_err(|_| anyhow!("a key-encryption key version held is none"))?,
        wrap_algorithm: row.get(at + 2),
        wrapped: row.get(at + 3),
    }))
}

impl PostgresCursorRoots {
    /// The root of the evidence store `store` of the space `space`, kept in `database`, whose
    /// schema is this build's, sealed by `sealer`.
    pub fn new(database: Database, sealer: Arc<Sealer>, space: PlaneId, store: &str) -> Self {
        Self {
            database,
            sealer,
            space,
            store: store.to_owned(),
        }
    }

    /// What the seal binds a root to: its space and its store.
    fn bound_to(&self) -> String {
        format!("{}/{}", self.space, self.store)
    }

    /// Rotates the root: the one issuing becomes the previous, accepted while it is kept, and
    /// the next ask mints a new one. A root already moved to the previous is replaced by the
    /// one issuing: offsets issued under the oldest are refused from then on. Answers whether
    /// the store held a root to rotate.
    pub fn rotate(&self) -> Result<bool> {
        rotate(&self.database, self.space, &self.store)
    }

    /// Keeps `roots`, as another backend held them, sealed: the import of a volume (iteration
    /// 03, WP-27.6), into a database no server is using, so an offset issued before it verifies
    /// after. A root this backend cannot keep, of another length than [`KEY_BYTES`], refuses, and
    /// so does a store that holds a root already.
    pub fn import(&self, roots: &Roots) -> Result<()> {
        let sealed = |root: &[u8]| -> Result<Sealed> {
            let root: &[u8; KEY_BYTES] = root.try_into().map_err(|_| {
                anyhow!(
                    "the cursor root of `{}` is {} bytes, and this backend keeps {KEY_BYTES}",
                    self.store,
                    root.len()
                )
            })?;
            self.seal(root).map_err(|error| anyhow!(error))
        };
        let issuing = sealed(&roots.issuing)?;
        let previous = roots
            .previous
            .as_ref()
            .map(|root| sealed(root))
            .transpose()?;
        let version = |sealed: &Sealed| i64::try_from(sealed.kek_version).unwrap_or(i64::MAX);
        self.database
            .write(|unit| {
                unit.execute(
                    "INSERT INTO permguard_cursor_roots
                         (store, kek_ref, kek_version, wrap_algorithm, wrapped,
                          previous_kek_ref, previous_kek_version, previous_wrap_algorithm,
                          previous_wrapped, plane_id)
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
                    &[
                        &self.store,
                        &issuing.kek_ref,
                        &version(&issuing),
                        &issuing.wrap_algorithm,
                        &issuing.wrapped,
                        &previous.as_ref().map(|sealed| sealed.kek_ref.clone()),
                        &previous.as_ref().map(version),
                        &previous
                            .as_ref()
                            .map(|sealed| sealed.wrap_algorithm.clone()),
                        &previous.as_ref().map(|sealed| sealed.wrapped.clone()),
                        &self.space.as_bytes().as_slice(),
                    ],
                )
            })
            .map_err(|error| anyhow!("importing the cursor root of `{}`: {error}", self.store))?;
        Ok(())
    }

    /// A root is bound to its space and its store, not to where in its row it is: a rotation
    /// moves the sealed bytes from the issuing root to the previous one as they are.
    fn open(&self, sealed: &Sealed) -> Result<Zeroizing<Vec<u8>>, String> {
        let opened = self.sealer.open(PURPOSE, &self.bound_to(), sealed)?;
        Ok(Zeroizing::new(opened.secret.to_vec()))
    }

    fn seal(&self, root: &[u8; KEY_BYTES]) -> Result<Sealed, String> {
        self.sealer.seal(PURPOSE, &self.bound_to(), root)
    }

    /// The roots held, the issuing one minted in `unit` when none is.
    fn roots_in(&self, unit: &Unit) -> std::result::Result<Roots, Failure<String>> {
        let refused = |error: String| Failure::Refused(error);
        unit.execute(
            "INSERT INTO permguard_cursor_roots (plane_id, store) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
            &[&self.space.as_bytes().as_slice(), &self.store],
        )?;
        let row = unit.query_one(
            "SELECT kek_ref, kek_version, wrap_algorithm, wrapped,
                    previous_kek_ref, previous_kek_version, previous_wrap_algorithm,
                    previous_wrapped
             FROM permguard_cursor_roots WHERE plane_id = $1 AND store = $2 FOR UPDATE",
            &[&self.space.as_bytes().as_slice(), &self.store],
        )?;
        let previous = sealed_at(&row, 4)
            .map_err(|error| refused(error.to_string()))?
            .map(|sealed| self.open(&sealed))
            .transpose()
            .map_err(refused)?;
        let issuing = match sealed_at(&row, 0).map_err(|error| refused(error.to_string()))? {
            Some(sealed) => self.open(&sealed).map_err(refused)?,
            None => {
                // Minted once: the row is locked, so of the callers that find none together,
                // on any instance, one mints and the others read what it kept.
                let root: Zeroizing<[u8; KEY_BYTES]> = permguard_objects::crypto::random::bytes(
                    &permguard_objects::crypto::random::SystemEntropy,
                )
                .map_err(|error| refused(format!("minting a cursor root: {error}")))?;
                let sealed = self.seal(&root).map_err(refused)?;
                unit.execute(
                    "UPDATE permguard_cursor_roots
                     SET kek_ref = $2, kek_version = $3, wrap_algorithm = $4, wrapped = $5
                     WHERE store = $1 AND plane_id = $6",
                    &[
                        &self.store,
                        &sealed.kek_ref,
                        &i64::try_from(sealed.kek_version).unwrap_or(i64::MAX),
                        &sealed.wrap_algorithm,
                        &sealed.wrapped,
                        &self.space.as_bytes().as_slice(),
                    ],
                )?;
                Zeroizing::new(root.to_vec())
            }
        };
        Ok(Roots { issuing, previous })
    }
}

impl CursorRoots for PostgresCursorRoots {
    fn roots(&self) -> Result<Roots> {
        self.database
            .transaction(|unit| self.roots_in(unit))
            .map_err(|error| anyhow!("the cursor root of `{}`: {error}", self.store))?
            .map_err(|error| anyhow!("the cursor root of `{}`: {error}", self.store))
    }
}

/// Rotates the cursor root of the evidence store `store` of the space `space` kept in `database`,
/// as [`PostgresCursorRoots::rotate`] does: the sealed bytes move as they are, so no key opens
/// them. What the operator's command runs, with the servers stopped: an instance reads the roots
/// at its start, and issues under the root it read until it starts again.
pub fn rotate(database: &Database, space: PlaneId, store: &str) -> Result<bool> {
    let rotated = database
        .write(|unit| {
            unit.execute(
                "UPDATE permguard_cursor_roots
                 SET previous_kek_ref = kek_ref, previous_kek_version = kek_version,
                     previous_wrap_algorithm = wrap_algorithm, previous_wrapped = wrapped,
                     kek_ref = NULL, kek_version = NULL, wrap_algorithm = NULL, wrapped = NULL
                 WHERE plane_id = $1 AND store = $2 AND wrapped IS NOT NULL",
                &[&space.as_bytes().as_slice(), &store],
            )
        })
        .map_err(|error| anyhow!("rotating the cursor root of `{store}`: {error}"))?;
    Ok(rotated == 1)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_host_postgres::testing::{Cases, sealer, server};

    use super::*;

    /// The Control Plane's space the roots are kept for.
    const SPACE: PlaneId = PlaneId::from_bytes([0x5c; 16]);

    /// The PostgreSQL backend passes the contract's suite, each case in a database of its own.
    #[test]
    fn the_cursor_roots_keep_their_contract_sealed_on_postgresql() {
        let Some(server) = server("the_cursor_roots_keep_their_contract_sealed_on_postgresql")
        else {
            return;
        };
        let cases = Cases::with(server, &[crate::database::SCHEMA]);
        super::super::suite::run(&|| {
            Arc::new(PostgresCursorRoots::new(
                cases.next(),
                sealer(),
                SPACE,
                "decisions",
            ))
        });
    }

    /// A rotation moves the issuing root to the previous, accepted while it is kept, and the
    /// next ask mints another; no root is ever in the clear.
    #[test]
    fn a_cursor_root_rotates_on_postgresql() {
        let Some(server) = server("a_cursor_root_rotates_on_postgresql") else {
            return;
        };
        let cases = Cases::with(server, &[crate::database::SCHEMA]);
        let database = cases.next();
        let store = PostgresCursorRoots::new(database.clone(), sealer(), SPACE, "decisions");
        let first = store.roots().expect("minted");
        assert!(first.previous.is_none());
        assert!(store.rotate().expect("rotated"));
        // Nothing issues until the next ask mints a root: a second rotation has nothing to move,
        // and keeps the previous one.
        assert!(!rotate(&database, SPACE, "decisions").expect("answered"));
        let second = store.roots().expect("minted again");
        assert_ne!(second.issuing.as_slice(), first.issuing.as_slice());
        assert_eq!(
            second.previous.as_deref().map(Vec::as_slice),
            Some(first.issuing.as_slice()),
            "the root before is still accepted"
        );
        // Another store of the same database has its own.
        let other = PostgresCursorRoots::new(database.clone(), sealer(), SPACE, "events");
        assert_ne!(
            other.roots().expect("minted").issuing.as_slice(),
            second.issuing.as_slice()
        );
        // So has another space's store of the same name, and a row copied to it does not open.
        let elsewhere = PlaneId::from_bytes([0x6d; 16]);
        let theirs = PostgresCursorRoots::new(database.clone(), sealer(), elsewhere, "decisions");
        assert_ne!(
            theirs.roots().expect("minted").issuing.as_slice(),
            second.issuing.as_slice()
        );
        database
            .write(|unit| {
                unit.execute(
                    "UPDATE permguard_cursor_roots AS theirs
                     SET kek_ref = ours.kek_ref, kek_version = ours.kek_version,
                         wrap_algorithm = ours.wrap_algorithm, wrapped = ours.wrapped
                     FROM permguard_cursor_roots AS ours
                     WHERE theirs.plane_id = $1 AND theirs.store = 'decisions'
                       AND ours.plane_id = $2 AND ours.store = 'decisions'",
                    &[
                        &elsewhere.as_bytes().as_slice(),
                        &SPACE.as_bytes().as_slice(),
                    ],
                )
            })
            .expect("copied");
        assert!(
            theirs.roots().is_err(),
            "a root sealed for one space opens in no other"
        );
        let rows: Vec<Vec<u8>> = database
            .write(|unit| {
                Ok(unit
                    .query(
                        "SELECT wrapped FROM permguard_cursor_roots
                         UNION ALL SELECT previous_wrapped FROM permguard_cursor_roots
                         WHERE previous_wrapped IS NOT NULL",
                        &[],
                    )?
                    .into_iter()
                    .map(|row| row.get(0))
                    .collect())
            })
            .expect("read");
        for row in rows {
            for root in [first.issuing.as_slice(), second.issuing.as_slice()] {
                assert!(
                    !row.windows(root.len()).any(|window| window == root),
                    "a root in the clear"
                );
            }
        }
    }

    /// The roots a volume held, the previous one a rotation left among them, read back on
    /// PostgreSQL as they were, sealed: an offset issued on files verifies after the import.
    /// Exporting them mints nothing.
    #[test]
    fn the_cursor_roots_of_a_volume_are_imported_as_they_were() {
        use crate::decisions::cursorkey::{FileCursorRoots, KEY_FILE, PREVIOUS_KEY_FILE};

        let Some(server) = server("the_cursor_roots_of_a_volume_are_imported_as_they_were") else {
            return;
        };
        let root =
            std::env::temp_dir().join(format!("permguard-cursor-import-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let files = FileCursorRoots::new(&root);
        assert!(files.export().expect("read").is_none(), "nothing minted");
        assert!(!root.join(KEY_FILE).exists());
        let first = files.roots().expect("minted");
        // A rotation on files: the root moved aside, the next ask mints another.
        std::fs::rename(root.join(KEY_FILE), root.join(PREVIOUS_KEY_FILE)).expect("rotated");
        let held = files.roots().expect("minted again");
        assert_eq!(
            held.previous.as_deref().map(|root| root.as_slice()),
            Some(first.issuing.as_slice())
        );

        let cases = Cases::with(server, &[crate::database::SCHEMA]);
        let store = PostgresCursorRoots::new(cases.next(), sealer(), SPACE, "decisions");
        store
            .import(&files.export().expect("read").expect("held"))
            .expect("imported");
        let imported = store.roots().expect("read");
        assert_eq!(imported.issuing.as_slice(), held.issuing.as_slice());
        assert_eq!(
            imported.previous.as_deref().map(|root| root.as_slice()),
            Some(first.issuing.as_slice())
        );
        assert!(
            store.import(&held).is_err(),
            "a root held is never replaced"
        );
        let _ = std::fs::remove_dir_all(root);
    }
}
