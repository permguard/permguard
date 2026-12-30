// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The root the cursors of the Host's audit queries are issued under, kept on PostgreSQL
//! (iteration 03, WP-28.6): `permguard_audit_cursor_roots`, one row for the Host identity it is
//! sealed for.
//!
//! | Rule                 | How it is kept                                                             |
//! | -------------------- | -------------------------------------------------------------------------- |
//! | one root             | minted once: of the instances that find none together, one row is kept and every one reads it, so a cursor one issued opens at another |
//! | never in the clear   | sealed by the key-encryption key of the custody, bound to this Host        |
//! | a key rotated        | sealed under the key a rotation left behind, it is sealed again under the current one |
//! | another identity     | a clone or a reset Host mints its own: the row of the identity before it opens for none, and is removed |

use std::sync::Arc;

use permguard_core::encoding::hex;
use permguard_host::audit::QUERY_CURSORS;
use permguard_host::secrets::sealed::{Sealed, Sealer};
use permguard_objects::crypto::kdf::KEY_LEN;
use permguard_objects::crypto::random::{SystemEntropy, bytes};
use permguard_postgres::database::{Database, Failure, Unit};
use zeroize::Zeroizing;

/// What the seal of the root names it for.
const PURPOSE: &str = permguard_core::domains::kdf::STREAM_CURSOR;

type Step<T> = Result<T, Failure<String>>;

/// The cursor root of the audit queries of the Host of one database.
#[derive(Debug, Clone)]
pub struct AuditCursorRoot {
    database: Database,
    sealer: Arc<Sealer>,
}

impl AuditCursorRoot {
    /// The root kept in `database`, whose schema is this build's, sealed by `sealer` for its Host.
    pub fn new(database: Database, sealer: Arc<Sealer>) -> Self {
        Self { database, sealer }
    }

    /// The root, minted when the database holds none for this Host.
    pub fn root(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let named = |error: String| format!("the root of the audit queries' cursors: {error}");
        self.database
            .transaction(|unit| {
                if let Some(root) = self.held(unit)? {
                    return Ok(root);
                }
                // Minted once: of the roots minted together, on any instance, the key of the table
                // keeps one, and every caller is answered that one.
                let minted: Zeroizing<[u8; KEY_LEN]> = bytes(&SystemEntropy)
                    .map_err(|error| Failure::Refused(format!("minting it: {error}")))?;
                self.write(unit, &minted, "DO NOTHING")?;
                unit.execute(
                    "DELETE FROM permguard_audit_cursor_roots WHERE host_id <> $1",
                    &[&self.host_id()],
                )?;
                self.held(unit)?
                    .ok_or_else(|| Failure::Refused("a root kept vanished".to_owned()))
            })
            .map_err(|error| named(error.to_string()))?
            .map_err(named)
    }

    fn host_id(&self) -> &[u8] {
        self.sealer.host_id().as_bytes().as_slice()
    }

    /// The name the root's seal binds it to: its Host and what it is the root of.
    fn name(&self) -> String {
        format!("{}/{QUERY_CURSORS}", hex(self.host_id()))
    }

    /// The root held for this Host, opened, and sealed again when a rotation left its
    /// key-encryption key behind.
    fn held(&self, unit: &Unit) -> Step<Option<Zeroizing<Vec<u8>>>> {
        let Some(row) = unit.query_opt(
            "SELECT kek_ref, kek_version, wrap_algorithm, wrapped
             FROM permguard_audit_cursor_roots WHERE host_id = $1",
            &[&self.host_id()],
        )?
        else {
            return Ok(None);
        };
        let sealed = Sealed {
            kek_ref: row.get(0),
            kek_version: u64::try_from(row.get::<_, i64>(1)).map_err(|_| {
                Failure::Refused("a key-encryption key version held is none".to_owned())
            })?,
            wrap_algorithm: row.get(2),
            wrapped: row.get(3),
        };
        let opened = self
            .sealer
            .open(PURPOSE, &self.name(), &sealed)
            .map_err(Failure::Refused)?;
        if opened.stale {
            self.write(
                unit,
                &opened.secret,
                "(host_id) DO UPDATE SET kek_ref = EXCLUDED.kek_ref,
                     kek_version = EXCLUDED.kek_version,
                     wrap_algorithm = EXCLUDED.wrap_algorithm, wrapped = EXCLUDED.wrapped",
            )?;
        }
        Ok(Some(Zeroizing::new(opened.secret.to_vec())))
    }

    /// Seals `root` and writes it for this Host; `conflict` says what becomes of a row held.
    fn write(&self, unit: &Unit, root: &[u8; KEY_LEN], conflict: &str) -> Step<()> {
        let sealed = self
            .sealer
            .seal(PURPOSE, &self.name(), root)
            .map_err(Failure::Refused)?;
        let version = i64::try_from(sealed.kek_version)
            .map_err(|_| Failure::Refused("a key-encryption key version past its range".into()))?;
        unit.execute(
            &format!(
                "INSERT INTO permguard_audit_cursor_roots
                     (host_id, kek_ref, kek_version, wrap_algorithm, wrapped)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT {conflict}"
            ),
            &[
                &self.host_id(),
                &sealed.kek_ref,
                &version,
                &sealed.wrap_algorithm,
                &sealed.wrapped,
            ],
        )?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_host::keys::custody::{Keks, SecretKek};
    use permguard_host::secrets::{KeyVersion, Root};

    use super::*;
    use crate::testing::{Cases, server};
    use permguard_core::identifier::HostId;

    /// The key-encryption key `version` of the test's custody.
    fn kek(version: u64) -> Arc<SecretKek> {
        let version = KeyVersion::new(version).expect("a version");
        let root = Root::from_material(&[42; 32], version).expect("a root");
        Arc::new(SecretKek::from_root("kek", &root).expect("a KEK"))
    }

    /// What seals the secrets of the Host `host_id` under the key `current`, the one a rotation
    /// left behind still opening what it sealed.
    fn sealer(host_id: HostId, current: u64, previous: Option<u64>) -> Arc<Sealer> {
        Arc::new(Sealer::new(
            Keks {
                current: kek(current),
                previous: previous.map(|version| kek(version) as _),
            },
            host_id,
        ))
    }

    /// The versions of the key-encryption keys the rows of `database` are sealed under, one a row.
    fn sealed_under(database: &Database) -> Vec<i64> {
        database
            .write(|unit| {
                Ok(unit
                    .query("SELECT kek_version FROM permguard_audit_cursor_roots", &[])?
                    .iter()
                    .map(|row| row.get(0))
                    .collect())
            })
            .expect("read")
    }

    /// WP-28.6: every instance reads the one root the first minted, also when they ask together,
    /// and the row never holds it in the clear.
    #[test]
    fn the_audit_cursor_root_is_minted_once_for_every_instance_on_postgresql() {
        let Some(server) =
            server("the_audit_cursor_root_is_minted_once_for_every_instance_on_postgresql")
        else {
            return;
        };
        let cases = Cases::new(server);
        let database = cases.next();
        let asked: Vec<_> = std::thread::scope(|scope| {
            let instances: Vec<_> = (0..4)
                .map(|_| {
                    let root = AuditCursorRoot::new(
                        database.clone(),
                        sealer(HostId::from_bytes([1; 16]), 1, None),
                    );
                    scope.spawn(move || root.root().expect("the root"))
                })
                .collect();
            instances
                .into_iter()
                .map(|instance| instance.join().expect("joined"))
                .collect()
        });
        assert_eq!(asked[0].len(), KEY_LEN);
        assert!(asked.iter().all(|root| root == &asked[0]));
        let wrapped: Vec<u8> = database
            .write(|unit| {
                Ok(unit
                    .query_one("SELECT wrapped FROM permguard_audit_cursor_roots", &[])?
                    .get(0))
            })
            .expect("one row");
        assert!(
            !wrapped
                .windows(KEY_LEN)
                .any(|window| window == asked[0].as_slice()),
            "the root in the clear"
        );
    }

    /// A root sealed under the key a rotation left behind is read, and sealed again under the
    /// current one, so the key left behind may go.
    #[test]
    fn the_audit_cursor_root_is_sealed_again_after_a_rotation_on_postgresql() {
        let Some(server) =
            server("the_audit_cursor_root_is_sealed_again_after_a_rotation_on_postgresql")
        else {
            return;
        };
        let cases = Cases::new(server);
        let database = cases.next();
        let ask = |sealer| AuditCursorRoot::new(database.clone(), sealer).root();
        let first = ask(sealer(HostId::from_bytes([1; 16]), 1, None)).expect("minted");
        assert!(
            ask(sealer(HostId::from_bytes([1; 16]), 2, None)).is_err(),
            "sealed under a key not held"
        );
        assert_eq!(
            ask(sealer(HostId::from_bytes([1; 16]), 2, Some(1))).expect("opened"),
            first
        );
        assert_eq!(sealed_under(&database), [2]);
        assert_eq!(
            ask(sealer(HostId::from_bytes([1; 16]), 2, None)).expect("opened"),
            first
        );
    }

    /// A Host under another identity, a clone or a reset one, mints a root of its own where the
    /// identity before it left one sealed for itself: its start is not refused by a row it cannot
    /// open, and keeps none it cannot.
    #[test]
    fn another_identity_mints_its_own_audit_cursor_root_on_postgresql() {
        let Some(server) = server("another_identity_mints_its_own_audit_cursor_root_on_postgresql")
        else {
            return;
        };
        let cases = Cases::new(server);
        let database = cases.next();
        let ask = |host| AuditCursorRoot::new(database.clone(), sealer(host, 1, None)).root();
        let before = ask(HostId::from_bytes([1; 16])).expect("minted");
        let after = ask(HostId::from_bytes([2; 16])).expect("minted again");
        assert_ne!(before, after);
        assert_eq!(ask(HostId::from_bytes([2; 16])).expect("read"), after);
        assert_eq!(
            sealed_under(&database).len(),
            1,
            "the row before it is removed"
        );
    }
}
