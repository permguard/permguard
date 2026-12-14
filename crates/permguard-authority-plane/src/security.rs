// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's `security_seq` (`req1-iam-community.md` Restore and clone): each change of
//! the rights or of the authorities, each change under `accounts.write` and each revocation, a
//! security mutation, takes the next number of the space's counter in the operation that makes it,
//! and the record of the change in the trail carries it.
//!
//! | Backend         | The counter                                                                   |
//! | --------------- | ----------------------------------------------------------------------------- |
//! | A volume        | The Host's row of the space, raised by its mutation engine in the operation   |
//! | `postgresql-s3` | An item of a table of the Authority Plane's state, [`STORE`], raised in the   |
//! |                 | mutation's transaction, until the Host's shared state keeps the row (WP-17)   |

use std::sync::Arc;

use permguard_core::security::SecuritySeq;
use permguard_host::operations::mutation::Applying;
use permguard_host::spaces::SecurityCounter;
use serde::{Deserialize, Serialize};

use crate::state::{self, Item, StateError, Table};

/// The table's name among the Authority Plane's state on `postgresql-s3`.
pub const STORE: &str = "security";
/// The key of the one item it holds.
const KEY: &str = "security_seq";
/// The owner the counter is kept under: the space's own state, no entry's or authority's, so no
/// owner revision a caller reads moves with it.
const SPACE: &str = "space";

/// The last number a mutation took.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Taken {
    pub epoch: u64,
    pub number: u64,
}

impl Item for Taken {
    fn key(&self) -> String {
        KEY.to_owned()
    }

    fn owner(&self) -> String {
        SPACE.to_owned()
    }

    fn terms(&self) -> Vec<String> {
        Vec::new()
    }
}

/// The counter of the Authority Plane's space.
#[derive(Debug, Clone)]
pub enum Counter {
    /// The Host's row of the space: the number is the space's once the operation commits.
    Space(SecurityCounter),
    /// A table of the Authority Plane's state on `postgresql-s3`, raised in the transaction.
    Table(Arc<dyn Table<Taken>>),
}

impl Counter {
    /// The place the mutation `applying` names takes: the first of the space, or the next of the
    /// last taken.
    pub fn next(&self, applying: &Applying<'_>) -> Result<SecuritySeq, StateError> {
        match self {
            Self::Space(counter) => counter
                .next(applying)
                .map_err(StateError::Unavailable)?
                .ok_or_else(|| {
                    StateError::Unavailable("the Host keeps no security_seq here".to_owned())
                }),
            Self::Table(table) => match table.get(KEY)? {
                None => Ok(SecuritySeq::FIRST),
                Some(taken) => SecuritySeq::new(taken.epoch, taken.number)
                    .and_then(SecuritySeq::next)
                    .ok_or_else(|| {
                        StateError::Unavailable("the space's security_seq is spent".to_owned())
                    }),
            },
        }
    }

    /// Keeps `taken` as the last number taken, inside the operation `applying` names: the Host's
    /// row is raised by the operation's commit itself.
    pub fn keep(
        &self,
        applying: Option<&Applying<'_>>,
        taken: SecuritySeq,
        by: &str,
        now: u64,
    ) -> Result<(), StateError> {
        let Self::Table(table) = self else {
            return Ok(());
        };
        table
            .change(
                applying,
                vec![state::Written::put(Taken {
                    epoch: taken.epoch(),
                    number: taken.number(),
                })],
                by,
                now,
            )
            .map(|_| ())
    }
}

/// The security mutation types the Authority Plane makes, as `restore reconcile` replays them
/// (Restore and clone): each a name, a version and a decoder of its record.
pub const RIGHTS: &str = crate::authority::rights_actions::RECORDED;
pub const AUTHORITIES: &str = crate::authority::actions::AUTHORITY_RECORDED;
pub const REVOCATIONS: &str = crate::authority::actions::REVOCATION_RECORDED;
pub const ACCOUNTS: &str = crate::authority::actions::ACCOUNT_RECORDED;
pub const SUCCESSIONS: &str = crate::authority::actions::SUCCESSION_RECORDED;

/// A security mutation of the Authority Plane, as its record replays it whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mutation {
    /// An entry of the rights table as the change left it, `None` when it removed it; the move
    /// of its Data Plane the change recorded, with its old Control Plane and T, and whether the
    /// change ended the move it held (Moving a Data Plane to another cluster, steps 2 and 4).
    Rights {
        identifier: crate::key::Key,
        after: Option<crate::rights::Entry>,
        moved: Option<Box<crate::rights::Move>>,
        move_ended: bool,
    },
    /// An authority as the change left it, its certificates whole.
    Authority(crate::authorities::Trusted),
    /// A revocation, whole.
    Revocation(crate::revocations::Revocation),
    /// A change under `accounts.write`, whole: a key's with its verifier.
    Account(crate::accounts::recorded::AccountMutation),
    /// A succession of the partition's Audit or Inventory Plane with its T, or a document read
    /// after a restore, whole.
    Succession(crate::successions::Held),
}

/// What a rights record replays: its `identifier` and its `after`, the entry whole or absent;
/// `moved_from` and `moved_at` when the change recorded its Data Plane's move, `move_ended` when
/// it ended the one held.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RightsRecord {
    identifier: crate::key::Key,
    #[serde(default)]
    after: Option<crate::rights::Entry>,
    #[serde(default)]
    moved_from: Option<String>,
    #[serde(default)]
    moved_at: Option<u64>,
    #[serde(default)]
    move_ended: bool,
}

fn decode_rights(record: &[u8]) -> Result<Mutation, String> {
    let read: RightsRecord = serde_json::from_slice(record).map_err(|error| error.to_string())?;
    if read
        .after
        .as_ref()
        .is_some_and(|entry| entry.identifier != read.identifier)
    {
        return Err("the entry recorded is not the one its record names".to_owned());
    }
    let moved = match (read.moved_from, read.moved_at) {
        (None, None) => None,
        (Some(from), Some(at)) => {
            let data_plane = match &read.identifier {
                crate::key::Key::Identifier(identifier)
                    if identifier.kind() == permguard_core::identifier::Kind::DataPlane =>
                {
                    identifier
                }
                _ => {
                    return Err("a move is recorded for a Data Plane's exact entry only".to_owned());
                }
            };
            let control_plane = permguard_core::identifier::Identifier::parse(&from)
                .map_err(|error| format!("`moved_from` is not an identifier: {error}"))?;
            Some(Box::new(crate::rights::Move {
                data_plane: data_plane.clone(),
                control_plane,
                at,
            }))
        }
        _ => return Err("a move is recorded with its old Control Plane and T, both".to_owned()),
    };
    Ok(Mutation::Rights {
        identifier: read.identifier,
        after: read.after,
        moved,
        move_ended: read.move_ended,
    })
}

/// An authority's record: its certificates in DER, base64, the armour put back.
fn decode_authority(record: &[u8]) -> Result<Mutation, String> {
    let mut value: serde_json::Value =
        serde_json::from_slice(record).map_err(|error| error.to_string())?;
    let armour = |label: &str, der: &str| {
        let lines: Vec<String> = der
            .as_bytes()
            .chunks(64)
            .map(|chunk| String::from_utf8_lossy(chunk).into_owned())
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    };
    if let Some(anchors) = value
        .get_mut("anchors")
        .and_then(serde_json::Value::as_array_mut)
    {
        for anchor in anchors.iter_mut() {
            if let Some(der) = anchor.as_str() {
                *anchor = serde_json::Value::String(armour("CERTIFICATE", der));
            }
        }
    }
    if let Some(crl) = value
        .get_mut("crl")
        .and_then(|crl| crl.get_mut("pem"))
        .filter(|pem| pem.is_string())
    {
        let der = crl.as_str().unwrap_or_default().to_owned();
        *crl = serde_json::Value::String(armour("X509 CRL", &der));
    }
    serde_json::from_value(value)
        .map(Mutation::Authority)
        .map_err(|error| error.to_string())
}

/// A revocation's record: the revocation whole.
fn decode_revocation(record: &[u8]) -> Result<Mutation, String> {
    serde_json::from_slice(record)
        .map(Mutation::Revocation)
        .map_err(|error| error.to_string())
}

/// A change under `accounts.write`: the mutation whole.
fn decode_account(record: &[u8]) -> Result<Mutation, String> {
    crate::accounts::recorded::AccountMutation::decode(record).map(Mutation::Account)
}

/// A succession's record: the row whole.
fn decode_succession(record: &[u8]) -> Result<Mutation, String> {
    serde_json::from_slice(record)
        .map(Mutation::Succession)
        .map_err(|error| error.to_string())
}

/// Registers the Authority Plane's security mutation types in `registry`.
pub fn register(
    registry: &mut permguard_core::security::MutationRegistry<Mutation>,
) -> Result<(), permguard_core::security::RegistryError> {
    use permguard_core::security::MutationType;
    registry.register(MutationType {
        name: RIGHTS,
        version: 1,
        decode: decode_rights,
    })?;
    registry.register(MutationType {
        name: AUTHORITIES,
        version: 1,
        decode: decode_authority,
    })?;
    registry.register(MutationType {
        name: REVOCATIONS,
        version: 1,
        decode: decode_revocation,
    })?;
    registry.register(MutationType {
        name: ACCOUNTS,
        version: 1,
        decode: decode_account,
    })?;
    registry.register(MutationType {
        name: SUCCESSIONS,
        version: 1,
        decode: decode_succession,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_host::storage::Dir;
    use permguard_host::storage::journal::Options;

    use super::*;
    use crate::state::files::FileTable;

    #[test]
    fn each_mutation_takes_the_next_number_of_the_space_on_either_counter() {
        use permguard_host::operations::journal::Initiator;
        use permguard_host::operations::mutation::{Applied, Begin, Engine, Failure, Mutations};

        let root = std::env::temp_dir().join(format!("pg-authority-seq-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let volume = permguard_host::storage::volume::Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let engine: Arc<dyn Engine> =
            Arc::new(Mutations::open_offline(&volume, "test").expect("the engine opens"));
        let dir = Dir::create_root(&root.join("table")).expect("a directory");
        let (table, _) = FileTable::<Taken>::open(&dir, STORE, Options::default()).expect("opens");
        let space = permguard_host::spaces::PlaneId::from_bytes([4; 16]);
        for counter in [
            Counter::Space(SecurityCounter::new(Arc::clone(&engine), space)),
            Counter::Table(table.clone()),
        ] {
            let mut taken = Vec::new();
            for _ in 0..2 {
                engine
                    .run(
                        Begin {
                            domain: "rights",
                            operation: "rights.write",
                            action: crate::authority::rights_actions::RECORDED,
                            initiator: Initiator::System("test".to_owned()),
                            request: None,
                            target: None,
                        },
                        |applying| {
                            let number = counter
                                .next(applying)
                                .map_err(|error| Failure::Refused(error.to_string()))?;
                            counter
                                .keep(Some(applying), number, "test", 1)
                                .map_err(|error| Failure::Refused(error.to_string()))?;
                            taken.push(number);
                            Ok::<_, Failure<String>>(Applied {
                                revision: 1,
                                target: None,
                                value: (),
                            })
                        },
                    )
                    .expect("applied");
            }
            assert_eq!(
                taken,
                [
                    SecuritySeq::FIRST,
                    SecuritySeq::new(0, 2).expect("a number")
                ],
                "{counter:?}"
            );
        }
        assert_eq!(
            table.owner_revision("platform").expect("read"),
            0,
            "no owner a caller reads moves with the counter"
        );
        drop(volume);
        let _ = std::fs::remove_dir_all(&root);
    }
}
