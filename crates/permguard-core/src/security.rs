// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A space's security mutations (`req1-iam-community.md` Restore and clone): the registry of their
//! types, each with a name, a version and a decoder, registered by the Plane that makes it, and
//! `security_seq`, the counter that orders them across the space's trails.
//!
//! `restore reconcile` replays every registered type and refuses, as a gap, a record whose type or
//! version it cannot decode. Enterprise registers its own types without a change to it. Of a
//! mutation past the last number proved only what it takes away is applied ([`Taken`]).

use std::collections::BTreeMap;
use std::fmt;

/// A security mutation's place in its space's order: the epoch, raised by a start as
/// `risk_accepted`, and the number, from 1 in each epoch.
///
/// The counter is a row of the space's store raised in the transaction of each mutation of a
/// registered type, never a database sequence, so a mutation rolled back takes no number. The
/// order is the epoch's, then the number's: the next number of the same epoch follows a mutation,
/// and anything else between two records is a gap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SecuritySeq {
    epoch: u64,
    number: u64,
}

impl SecuritySeq {
    /// The first mutation of a space: epoch 0, number 1.
    pub const FIRST: Self = Self {
        epoch: 0,
        number: 1,
    };

    /// A place read back from a record; `None` for number 0, which no mutation takes.
    pub fn new(epoch: u64, number: u64) -> Option<Self> {
        (number > 0).then_some(Self { epoch, number })
    }

    pub fn epoch(self) -> u64 {
        self.epoch
    }

    pub fn number(self) -> u64 {
        self.number
    }

    /// The place the space's next mutation takes, in the same epoch; `None` once the numbers are
    /// spent.
    pub fn next(self) -> Option<Self> {
        Some(Self {
            epoch: self.epoch,
            number: self.number.checked_add(1)?,
        })
    }

    /// The first place of the next epoch, which a start as `risk_accepted` opens.
    pub fn next_epoch(self) -> Option<Self> {
        Some(Self {
            epoch: self.epoch.checked_add(1)?,
            number: 1,
        })
    }
}

impl fmt::Display for SecuritySeq {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.epoch, self.number)
    }
}

/// Reads one record of a type into the mutation it replays, or says why it cannot.
pub type Decoder<M> = fn(&[u8]) -> Result<M, String>;

/// One type of security mutation, as the Plane that makes it registers it.
#[derive(Debug)]
pub struct MutationType<M> {
    /// A dotted name of `a-z 0-9 - _ .`, 1 to 128 bytes, not starting or ending with `.`.
    pub name: &'static str,
    /// From 1, raised whenever the record's form changes; each version keeps its decoder.
    pub version: u32,
    pub decode: Decoder<M>,
}

/// The longest name of a mutation type, in bytes.
const MAX_NAME: usize = 128;

/// Why a type was not registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryError {
    /// A name or a version that is not one.
    Invalid { name: String, version: u32 },
    /// The name and version are registered already.
    Duplicate { name: String, version: u32 },
}

impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid { name, version } => write!(
                f,
                "`{name}` version {version} is no security mutation type: a name of 1 to 128 \
                 bytes of `a-z 0-9 - _ .`, not starting or ending with `.`, and a version from 1"
            ),
            Self::Duplicate { name, version } => {
                write!(f, "`{name}` version {version} is registered already")
            }
        }
    }
}

impl std::error::Error for RegistryError {}

/// A record `restore reconcile` cannot replay: a gap, never skipped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gap {
    /// No type of that name and version is registered.
    Unregistered { name: String, version: u32 },
    /// Its decoder refused the record.
    Undecodable {
        name: String,
        version: u32,
        why: String,
    },
}

impl fmt::Display for Gap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unregistered { name, version } => write!(
                f,
                "a security record of `{name}` version {version}, a type no Plane of this space \
                 registers: a gap"
            ),
            Self::Undecodable { name, version, why } => write!(
                f,
                "a security record of `{name}` version {version} does not decode: {why}; a gap"
            ),
        }
    }
}

impl std::error::Error for Gap {}

/// The security mutation types a space knows, each by its name and version, read into `M`, the
/// mutation its Plane replays.
#[derive(Debug)]
pub struct MutationRegistry<M> {
    types: BTreeMap<(&'static str, u32), Decoder<M>>,
}

impl<M> Default for MutationRegistry<M> {
    fn default() -> Self {
        Self {
            types: BTreeMap::new(),
        }
    }
}

impl<M> MutationRegistry<M> {
    /// Registers `kind`, refusing a name or a version that is not one, and one registered already.
    pub fn register(&mut self, kind: MutationType<M>) -> Result<(), RegistryError> {
        let well_formed = (1..=MAX_NAME).contains(&kind.name.len())
            && !kind.name.starts_with('.')
            && !kind.name.ends_with('.')
            && kind.name.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_' | b'.')
            })
            && kind.version > 0;
        if !well_formed {
            return Err(RegistryError::Invalid {
                name: kind.name.to_owned(),
                version: kind.version,
            });
        }
        if self.types.contains_key(&(kind.name, kind.version)) {
            return Err(RegistryError::Duplicate {
                name: kind.name.to_owned(),
                version: kind.version,
            });
        }
        self.types.insert((kind.name, kind.version), kind.decode);
        Ok(())
    }

    /// Reads a record of `name` and `version` into the mutation it replays, or the gap it is.
    pub fn decode(&self, name: &str, version: u32, record: &[u8]) -> Result<M, Gap> {
        let decode = self
            .types
            .iter()
            .find(|((held, held_version), _)| *held == name && *held_version == version)
            .map(|(_, decode)| decode)
            .ok_or_else(|| Gap::Unregistered {
                name: name.to_owned(),
                version,
            })?;
        decode(record).map_err(|why| Gap::Undecodable {
            name: name.to_owned(),
            version,
            why,
        })
    }
}

/// What a Plane applied of a mutation past the last number proved: a revocation, and nothing that
/// gives. The state it is applied to lacks what was not proved, so a revocation of what the state
/// does not hold is applied, for there is nothing left to take.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Taken {
    /// It only takes away, and all it takes is taken; in what other form, when it is not as it was
    /// recorded.
    Applied(Option<String>),
    /// It gives something, or changes what cannot be told from giving: its number is not applied.
    /// What of it was taken away all the same, when some was.
    Left(Option<String>),
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn security_seq_counts_from_one_in_each_epoch_and_orders_by_epoch_then_number() {
        let first = SecuritySeq::FIRST;
        assert_eq!((first.epoch(), first.number()), (0, 1));
        let second = first.next().expect("a next number");
        assert_eq!((second.epoch(), second.number()), (0, 2));
        let accepted = second.next_epoch().expect("a next epoch");
        assert_eq!((accepted.epoch(), accepted.number()), (1, 1));
        assert!(first < second && second < accepted);
        assert_eq!(SecuritySeq::new(0, 0), None, "no mutation takes number 0");
        assert_eq!(
            SecuritySeq::new(0, u64::MAX).and_then(SecuritySeq::next),
            None
        );
        assert_eq!(accepted.to_string(), "1.1");
    }

    fn assignment(record: &[u8]) -> Result<String, String> {
        String::from_utf8(record.to_vec()).map_err(|_| "not text".to_owned())
    }

    #[test]
    fn a_record_of_an_unregistered_type_or_version_is_a_gap() {
        let mut registry = MutationRegistry::<String>::default();
        registry
            .register(MutationType {
                name: "identities.assignment",
                version: 1,
                decode: assignment,
            })
            .expect("registered");
        assert_eq!(
            registry
                .decode("identities.assignment", 1, b"set")
                .expect("replayed"),
            "set"
        );
        assert!(matches!(
            registry.decode("identities.assignment", 2, b"set"),
            Err(Gap::Unregistered { .. })
        ));
        assert!(matches!(
            registry.decode("tenant.state", 1, b"set"),
            Err(Gap::Unregistered { .. })
        ));
        assert!(matches!(
            registry.decode("identities.assignment", 1, &[0xff]),
            Err(Gap::Undecodable { .. })
        ));
        assert!(matches!(
            registry.register(MutationType {
                name: "identities.assignment",
                version: 1,
                decode: assignment,
            }),
            Err(RegistryError::Duplicate { .. })
        ));
        for (name, version) in [
            ("", 1),
            ("Identities", 1),
            (".identities", 1),
            ("identities.", 1),
            ("identities", 0),
        ] {
            assert!(
                matches!(
                    registry.register(MutationType {
                        name,
                        version,
                        decode: assignment
                    }),
                    Err(RegistryError::Invalid { .. })
                ),
                "{name} {version}"
            );
        }
    }
}
