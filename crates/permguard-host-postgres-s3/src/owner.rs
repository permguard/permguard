// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What an owner of tables adds to the backend of its Host.

use std::any::Any;
use std::sync::Arc;

use anyhow::{Result, bail};

use permguard_core::Config;
use permguard_core::identifier::Kind;
use permguard_core::planes::discovery::plane_enabled;
use permguard_database::schema::Schema;
use permguard_host::backend::Outage;
use permguard_host::spaces::Floors;
use permguard_host_core::ids::PlaneId;

use crate::Connected;
use crate::import::{Import, Imported, Leaves};

/// Stores an owner keeps on the backend, found by their type where they are asked for
/// (`permguard_host::backend::Shared::handles`).
pub type Handle = Arc<dyn Any + Send + Sync>;

/// What keeps tables on the backend beside the Host: its tables, its stores and what an import and a
/// backup must know of it. A constant of the owner's own adapter package.
#[derive(Clone, Copy)]
pub struct Owner {
    /// Whose they are.
    pub of: OwnerOf,
    /// Its tables, in the deployment's schema beside the Host's.
    pub schema: Schema,
    /// Its stores over the connection, reading the outage the Host's running check holds.
    pub stores: fn(&Connected, &Outage) -> Result<Stores>,
    /// Carries its state from a volume; `None` for an owner an import carries nothing of, which it
    /// says for a volume that keeps a space of its Plane.
    pub import: Option<fn(&Import<'_>, &mut Imported) -> Result<()>>,
    /// Says what a volume keeps of it in the Host's own space, for an import whose configuration does
    /// not serve it: what a space holds, and what a Plane keeps below its own name, the import says
    /// itself. `None` for one that keeps nothing else there.
    pub left: Option<Leaves>,
    /// Its tables a backup's barrier does not pause.
    pub unpaused: Unpaused,
    /// The number each document of its space was last published at to other Hosts, by the
    /// document's name, as its tables hold it: what a volume's Plane says in its storage rules
    /// (`permguard_host::spaces::rules::Document`). `None` for one that publishes none.
    pub published: Option<fn(&Connected, PlaneId) -> Result<Floors>>,
}

/// The stores of an owner, by who finds them ([`permguard_host::backend::Shared`]).
#[derive(Default)]
pub struct Stores {
    /// What the Planes make their own stores of: every one of them reaches it.
    pub planes: Vec<Handle>,
    /// What the Host, its parts and its offline commands use, and no Plane is given.
    pub host: Vec<Handle>,
}

impl Stores {
    /// Those of an owner that gives the Host nothing of its own.
    pub fn of_the_planes(planes: Vec<Handle>) -> Self {
        Self {
            planes,
            host: Vec::new(),
        }
    }

    /// Those of an owner no Plane is given anything of.
    pub fn of_the_host(host: Vec<Handle>) -> Self {
        Self {
            planes: Vec::new(),
            host,
        }
    }
}

/// Whose an owner's tables are, which says when a configuration serves them ([`served`]).
#[derive(Debug, Clone, Copy)]
pub enum OwnerOf {
    /// A Plane's. Its scope is the Plane's id.
    Plane {
        /// The kind of the spaces it keeps; `None` for a Plane that runs in no space.
        kind: Option<Kind>,
        /// Whether the Plane, though selected, has nothing to serve under a configuration: what its
        /// module answers at the start, so the two never disagree.
        dormant: fn(&Config) -> bool,
        /// The scopes of the capabilities it is served with, each an owner its binary links.
        /// Without one its start is refused when it asks for what that capability keeps.
        needs: &'static [&'static str],
    },
    /// A capability's, which the Planes that need it share.
    Capability,
}

/// The `dormant` of a Plane that serves whenever it is selected.
pub fn never_dormant(_: &Config) -> bool {
    false
}

/// The tables a writer writes while a backup's barrier holds every mutation: what a snapshot
/// taken inside the barrier may hold otherwise than its manifest, and still be consistent.
#[derive(Debug, Clone, Copy)]
pub struct Unpaused {
    /// The tables such a writer adds rows to past the prepare: a row of theirs the inventory does
    /// not bind is information, never a difference.
    pub started: &'static [&'static str],
    /// The tables whose rows such a writer replaces with a later value, never another state.
    pub refreshed: &'static [&'static str],
    /// The tables that say what runs now, which mean nothing in a restored database: no inventory
    /// binds a row of theirs, and a verify passes them over.
    pub left_out: &'static [&'static str],
    /// The tables the barrier holds but for some rows, which such a writer adds or replaces with a
    /// later value.
    pub in_part: &'static [InPart],
}

/// A table of which a writer the barrier does not pause writes some rows: every other is a
/// difference, and so is one of these that is missing.
#[derive(Debug, Clone, Copy)]
pub struct InPart {
    pub table: &'static str,
    /// Whether the row, every column of it, is one of those, read as what it says it is, for a
    /// backup prepared at the time given, seconds since the epoch.
    pub refreshed: fn(&permguard_postgres::Row, u64) -> bool,
}

impl Unpaused {
    /// None declared: a row of the owner's that changed past the prepare is a difference.
    pub const NONE: Self = Self {
        started: &[],
        refreshed: &[],
        left_out: &[],
        in_part: &[],
    };
}

/// The owners of what `config` serves, of the `owners` a build links, in their order: a Plane's
/// when `runtime.planes` selects it and it is not dormant, a capability's when a Plane served needs
/// it. No other's tables are made, read or migrated.
///
/// Refused when a Plane served needs a capability the build does not link: its stores would be
/// missing, and nothing would say so.
pub fn served(config: &Config, owners: &[Owner]) -> Result<Vec<Owner>> {
    let mut needed: Vec<&str> = Vec::new();
    for owner in owners {
        let OwnerOf::Plane { needs, .. } = owner.of else {
            continue;
        };
        if !owner.plane_served(config) {
            continue;
        }
        for need in needs {
            let linked = owners.iter().any(|owner| {
                matches!(owner.of, OwnerOf::Capability) && owner.schema.scope == *need
            });
            if !linked {
                bail!(
                    "the Plane `{}` keeps its state with `{need}`, and this build links no store \
                     of it",
                    owner.schema.scope
                );
            }
            needed.push(need);
        }
    }

    Ok(owners
        .iter()
        .filter(|owner| match owner.of {
            OwnerOf::Plane { .. } => owner.plane_served(config),
            OwnerOf::Capability => needed.contains(&owner.schema.scope),
        })
        .copied()
        .collect())
}

impl Owner {
    /// Whether the spaces of `kind` are its Plane's.
    pub(crate) fn keeps(&self, kind: Kind) -> bool {
        matches!(self.of, OwnerOf::Plane { kind: Some(of), .. } if of == kind)
    }

    /// Whether it is a Plane's that `config` serves.
    fn plane_served(&self, config: &Config) -> bool {
        match self.of {
            OwnerOf::Plane { dormant, .. } => {
                plane_enabled(config, self.schema.scope) && !dormant(config)
            }
            OwnerOf::Capability => false,
        }
    }
}

/// The schemas of the Host and of `owners`, the Host first and each owner in its order (`1-architecture/8` The schema, by owner): what a start checks, and what
/// `permguard database` reports and brings to this build's.
pub fn schemas(owners: &[Owner]) -> Vec<Schema> {
    std::iter::once(permguard_host_postgres::SCHEMA)
        .chain(owners.iter().map(|owner| owner.schema))
        .collect()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::config::{BuildSettings, Layers, SETTING_RUNTIME_PLANES};

    use super::*;

    const ADDRESS: &str = "PERMGUARD_TEST_ADDR";

    fn owner(scope: &'static str, of: OwnerOf) -> Owner {
        Owner {
            of,
            schema: Schema {
                scope,
                name: "",
                migrations: &[],
            },
            stores: |_, _| Ok(Stores::default()),
            import: None,
            left: None,
            unpaused: Unpaused::NONE,
            published: None,
        }
    }

    fn plane(scope: &'static str, needs: &'static [&'static str]) -> Owner {
        owner(
            scope,
            OwnerOf::Plane {
                kind: None,
                dormant: never_dormant,
                needs,
            },
        )
    }

    /// `control` needs both capabilities, `audit` one, `authority` none and sleeps without an
    /// address.
    fn linked() -> Vec<Owner> {
        vec![
            owner("sessions", OwnerOf::Capability),
            owner("streams", OwnerOf::Capability),
            owner(
                "authority",
                OwnerOf::Plane {
                    kind: None,
                    dormant: |config| config.setting(ADDRESS).is_none(),
                    needs: &[],
                },
            ),
            plane("control", &["sessions", "streams"]),
            plane("audit", &["streams"]),
        ]
    }

    fn config(settings: &[(&str, &str)]) -> Config {
        Config::from_layers(
            BuildSettings::new("9.9.9", "2026", "Test"),
            [SETTING_RUNTIME_PLANES, ADDRESS],
            Layers::new().with_file(
                settings
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect::<Vec<_>>(),
            ),
        )
        .expect("the settings read")
    }

    fn scopes(settings: &[(&str, &str)]) -> Vec<&'static str> {
        served(&config(settings), &linked())
            .expect("served")
            .iter()
            .map(|owner| owner.schema.scope)
            .collect()
    }

    /// The tables are those of the Planes selected and of the capabilities they need, in the order
    /// the build links them, a capability two Planes need once.
    #[test]
    fn what_is_served_is_the_planes_selected_and_what_they_need() {
        let planes = |names| (SETTING_RUNTIME_PLANES, names);
        assert_eq!(scopes(&[planes("audit")]), ["streams", "audit"]);
        assert_eq!(
            scopes(&[planes("audit, control")]),
            ["sessions", "streams", "control", "audit"]
        );
        assert_eq!(scopes(&[planes("data")]), [] as [&str; 0]);
        assert_eq!(
            scopes(&[]),
            ["sessions", "streams", "control", "audit"],
            "every Plane of the binary that is not dormant"
        );
    }

    /// A Plane selected and given nothing to serve has no table: its module would not open.
    #[test]
    fn a_dormant_plane_is_not_served() {
        let authority = (SETTING_RUNTIME_PLANES, "authority");
        assert_eq!(scopes(&[authority]), [] as [&str; 0]);
        assert_eq!(
            scopes(&[authority, (ADDRESS, "127.0.0.1:8443")]),
            ["authority"]
        );
    }

    /// A Plane whose capability is not linked stops the start, which names both; one that is not
    /// served asks for nothing.
    #[test]
    fn a_capability_a_plane_needs_is_linked_or_the_start_is_refused() {
        let linked = [
            owner("sessions", OwnerOf::Capability),
            plane("control", &["sessions", "streams"]),
            plane("inventory", &[]),
        ];
        let refused = served(&config(&[(SETTING_RUNTIME_PLANES, "control")]), &linked)
            .err()
            .expect("refused")
            .to_string();
        assert!(
            refused.contains("`control`") && refused.contains("`streams`"),
            "{refused}"
        );
        // A Plane of that name is not the capability.
        let named_alike = [plane("control", &["streams"]), plane("streams", &[])];
        assert!(
            served(
                &config(&[(SETTING_RUNTIME_PLANES, "control")]),
                &named_alike
            )
            .is_err()
        );
        served(&config(&[(SETTING_RUNTIME_PLANES, "inventory")]), &linked).expect("served");
    }
}
