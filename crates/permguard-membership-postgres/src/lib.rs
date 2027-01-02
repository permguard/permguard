// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The memberships of a Host's spaces on the `postgresql-s3` backend: a capability the Planes that
//! coordinate members need, never the Host's own (`req-005-plane-isolation.md`). A binary that
//! serves such a Plane links [`OWNER`] beside it.
//!
//! | Module            | What it is                                                                 |
//! | ----------------- | -------------------------------------------------------------------------- |
//! | [`members`]       | a space's side of its memberships: their journal, its views, its documents |
//! | [`sessions`]      | the open task sessions of every instance                                   |
//! | [`space_secrets`] | the sealed secrets of each space, by tenant                                |
//! | `hints`           | the hints of the watches, relayed between the instances                    |
//! | `import`          | what a stopped volume keeps of them                                        |

mod hints;
mod import;
pub mod members;
pub mod sessions;
pub mod space_secrets;

use std::sync::Arc;

use anyhow::Result;

use permguard_database::{Migration, Schema};
use permguard_host::backend::Outage;
use permguard_host::membership::store::{MemberStore as _, SharedMembers};
use permguard_host::membership::task::SharedSessions;
use permguard_host::secrets::SharedSecrets;
use permguard_host::standing::SharedEntries;
use permguard_host::tasks::watch::Relayed;
use permguard_host_postgres_s3::{Connected, InPart, Owner, OwnerOf, Stores, Unpaused, drawn};

use hints::PostgresRelay;
use members::PostgresMembers;
use sessions::PostgresSessions;
use space_secrets::PostgresSpaceSecrets;

/// The memberships, as the backend of a Host composes them.
///
/// Left out of a backup's inventory: the open task sessions, which the instances that run hold. Of
/// the documents, those a coordinator keeps of its members at work are written past a backup's
/// barrier, a closed list of kinds ([`refreshed_as`]).
///
/// [`refreshed_as`]: permguard_host::membership::store::Doc::refreshed_as
pub const OWNER: Owner = Owner {
    of: OwnerOf::Capability,
    schema: SCHEMA,
    stores,
    import: Some(import::stores),
    left: None,
    unpaused: Unpaused {
        left_out: &["permguard_task_sessions"],
        in_part: &[InPart {
            table: "permguard_member_documents",
            refreshed: members::refreshed,
        }],
        ..Unpaused::NONE
    },
    published: None,
};

/// Their steps, from 1 with no gap. A step is never edited once released: a change is a new
/// version.
pub const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "the memberships",
    statements: include_str!("../migrations/db/0001_memberships.sql"),
}];

/// Their tables in a deployment's database.
pub const SCHEMA: Schema = Schema {
    scope: "memberships",
    name: "",
    migrations: MIGRATIONS,
};

/// What the Host and its parts are given, each store made for a space by its plane id; no Plane is
/// given any of it (SEC-018).
fn stores(connected: &Connected, _outage: &Outage) -> Result<Stores> {
    let database = &connected.database;
    let members = {
        let database = database.clone();
        move |plane_id| PostgresMembers::new(database.clone(), plane_id)
    };
    let entries = members.clone();
    let (sessions, secrets) = (database.clone(), database.clone());

    Ok(Stores::of_the_host(vec![
        Arc::new(SharedMembers {
            space: Box::new(move |plane_id| Arc::new(members(plane_id))),
        }),
        // The same entries, for a Host that composes nothing that reads its memberships.
        Arc::new(SharedEntries(Box::new(move |plane_id| {
            entries(plane_id)
                .entries()
                .map_err(|error| error.to_string())
        }))),
        // The task sessions every instance holds, for the clone alarm (WP-28.4).
        Arc::new(SharedSessions(Arc::new(move |plane_id| {
            Arc::new(PostgresSessions::new(sessions.clone(), plane_id)) as _
        }))),
        // Each space's secrets, its tenants' zone roots and delivered keys, sealed for this Host.
        Arc::new(SharedSecrets {
            space: Box::new(move |sealer, plane_id| {
                Arc::new(PostgresSpaceSecrets::new(secrets.clone(), sealer, plane_id))
            }),
        }),
        // The hints this instance publishes reach the watches the others hold (WP-28.4).
        Arc::new(Relayed(Arc::new(PostgresRelay {
            database: database.clone(),
            origin: drawn()?,
        }))),
    ]))
}

#[cfg(test)]
mod tests {
    use super::SCHEMA;

    #[test]
    fn the_memberships_tables_are_well_formed() {
        assert!(SCHEMA.well_formed());
        assert_eq!(SCHEMA.scope, "memberships");
        assert_eq!(SCHEMA.known(), 1);
    }
}
