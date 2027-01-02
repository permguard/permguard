// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The streams a Host consumes on the `postgresql-s3` backend: a capability the Planes that
//! receive streams need, never the Host's own (`req-005-plane-isolation.md`). A binary that serves
//! such a Plane links [`OWNER`] beside it.
//!
//! | Module     | What it is                                                                    |
//! | ---------- | ----------------------------------------------------------------------------- |
//! | [`runs`]   | a consumer's runs: its batches and ring statements in the bucket              |
//! | `arrivals` | the batches a consumer acknowledged, relayed between the instances            |
//! | `import`   | what a stopped volume keeps of its consumers                                  |

mod arrivals;
mod import;
pub mod runs;

use std::sync::Arc;

use anyhow::Result;

use permguard_database::Schema;
use permguard_host::backend::Outage;
use permguard_host::composition::ArrivalsRelayed;
use permguard_host_postgres_s3::{Connected, Owner, OwnerOf, Stores, Unpaused, drawn};
use permguard_stream::engine::consumer::store::ConsumerRuns;

use arrivals::PostgresArrivals;

pub use runs::PostgresRuns;

/// The streams, as the backend of a Host composes them.
///
/// Started past a backup's prepare: the runs a member ships and what each is made of. Refreshed: a
/// run's next index (BUG-0206).
pub const OWNER: Owner = Owner {
    of: OwnerOf::Capability,
    schema: SCHEMA,
    stores,
    import: Some(import::stores),
    left: Some(import::left),
    unpaused: Unpaused {
        started: &[
            "permguard_stream_runs",
            "permguard_stream_frames",
            "permguard_stream_shelves",
        ],
        refreshed: &["permguard_stream_runs"],
    },
};

/// Their scope in a deployment's database. Its tables are made by the Host's migrations.
pub const SCHEMA: Schema = Schema {
    scope: "streams",
    name: "",
    migrations: &[],
};

fn stores(connected: &Connected, _outage: &Outage) -> Result<Stores> {
    Ok(Stores {
        planes: vec![Arc::new(consumer_runs(connected))],
        // A consumer's acknowledged batches reach the tails waiting on the others (iteration 04,
        // WP-33.2).
        host: vec![Arc::new(ArrivalsRelayed(Arc::new(PostgresArrivals::new(
            connected.database.clone(),
            drawn()?,
        ))))],
    })
}

/// The runs of each stream consumer, kept under the plane id of the space it lives in, never under
/// its kind, and the name its stream has there.
fn consumer_runs(connected: &Connected) -> ConsumerRuns {
    let connected = connected.clone();
    ConsumerRuns(Box::new(move |place, descriptor| {
        Arc::new(PostgresRuns::new(
            connected.database.clone(),
            connected.bucket.clone(),
            place.plane_id(),
            &place.name_of(&descriptor.stream_type, &descriptor.version.to_string()),
        ))
    }))
}
