// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Data Plane opens of its own when its Host starts, once for each space it runs in: the
//! streams of the evidence this build keeps.
//!
//! It writes the decision log and the event log, sealed under its `data.attest`, and keeps in its
//! space the history its member side brings from the other Hosts (WP-6.2c2a).

use permguard_host::composition::{Opened, Opening};
use permguard_host::streams::Served;
use permguard_stream::engine::open::PlaneStreams;

/// Opens the streams of the space the Data Plane runs in.
pub fn open(opening: &Opening<'_>) -> anyhow::Result<Opened> {
    let Some(streams) = PlaneStreams::open(opening)? else {
        return Ok(Opened::default());
    };
    let served = Served::default();
    #[cfg(feature = "decision-evidence")]
    let served = decisions(served, &streams, opening)?;
    #[cfg(feature = "event-evidence")]
    let served = events(served, &streams, opening)?;
    Ok(Opened::default().with_streams(served))
}

/// The decision log this Plane writes, and the decisions kept in its space.
#[cfg(feature = "decision-evidence")]
fn decisions(
    served: Served,
    streams: &PlaneStreams<'_>,
    opening: &Opening<'_>,
) -> anyhow::Result<Served> {
    use permguard_decisions::stream::{STREAM, consumer, producer};

    let served = match producer(streams)? {
        Some(decisions) => served.with(STREAM, std::sync::Arc::new(decisions)),
        None => served,
    };
    let consumer = consumer(streams, opening.config.decision_ceiling())?;
    Ok(served.with_consumer(STREAM, std::sync::Arc::new(consumer)))
}

/// The event log this Plane writes, and the history it brings of the ledgers a shared consistency
/// mode names.
#[cfg(feature = "event-evidence")]
fn events(
    served: Served,
    streams: &PlaneStreams<'_>,
    opening: &Opening<'_>,
) -> anyhow::Result<Served> {
    use permguard_events::stream::{STREAM, consumer, producer};

    let served = match producer(streams)? {
        Some(events) => served.with(STREAM, std::sync::Arc::new(events)),
        None => served,
    };
    let consumer = consumer(streams)?;
    Ok(served
        .with_consumer(STREAM, std::sync::Arc::clone(&consumer) as _)
        .with_import(consumer, import_ledgers(opening.config)))
}

/// The ledgers the member side imports (WP-6.2c2a, owner decision of 2026-10-19): `ledgers[]` of
/// the pull configuration, under a shared consistency mode; `None` when there are none. A ledger
/// whose zone or ledger is not an identifier is left out, said once.
#[cfg(feature = "event-evidence")]
fn import_ledgers(config: &permguard_core::Config) -> Option<Vec<permguard_core::authz::Resource>> {
    if !config.events_pull_mode().is_shared() {
        return None;
    }
    let ledgers: Vec<permguard_core::authz::Resource> = config
        .events_pull_ledgers()
        .iter()
        .filter_map(|held| {
            let named = format!(
                "plane/data/tenant/platform/profile/native/zone/{}/ledger/{}",
                held.zone, held.ledger
            );
            match permguard_core::authz::Resource::parse(&named) {
                Ok(resource) => Some(resource),
                Err(error) => {
                    tracing::warn!(
                        event.name = "host.membership.import_ledger_invalid",
                        component = "host",
                        resource = %named,
                        error = %error,
                        "a configured ledger names no resource: it is not imported"
                    );
                    None
                }
            }
        })
        .collect();
    (!ledgers.is_empty()).then_some(ledgers)
}
