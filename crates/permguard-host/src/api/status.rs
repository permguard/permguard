// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `GET /host/v1/status`: the phase of the Host, every Plane and every service, with reasons
//! and `stalled_since`, the assurance profile the volume runs under and whether the listener
//! serves peer sessions. Under `lifecycle.read`.
//!
//! The members that may be absent are always present and `null` when they are: both transports
//! render the same document, and the cross-transport vectors compare them byte for byte.

use permguard_host_core::operations::host::{StatusView, StorageView};
use std::sync::Arc;

use permguard_core::authz::{Actor, operations};
use permguard_core::lifecycle::{Degraded, HOST};

use super::{HostApi, Refusal};

/// What a capability of the whole Host serves without, asked at every status: what the lifecycle
/// does not hold, since it changes with the time alone.
pub type DegradedSource = Arc<dyn Fn() -> Vec<Degraded> + Send + Sync>;

impl HostApi {
    /// `GET /host/v1/status`.
    pub fn status(&self, actor: &Actor) -> Result<StatusView, Refusal> {
        let _admitted = self.admit_host(actor, operations::LIFECYCLE_READ)?;
        Ok(self.status_view())
    }

    /// The status document, once the caller is admitted.
    fn status_view(&self) -> StatusView {
        let lifecycle = self.health.lifecycle();
        let report = lifecycle.report(HOST);
        // What the process serves without: the Host's own capabilities, then every Plane's and
        // service's, which their own `/health` reports and an operator reads here (BUG-0426).
        let degraded = report
            .degraded
            .into_iter()
            .chain(
                lifecycle
                    .components()
                    .into_iter()
                    .filter(|component| component.name != HOST)
                    .flat_map(|component| component.degraded),
            )
            // Then what its capabilities name themselves, as they stand now.
            .chain(
                self.parts()
                    .filter_map(|part| part.degraded.as_ref())
                    .flat_map(|source| source()),
            )
            .map(Into::into)
            .collect();
        StatusView {
            live: self.health.is_live(),
            ready: self.health.is_ready(),
            state: report.state.to_owned(),
            degraded,
            components: report.components.into_iter().map(Into::into).collect(),
            assurance: self.assurance.clone(),
            peer_sessions: self.peer_sessions(),
            listeners: self.listeners.iter().map(Into::into).collect(),
            storage: self.health.lifecycle().storage().map(|report| StorageView {
                qualification: report.qualification,
                evidence: report.evidence,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::api::testing::{actor, admin, facade};
    use permguard_host_core::operations::host::{DegradedView, ListenerView};

    #[test]
    fn the_status_names_the_host_phase_and_is_gated() {
        let api = facade("status");
        let status = api.status(&admin()).expect("the administrator reads it");
        assert_eq!(status.assurance.profile, "development");
        // WP-2.3: whether the listener serves peer sessions, `reason` present even when null.
        assert_eq!(
            status.peer_sessions,
            permguard_host_core::operations::host::PeerSessionsView {
                served: false,
                reason: Some("no_listener".to_owned())
            }
        );
        // WP-2.11: every listener the composition names, as it names it.
        assert_eq!(
            status.listeners,
            vec![ListenerView {
                name: "operations-api".to_owned(),
                class: "operations".to_owned(),
                authentication: "mutual_tls".to_owned(),
                tls_min_version: Some("1.3".to_owned()),
            }]
        );
        assert!(status.components.iter().any(|c| c.component == HOST));
        assert_eq!(status.state, status.components[0].state);
        let json = serde_json::to_value(&status).expect("serializes");
        assert!(
            json["components"][0].get("stalled_since").is_some(),
            "absent members are present and null: {json}"
        );
        let refused = api
            .status(&actor("spiffe://acme/reader"))
            .expect_err("no grant");
        assert!(matches!(refused, Refusal::Denied(_)));
    }

    /// BUG-0426: what a Plane serves without is in the Host's status, beside what the Host
    /// serves without, and leaves it once restored.
    #[test]
    fn the_status_names_what_every_plane_serves_without() {
        let api = facade("status-degraded");
        let lifecycle = api.health.lifecycle();
        lifecycle.enter(
            "data",
            permguard_core::lifecycle::Kind::Plane,
            true,
            permguard_core::lifecycle::Phase::Serving,
        );
        lifecycle.degrade("data", "mirrors:host:01a2", "past `mirrors.expire_after`");
        lifecycle.hold_as("decisions", "decisions.recordable", "spool_full");

        let status = api.status(&admin()).expect("the administrator reads it");
        assert_eq!(
            status.degraded,
            vec![
                DegradedView {
                    capability: "decisions.recordable".to_owned(),
                    reason: "spool_full".to_owned(),
                },
                DegradedView {
                    capability: "mirrors:host:01a2".to_owned(),
                    reason: "past `mirrors.expire_after`".to_owned(),
                },
            ]
        );

        lifecycle.restore("data", "mirrors:host:01a2");
        let status = api.status(&admin()).expect("the administrator reads it");
        assert_eq!(status.degraded.len(), 1, "{:?}", status.degraded);
    }
}
