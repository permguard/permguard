// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `GET /host/v1/status`: the phase of the Host, every Plane and every service, with reasons
//! and `stalled_since`, the assurance profile the volume runs under and whether the listener
//! serves peer sessions. Under `lifecycle.read`.
//!
//! The members that may be absent are always present and `null` when they are: both transports
//! render the same document, and the cross-transport vectors compare them byte for byte.

use serde::{Deserialize, Serialize};

use permguard_core::authz::{Actor, operations};
use permguard_core::lifecycle::{ComponentReport, Degraded, HOST};

use super::{HostApi, Refusal};

/// The assurance block (WP-2.8): the profile, how it is enforced, the higher controls added and
/// the relaxations in force; the same block the process discovery document publishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assurance {
    /// `development`, `production` or `regulated`.
    pub profile: String,
    /// Always `local`: the Host enforces its profile, it does not attest it.
    pub enforcement: String,
    /// Controls of a higher profile the deployment switched on.
    pub added_controls: Vec<String>,
    /// Relaxations the values in force amount to, each one the profile permits.
    pub relaxations: Vec<String>,
}

impl Assurance {
    /// The block from the core's report.
    pub fn of(report: &permguard_core::assurance::AssuranceReport) -> Self {
        Self {
            profile: report.profile.to_owned(),
            enforcement: report.enforcement.to_owned(),
            added_controls: report
                .added_controls
                .iter()
                .map(|c| (*c).to_owned())
                .collect(),
            relaxations: report.relaxations.iter().map(|r| (*r).to_owned()).collect(),
        }
    }
}

/// One capability served without its backing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradedView {
    pub capability: String,
    pub reason: String,
}

impl From<Degraded> for DegradedView {
    fn from(degraded: Degraded) -> Self {
        Self {
            capability: degraded.capability,
            reason: degraded.reason,
        }
    }
}

/// One component of the process, as the health document reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentView {
    pub component: String,
    pub kind: String,
    pub state: String,
    pub required: bool,
    pub stalled_since: Option<String>,
    pub last_success: Option<String>,
    pub next_attempt: Option<String>,
    pub reason: Option<String>,
}

impl From<ComponentReport> for ComponentView {
    fn from(report: ComponentReport) -> Self {
        Self {
            component: report.component,
            kind: report.kind.to_owned(),
            state: report.state.to_owned(),
            required: report.required,
            stalled_since: report.stalled_since,
            last_success: report.last_success,
            next_attempt: report.next_attempt,
            reason: report.reason,
        }
    }
}

/// What the status route answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusView {
    pub live: bool,
    pub ready: bool,
    /// The Host's phase.
    pub state: String,
    pub degraded: Vec<DegradedView>,
    pub components: Vec<ComponentView>,
    pub assurance: Assurance,
    /// Whether the listener serves peer Host sessions (WP-2.3).
    pub peer_sessions: super::sessions::PeerSessionsView,
    /// Every listener of the process, sorted by name, and what it demands of its clients
    /// (WP-2.11).
    pub listeners: Vec<ListenerView>,
    /// Where the volume stands (TS-5): its qualification and evidence id, `null` before Bootstrap
    /// qualified it; the compatibility mode is published here, as the storage document requires.
    pub storage: Option<StorageView>,
}

/// The volume's qualification as `host status` publishes it (TS-5): nothing about the provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageView {
    /// `qualified`, `compatibility_mode` or `unqualified`.
    pub qualification: String,
    /// The evidence id of a qualified volume; present even when null.
    pub evidence: Option<String>,
}

/// One listener of the process (WP-2.11): never its address, certificate or peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerView {
    pub name: String,
    /// `host`, `plane_public` or `telemetry`.
    pub class: String,
    /// `none`, `tls`, `mutual_tls` or `upstream_tls`.
    pub authentication: String,
    pub client_allow: bool,
    /// `1.2` or `1.3` when the process serves TLS on it; present even when null, as every member
    /// of the status document is.
    #[serde(default)]
    pub tls_min_version: Option<String>,
}

impl From<&permguard_core::ListenerReport> for ListenerView {
    fn from(report: &permguard_core::ListenerReport) -> Self {
        Self {
            name: report.name.clone(),
            class: report.class.as_str().to_owned(),
            authentication: report.authentication.as_str().to_owned(),
            client_allow: report.client_allow,
            tls_min_version: report.tls_min_version.map(ToOwned::to_owned),
        }
    }
}

impl HostApi {
    /// `GET /host/v1/status`.
    pub fn status(&self, actor: &Actor) -> Result<StatusView, Refusal> {
        let _admitted = self.admit(actor, operations::LIFECYCLE_READ)?;
        Ok(self.status_view())
    }

    /// The status document, once the caller is admitted.
    fn status_view(&self) -> StatusView {
        let lifecycle = self.health.lifecycle();
        let report = lifecycle.report(HOST);
        // What the process serves without: the Host's own capabilities, then every Plane's and
        // service's, which their own `/health` reports and an operator reads here (BUG-0426),
        // then every ring whose prepublished key is held back past its window (BUG-0439), then
        // every required task of a member past its offline grace (BUG-0437).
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
            .map(Into::into)
            .chain(self.keys.rings().iter().filter_map(|ring| {
                let held = ring.held_activation()?;
                Some(DegradedView {
                    capability: format!("keys.{}.activation", ring.id()),
                    reason: format!(
                        "a prepublished key of epoch {} is due since {} and waits for the \
                         membership(s) {} to pin it: the active key goes on signing",
                        held.epoch,
                        permguard_core::time::to_rfc3339(
                            i64::try_from(held.due_at).unwrap_or(i64::MAX)
                        ),
                        held.waiting.join(", ")
                    ),
                })
            }))
            // Then every required task of a membership this Host holds as a member that stands
            // past its lease and its offline grace (BUG-0437).
            .chain(self.offline_tasks().into_iter().map(|offline| {
                let membership = crate::identity::record::uuid_text(&offline.membership_id);
                let what = if offline.task_type == crate::membership::record::TaskType::PolicyMirror
                {
                    "what it mirrors is not served"
                } else {
                    "it takes no remote action"
                };
                DegradedView {
                    capability: format!("membership.{membership}.{}", offline.task_id),
                    reason: format!(
                        "the required task `{}` ({}) of membership {membership} is offline since \
                         {}: its coordinator has not leased it within the offline grace its lease \
                         policy signs (`offline_grace_seconds` {}), and {what} until a session \
                         leases it again",
                        offline.task_id,
                        offline.task_type.as_str(),
                        permguard_core::time::to_rfc3339(
                            i64::try_from(offline.grace_until).unwrap_or(i64::MAX)
                        ),
                        offline.offline_grace_seconds
                    ),
                }
            }))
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

    #[test]
    fn the_status_names_the_host_phase_and_is_gated() {
        let api = facade("status");
        let status = api.status(&admin()).expect("the administrator reads it");
        assert_eq!(status.assurance.profile, "development");
        // WP-2.3: whether the listener serves peer sessions, `reason` present even when null.
        assert_eq!(
            status.peer_sessions,
            super::super::sessions::PeerSessionsView {
                served: false,
                reason: Some("no_listener".to_owned())
            }
        );
        // WP-2.11: every listener the composition names, as it names it.
        assert_eq!(
            status.listeners,
            vec![ListenerView {
                name: "host-api".to_owned(),
                class: "host".to_owned(),
                authentication: "mutual_tls".to_owned(),
                client_allow: true,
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
