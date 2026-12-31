// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Control Plane publishes, over gRPC.

use serde_json::{Map, Value, json};

use super::{
    Documents, HealthComponent, Interface, Plane, decoded, header, health_document, limits, not_on,
    run,
};
use crate::v1 as proto;
use permguard_peer_client::failure::Failure;
use permguard_peer_client::grpc::GrpcChannel;

/// The Control Plane's documents, over gRPC.
pub(super) struct Published(pub(super) GrpcChannel);

impl Documents for Published {
    fn configuration(&self) -> Result<Value, Failure> {
        let document = run(
            &self.0,
            "GetServerConfiguration",
            proto::control_plane_client::ControlPlaneClient::new(self.0.channel())
                .get_server_configuration(proto::GetServerConfigurationRequest {}),
        )?
        .document_json;
        decoded("document", document.as_bytes())
    }

    fn health(&self) -> Result<Value, Failure> {
        let answer = run(
            &self.0,
            "GetHealth",
            proto::control_plane_client::ControlPlaneClient::new(self.0.channel())
                .get_health(proto::GetHealthRequest {}),
        )?;
        Ok(health_document(
            answer.live,
            answer.ready,
            answer.state,
            answer
                .degraded
                .into_iter()
                .map(|held| (held.capability, held.reason))
                .collect(),
            answer
                .components
                .into_iter()
                .map(|held| HealthComponent {
                    component: held.component,
                    kind: held.kind,
                    state: held.state,
                    required: held.required,
                    stalled_since: held.stalled_since,
                    last_success: held.last_success,
                    next_attempt: held.next_attempt,
                    reason: held.reason,
                })
                .collect(),
        ))
    }

    fn streams(&self) -> Result<Value, Failure> {
        let document = run(
            &self.0,
            "GetStreams",
            proto::control_plane_client::ControlPlaneClient::new(self.0.channel())
                .get_streams(proto::GetStreamsRequest {}),
        )?
        .document_json;
        decoded("streams document", document.as_bytes())
    }

    fn keys(&self) -> Result<Value, Failure> {
        decoded(
            "key set",
            &run(
                &self.0,
                "GetKeyRing",
                proto::git_like_store_client::GitLikeStoreClient::new(self.0.channel())
                    .get_key_ring(proto::GetKeyRingRequest {}),
            )?
            .jwks,
        )
    }

    fn status_lists(&self) -> Result<Value, Failure> {
        Err(not_on(Plane::Control, "status lists"))
    }

    fn interface(&self, interface: Interface) -> Result<Value, Failure> {
        match interface {
            Interface::Decisions => decoded(
                "decisions configuration",
                run(
                    &self.0,
                    "GetConfiguration",
                    proto::decision_log_client::DecisionLogClient::new(self.0.channel())
                        .get_configuration(proto::GetDecisionConfigurationRequest {}),
                )?
                .document_json
                .as_bytes(),
            ),
            Interface::Events => Ok(events_document(run(
                &self.0,
                "GetEventConfiguration",
                proto::event_log_client::EventLogClient::new(self.0.channel())
                    .get_event_configuration(proto::GetEventConfigurationRequest {}),
            )?)),
            Interface::Pdp | Interface::Temporal => Err(not_on(Plane::Control, interface.id())),
        }
    }
}

/// `EventLog/GetEventConfiguration`, member for member the REST document.
fn events_document(answer: proto::GetEventConfigurationResponse) -> Value {
    let endpoints = answer.endpoints.unwrap_or_default();
    let offsets = answer.offsets.unwrap_or_default();
    let mut document = Map::new();
    document.insert("interface".to_owned(), json!(answer.r#interface));
    document.insert("store".to_owned(), json!(answer.store));
    document.insert(
        "endpoints".to_owned(),
        json!({ "records": endpoints.records, "record": endpoints.record }),
    );
    document.insert("event_types".to_owned(), json!(answer.event_types));
    document.insert("capabilities".to_owned(), json!(answer.capabilities));
    document.insert(
        "offsets".to_owned(),
        json!({ "api": offsets.api, "format": offsets.format, "editable": offsets.editable }),
    );
    document.insert(
        "producer_classes".to_owned(),
        json!(answer.producer_classes),
    );
    document.insert("filters".to_owned(), json!(answer.filters));
    document.insert("limits".to_owned(), limits(answer.limits));
    header(
        &mut document,
        answer.version,
        answer.component,
        answer.state,
        answer.stage,
        answer.sunset,
    );
    Value::Object(document)
}

#[cfg(test)]
mod tests {
    use super::*;

    use permguard_core::domains::interface;

    #[test]
    fn the_events_configuration_maps_back_member_for_member() {
        let document = events_document(proto::GetEventConfigurationResponse {
            r#interface: interface::EVENTS_NATIVE_V1ALPHA1.to_owned(),
            store: "s-1".to_owned(),
            endpoints: Some(proto::EventEndpoints {
                records: "http://c/records".to_owned(),
                record: "http://c/records/{event_id}".to_owned(),
            }),
            event_types: vec!["permguard.dogwood.event.v1".to_owned()],
            capabilities: vec!["read".to_owned()],
            offsets: Some(proto::EventOffsets {
                api: "opaque".to_owned(),
                format: "base64url".to_owned(),
                editable: false,
            }),
            version: "0.1.32".to_owned(),
            component: "control-plane".to_owned(),
            state: "serving".to_owned(),
            stage: "preview".to_owned(),
            sunset: None,
            limits: [("max_records".to_owned(), 1000)].into_iter().collect(),
            producer_classes: vec!["data-plane".to_owned()],
            filters: vec!["kind".to_owned()],
        });
        assert_eq!(
            document,
            json!({
                "interface": interface::EVENTS_NATIVE_V1ALPHA1,
                "store": "s-1",
                "endpoints": {"records": "http://c/records", "record": "http://c/records/{event_id}"},
                "event_types": ["permguard.dogwood.event.v1"],
                "capabilities": ["read"],
                "offsets": {"api": "opaque", "format": "base64url", "editable": false},
                "producer_classes": ["data-plane"],
                "filters": ["kind"],
                "limits": {"max_records": 1000},
                "version": "0.1.32",
                "component": "control-plane",
                "state": "serving",
                "stage": "preview",
            })
        );
    }
}
