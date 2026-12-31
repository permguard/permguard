// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Data Plane publishes, over gRPC.

use serde_json::{Map, Value, json};

use super::{
    Documents, HealthComponent, Interface, Plane, decoded, header, health_document, limits, not_on,
    run,
};
use crate::pdp_v1 as proto;
use permguard_peer_client::failure::Failure;
use permguard_peer_client::grpc::GrpcChannel;

/// The Data Plane's documents, over gRPC.
pub(super) struct Published(pub(super) GrpcChannel);

impl Documents for Published {
    fn configuration(&self) -> Result<Value, Failure> {
        let document = run(
            &self.0,
            "GetServerConfiguration",
            proto::data_plane_client::DataPlaneClient::new(self.0.channel())
                .get_server_configuration(proto::GetServerConfigurationRequest {}),
        )?
        .document_json;
        decoded("document", document.as_bytes())
    }

    fn health(&self) -> Result<Value, Failure> {
        let answer = run(
            &self.0,
            "GetHealth",
            proto::data_plane_client::DataPlaneClient::new(self.0.channel())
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
            proto::data_plane_client::DataPlaneClient::new(self.0.channel())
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
                "GetKeys",
                proto::data_plane_client::DataPlaneClient::new(self.0.channel())
                    .get_keys(proto::GetKeysRequest {}),
            )?
            .jwks,
        )
    }

    fn status_lists(&self) -> Result<Value, Failure> {
        Err(not_on(Plane::Data, "status lists"))
    }

    fn interface(&self, interface: Interface) -> Result<Value, Failure> {
        match interface {
            Interface::Pdp => Ok(pdp_document(run(&self.0,
                "GetConfiguration",
                proto::policy_decision_point_client::PolicyDecisionPointClient::new(self.0.channel())
                    .get_configuration(proto::GetConfigurationRequest {}),
            )?)),
            Interface::Temporal => Ok(temporal_document(
                run(&self.0,
                    "GetTemporalConfiguration",
                    proto::temporal_policy_decision_point_client::TemporalPolicyDecisionPointClient::new(self.0.channel())
                    .get_temporal_configuration(proto::GetTemporalConfigurationRequest {}),
                )?,
            )),
            Interface::Decisions | Interface::Events => Err(not_on(Plane::Data, interface.id())),
        }
    }
}

fn store_scope(scope: Option<proto::StoreScope>) -> Value {
    let scope = scope.unwrap_or_default();
    json!({
        "in": scope.r#in,
        "zone": scope.zone,
        "ledger": scope.ledger,
        "profile": scope.profile,
    })
}

/// `PolicyDecisionPoint/GetConfiguration`, member for member the REST document.
fn pdp_document(answer: proto::GetConfigurationResponse) -> Value {
    let endpoints = answer.endpoints.unwrap_or_default();
    let signing = answer.response_signing.unwrap_or_default();
    let mut document = Map::new();
    document.insert("interface".to_owned(), json!(answer.r#interface));
    document.insert("pdp".to_owned(), json!(answer.pdp));
    document.insert(
        "endpoints".to_owned(),
        json!({ "evaluation": endpoints.evaluation, "evaluations": endpoints.evaluations }),
    );
    document.insert("capabilities".to_owned(), json!(answer.capabilities));
    document.insert("store_scope".to_owned(), store_scope(answer.store_scope));
    document.insert("limits".to_owned(), limits(answer.limits));
    // `optional` carries its lifetime and skew; `disabled` its state alone, as REST tags it.
    document.insert(
        "response_signing".to_owned(),
        if signing.state == "optional" {
            json!({
                "state": signing.state,
                "validity_seconds": signing.validity_seconds,
                "clock_skew_seconds": signing.clock_skew_seconds,
            })
        } else {
            json!({ "state": signing.state })
        },
    );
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

/// `TemporalPolicyDecisionPoint/GetTemporalConfiguration`, member for member the REST document.
fn temporal_document(answer: proto::GetTemporalConfigurationResponse) -> Value {
    let endpoints = answer.endpoints.unwrap_or_default();
    let mut document = Map::new();
    document.insert("interface".to_owned(), json!(answer.r#interface));
    document.insert("pdp".to_owned(), json!(answer.pdp));
    document.insert(
        "endpoints".to_owned(),
        json!({ "submission": endpoints.submission }),
    );
    document.insert("event_types".to_owned(), json!(answer.event_types));
    document.insert("capabilities".to_owned(), json!(answer.capabilities));
    document.insert("store_scope".to_owned(), store_scope(answer.store_scope));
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

    use std::collections::HashMap;

    use permguard_core::domains::interface;

    #[test]
    fn the_pdp_configuration_maps_back_its_signing_as_rest_tags_it() {
        let answer = |signing: proto::ResponseSigning, sunset: Option<&str>| {
            pdp_document(proto::GetConfigurationResponse {
                r#interface: interface::PDP_NATIVE_V1.to_owned(),
                pdp: "p-1".to_owned(),
                endpoints: Some(proto::Endpoints {
                    evaluation: "http://d/eval".to_owned(),
                    evaluations: "http://d/evals".to_owned(),
                }),
                capabilities: vec![],
                store_scope: Some(proto::StoreScope {
                    r#in: "path".to_owned(),
                    zone: "z".to_owned(),
                    ledger: "l".to_owned(),
                    profile: "default".to_owned(),
                }),
                version: "0.1.32".to_owned(),
                component: "data-plane".to_owned(),
                state: "serving".to_owned(),
                stage: "deprecated".to_owned(),
                sunset: sunset.map(str::to_owned),
                limits: [("max_evaluations".to_owned(), 64)].into_iter().collect(),
                response_signing: Some(signing),
            })
        };
        let optional = answer(
            proto::ResponseSigning {
                state: "optional".to_owned(),
                validity_seconds: 300,
                clock_skew_seconds: 30,
            },
            Some("2027-06-30T00:00:00Z"),
        );
        assert_eq!(
            optional["response_signing"],
            json!({"state": "optional", "validity_seconds": 300, "clock_skew_seconds": 30})
        );
        assert_eq!(optional["sunset"], "2027-06-30T00:00:00Z");
        assert_eq!(
            optional["store_scope"],
            json!({"in": "path", "zone": "z", "ledger": "l", "profile": "default"})
        );
        let disabled = answer(
            proto::ResponseSigning {
                state: "disabled".to_owned(),
                ..proto::ResponseSigning::default()
            },
            None,
        );
        assert_eq!(disabled["response_signing"], json!({"state": "disabled"}));
        assert!(disabled.get("sunset").is_none(), "no sunset, no member");
    }

    #[test]
    fn the_temporal_configuration_maps_back_member_for_member() {
        let document = temporal_document(proto::GetTemporalConfigurationResponse {
            r#interface: interface::PDP_TEMPORAL_V1ALPHA1.to_owned(),
            pdp: "p-1".to_owned(),
            endpoints: Some(proto::TemporalEndpoints {
                submission: "http://d/submit".to_owned(),
            }),
            event_types: vec!["permguard.dogwood.event.v1".to_owned()],
            capabilities: vec![],
            store_scope: None,
            version: "0.1.32".to_owned(),
            component: "data-plane".to_owned(),
            state: "serving".to_owned(),
            stage: "preview".to_owned(),
            sunset: None,
            limits: HashMap::new(),
        });
        assert_eq!(
            document["endpoints"],
            json!({"submission": "http://d/submit"})
        );
        assert_eq!(document["limits"], json!({}));
        assert_eq!(
            document["store_scope"],
            json!({"in": "", "zone": "", "ledger": "", "profile": ""})
        );
    }
}
