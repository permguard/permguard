// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Authority Plane publishes, over gRPC.

use serde_json::{Value, json};

use super::{Documents, HealthComponent, Interface, Plane, decoded, health_document, not_on, run};
use crate::authority_v1 as proto;
use permguard_peer_client::failure::Failure;
use permguard_peer_client::grpc::GrpcChannel;

/// The Authority Plane's documents, over gRPC.
pub(super) struct Published(pub(super) GrpcChannel);

impl Documents for Published {
    fn configuration(&self) -> Result<Value, Failure> {
        let document = run(
            &self.0,
            "GetServerConfiguration",
            proto::authority_plane_client::AuthorityPlaneClient::new(self.0.channel())
                .get_server_configuration(proto::GetServerConfigurationRequest {}),
        )?
        .document_json;
        decoded("document", document.as_bytes())
    }

    fn health(&self) -> Result<Value, Failure> {
        let answer = run(
            &self.0,
            "GetHealth",
            proto::authority_plane_client::AuthorityPlaneClient::new(self.0.channel())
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
        Err(not_on(Plane::Authority, "streams"))
    }

    fn keys(&self) -> Result<Value, Failure> {
        decoded(
            "key set",
            run(
                &self.0,
                "GetKeys",
                proto::token_service_client::TokenServiceClient::new(self.0.channel())
                    .get_keys(proto::GetKeysRequest {}),
            )?
            .jwks_json
            .as_bytes(),
        )
    }

    fn status_lists(&self) -> Result<Value, Failure> {
        let lists = run(
            &self.0,
            "ListStatusLists",
            proto::token_service_client::TokenServiceClient::new(self.0.channel())
                .list_status_lists(proto::ListStatusListsRequest {}),
        )?
        .lists;
        Ok(json!({ "lists": lists }))
    }

    fn interface(&self, interface: Interface) -> Result<Value, Failure> {
        Err(not_on(Plane::Authority, interface.id()))
    }
}
