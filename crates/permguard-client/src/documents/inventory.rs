// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Inventory Plane publishes, over gRPC.

use serde_json::Value;

use super::{Documents, HealthComponent, Interface, Plane, decoded, health_document, not_on, run};
use permguard_contracts::inventory::v1 as proto;
use permguard_peer_client::failure::Failure;
use permguard_peer_client::grpc::GrpcChannel;

/// The Inventory Plane's documents, over gRPC.
pub(super) struct Published(pub(super) GrpcChannel);

impl Documents for Published {
    fn configuration(&self) -> Result<Value, Failure> {
        let document = run(
            &self.0,
            "GetServerConfiguration",
            proto::inventory_plane_client::InventoryPlaneClient::new(self.0.channel())
                .get_server_configuration(proto::GetServerConfigurationRequest {}),
        )?
        .document_json;
        decoded("document", document.as_bytes())
    }

    fn health(&self) -> Result<Value, Failure> {
        let answer = run(
            &self.0,
            "GetHealth",
            proto::inventory_plane_client::InventoryPlaneClient::new(self.0.channel())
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
        Err(not_on(Plane::Inventory, "streams"))
    }

    fn keys(&self) -> Result<Value, Failure> {
        Err(not_on(Plane::Inventory, "key set"))
    }

    fn status_lists(&self) -> Result<Value, Failure> {
        Err(not_on(Plane::Inventory, "status lists"))
    }

    fn interface(&self, interface: Interface) -> Result<Value, Failure> {
        Err(not_on(Plane::Inventory, interface.id()))
    }
}
