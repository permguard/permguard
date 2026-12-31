// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Control Plane says of itself over gRPC.

use super::{Degraded, GrpcChannel, PlaneHealth, PlaneInfo, in_time};
use crate::v1 as proto;
use proto::control_plane_client::ControlPlaneClient;

/// What the Control Plane says it is and how it is (`GetInfo`, then `GetHealth`), each answered
/// within `within` (TC-1): `inspect` over gRPC reads them where it reads `/version` and
/// `/health` over HTTP.
pub fn probe_control_plane(
    channel: &GrpcChannel,
    within: std::time::Duration,
) -> Result<(PlaneInfo, Result<PlaneHealth, tonic::Status>), tonic::Status> {
    let mut client = ControlPlaneClient::new(channel.channel());
    let info = channel.run(
        "GetInfo",
        in_time(within, client.get_info(proto::GetInfoRequest {})),
    )?;
    let health = channel
        .run(
            "GetHealth",
            in_time(within, client.get_health(proto::GetHealthRequest {})),
        )
        .map(|health| PlaneHealth {
            live: health.live,
            ready: health.ready,
            host_reason: health
                .components
                .iter()
                .find(|component| component.component == "host")
                .and_then(|host| host.reason.clone()),
            degraded: health
                .degraded
                .into_iter()
                .map(|degraded| Degraded {
                    capability: degraded.capability,
                    reason: degraded.reason,
                })
                .collect(),
            state: health.state,
        });
    Ok((
        PlaneInfo {
            plane: info.plane,
            product: info.product,
            version: info.version,
            commit: info.commit,
        },
        health,
    ))
}

/// The Control Plane's discovery document, or the status that refused it.
#[cfg(feature = "notp")]
pub(super) fn discovery(channel: &GrpcChannel) -> Result<String, tonic::Status> {
    channel
        .run(
            "GetServerConfiguration",
            ControlPlaneClient::new(channel.channel())
                .get_server_configuration(proto::GetServerConfigurationRequest {}),
        )
        .map(|answer| answer.document_json)
}
