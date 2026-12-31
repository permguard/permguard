// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane, as a reader sees it (`req1-iam-community.md` Inventory reads): the
//! partition by region, cluster, Host and space, the infrastructure serving one tenant, and one
//! Host, each under `inventory.read` with the reader's token toward the Inventory Plane. The views
//! are answered as the contract writes them, `contracts/openapi/inventory.json`.

use crate::endpoint::Endpoint;
use crate::failure::Failure;
use crate::http::Client;
use crate::tls::TlsOptions;

/// The Inventory Plane at one address, over REST.
pub struct Inventory {
    client: Client,
    endpoint: Endpoint,
}

fn usage(detail: impl Into<String>) -> Failure {
    Failure {
        class: "validation".to_owned(),
        reason: permguard_core::codes::client::USAGE.to_owned(),
        detail: detail.into(),
        usage: true,
    }
}

/// A path segment or a query value: refused when it would change the path.
fn segment(text: &str) -> Result<String, Failure> {
    if text.is_empty()
        || text.contains(['/', '?', '#', '%', '&'])
        || text.chars().any(char::is_control)
    {
        return Err(usage(format!("`{text}` is not a name")));
    }
    Ok(crate::encode::value(text))
}

/// The client of the Inventory Plane at `url`, its public listener, over `https`.
pub fn client(
    url: &str,
    tls: &TlsOptions,
    narrator: Box<dyn crate::narrate::Narrator>,
) -> Result<Inventory, String> {
    let endpoint = Endpoint::parse(url).map_err(|error| error.to_string())?;
    if endpoint.is_grpc() {
        return Err(format!(
            "{url}: the Inventory Plane is read at the `https` address the Platform Plane publishes"
        ));
    }
    let client = Client::new(
        std::time::Duration::from_secs(30),
        tls.clone(),
        endpoint.is_tls(),
    )
    .map_err(|error| error.to_string())?
    .with_narrator(narrator);
    Ok(Inventory { client, endpoint })
}

impl Inventory {
    /// `GET /inventory/v1/partition[?region=…]`.
    pub fn partition(&self, region: Option<&str>) -> Result<serde_json::Value, Failure> {
        let path = match region {
            Some(region) => format!("/inventory/v1/partition?region={}", segment(region)?),
            None => "/inventory/v1/partition".to_owned(),
        };
        permguard_peer_client::rest::call(&self.client, &self.endpoint, "GET", &path, None)
    }

    /// `GET /inventory/v1/tenants/{tenant}`.
    pub fn tenant(&self, tenant: &str) -> Result<serde_json::Value, Failure> {
        let path = format!("/inventory/v1/tenants/{}", segment(tenant)?);
        permguard_peer_client::rest::call(&self.client, &self.endpoint, "GET", &path, None)
    }

    /// `GET /inventory/v1/hosts/{host_id}`.
    pub fn host(&self, host_id: &str) -> Result<serde_json::Value, Failure> {
        let path = format!("/inventory/v1/hosts/{}", segment(host_id)?);
        permguard_peer_client::rest::call(&self.client, &self.endpoint, "GET", &path, None)
    }
}
