// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit Plane's reads over REST (`contracts/openapi/audit.json`): what `permguard audit`
//! asks, each answer as the contract states it.

use serde_json::Value;

use permguard_peer_client::endpoint::Endpoint;
use permguard_peer_client::failure::Failure;
use permguard_peer_client::http::Client;
use permguard_peer_client::tls::TlsOptions;

/// The Audit Plane at one address.
pub struct AuditClient {
    client: Client,
    endpoint: Endpoint,
}

/// `?name=value&…` of the members given, each value encoded; empty when none is.
fn query(members: &[(&str, Option<String>)]) -> String {
    let pairs: Vec<String> = members
        .iter()
        .filter_map(|(name, value)| {
            value
                .as_ref()
                .map(|value| format!("{name}={}", permguard_peer_client::encode::value(value)))
        })
        .collect();
    if pairs.is_empty() {
        String::new()
    } else {
        format!("?{}", pairs.join("&"))
    }
}

impl AuditClient {
    /// The Audit Plane at `url`, asked over `tls`.
    pub fn new(
        url: &str,
        tls: &TlsOptions,
        narrator: Box<dyn permguard_peer_client::narrate::Narrator>,
    ) -> Result<Self, String> {
        let endpoint = Endpoint::parse(url).map_err(|error| error.to_string())?;
        if endpoint.is_grpc() {
            return Err(format!(
                "`{url}` is a gRPC address: `permguard audit` reads the Audit Plane over REST"
            ));
        }
        let client = Client::new(
            std::time::Duration::from_secs(30),
            tls.clone(),
            endpoint.is_tls(),
        )
        .map_err(|error| error.to_string())?
        .with_narrator(narrator);
        Ok(Self { client, endpoint })
    }

    fn get(&self, path: &str) -> Result<Value, Failure> {
        permguard_peer_client::rest::call(&self.client, &self.endpoint, "GET", path, None)
    }

    /// `GET /audit/v1/tenants/{tenant}/trails`.
    pub fn trails(&self, tenant: &str, page_token: Option<String>) -> Result<Value, Failure> {
        self.get(&format!(
            "/audit/v1/tenants/{}/trails{}",
            permguard_peer_client::encode::value(tenant),
            query(&[("page_token", page_token)])
        ))
    }

    /// `GET /audit/v1/tenants/{tenant}/trails/{trail}/records`.
    pub fn records(
        &self,
        tenant: &str,
        trail: &str,
        filters: &[(&str, Option<String>)],
    ) -> Result<Value, Failure> {
        self.get(&format!(
            "/audit/v1/tenants/{}/trails/{}/records{}",
            permguard_peer_client::encode::value(tenant),
            permguard_peer_client::encode::value(trail),
            query(filters)
        ))
    }

    /// `GET /audit/v1/tenants/{tenant}/trails/{trail}/export`.
    pub fn export(&self, tenant: &str, trail: &str) -> Result<Value, Failure> {
        self.get(&format!(
            "/audit/v1/tenants/{}/trails/{}/export",
            permguard_peer_client::encode::value(tenant),
            permguard_peer_client::encode::value(trail)
        ))
    }

    /// `GET /audit/v1/tenants/{tenant}/records`.
    pub fn query(
        &self,
        tenant: &str,
        filters: &[(&str, Option<String>)],
    ) -> Result<Value, Failure> {
        self.get(&format!(
            "/audit/v1/tenants/{}/records{}",
            permguard_peer_client::encode::value(tenant),
            query(filters)
        ))
    }

    /// `GET /audit/v1/recovery/hosts/{host_id}`: every trail of that Host's Authority Plane space,
    /// to the recovery principal whose certificate this client shows, with no token (D-892).
    pub fn recovery_export(&self, host_id: &str) -> Result<Value, Failure> {
        self.get(&format!(
            "/audit/v1/recovery/hosts/{}",
            permguard_peer_client::encode::value(host_id)
        ))
    }

    /// `GET /audit/v1/hosts`, or one Host's.
    pub fn hosts(
        &self,
        host_id: Option<&str>,
        page_token: Option<String>,
    ) -> Result<Value, Failure> {
        match host_id {
            Some(host_id) => self.get(&format!(
                "/audit/v1/hosts/{}",
                permguard_peer_client::encode::value(host_id)
            )),
            None => self.get(&format!(
                "/audit/v1/hosts{}",
                query(&[("page_token", page_token)])
            )),
        }
    }
}
