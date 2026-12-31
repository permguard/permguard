// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A plane's own documents, over either transport (owner decision of 2026-11-15).
//!
//! What a client reads to find its way around a plane: the plane's document, its health, its
//! streams, its keys, the Authority Plane's status lists, and each interface's configuration; of
//! the Audit and Inventory Planes, their document and their health alone. One URL, and its
//! scheme is the transport, as everywhere here: REST reads the paths the contracts fix, gRPC calls
//! the methods the same contracts pair with them (`contracts/endpoints.csv`).
//!
//! A document gRPC carries as `document_json`, or as JSON bytes, is the REST document itself; the
//! three configurations it carries as fields are mapped back member for member, so a caller holds
//! the same JSON whichever transport carried it. The process registry is not here: it is REST on
//! the Server Host listener by contract, and names each plane's `grpc_endpoint`, which is the URL a
//! client speaking gRPC alone gives this module.
//!
//! A build reads the documents of the Planes whose surfaces it selects, and refuses another's by
//! name, the same over both transports.

// An import one transport alone uses is idle in a build that carries the other alone.
#![cfg_attr(not(all(feature = "http", feature = "grpc")), allow(unused_imports))]

#[cfg(all(feature = "grpc", any(feature = "control", feature = "data")))]
use std::collections::HashMap;

use serde_json::{Map, Value, json};

use crate::endpoint::Endpoint;
use crate::failure::Failure;
#[cfg(feature = "grpc")]
use crate::grpc::GrpcChannel;
#[cfg(feature = "http")]
use crate::http::Client;
use crate::tls::TlsOptions;
use permguard_core::domains::interface;
#[cfg(feature = "http")]
use permguard_peer_client::rest::call;

#[cfg(all(feature = "grpc", feature = "audit"))]
mod audit;
#[cfg(all(feature = "grpc", feature = "authority"))]
mod authority;
#[cfg(all(feature = "grpc", feature = "control"))]
mod control;
#[cfg(all(feature = "grpc", feature = "data"))]
mod data;
#[cfg(all(feature = "grpc", feature = "inventory"))]
mod inventory;

/// Which plane a URL reaches: each answers on its own gRPC services.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plane {
    Control,
    Data,
    Authority,
    Audit,
    Inventory,
}

impl Plane {
    /// The plane a document's public name names: `control-plane`, `data-plane`,
    /// `authority-plane`, `audit-plane`, `inventory-plane`.
    pub fn of_name(name: &str) -> Option<Self> {
        match name {
            "control-plane" => Some(Self::Control),
            "data-plane" => Some(Self::Data),
            "authority-plane" => Some(Self::Authority),
            "audit-plane" => Some(Self::Audit),
            "inventory-plane" => Some(Self::Inventory),
            _ => None,
        }
    }

    /// Its public name.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Control => "control-plane",
            Self::Data => "data-plane",
            Self::Authority => "authority-plane",
            Self::Audit => "audit-plane",
            Self::Inventory => "inventory-plane",
        }
    }

    /// Whether this build has a surface of it.
    const fn in_this_build(self) -> bool {
        match self {
            Self::Control => cfg!(feature = "control"),
            Self::Data => cfg!(feature = "data"),
            Self::Authority => cfg!(feature = "authority"),
            Self::Audit => cfg!(feature = "audit"),
            Self::Inventory => cfg!(feature = "inventory"),
        }
    }

    /// Where it publishes its key set; the Audit and Inventory Planes publish none.
    #[cfg(feature = "http")]
    const fn keys_path(self) -> Option<&'static str> {
        match self {
            Self::Control => Some("/control-plane/v1/keys"),
            Self::Data => Some("/data-plane/v1/keys"),
            Self::Authority => Some(permguard_authority_contract::paths::KEYS),
            Self::Audit | Self::Inventory => None,
        }
    }

    /// Whether it lists evidence streams: the Control and Data Planes alone.
    #[cfg(feature = "http")]
    const fn has_streams(self) -> bool {
        matches!(self, Self::Control | Self::Data)
    }
}

/// An interface whose configuration a plane publishes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interface {
    /// `permguard.api.decisions.native.v1`, on the Control Plane.
    Decisions,
    /// `permguard.api.events.native.v1alpha1`, on the Control Plane.
    Events,
    /// `permguard.api.pdp.native.v1`, on the Data Plane.
    Pdp,
    /// `permguard.api.pdp.temporal.v1alpha1`, on the Data Plane.
    Temporal,
}

impl Interface {
    /// The interface an identifier names.
    pub fn of_id(id: &str) -> Option<Self> {
        match id {
            interface::DECISIONS_NATIVE_V1 => Some(Self::Decisions),
            interface::EVENTS_NATIVE_V1ALPHA1 => Some(Self::Events),
            interface::PDP_NATIVE_V1 => Some(Self::Pdp),
            interface::PDP_TEMPORAL_V1ALPHA1 => Some(Self::Temporal),
            _ => None,
        }
    }

    /// Its identifier.
    pub const fn id(self) -> &'static str {
        match self {
            Self::Decisions => interface::DECISIONS_NATIVE_V1,
            Self::Events => interface::EVENTS_NATIVE_V1ALPHA1,
            Self::Pdp => interface::PDP_NATIVE_V1,
            Self::Temporal => interface::PDP_TEMPORAL_V1ALPHA1,
        }
    }

    /// The plane that publishes it.
    pub const fn plane(self) -> Plane {
        match self {
            Self::Decisions | Self::Events => Plane::Control,
            Self::Pdp | Self::Temporal => Plane::Data,
        }
    }

    #[cfg(feature = "http")]
    const fn path(self) -> &'static str {
        match self {
            Self::Decisions => "/.well-known/permguard-decisions-native-v1-configuration",
            Self::Events => "/.well-known/permguard-events-native-v1alpha1-configuration",
            Self::Pdp => "/.well-known/permguard-pdp-v1-configuration",
            Self::Temporal => "/.well-known/permguard-pdp-temporal-v1alpha1-configuration",
        }
    }
}

/// A plane's documents, over the transport its URL names.
pub trait Documents {
    /// `GET /.well-known/server-configuration`, `<Plane>/GetServerConfiguration`.
    fn configuration(&self) -> Result<Value, Failure>;
    /// `GET /health`, `<Plane>/GetHealth`: whether it is live and ready, its phase, what is
    /// degraded and every component.
    fn health(&self) -> Result<Value, Failure>;
    /// `GET /streams/v1`, `<Plane>/GetStreams`: the Control and Data Planes only.
    fn streams(&self) -> Result<Value, Failure>;
    /// The plane's public key set: `GitLikeStore/GetKeyRing`, `DataPlane/GetKeys` or
    /// `TokenService/GetKeys`; the Audit and Inventory Planes publish none.
    fn keys(&self) -> Result<Value, Failure>;
    /// `GET /authority/v1/status-lists`, `TokenService/ListStatusLists`: the Authority Plane only.
    fn status_lists(&self) -> Result<Value, Failure>;
    /// An interface's own configuration document, on the plane that publishes it.
    fn interface(&self, interface: Interface) -> Result<Value, Failure>;
}

/// The documents of the `plane` at `url`: REST for `http`/`https`, gRPC for `grpc`/`grpcs`. A Plane
/// this build has no surface of is refused, whichever the transport.
pub fn client(
    url: &str,
    plane: Plane,
    tls: &TlsOptions,
    narrator: Box<dyn crate::narrate::Narrator>,
) -> Result<Box<dyn Documents + Send + Sync>, String> {
    if !plane.in_this_build() {
        return Err(not_in_this_build(plane));
    }
    let endpoint = Endpoint::parse(url).map_err(|error| error.to_string())?;
    if endpoint.is_grpc() {
        #[cfg(feature = "grpc")]
        return over_grpc(plane, GrpcChannel::connect(url, tls, narrator)?);
        #[cfg(not(feature = "grpc"))]
        return Err(permguard_peer_client::transport::no_grpc(url));
    }
    #[cfg(feature = "http")]
    {
        let client = Client::new(
            std::time::Duration::from_secs(30),
            tls.clone(),
            endpoint.is_tls(),
        )
        .map_err(|error| error.to_string())?
        .with_narrator(narrator);
        Ok(Box::new(RestDocuments {
            client,
            endpoint,
            plane,
        }))
    }
    #[cfg(not(feature = "http"))]
    return Err(permguard_peer_client::transport::no_http(url));
}

/// Why a Plane's documents are not read: this build has no surface of it.
fn not_in_this_build(plane: Plane) -> String {
    format!(
        "this build reads no document of the {}: it was compiled with none of its surfaces",
        plane.name()
    )
}

/// Each Plane's own module, for its contract is its own.
#[cfg(feature = "grpc")]
fn over_grpc(
    plane: Plane,
    channel: GrpcChannel,
) -> Result<Box<dyn Documents + Send + Sync>, String> {
    Ok(match plane {
        #[cfg(feature = "control")]
        Plane::Control => Box::new(control::Published(channel)),
        #[cfg(feature = "data")]
        Plane::Data => Box::new(data::Published(channel)),
        #[cfg(feature = "authority")]
        Plane::Authority => Box::new(authority::Published(channel)),
        #[cfg(feature = "audit")]
        Plane::Audit => Box::new(audit::Published(channel)),
        #[cfg(feature = "inventory")]
        Plane::Inventory => Box::new(inventory::Published(channel)),
        // Reached only by a build without one of the Planes above.
        #[allow(unreachable_patterns)]
        plane => return Err(not_in_this_build(plane)),
    })
}

fn usage(detail: String) -> Failure {
    Failure {
        class: "validation".to_owned(),
        reason: permguard_core::codes::client::USAGE.to_owned(),
        detail,
        usage: true,
    }
}

/// A read this plane does not publish: asked of the wrong plane, refused before anything is sent.
fn not_on(plane: Plane, what: &str) -> Failure {
    usage(format!("the {} publishes no {what}", plane.name()))
}

#[cfg(feature = "grpc")]
fn decoded(what: &str, bytes: &[u8]) -> Result<Value, Failure> {
    serde_json::from_slice(bytes).map_err(|error| Failure {
        class: "internal".to_owned(),
        reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
        detail: format!("the {what} the plane answered is not JSON: {error}"),
        usage: false,
    })
}

#[cfg(feature = "http")]
struct RestDocuments {
    client: Client,
    endpoint: Endpoint,
    plane: Plane,
}

#[cfg(feature = "http")]
impl RestDocuments {
    fn get(&self, path: &str) -> Result<Value, Failure> {
        call(&self.client, &self.endpoint, "GET", path, None)
    }
}

#[cfg(feature = "http")]
impl Documents for RestDocuments {
    fn configuration(&self) -> Result<Value, Failure> {
        self.get("/.well-known/server-configuration")
    }

    fn health(&self) -> Result<Value, Failure> {
        self.get("/health")
    }

    fn streams(&self) -> Result<Value, Failure> {
        if !self.plane.has_streams() {
            return Err(not_on(self.plane, "streams"));
        }
        self.get("/streams/v1")
    }

    fn keys(&self) -> Result<Value, Failure> {
        let path = self
            .plane
            .keys_path()
            .ok_or_else(|| not_on(self.plane, "key set"))?;
        self.get(path)
    }

    fn status_lists(&self) -> Result<Value, Failure> {
        if self.plane != Plane::Authority {
            return Err(not_on(self.plane, "status lists"));
        }
        self.get(permguard_authority_contract::paths::STATUS_LISTS)
    }

    fn interface(&self, interface: Interface) -> Result<Value, Failure> {
        if interface.plane() != self.plane {
            return Err(not_on(self.plane, interface.id()));
        }
        self.get(interface.path())
    }
}

#[cfg(feature = "grpc")]
fn run<T, F>(channel: &GrpcChannel, rpc: &str, future: F) -> Result<T, Failure>
where
    F: std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
{
    channel.run(rpc, future).map_err(crate::grpc::failure_of)
}

#[cfg(feature = "grpc")]
/// One component of a plane's health, as the three planes' `GetHealth` carry it alike.
struct HealthComponent {
    component: String,
    kind: String,
    state: String,
    required: bool,
    stalled_since: Option<String>,
    last_success: Option<String>,
    next_attempt: Option<String>,
    reason: Option<String>,
}

#[cfg(feature = "grpc")]
/// `<Plane>/GetHealth`, member for member the REST `/health`: `degraded` only when something is,
/// a component's optional members only when it has them.
fn health_document(
    live: bool,
    ready: bool,
    state: String,
    degraded: Vec<(String, String)>,
    components: Vec<HealthComponent>,
) -> Value {
    let mut document = Map::new();
    document.insert("live".to_owned(), json!(live));
    document.insert("ready".to_owned(), json!(ready));
    document.insert("state".to_owned(), json!(state));
    if !degraded.is_empty() {
        document.insert(
            "degraded".to_owned(),
            Value::Array(
                degraded
                    .into_iter()
                    .map(|(capability, reason)| json!({ "capability": capability, "reason": reason }))
                    .collect(),
            ),
        );
    }
    document.insert(
        "components".to_owned(),
        Value::Array(
            components
                .into_iter()
                .map(|held| {
                    let mut component = Map::new();
                    component.insert("component".to_owned(), json!(held.component));
                    component.insert("kind".to_owned(), json!(held.kind));
                    component.insert("state".to_owned(), json!(held.state));
                    component.insert("required".to_owned(), json!(held.required));
                    for (name, value) in [
                        ("stalled_since", held.stalled_since),
                        ("last_success", held.last_success),
                        ("next_attempt", held.next_attempt),
                        ("reason", held.reason),
                    ] {
                        if let Some(value) = value {
                            component.insert(name.to_owned(), json!(value));
                        }
                    }
                    Value::Object(component)
                })
                .collect(),
        ),
    );
    Value::Object(document)
}

#[cfg(all(feature = "grpc", any(feature = "control", feature = "data")))]
/// The common header every interface document carries (WP-7.4a); the sunset only when deprecated.
fn header(
    document: &mut Map<String, Value>,
    version: String,
    component: String,
    state: String,
    stage: String,
    sunset: Option<String>,
) {
    document.insert("version".to_owned(), json!(version));
    document.insert("component".to_owned(), json!(component));
    document.insert("state".to_owned(), json!(state));
    document.insert("stage".to_owned(), json!(stage));
    if let Some(sunset) = sunset {
        document.insert("sunset".to_owned(), json!(sunset));
    }
}

#[cfg(all(feature = "grpc", any(feature = "control", feature = "data")))]
/// The ceilings by name, as the REST document's `limits` object.
fn limits(limits: HashMap<String, u64>) -> Value {
    Value::Object(
        limits
            .into_iter()
            .map(|(name, value)| (name, json!(value)))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plane_and_an_interface_are_named_by_what_the_documents_say() {
        for plane in [Plane::Control, Plane::Data, Plane::Authority] {
            assert_eq!(Plane::of_name(plane.name()), Some(plane));
        }
        assert_eq!(Plane::of_name("host"), None);
        for interface in [
            Interface::Decisions,
            Interface::Events,
            Interface::Pdp,
            Interface::Temporal,
        ] {
            assert_eq!(Interface::of_id(interface.id()), Some(interface));
        }
        assert_eq!(Interface::of_id(interface::PDP_V1_LEGACY), None);
        assert_eq!(Interface::Pdp.plane(), Plane::Data);
        assert_eq!(Interface::Events.plane(), Plane::Control);
    }

    #[test]
    fn a_health_maps_back_as_rest_answers_it() {
        let healthy = health_document(
            true,
            true,
            "serving".to_owned(),
            Vec::new(),
            vec![HealthComponent {
                component: "decisions".to_owned(),
                kind: "service".to_owned(),
                state: "serving".to_owned(),
                required: true,
                stalled_since: None,
                last_success: Some("2026-11-15T00:00:00Z".to_owned()),
                next_attempt: None,
                reason: None,
            }],
        );
        assert_eq!(
            healthy,
            json!({
                "live": true,
                "ready": true,
                "state": "serving",
                "components": [{
                    "component": "decisions",
                    "kind": "service",
                    "state": "serving",
                    "required": true,
                    "last_success": "2026-11-15T00:00:00Z",
                }],
            }),
            "nothing degraded, no `degraded`; a component's absent members absent"
        );
        let degraded = health_document(
            true,
            false,
            "ready".to_owned(),
            vec![("shipping".to_owned(), "stalled".to_owned())],
            Vec::new(),
        );
        assert_eq!(
            degraded["degraded"],
            json!([{"capability": "shipping", "reason": "stalled"}])
        );
    }
}
