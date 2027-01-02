// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the well-known documents say: which planes this process actually
//! serves, and where each one describes itself.
//!
//! Everything here resolves from the same configuration the listeners bind
//! with — one source of truth, so a document and a socket can never
//! disagree about what is exposed.

use permguard_core::Config;
use permguard_core::identifier::{HostId, host_id};

use super::routes::{Routes, get};

pub use permguard_core::planes::discovery::*;

/// Where the operations ring's public set lives once the Operations API serves it to everybody:
/// the `Location` the telemetry listener's `/server-host/v1/keys` redirects to, and the `jwks_uri`
/// the registry publishes. `None` without an Operations API, and `None` when the Operations API
/// demands a client certificate (owner decision, 2026-10-06, after the review): a verifier
/// following `jwks_uri` holds no operator certificate, so the ring stays published where it
/// was and the registry names it as before.
pub fn host_keys_location(config: &Config) -> Option<String> {
    if config.admin_tls().is_none_or(|tls| tls.is_mutual()) {
        return None;
    }
    operations_api_base(config).map(|base| {
        format!(
            "{base}/host/v1/keys/{}",
            permguard_host::composition::HOST_OPERATIONS.as_str()
        )
    })
}

/// The document `GET /streams/v1` answers, and the planes' `GetStreams` carries as JSON text:
/// every evidence stream a plane declares, enabled or not.
pub fn streams_document(streams: &[permguard_host::streams::StreamDescriptor]) -> String {
    serde_json::json!({
        "streams": streams
            .iter()
            .map(permguard_host::streams::StreamDescriptor::public_view)
            .collect::<Vec<_>>(),
    })
    .to_string()
}

/// The `GET /streams/v1` discovery route: every evidence stream this plane declares, enabled or
/// not.
///
/// "Not here" and "here, turned off" are different answers, and a caller deciding where to read
/// needs the second one — a disabled stream is listed with `enabled: false` rather than omitted.
/// The directories stay out: discovery says what a plane serves, never how its volume is laid
/// out.
pub fn streams_route(streams: Vec<permguard_host::streams::StreamDescriptor>) -> Routes {
    let document = streams_document(&streams);

    Routes::new().route(
        "/streams/v1",
        get(move || {
            let document = document.clone();
            async move {
                use axum::response::IntoResponse as _;
                (
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    document,
                )
                    .into_response()
            }
        }),
    )
}

/// Where one interface publishes what it offers, and its stage (WP-7.4a).
#[derive(Debug, Clone, serde::Serialize)]
pub struct InterfaceLink {
    /// The address of that interface's own configuration document.
    pub configuration: String,
    /// `v1alpha1`, `v1` or `deprecated`.
    pub stage: String,
    /// When a deprecated interface stops being served, RFC 3339.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sunset: Option<String>,
}

impl InterfaceLink {
    /// The link to the served interface `id`'s document at `configuration`; `None` for an id the
    /// registry does not serve, a retired one included, which no plane lists.
    pub fn of(id: &str, configuration: String) -> Option<Self> {
        let registered = permguard_core::stages::served(id).ok()?;
        Some(Self {
            configuration,
            stage: registered.stage.as_str().to_owned(),
            sunset: registered.stage.sunset().map(str::to_owned),
        })
    }
}

/// One plane's own configuration document — what that plane's public port answers at
/// `/.well-known/server-configuration`: itself, and nothing else. A client configured to talk to a
/// plane discovers that plane; the cross-plane registry is the process's business and lives on the
/// telemetry surface.
///
/// # Why this is a type and not a `format!`
///
/// It used to be a hand-written JSON string, and a plane that needed to add a field to it had to
/// slice the closing brace off the text and concatenate — which is not composition, it is string
/// surgery on a document, and it carried a fallback that returned the *unextended* document when
/// the surgery did not find what it expected. A discovery document silently missing the half a
/// caller came for is worse than an error: the caller concludes the plane offers nothing there.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PlaneConfiguration {
    /// `control-plane` or `data-plane`.
    pub plane: String,
    /// The plane's lifecycle phase, read when the document is answered (WP-7.4a).
    pub state: String,
    /// Where this plane's signing keys are published.
    pub jwks_uri: String,
    /// Where this plane lists the evidence streams it declares, enabled or not.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub streams_endpoint: Option<String>,
    /// The membership kinds this plane takes part in, from the task contracts it declares
    /// (iteration 05, decision C9); absent when it takes part in none.
    #[serde(skip_serializing_if = "permguard_host::composition::PlaneMemberships::is_empty")]
    pub memberships: permguard_host::composition::PlaneMemberships,
    /// The interfaces this plane exposes, each pointing at its own configuration. Absent when a
    /// plane exposes none, rather than present and empty: nothing to follow is not an empty list
    /// of things to follow.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub interfaces: std::collections::BTreeMap<String, InterfaceLink>,
    /// The runtimes a data plane carries, each with its descriptor's digest, whether this
    /// deployment serves it and its conformance gate's result (TL-6). Filled by the plane that
    /// evaluates; absent from one that does not.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub languages: Vec<serde_json::Value>,
}

/// One plane's own configuration: who it is, and what it signs with.
///
/// Interfaces are added by whoever serves them — the plane knows its own name and keys, and only
/// the module that mounts an interface knows that it did.
pub fn plane_configuration(config: &Config, plane: PlaneName) -> PlaneConfiguration {
    let jwks_uri = discovered_planes(config)
        .into_iter()
        .find(|held| held.id == plane.public_name())
        .map(|held| format!("{}/{}/v1/keys", held.http_base, plane.public_name()))
        .unwrap_or_default();

    let streams_endpoint = discovered_planes(config)
        .into_iter()
        .find(|held| held.id == plane.public_name())
        .map(|held| format!("{}/streams/v1", held.http_base));

    PlaneConfiguration {
        plane: plane.public_name().to_owned(),
        state: permguard_core::lifecycle::Phase::Bootstrap
            .as_str()
            .to_owned(),
        jwks_uri,
        streams_endpoint,
        memberships: permguard_host::composition::PlaneMemberships::default(),
        interfaces: std::collections::BTreeMap::new(),
        languages: Vec::new(),
    }
}

/// The process-level registry, as JSON text — what the Server Host operations surface
/// answers at `/.well-known/server-configuration`: every plane this process
/// hosts, each pointing at **its own** configuration document. Pointers,
/// never copies: the plane's well-known is the single source of truth, and
/// the registry only says where the truths are.
pub fn server_configuration_document(
    config: &Config,
    lifecycle: &permguard_core::lifecycle::Lifecycle,
) -> String {
    // A plane is listed by its public name and reports its phase under its id (WP-7.4a).
    let phase_of = |public: &str| {
        let id = config
            .planes()
            .iter()
            .map(permguard_core::planes::discovery::PlaneDescriptor::id)
            .find(|plane| plane.public_name() == public)
            .map_or(public, |plane| plane.as_str());
        lifecycle
            .phase(id)
            .unwrap_or(permguard_core::lifecycle::Phase::Bootstrap)
            .as_str()
            .to_owned()
    };
    let mut planes: std::collections::BTreeMap<String, PlaneLink> = discovered_planes(config)
        .into_iter()
        .map(|plane| {
            (
                plane.id.to_owned(),
                PlaneLink {
                    state: phase_of(plane.id),
                    server_configuration: Some(format!(
                        "{}/.well-known/server-configuration",
                        plane.http_base
                    )),
                    grpc_endpoint: None,
                },
            )
        })
        .collect();

    // Every plane serving gRPC is listed with its endpoint, beside its document when it serves
    // HTTP too: a client speaking one transport alone finds every plane. A plane serving only
    // gRPC carries no well-known of its own, and omitting it would make the registry claim the
    // process hosts less than it does: it is listed by its endpoint, which is everything there is
    // to say about it.
    for (id, endpoint) in grpc_planes(config) {
        planes
            .entry(id.to_owned())
            .and_modify(|link| link.grpc_endpoint = Some(endpoint.clone()))
            .or_insert_with(|| PlaneLink {
                state: phase_of(id),
                server_configuration: None,
                grpc_endpoint: Some(endpoint),
            });
    }

    let registry = ServerConfiguration {
        host_id: lifecycle.host_id(),
        state: lifecycle
            .phase(permguard_core::lifecycle::HOST)
            .unwrap_or(permguard_core::lifecycle::Phase::Bootstrap)
            .as_str()
            .to_owned(),
        planes,
        // The Host's own keys, when the deployment publishes any: the one field of this document
        // that is the process's rather than a plane's, because the operations ring seals what the
        // whole process did.
        // Behind the Operations API when the deployment has one (WP-2.5), on the telemetry
        // listener's legacy route otherwise.
        jwks_uri: config
            .keys_enabled()
            .then(|| {
                host_keys_location(config).or_else(|| {
                    host_http_base(config).map(|base| format!("{base}/server-host/v1/keys"))
                })
            })
            .flatten(),
        assurance: config.assurance().report(&config.relaxations_in_force()),
        peer_sessions: config.peer_sessions(),
        listeners: super::listeners::listeners(config),
        storage: config.storage_report().cloned(),
        objectives: config.objectives_report().cloned(),
        local_memberships: local_memberships(config),
    };

    // A document assembled from values cannot be malformed by one of them; a document assembled
    // from string pieces can, and the pieces here are addresses out of configuration. There is no
    // exploitable injection today — the addresses are parsed before they reach this — but a
    // discovery document built with `push_str` is one field away from being one, and the rest of
    // this module stopped doing that.
    //
    // The fallback is unreachable: this is a map of strings to a struct of one string, and
    // `serde_json` fails only on a non-string map key or a non-finite float, neither of which this
    // type can hold. It is written as an empty registry rather than a panic because a telemetry
    // surface answering "no planes" is a worse answer than a process that dies, but only just —
    // and unlike the fallbacks removed elsewhere, nothing here can reach it.
    serde_json::to_string(&registry).unwrap_or_else(|_| String::from("{\"planes\":{}}"))
}

/// Where one plane publishes its own document, and where it answers gRPC.
///
/// A plane serving HTTP points at its own well-known; a plane serving gRPC names its endpoint,
/// beside the document when it serves both (owner decision of 2026-11-15), alone when it serves
/// gRPC only — served but unlisted would be a plane the discovery contract lies about.
#[derive(Debug, Clone, serde::Serialize)]
pub struct PlaneLink {
    /// The plane's lifecycle phase, read when the document is answered (WP-7.4a).
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_configuration: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub grpc_endpoint: Option<String>,
}

/// The process-level registry: every plane this process hosts, by name, and where the process's
/// own operational keys are published.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ServerConfiguration {
    /// The Host's id, UUID text; absent while the Host has no identity (WP-7.4a).
    #[serde(
        skip_serializing_if = "Option::is_none",
        with = "host_id::hyphenated::optional"
    )]
    pub host_id: Option<HostId>,
    /// The Host's lifecycle phase, read when the document is answered (WP-7.4a).
    pub state: String,
    pub planes: std::collections::BTreeMap<String, PlaneLink>,
    /// The Host's assurance block (WP-2.8): `{profile, enforcement: local, added_controls[],
    /// relaxations[]}`. Discovery describes; it never grants authority, and the profile is enforced
    /// locally, never attested.
    pub assurance: permguard_core::assurance::AssuranceReport,
    /// Whether the Peer API's own listener, `peer.addr`, serves peer Host sessions, and why not:
    /// never decided by the Operations API's listener (`req1-iam-community.md` APIs).
    pub peer_sessions: permguard_core::PeerSessionsReport,
    /// Every listener of the process, sorted by name, and what it demands of its clients
    /// (WP-2.11): what no listener widens silently is said here.
    pub listeners: Vec<permguard_core::ListenerReport>,
    /// The operations ring as a JWKS, when this deployment publishes keys at all.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub jwks_uri: Option<String>,
    /// Where the volume stands (TS-5): its qualification and evidence id, once Bootstrap
    /// qualified it; nothing about the provider or its keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage: Option<permguard_core::volume::StorageReport>,
    /// The service objectives Bootstrap validated and their validation state (TS-5).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub objectives: Option<permguard_core::objectives::ObjectivesReport>,
    /// The memberships this process's local member stands for, when it runs a Control Plane and
    /// a Data Plane together (iteration 05, decision C9): a reader draws the in-process flows
    /// from here, never from the planes it hosts.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub local_memberships: Vec<LocalMembership>,
}

/// A membership a process's local member stands for: the kind, and the planes on each side, by
/// the names `planes` lists them under.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LocalMembership {
    pub kind: &'static str,
    pub coordinator: &'static str,
    pub member: &'static str,
}

/// The memberships the local member of `config` stands for: a `control` one when the process
/// runs a Control Plane and a Data Plane, the condition the runtime composes its local member
/// on.
pub fn local_memberships(config: &Config) -> Vec<LocalMembership> {
    let selected: Vec<PlaneName> = config
        .planes()
        .iter()
        .map(permguard_core::planes::discovery::PlaneDescriptor::id)
        .filter(|plane| plane_enabled(config, plane.as_str()))
        .collect();
    if selected.contains(&PlaneName::CONTROL) && selected.contains(&PlaneName::DATA) {
        vec![LocalMembership {
            kind: permguard_host::tasks::contracts::MembershipKind::PERMGUARD.as_str(),
            coordinator: PlaneName::CONTROL.public_name(),
            member: PlaneName::DATA.public_name(),
        }]
    } else {
        Vec::new()
    }
}

/// The public keys a Plane signs with, as a verifier reads them.
pub type PlaneKeys = std::sync::Arc<dyn permguard_core::keys::PublicSet>;

/// `GET /<public name>/v1/keys`, the `jwks_uri` of `plane`'s document: the public set of the ring
/// it signs with (HX-6, Q5).
///
/// Three states, three answers. A composed ring that reads is the JWKS with the cache header
/// every verifier's refresh is tuned to; a Plane with no ring, `None`, is the empty set, because
/// that is the truth about what it publishes; and a ring that cannot be read is a `503`, never
/// `{"keys":[]}`, which reads as a legitimate state of a young ring and would send a verifier
/// away satisfied while an operator should be looking at the volume.
///
/// A ring on a store other instances share reads its journal again from that store once its
/// reading is older than `FRESH_FOR` (`permguard_host::keys::ring`), whatever its custody: the set
/// is then read in `pool`, the Plane's store pool, never on an async worker, and a full pool
/// answers `overloaded` (503) as every other store call of the Plane does (req5 P8). Without a
/// pool the set is read where the request runs: only for a ring that answers from memory, one on
/// files.
pub fn plane_keys_route(
    plane: PlaneName,
    keys: Option<PlaneKeys>,
    pool: Option<permguard_host::blocking::Blocking>,
) -> Routes {
    use axum::http::{StatusCode, header};
    use axum::response::IntoResponse as _;
    use permguard_core::keys::{JwkSet, KEY_SET_MAX_AGE};

    let answer = move || {
        let (keys, pool) = (keys.clone(), pool.clone());
        async move {
            let Some(keys) = keys else {
                return axum::Json(JwkSet::new(Vec::new())).into_response();
            };
            let read = match pool {
                Some(pool) => match pool.run(&[], move || keys.public_keys()).await {
                    Ok(read) => read,
                    Err(refused) => {
                        let error = refused.refusal(plane.public_name());
                        return (
                            StatusCode::from_u16(error.http_status())
                                .unwrap_or(StatusCode::SERVICE_UNAVAILABLE),
                            axum::Json(error.on_the_wire(permguard_core::Disclosure::default())),
                        )
                            .into_response();
                    }
                },
                None => keys.public_keys(),
            };
            match read {
                Ok(published) => (
                    [(
                        header::CACHE_CONTROL,
                        format!("max-age={}", KEY_SET_MAX_AGE.as_secs()),
                    )],
                    axum::Json(JwkSet::new(published)),
                )
                    .into_response(),
                Err(error) => {
                    tracing::warn!(
                        event.name = "plane.keys.unreadable",
                        component = plane.public_name(),
                        error = %error,
                        "the plane signing ring could not be read"
                    );
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the signing ring could not be read\n",
                    )
                        .into_response()
                }
            }
        }
    };
    Routes::new().route(&format!("/{}/v1/keys", plane.public_name()), get(answer))
}

/// The two routes every Plane answers about itself (HX-6, Q5): `GET
/// /.well-known/server-configuration`, its `document` with its lifecycle phase read when asked
/// rather than when composed (WP-7.4a), and [`plane_keys_route`].
///
/// `document` is [`plane_configuration`]'s, extended with whatever interfaces the Plane serves;
/// `pool` is the one its key set is read in ([`plane_keys_route`]).
pub fn plane_discovery_routes(
    plane: PlaneName,
    document: PlaneConfiguration,
    health: permguard_core::PlaneHealth,
    keys: Option<PlaneKeys>,
    pool: Option<permguard_host::blocking::Blocking>,
) -> Routes {
    let configuration = move || {
        let mut document = document.clone();
        document.state = health.phase().as_str().to_owned();
        std::future::ready(axum::Json(document))
    };
    Routes::new()
        .route("/.well-known/server-configuration", get(configuration))
        .merge(plane_keys_route(plane, keys, pool))
}

#[cfg(test)]
mod keys_route_tests {
    #![allow(clippy::expect_used)]

    use std::time::Duration;

    use http_body_util::BodyExt as _;
    use permguard_host::blocking::{Blocking, Store};
    use tower::ServiceExt as _;

    use super::*;

    /// A ring on a shared store whose journal answers after its delay, as a slow database does
    /// when the ring reads it again.
    struct SlowRing(Duration);

    impl permguard_core::keys::PublicSet for SlowRing {
        fn public_keys(&self) -> permguard_core::keys::Result<Vec<permguard_core::Jwk>> {
            std::thread::sleep(self.0);
            Ok(Vec::new())
        }
    }

    /// req5 P8: behind a ring whose store answers after a second and a half, key-set reads, as
    /// many at once as the Plane's store pool holds and more than the runtime's workers, hold
    /// threads of the pool, never a worker; one more is refused at once, `overloaded` (503).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_ring_store_holds_the_pool_and_never_the_workers() {
        const SLOW: Duration = Duration::from_millis(1500);
        let pool = Blocking::store(
            Store::ControlPlane,
            3,
            permguard_core::metrics::Metrics::none(),
        );
        let router = plane_keys_route(
            PlaneName::CONTROL,
            Some(std::sync::Arc::new(SlowRing(SLOW))),
            Some(pool.clone()),
        )
        .into_router();
        permguard_host::blocking::testing::a_slow_store_holds_the_pool_and_never_the_workers(
            &pool,
            SLOW,
            permguard_core::limits::OVERLOADED,
            || {
                let router = router.clone();
                async move {
                    let answer = router
                        .oneshot(
                            axum::http::Request::builder()
                                .uri("/control-plane/v1/keys")
                                .body(axum::body::Body::empty())
                                .expect("a request"),
                        )
                        .await
                        .expect("answered");
                    let status = answer.status().as_u16();
                    let body = answer
                        .into_body()
                        .collect()
                        .await
                        .expect("reads")
                        .to_bytes()
                        .to_vec();
                    (status, body)
                }
            },
        )
        .await;
    }
}

#[cfg(test)]
mod document_tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// WP-7.5a, IFACE-08: discovery links only what the stage registry serves, so no Trust
    /// Anchor interface, nor any other id nobody registered, is ever advertised.
    #[test]
    fn discovery_advertises_no_interface_the_registry_does_not_serve() {
        for id in [
            "permguard.api.pdp.trust-anchor.v1",
            "permguard.api.pdp.native.v2",
            "",
        ] {
            assert!(
                InterfaceLink::of(id, "http://host/x".to_owned()).is_none(),
                "{id}"
            );
        }
        for registered in permguard_core::stages::REGISTRY {
            assert!(
                InterfaceLink::of(registered.id, "http://host/x".to_owned()).is_some(),
                "{}",
                registered.id
            );
        }
    }

    /// The process document of `config`, a lifecycle of its own beside it.
    fn document_of(config: &Config) -> String {
        server_configuration_document(config, &permguard_core::lifecycle::Lifecycle::new())
    }
    use crate::plane::build_settings;
    use crate::plane::settings::*;

    /// A configuration shaped like a real deployment: both planes on their
    /// conventional ports, everything else defaulted.
    pub(super) fn config_with(pairs: &[(&str, &str)]) -> Config {
        let mut declared = vec![SETTING_RUNTIME_PLANES, SETTING_RUNTIME_OPTIONAL_PLANES];
        declared.extend(PlaneSettingKeys::CONTROL.settings());
        declared.extend(PlaneSettingKeys::DATA.settings());
        Config::from_layers(
            build_settings("0.0.0-test"),
            declared,
            permguard_core::config::Layers {
                file: pairs
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect(),
                ..Default::default()
            },
        )
        .expect("the test configuration builds")
    }

    #[test]
    fn both_planes_are_discovered_with_their_http_bases() {
        let config = config_with(&[
            (SETTING_CONTROL_HTTP_ADDR, "127.0.0.1:6443"),
            (SETTING_DATA_HTTP_ADDR, "127.0.0.1:7443"),
        ]);

        let planes = discovered_planes(&config);
        let ids: Vec<&str> = planes.iter().map(|plane| plane.id).collect();
        assert_eq!(ids, vec!["control-plane", "data-plane"]);
        assert_eq!(planes[0].http_base, "http://127.0.0.1:6443");
    }

    #[test]
    fn a_disabled_plane_never_appears_in_discovery() {
        let config = config_with(&[
            (SETTING_RUNTIME_PLANES, "control"),
            (SETTING_CONTROL_HTTP_ADDR, "127.0.0.1:6443"),
            (SETTING_DATA_HTTP_ADDR, "127.0.0.1:7443"),
        ]);

        let planes = discovered_planes(&config);
        assert_eq!(planes.len(), 1);
        assert_eq!(planes[0].id, "control-plane");
        assert!(plane_http_base(&config, PlaneName::DATA).is_none());
    }

    #[test]
    fn a_plane_is_required_unless_the_runtime_lists_it_optional() {
        let config = config_with(&[(SETTING_CONTROL_HTTP_ADDR, "127.0.0.1:6443")]);
        assert!(plane_required(&config, "control"), "required by default");
        assert!(plane_required(&config, "data"));

        let config = config_with(&[
            (SETTING_RUNTIME_OPTIONAL_PLANES, " control , other"),
            (SETTING_CONTROL_HTTP_ADDR, "127.0.0.1:6443"),
        ]);
        assert!(!plane_required(&config, "control"));
        assert!(
            plane_required(&config, "data"),
            "listing one leaves the other required"
        );
    }

    #[test]
    fn the_plane_document_names_itself_and_its_keys() {
        let config = config_with(&[(SETTING_CONTROL_HTTP_ADDR, "127.0.0.1:6443")]);

        let document = serde_json::to_string(&plane_configuration(&config, PlaneName::CONTROL))
            .expect("the plane configuration serializes");
        assert!(
            document.contains("\"plane\":\"control-plane\""),
            "{document}"
        );
        assert!(
            document.contains("http://127.0.0.1:6443/control-plane/v1/keys"),
            "{document}"
        );
    }

    /// Iteration 05, decision C9: a process running a Control Plane and a Data Plane names the
    /// `control` membership its local member stands for, by the names `planes` lists; a process
    /// running one of them names none.
    #[test]
    fn the_registry_names_the_local_membership_of_a_process_running_both_planes() {
        let both = config_with(&[
            (SETTING_RUNTIME_PLANES, "control,data"),
            (SETTING_CONTROL_HTTP_ADDR, "127.0.0.1:6443"),
            (SETTING_DATA_HTTP_ADDR, "127.0.0.1:7443"),
        ]);
        let document: serde_json::Value = serde_json::from_str(&document_of(&both)).expect("JSON");
        assert_eq!(
            document["local_memberships"],
            serde_json::json!([{ "kind": "control", "coordinator": "control-plane", "member": "data-plane" }])
        );
        assert!(document["planes"]["control-plane"].is_object());
        assert!(document["planes"]["data-plane"].is_object());

        let data = config_with(&[
            (SETTING_RUNTIME_PLANES, "data"),
            (SETTING_DATA_HTTP_ADDR, "127.0.0.1:7443"),
        ]);
        let document: serde_json::Value = serde_json::from_str(&document_of(&data)).expect("JSON");
        assert!(document.get("local_memberships").is_none(), "{document}");
    }

    #[test]
    fn the_registry_points_at_each_plane_and_copies_nothing() {
        let config = config_with(&[
            (SETTING_CONTROL_HTTP_ADDR, "127.0.0.1:6443"),
            (SETTING_DATA_HTTP_ADDR, "127.0.0.1:7443"),
        ]);

        let registry =
            server_configuration_document(&config, &permguard_core::lifecycle::Lifecycle::new());
        assert!(
            registry.contains(
                "\"control-plane\":{\"state\":\"bootstrap\",\"server_configuration\":\"http://127.0.0.1:6443/.well-known/server-configuration\"}"
            ),
            "{registry}"
        );
        assert!(registry.contains("\"data-plane\""), "{registry}");
        // Pointers, never copies: a plane's own keys and endpoints live in the plane's document.
        assert!(!registry.contains("control-plane/keys"), "{registry}");
        assert!(!registry.contains("data-plane/keys"), "{registry}");
    }

    #[test]
    fn the_registry_names_the_host_keys_when_the_deployment_publishes_any() {
        let config = config_with(&[
            (SETTING_CONTROL_HTTP_ADDR, "127.0.0.1:6443"),
            (
                permguard_core::config::SETTING_TELEMETRY_ADDR,
                "127.0.0.1:5443",
            ),
            (permguard_core::config::SETTING_KEYS_ENABLED, "true"),
        ]);

        let registry =
            server_configuration_document(&config, &permguard_core::lifecycle::Lifecycle::new());
        assert!(
            registry.contains("\"jwks_uri\":\"http://127.0.0.1:5443/server-host/v1/keys\""),
            "{registry}"
        );
    }

    #[test]
    fn the_registry_publishes_the_assurance_block_the_configuration_amounts_to() {
        // WP-2.8: the profile, `enforcement: local`, the added controls and the relaxations in
        // force, the same block `GET /host/v1/status` carries.
        let production = config_with(&[]);
        let document: serde_json::Value = serde_json::from_str(&server_configuration_document(
            &production,
            &permguard_core::lifecycle::Lifecycle::new(),
        ))
        .expect("JSON");
        assert_eq!(
            document["assurance"],
            serde_json::json!({
                "profile": "production",
                "enforcement": "local",
                "added_controls": [],
                "relaxations": [],
                "trust": "federated",
                "not_in_force": []
            })
        );

        let development = config_with(&[
            (
                permguard_core::config::SETTING_ASSURANCE_PROFILE,
                "development",
            ),
            (
                permguard_core::config::SETTING_ASSURANCE_ADDED_CONTROLS,
                "tls.1_3_only",
            ),
            (permguard_core::config::SETTING_KEYS_ENABLED, "true"),
        ]);
        let document: serde_json::Value = serde_json::from_str(&server_configuration_document(
            &development,
            &permguard_core::lifecycle::Lifecycle::new(),
        ))
        .expect("JSON");
        assert_eq!(
            document["assurance"],
            serde_json::json!({
                "profile": "development",
                "enforcement": "local",
                "added_controls": ["tls.1_3_only"],
                "relaxations": ["custody.plaintext"],
                "trust": "federated",
                "not_in_force": []
            })
        );
    }

    /// ARCH-011: an unfederated Host publishes its trust beside its profile, and every control
    /// the profile asks for that is not in force on it, the external checkpoints among them.
    #[test]
    fn arch_011_an_unfederated_host_publishes_its_trust_and_what_is_not_in_force() {
        let unfederated = config_with(&[
            (permguard_core::config::SETTING_HOST_TRUST, "unfederated"),
            (
                permguard_core::config::SETTING_HOST_NAMESPACE,
                "permguard://acme.com/global/eu-west-1/",
            ),
        ]);
        let document: serde_json::Value = serde_json::from_str(&server_configuration_document(
            &unfederated,
            &permguard_core::lifecycle::Lifecycle::new(),
        ))
        .expect("JSON");
        let assurance = &document["assurance"];
        assert_eq!(assurance["profile"], "production");
        assert_eq!(assurance["trust"], "unfederated");
        let not_in_force: Vec<&str> = assurance["not_in_force"]
            .as_array()
            .expect("a list")
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        assert!(
            not_in_force
                .contains(&permguard_core::assurance::Control::AuditExternalCheckpoints.name()),
            "{not_in_force:?}"
        );
        assert!(
            !not_in_force.contains(&permguard_core::assurance::Control::CustodyEncrypted.name()),
            "{not_in_force:?}"
        );
    }

    /// WP-7.4a, owner decision of 2026-10-21: the process document names the Host by its id once
    /// its identity is open, the Host's phase, and each plane's, as they are when it is asked for.
    #[test]
    fn the_process_document_names_the_host_and_every_state() {
        use permguard_core::lifecycle::{Kind, Lifecycle, Phase};

        let config = config_with(&[
            (SETTING_CONTROL_HTTP_ADDR, "127.0.0.1:6443"),
            (SETTING_DATA_HTTP_ADDR, "127.0.0.1:7443"),
        ]);
        let lifecycle = Lifecycle::new();
        let before: serde_json::Value =
            serde_json::from_str(&server_configuration_document(&config, &lifecycle))
                .expect("JSON");
        assert!(before.get("host_id").is_none(), "no identity, no id");
        assert_eq!(before["state"], "bootstrap");

        lifecycle.set_host_id(
            HostId::parse_hyphenated("01a00000-0000-7000-8000-000000000001").expect("a host's id"),
        );
        lifecycle.advance(permguard_core::lifecycle::HOST, Phase::Serving);
        lifecycle.enter("control", Kind::Plane, true, Phase::Ready);
        lifecycle.enter("data", Kind::Plane, true, Phase::Load);
        let after: serde_json::Value =
            serde_json::from_str(&server_configuration_document(&config, &lifecycle))
                .expect("JSON");
        assert_eq!(after["host_id"], "01a00000-0000-7000-8000-000000000001");
        assert_eq!(after["state"], "serving");
        assert_eq!(after["planes"]["control-plane"]["state"], "ready");
        assert_eq!(after["planes"]["data-plane"]["state"], "load");
    }

    #[test]
    fn the_registry_publishes_every_listener_and_its_authentication() {
        // WP-2.11: what each listener demands, the Plane public ones included, sorted by name,
        // and nothing that says where it is.
        use permguard_core::config::{SETTING_ASSURANCE_PROFILE, SETTING_TELEMETRY_ADDR};
        let document: serde_json::Value = serde_json::from_str(&document_of(&config_with(&[
            (SETTING_ASSURANCE_PROFILE, "development"),
            (SETTING_TELEMETRY_ADDR, "127.0.0.1:5443"),
            (SETTING_CONTROL_HTTP_ADDR, "127.0.0.1:6443"),
            (SETTING_CONTROL_GRPC_ADDR, "127.0.0.1:6443"),
            (SETTING_DATA_HTTP_ADDR, "0.0.0.0:7443"),
            (SETTING_DATA_HTTP_TLS_TERMINATED_UPSTREAM, "true"),
        ])))
        .expect("JSON");
        assert_eq!(
            document["listeners"],
            serde_json::json!([
                {"name": "control-http-grpc", "class": "plane_public", "authentication": "none"},
                {"name": "data-http", "class": "plane_public", "authentication": "upstream_tls"},
                {"name": "telemetry", "class": "telemetry", "authentication": "none"},
            ])
        );
        // Beside `custody.plaintext`, which `development` keeps its keys under.
        assert_eq!(
            document["assurance"]["relaxations"],
            serde_json::json!(["custody.plaintext", "tls.terminated_upstream"])
        );
    }

    #[test]
    fn the_registry_says_peer_sessions_are_the_peer_api_s_whatever_the_operations_api_is() {
        // APIs: the Peer API has its own listener, `peer`, which serves the sessions; nothing of
        // the Operations API, `admin`, decides them: none, plain TLS on a development loopback,
        // or mutual TLS.
        let peer_sessions = |pairs: &[(&str, &str)]| {
            let document: serde_json::Value =
                serde_json::from_str(&document_of(&config_with(pairs))).expect("JSON");
            document["peer_sessions"].clone()
        };
        use permguard_core::config::{
            SETTING_ADMIN_ADDR, SETTING_ADMIN_TLS_CERT, SETTING_ADMIN_TLS_CLIENT_AUTH,
            SETTING_ADMIN_TLS_KEY, SETTING_PEER_ADDR,
        };
        let plain = [
            (SETTING_ADMIN_ADDR, "127.0.0.1:5444"),
            (SETTING_ADMIN_TLS_CERT, "tls/server.pem"),
            (SETTING_ADMIN_TLS_KEY, "tls/server.key"),
        ];
        let mutual = [
            plain.as_slice(),
            &[(SETTING_ADMIN_TLS_CLIENT_AUTH, "credential")],
        ]
        .concat();
        let peer = (SETTING_PEER_ADDR, "0.0.0.0:5445");
        for admin in [&[][..], &plain[..], &mutual[..]] {
            assert_eq!(
                peer_sessions(admin),
                serde_json::json!({"served": false, "reason": "no_listener"}),
                "no Peer API, whatever `admin` is: {admin:?}"
            );
            assert_eq!(
                peer_sessions(&[admin, &[peer]].concat()),
                serde_json::json!({"served": true}),
                "the Peer API serves them, whatever `admin` is: {admin:?}"
            );
        }
    }

    #[test]
    fn the_registry_names_the_host_listener_for_the_keys_once_one_is_configured() {
        // WP-2.5: the operations ring is served by the Operations API, and the legacy route on
        // the telemetry listener redirects there; the registry names the new place.
        let config = config_with(&[
            (
                permguard_core::config::SETTING_TELEMETRY_ADDR,
                "127.0.0.1:5443",
            ),
            (permguard_core::config::SETTING_ADMIN_ADDR, "127.0.0.1:5444"),
            (
                permguard_core::config::SETTING_ADMIN_TLS_CERT,
                "tls/server.pem",
            ),
            (
                permguard_core::config::SETTING_ADMIN_TLS_KEY,
                "tls/server.key",
            ),
            (permguard_core::config::SETTING_KEYS_ENABLED, "true"),
        ]);

        assert_eq!(
            host_keys_location(&config).as_deref(),
            Some("https://127.0.0.1:5444/host/v1/keys/host.operations")
        );
        let registry =
            server_configuration_document(&config, &permguard_core::lifecycle::Lifecycle::new());
        assert!(
            registry
                .contains("\"jwks_uri\":\"https://127.0.0.1:5444/host/v1/keys/host.operations\""),
            "{registry}"
        );
        assert!(!registry.contains("server-host/v1/keys"), "{registry}");

        // Without the listener nothing moved.
        let without = config_with(&[(permguard_core::config::SETTING_KEYS_ENABLED, "true")]);
        assert_eq!(host_keys_location(&without), None);

        // Bound on every interface, the public URL is what the registry names.
        let advertised = config_with(&[
            (permguard_core::config::SETTING_ADMIN_ADDR, "0.0.0.0:5444"),
            (
                permguard_core::config::SETTING_ADMIN_PUBLIC_URL,
                "https://ops.example.com:5444/",
            ),
            (
                permguard_core::config::SETTING_ADMIN_TLS_CERT,
                "tls/server.pem",
            ),
            (
                permguard_core::config::SETTING_ADMIN_TLS_KEY,
                "tls/server.key",
            ),
            (permguard_core::config::SETTING_KEYS_ENABLED, "true"),
        ]);
        assert_eq!(
            operations_api_base(&advertised).as_deref(),
            Some("https://ops.example.com:5444")
        );
        assert_eq!(
            host_keys_location(&advertised).as_deref(),
            Some("https://ops.example.com:5444/host/v1/keys/host.operations")
        );

        // An Operations API that demands a client certificate is no place for a verifier: the
        // ring stays where it was, and the registry names it there (owner decision after the
        // review).
        let mutual = config_with(&[
            (
                permguard_core::config::SETTING_TELEMETRY_ADDR,
                "127.0.0.1:5443",
            ),
            (permguard_core::config::SETTING_ADMIN_ADDR, "127.0.0.1:5444"),
            (
                permguard_core::config::SETTING_ADMIN_TLS_CERT,
                "tls/server.pem",
            ),
            (
                permguard_core::config::SETTING_ADMIN_TLS_KEY,
                "tls/server.key",
            ),
            (
                permguard_core::config::SETTING_ADMIN_TLS_CLIENT_AUTH,
                "credential",
            ),
            (permguard_core::config::SETTING_KEYS_ENABLED, "true"),
        ]);
        assert_eq!(host_keys_location(&mutual), None);
        assert!(
            server_configuration_document(&mutual, &permguard_core::lifecycle::Lifecycle::new())
                .contains("\"jwks_uri\":\"http://127.0.0.1:5443/server-host/v1/keys\""),
            "the registry keeps the legacy route"
        );
    }

    #[test]
    fn the_host_public_url_wins_over_the_bound_address() {
        let config = config_with(&[
            (
                permguard_core::config::SETTING_TELEMETRY_ADDR,
                "0.0.0.0:5443",
            ),
            (
                permguard_core::config::SETTING_TELEMETRY_PUBLIC_URL,
                "https://ops.example.com/",
            ),
        ]);

        assert_eq!(
            host_http_base(&config).as_deref(),
            Some("https://ops.example.com"),
            "advertised, trimmed of its trailing slash"
        );
    }

    #[test]
    fn a_grpc_only_plane_is_listed_by_its_endpoint() {
        // Served but unlisted would be a plane the discovery contract lies about.
        let config = config_with(&[(SETTING_DATA_GRPC_ADDR, "127.0.0.1:7443")]);

        let registry =
            server_configuration_document(&config, &permguard_core::lifecycle::Lifecycle::new());
        assert!(
            registry.contains("\"data-plane\":{\"state\":\"bootstrap\",\"grpc_endpoint\":\"http://127.0.0.1:7443\"}"),
            "{registry}"
        );
    }

    #[test]
    fn a_plane_serving_both_is_listed_by_its_document_and_its_grpc_endpoint() {
        // A client speaking one transport alone finds every plane (owner decision of 2026-11-15).
        let config = config_with(&[
            (SETTING_DATA_HTTP_ADDR, "127.0.0.1:7443"),
            (SETTING_DATA_GRPC_ADDR, "127.0.0.1:7444"),
        ]);

        let registry =
            server_configuration_document(&config, &permguard_core::lifecycle::Lifecycle::new());
        assert!(
            registry.contains(
                "\"data-plane\":{\"state\":\"bootstrap\",\"server_configuration\":\"http://127.0.0.1:7443/.well-known/server-configuration\",\"grpc_endpoint\":\"http://127.0.0.1:7444\"}"
            ),
            "{registry}"
        );
    }

    #[test]
    fn a_tls_plane_discovers_as_https() {
        let config = config_with(&[
            (SETTING_CONTROL_HTTP_ADDR, "127.0.0.1:6443"),
            // The scheme follows the material: a plane with a certificate is https.
            (SETTING_CONTROL_HTTP_TLS_CERT, "certs/control.pem"),
            (SETTING_CONTROL_HTTP_TLS_KEY, "certs/control.key"),
        ]);

        assert_eq!(
            plane_http_base(&config, PlaneName::CONTROL).expect("the plane is discovered"),
            "https://127.0.0.1:6443"
        );
    }

    #[test]
    fn addresses_are_known_for_both_planes_and_nothing_else() {
        assert!(addresses_for_plane("control").is_some());
        assert!(addresses_for_plane("data").is_some());
        assert!(addresses_for_plane("edge").is_none());
    }

    #[test]
    fn plane_sections_map_the_signing_ring_settings() {
        let parsed = plane_settings(
            &serde_norway::from_str("keys:\n  enabled: \"true\"\n  directory: keys/control\n")
                .expect("the YAML parses"),
            PlaneSettingKeys::CONTROL,
        )
        .expect("the section parses");

        assert!(parsed.contains(&(
            permguard_core::config::SETTING_CONTROL_KEYS_ENABLED.to_owned(),
            "true".to_owned()
        )));
        assert!(parsed.contains(&(
            permguard_core::config::SETTING_CONTROL_KEYS_DIRECTORY.to_owned(),
            "keys/control".to_owned()
        )));
    }

    #[test]
    fn every_plane_key_is_a_declared_setting() {
        for key in [
            SETTING_CONTROL_HTTP_ADDR,
            SETTING_CONTROL_GRPC_ADDR,
            SETTING_DATA_HTTP_ADDR,
            SETTING_DATA_GRPC_ADDR,
        ] {
            assert!(
                PlaneSettingKeys::CONTROL.settings().contains(&key)
                    || PlaneSettingKeys::DATA.settings().contains(&key),
                "{key} is not declared by any plane"
            );
        }
    }
}

#[cfg(test)]
mod advertisement_tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::plane::{
        SETTING_CONTROL_HTTP_ADDR, SETTING_DATA_GRPC_ADDR, SETTING_DATA_GRPC_PUBLIC_URL,
        SETTING_DATA_HTTP_ADDR, SETTING_DATA_HTTP_PUBLIC_URL,
    };

    #[test]
    fn a_wildcard_bind_is_recognised_and_a_real_address_is_not() {
        for wildcard in ["0.0.0.0:7443", "[::]:7443", "0.0.0.0", "::"] {
            assert!(is_wildcard_address(wildcard), "{wildcard}");
        }
        for routable in [
            "127.0.0.1:7443",
            "permguard-data-plane:7443",
            "10.0.0.4:7443",
        ] {
            assert!(!is_wildcard_address(routable), "{routable}");
        }
    }

    /// What a plane publishes is what it was told to publish, not where it binds.
    #[test]
    fn a_public_url_replaces_the_bind_address_everywhere() {
        let config = document_tests::config_with(&[
            (SETTING_CONTROL_HTTP_ADDR, "0.0.0.0:6443"),
            (SETTING_DATA_HTTP_ADDR, "0.0.0.0:7443"),
            (SETTING_DATA_HTTP_PUBLIC_URL, "https://pdp.example.com/"),
        ]);

        assert_eq!(
            plane_http_base(&config, PlaneName::DATA).expect("the data plane is discovered"),
            "https://pdp.example.com",
            "the trailing slash is trimmed, because every caller appends a path"
        );
        // And the plane that was told nothing still falls back to its bind address.
        assert_eq!(
            plane_http_base(&config, PlaneName::CONTROL).expect("the control plane is discovered"),
            "http://0.0.0.0:6443"
        );
    }

    /// The gRPC endpoint the registry names follows the rule its HTTP does (owner decision of
    /// 2026-11-15): what it was told to advertise; sharing the HTTP listener's address, what that
    /// listener advertises; and a wildcard bind told nothing is reported.
    #[test]
    fn a_grpc_endpoint_is_advertised_as_its_http_is() {
        // Shared with HTTP: the HTTP listener's public URL, the same port behind the same name.
        let shared = document_tests::config_with(&[
            (SETTING_DATA_HTTP_ADDR, "0.0.0.0:7443"),
            (SETTING_DATA_GRPC_ADDR, "0.0.0.0:7443"),
            (
                SETTING_DATA_HTTP_PUBLIC_URL,
                "https://pdp.example.com:7443/",
            ),
        ]);
        assert_eq!(
            grpc_planes(&shared),
            vec![("data-plane", "https://pdp.example.com:7443".to_owned())]
        );
        // Its own port: what it is told, which wins over the HTTP listener's.
        let own = document_tests::config_with(&[
            (SETTING_DATA_HTTP_ADDR, "0.0.0.0:7443"),
            (SETTING_DATA_GRPC_ADDR, "0.0.0.0:7444"),
            (SETTING_DATA_HTTP_PUBLIC_URL, "https://pdp.example.com:7443"),
            (
                SETTING_DATA_GRPC_PUBLIC_URL,
                "https://grpc.pdp.example.com:443",
            ),
        ]);
        assert_eq!(
            grpc_planes(&own),
            vec![("data-plane", "https://grpc.pdp.example.com:443".to_owned())]
        );
        // Its own port and told nothing: where it binds, reported when nobody can dial it.
        let untold = document_tests::config_with(&[
            (SETTING_DATA_HTTP_ADDR, "127.0.0.1:7443"),
            (SETTING_DATA_GRPC_ADDR, "0.0.0.0:7444"),
        ]);
        assert_eq!(
            grpc_planes(&untold),
            vec![("data-plane", "http://0.0.0.0:7444".to_owned())]
        );
        assert_eq!(unroutable_planes(&untold), vec!["data-plane"]);
    }

    /// The one that was not told is the one an operator has to hear about.
    #[test]
    fn a_wildcard_bind_without_a_public_url_is_reported() {
        let config = document_tests::config_with(&[
            (SETTING_CONTROL_HTTP_ADDR, "0.0.0.0:6443"),
            (SETTING_DATA_HTTP_ADDR, "0.0.0.0:7443"),
            (SETTING_DATA_HTTP_PUBLIC_URL, "https://pdp.example.com"),
        ]);

        assert_eq!(
            unroutable_planes(&config),
            vec!["control-plane"],
            "the data plane says where to reach it; the control plane does not"
        );

        // Told, both of them: nothing to report.
        let told = document_tests::config_with(&[
            (SETTING_CONTROL_HTTP_ADDR, "127.0.0.1:6443"),
            (SETTING_DATA_HTTP_ADDR, "0.0.0.0:7443"),
            (SETTING_DATA_HTTP_PUBLIC_URL, "https://pdp.example.com"),
        ]);
        assert!(unroutable_planes(&told).is_empty());
    }
}

/// The planes a server registered are the ones it publishes (HX-1): a Plane written outside this
/// workspace is discovered as the first-party ones are, and an id nobody registered names nothing.
#[cfg(test)]
mod registered_planes_tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::plane::PlaneAddresses;
    use crate::plane::settings::*;
    use permguard_core::lifecycle::{Kind, Lifecycle, Phase};

    /// A Plane no first-party crate knows, listening where two variables nobody sets default to.
    fn edge() -> PlaneDescriptor {
        PlaneDescriptor::new(
            PlaneName::new("edge", "edge-plane"),
            PlaneAddresses::env(
                "PERMGUARD_TEST_UNSET_EDGE_HTTP_ADDR",
                "127.0.0.1:9443",
                "PERMGUARD_TEST_UNSET_EDGE_GRPC_ADDR",
                "127.0.0.1:9444",
            ),
        )
    }

    fn data() -> PlaneDescriptor {
        PlaneDescriptor::new(PlaneName::DATA, PlaneSettingKeys::DATA.addresses())
    }

    #[test]
    fn a_configuration_nobody_gave_planes_holds_the_first_party_ones() {
        let config = document_tests::config_with(&[]);

        let ids: Vec<&str> = config
            .planes()
            .iter()
            .map(|plane| plane.id().as_str())
            .collect();
        assert_eq!(ids, vec!["authority", "control", "data"]);
    }

    #[test]
    fn the_registered_planes_are_kept_sorted_and_replace_the_first_party_ones() {
        let config = document_tests::config_with(&[]).with_planes([edge(), data()]);

        let ids: Vec<&str> = config
            .planes()
            .iter()
            .map(|plane| plane.id().as_str())
            .collect();
        assert_eq!(ids, vec!["data", "edge"]);
        assert!(config.plane("control").is_none(), "not registered here");
        assert!(config.plane("").is_none());
        assert_eq!(
            config.plane("edge").map(|plane| plane.id().public_name()),
            Some("edge-plane")
        );
    }

    #[test]
    fn an_outside_plane_is_discovered_over_http_and_grpc_by_its_public_name() {
        let config = document_tests::config_with(&[(SETTING_DATA_HTTP_ADDR, "127.0.0.1:7443")])
            .with_planes([edge(), data()]);

        let planes = discovered_planes(&config);
        let found: Vec<(&str, &str)> = planes
            .iter()
            .map(|plane| (plane.id, plane.http_base.as_str()))
            .collect();
        assert_eq!(
            found,
            vec![
                ("data-plane", "http://127.0.0.1:7443"),
                ("edge-plane", "http://127.0.0.1:9443"),
            ]
        );
        assert!(
            grpc_planes(&config).contains(&("edge-plane", "http://127.0.0.1:9444".to_owned())),
            "{:?}",
            grpc_planes(&config)
        );
        assert_eq!(
            plane_http_base(&config, PlaneName::new("edge", "edge-plane")).as_deref(),
            Some("http://127.0.0.1:9443")
        );
    }

    #[test]
    fn a_plane_this_server_did_not_register_is_never_published() {
        // Addresses for the Control Plane are configured, but this server registered no Control
        // Plane: nothing listens there, so no document may say otherwise.
        let config = document_tests::config_with(&[
            (SETTING_CONTROL_HTTP_ADDR, "127.0.0.1:6443"),
            (SETTING_DATA_HTTP_ADDR, "127.0.0.1:7443"),
        ])
        .with_planes([data()]);

        let ids: Vec<&str> = discovered_planes(&config)
            .iter()
            .map(|plane| plane.id)
            .collect();
        assert_eq!(ids, vec!["data-plane"]);
        assert!(plane_http_base(&config, PlaneName::CONTROL).is_none());
    }

    #[test]
    fn the_process_document_lists_an_outside_plane_with_its_phase_and_its_listeners() {
        let config = document_tests::config_with(&[]).with_planes([edge()]);
        let lifecycle = Lifecycle::new();
        lifecycle.enter("edge", Kind::Plane, true, Phase::Ready);

        let document: serde_json::Value =
            serde_json::from_str(&server_configuration_document(&config, &lifecycle))
                .expect("JSON");
        assert_eq!(document["planes"]["edge-plane"]["state"], "ready");
        assert_eq!(
            document["planes"]["edge-plane"]["server_configuration"],
            "http://127.0.0.1:9443/.well-known/server-configuration"
        );
        let names: Vec<&str> = document["listeners"]
            .as_array()
            .expect("the listeners")
            .iter()
            .filter_map(|listener| listener["name"].as_str())
            .collect();
        assert!(names.contains(&"edge-http"), "{names:?}");
        assert!(names.contains(&"edge-grpc"), "{names:?}");
    }

    /// An embedded process binds no listener, whatever address its file names: no address of it is
    /// published or reported as reached there, and what it states it is reached at is.
    #[test]
    fn an_embedded_process_publishes_what_it_states_and_no_address() {
        let config = document_tests::config_with(&[(SETTING_DATA_HTTP_ADDR, "127.0.0.1:7443")])
            .with_planes([edge(), data()])
            .embedded();

        assert_eq!(discovered_planes(&config), Vec::new());
        assert_eq!(grpc_planes(&config), Vec::new());
        for plane in config.planes() {
            assert_eq!(
                permguard_core::planes::discovery::advertised(&config, plane),
                None
            );
        }

        // Without an address too: the application's own is not the Plane's to know.
        for address in [None, Some((SETTING_DATA_HTTP_ADDR, "127.0.0.1:7443"))] {
            let stated = [
                (
                    PlaneSettingKeys::DATA.http().public_url.expect("a key"),
                    "https://data.acme.com/",
                ),
                (
                    PlaneSettingKeys::DATA.grpc().public_url.expect("a key"),
                    "https://data.acme.com:7444",
                ),
            ];
            let settings: Vec<_> = stated.into_iter().chain(address).collect();
            let config = document_tests::config_with(&settings)
                .with_planes([edge(), data()])
                .embedded();
            assert_eq!(
                plane_http_base(&config, PlaneName::DATA).as_deref(),
                Some("https://data.acme.com"),
                "{address:?}"
            );
            assert_eq!(
                grpc_planes(&config),
                [("data-plane", "https://data.acme.com:7444".to_owned())],
                "{address:?}"
            );
        }
    }

    #[test]
    fn a_disabled_outside_plane_is_not_published() {
        let config = document_tests::config_with(&[(SETTING_RUNTIME_PLANES, "data")])
            .with_planes([edge(), data()]);

        assert!(
            discovered_planes(&config)
                .iter()
                .all(|plane| plane.id != "edge-plane")
        );
        assert!(
            grpc_planes(&config)
                .iter()
                .all(|(id, _)| *id != "edge-plane")
        );
    }
}
