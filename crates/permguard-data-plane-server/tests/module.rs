// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The data plane module, exercised the way the host mounts it: metadata,
//! then its HTTP surface through the router — info, health, discovery.

#![allow(clippy::expect_used)]

use http::Request;
use http_body_util::BodyExt as _;
use permguard_core::identifier::{HostId, LedgerId, ZoneId};
use permguard_core::{Config, PlaneContext, ProductIdentity, ServerContext};
use permguard_std::audit::RecordingAuditSink;
use permguard_std::storage::MemoryStorage;
use tower::ServiceExt as _;

fn identity() -> ProductIdentity {
    ProductIdentity::new("permguard-data-plane", "Permguard", "tagline", "about", "")
}

async fn get(router: axum::Router, path: &str) -> (u16, String) {
    let answer = router
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(path)
                .body(axum::body::Body::empty())
                .expect("a request builds"),
        )
        .await
        .expect("the router answers");
    let status = answer.status().as_u16();
    let body = answer
        .into_body()
        .collect()
        .await
        .expect("the body reads")
        .to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

#[test]
fn module_metadata_identifies_data_plane() {
    let module = permguard_data_plane_server::module();

    assert_eq!(module.id(), "data");
    assert_eq!(module.component(), "data-plane");
    assert_eq!(module.description(), "data plane");
}

/// A configuration with both planes on their conventional ports.
fn deployed() -> Config {
    Config::from_layers(
        permguard_server::plane::build_settings("0.0.0-test"),
        vec![
            permguard_server::plane::SETTING_RUNTIME_PLANES,
            permguard_server::plane::SETTING_CONTROL_HTTP_ADDR,
            permguard_server::plane::SETTING_DATA_HTTP_ADDR,
        ],
        permguard_core::config::Layers {
            file: [
                (
                    permguard_server::plane::SETTING_CONTROL_HTTP_ADDR.to_owned(),
                    "127.0.0.1:6443".to_owned(),
                ),
                (
                    permguard_server::plane::SETTING_DATA_HTTP_ADDR.to_owned(),
                    "127.0.0.1:7443".to_owned(),
                ),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        },
    )
    .expect("the test configuration builds")
}

#[tokio::test]
async fn the_http_surface_answers_info_health_and_discovery() {
    // A configuration shaped like a real deployment, because discovery is about addresses: with no
    // public address configured, a plane publishes a document whose links are empty, and a test
    // asserting on that would be asserting nothing about what a client actually receives.
    let config = deployed();
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let server = ServerContext::new(identity(), &config, &storage, &audit);
    let context = PlaneContext::new(&server, "data");
    let module = permguard_data_plane_server::module();

    let (status, info) = get(module.http_routes(&context).into_router(), "/").await;
    assert_eq!(status, 200);
    assert!(info.contains("\"plane\":\"data\""), "{info}");

    let (status, version) = get(module.http_routes(&context).into_router(), "/version").await;
    assert_eq!(status, 200);
    assert!(version.contains("version"), "{version}");

    let (status, health) = get(module.http_routes(&context).into_router(), "/health").await;
    assert_eq!(status, 200);
    assert!(health.contains("live"), "{health}");

    // The stream declarations, disabled ones included: "not here" and "here, turned off" are
    // different answers, and this deployment has the temporal interface off.
    let (status, streams) = get(module.http_routes(&context).into_router(), "/streams/v1").await;
    assert_eq!(status, 200);
    // WP-13.1: the paths before the API layout of iteration 02 are gone, never aliased (D18).
    for gone in ["/v1/streams", "/data-plane/keys"] {
        let (status, _) = get(module.http_routes(&context).into_router(), gone).await;
        assert_eq!(status, 404, "{gone} is gone");
    }
    let (status, _) = get(
        module.http_routes(&context).into_router(),
        "/data-plane/v1/keys",
    )
    .await;
    assert_eq!(status, 200, "the plane's keys at their layout path");
    assert!(
        streams.contains("\"stream_type\":\"decisions\"")
            && streams.contains("\"stream_type\":\"events\""),
        "{streams}"
    );
    assert!(streams.contains("\"enabled\":false"), "{streams}");

    // Discovery, followed rather than pattern-matched. `contains` on a JSON body proves a
    // substring is somewhere in the text; a client does not read a substring, it reads a field and
    // then goes where the field points. So this walks the same two hops a client walks, and would
    // catch a link that is present but wrong — which is exactly what a `contains` check cannot.
    let (status, discovery) = get(
        module.http_routes(&context).into_router(),
        "/.well-known/server-configuration",
    )
    .await;
    assert_eq!(status, 200);
    let discovery: serde_json::Value =
        serde_json::from_str(&discovery).expect("the plane's document is JSON");
    assert_eq!(discovery["plane"], serde_json::json!("data-plane"));
    assert!(
        discovery["jwks_uri"]
            .as_str()
            .is_some_and(|uri| uri.ends_with("/data-plane/v1/keys")),
        "{discovery}"
    );

    // The plane names the interface it exposes, and says where that interface describes itself.
    let interface = permguard_languages::request::INTERFACE;
    let link = discovery["interfaces"][interface]["configuration"]
        .as_str()
        .unwrap_or_else(|| panic!("the plane links to `{interface}`: {discovery}"))
        .to_owned();
    assert!(
        link.ends_with(permguard_languages::request::CONFIGURATION_PATH),
        "the link points at this interface's own configuration: {link}"
    );

    // Follow it. A link nobody can follow is worse than no link.
    let path = link
        .rfind("/.well-known/")
        .map(|at| link[at..].to_owned())
        .unwrap_or(link);
    let (status, configuration) = get(module.http_routes(&context).into_router(), &path).await;
    assert_eq!(status, 200, "the link the plane published answers");
    let configuration: serde_json::Value =
        serde_json::from_str(&configuration).expect("the interface's document is JSON");
    assert_eq!(configuration["interface"], serde_json::json!(interface));

    // And what it advertises is mounted: an endpoint a caller configures itself from must answer.
    for endpoint in ["evaluation", "evaluations"] {
        let advertised = configuration["endpoints"][endpoint]
            .as_str()
            .unwrap_or_else(|| panic!("`{endpoint}` is advertised: {configuration}"));
        let route = advertised
            .find("/access/")
            .map(|at| &advertised[at..])
            .unwrap_or(advertised);
        let (status, _) = get(module.http_routes(&context).into_router(), route).await;
        assert_ne!(
            status, 404,
            "`{endpoint}` is advertised at {advertised} and not mounted"
        );
    }

    let (status, keys) = get(
        module.http_routes(&context).into_router(),
        "/data-plane/v1/keys",
    )
    .await;
    assert_eq!(status, 200);
    assert!(keys.contains("keys"), "{keys}");
}

#[tokio::test]
async fn the_grpc_surface_mounts() {
    let config = Config::default();
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let server = ServerContext::new(identity(), &config, &storage, &audit);
    let context = PlaneContext::new(&server, "data");

    // Mounting is the assertion: a service that cannot compose panics here.
    let _routes = permguard_data_plane_server::module()
        .grpc_routes(&context)
        .into_router();
}

/// The same deployment, plus whatever settings a test wants to say.
fn deployed_with(extra: &[(&str, &str)]) -> Config {
    let mut file: Vec<(String, String)> = vec![
        (
            permguard_server::plane::SETTING_CONTROL_HTTP_ADDR.to_owned(),
            "127.0.0.1:6443".to_owned(),
        ),
        (
            permguard_server::plane::SETTING_DATA_HTTP_ADDR.to_owned(),
            "127.0.0.1:7443".to_owned(),
        ),
    ];
    for (name, value) in extra {
        file.push(((*name).to_owned(), (*value).to_owned()));
    }

    Config::from_layers(
        permguard_server::plane::build_settings("0.0.0-test"),
        vec![
            permguard_server::plane::SETTING_RUNTIME_PLANES,
            permguard_server::plane::SETTING_CONTROL_HTTP_ADDR,
            permguard_server::plane::SETTING_DATA_HTTP_ADDR,
        ],
        permguard_core::config::Layers {
            file,
            ..Default::default()
        },
    )
    .expect("the test configuration builds")
}

/// The temporal interface takes two switches, and one is not enough.
///
/// # What this is actually about
///
/// `events.enabled` is a statement about disks: *this plane keeps a durable event history*.
/// `experimental.dogwood.enabled` is a statement about contracts: *this deployment accepts shapes
/// that may still change*. The temporal interface needs both, so that a deployment which opted
/// into neither cannot reach an unstable contract by turning on the one that sounds like storage.
///
/// The half-said combination is the interesting one. Serving it as nothing would leave an operator
/// with a plane that looks configured, answers 404, and says nothing about which switch is missing
/// — so it stops the process instead, by name.
#[test]
fn the_temporal_interface_needs_both_switches_and_says_so_when_it_has_one() {
    use permguard_core::config::{SETTING_EVENTS_ENABLED, SETTING_EXPERIMENTAL_DOGWOOD};

    let module = permguard_data_plane_server::module();

    // Neither: nothing to check and nothing served.
    let neither = deployed();
    assert!(module.startup_check(&neither).is_ok());

    // History on, the contract not accepted: refused, naming both settings.
    let half = deployed_with(&[(SETTING_EVENTS_ENABLED, "true")]);
    let refused = module
        .startup_check(&half)
        .expect_err("a plane configured half-way does not start");
    let said = refused.to_string();
    assert!(said.contains("experimental.dogwood.enabled"), "{said}");
    assert!(said.contains("dataPlane.events.enabled"), "{said}");

    // The contract accepted and no history: an ordinary Dogwood-capable plane that keeps none.
    let policies_only = deployed_with(&[(SETTING_EXPERIMENTAL_DOGWOOD, "true")]);
    assert!(module.startup_check(&policies_only).is_ok());
}

/// BUG-0162: a retention shorter than the build's default look-back plus lateness and skew is
/// refused naming the key the configuration spells, and the sum it is, never loaded policies.
#[test]
fn a_short_event_retention_is_refused_by_its_own_key_and_the_sum_it_falls_short_of() {
    use permguard_core::config::{
        SETTING_EVENTS_ALLOWED_LATENESS, SETTING_EVENTS_CLOCK_SKEW, SETTING_EVENTS_ENABLED,
        SETTING_EVENTS_RETENTION_MINIMUM, SETTING_EXPERIMENTAL_DOGWOOD,
    };

    let module = permguard_data_plane_server::module();
    let short = deployed_with(&[
        (SETTING_EVENTS_ENABLED, "true"),
        (SETTING_EXPERIMENTAL_DOGWOOD, "true"),
        (SETTING_EVENTS_RETENTION_MINIMUM, "30m"),
        (SETTING_EVENTS_ALLOWED_LATENESS, "5m"),
        (SETTING_EVENTS_CLOCK_SKEW, "30s"),
    ]);
    let said = module
        .startup_check(&short)
        .expect_err("a retention shorter than the default look-back")
        .to_string();
    assert!(
        said.contains("`dataPlane.events.retention.minimum` is 1800s"),
        "{said}"
    );
    assert!(
        said.contains("plus `allowed_lateness` 300s and `clock_skew` 30s"),
        "{said}"
    );
    assert!(!said.contains("journal.retention_minimum"), "{said}");
    assert!(!said.contains("loaded policies"), "{said}");
}

/// A plane that does not serve the temporal interface does not advertise it either.
///
/// A discovery document is a promise about what answers here. Listing an interface a client then
/// cannot reach is the failure the three-layer discovery chain exists to prevent, so the link and
/// the route are decided by one predicate rather than by two that could drift.
/// WP-7.4a, owner decision of 2026-10-21: the plane document carries the plane's phase as it is
/// when it is asked for, and lists the native PDP with its stage.
#[tokio::test]
async fn a_plane_document_carries_its_phase() {
    use permguard_core::lifecycle::{Kind, Phase};

    let config = deployed();
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let server = ServerContext::new(identity(), &config, &storage, &audit);
    let context = PlaneContext::new(&server, "data");
    let routes = permguard_data_plane_server::module()
        .http_routes(&context)
        .into_router();
    let state = |document: &str| -> serde_json::Value {
        serde_json::from_str::<serde_json::Value>(document).expect("JSON")["state"].clone()
    };

    let (_, before) = get(routes.clone(), "/.well-known/server-configuration").await;
    server
        .health()
        .lifecycle()
        .enter("data", Kind::Plane, true, Phase::Serving);
    let (status, after) = get(routes, "/.well-known/server-configuration").await;
    assert_eq!(status, 200);
    assert_ne!(state(&before), state(&after), "read when asked: {before}");
    assert_eq!(state(&after), "serving");
    let document: serde_json::Value = serde_json::from_str(&after).expect("JSON");
    assert_eq!(
        document["interfaces"][permguard_languages::request::INTERFACE]["stage"],
        "v1"
    );
}

/// TL-6: the plane's document lists every runtime this build carries with its conformance gate's
/// result and whether this deployment serves it; from `production` up a runtime with an open item
/// is not served, opted into or not.
#[tokio::test]
async fn discovery_publishes_each_runtimes_gate_and_whether_it_is_served() {
    use permguard_core::config::{SETTING_ASSURANCE_PROFILE, SETTING_EXPERIMENTAL_DOGWOOD};

    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let listed = |config: &Config| {
        let languages = permguard_data_plane::authz::languages(config);
        languages
            .iter()
            .map(|language| {
                (
                    language["name"].as_str().expect("a name").to_owned(),
                    language["served"].as_bool().expect("served"),
                )
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };

    let development = deployed_with(&[
        (SETTING_EXPERIMENTAL_DOGWOOD, "true"),
        (SETTING_ASSURANCE_PROFILE, "development"),
    ]);
    let server = ServerContext::new(identity(), &development, &storage, &audit);
    let context = PlaneContext::new(&server, "data");
    let (status, document) = get(
        permguard_data_plane_server::module()
            .http_routes(&context)
            .into_router(),
        "/.well-known/server-configuration",
    )
    .await;
    assert_eq!(status, 200);
    let document: serde_json::Value = serde_json::from_str(&document).expect("JSON");
    // Iteration 05, decision C9: the kind it takes part in, from the contracts it declares, on
    // the member side alone.
    assert_eq!(document["memberships"]["member"][0]["kind"], "control");
    assert_eq!(
        document["memberships"]["member"][0]["cardinality"],
        "unique"
    );
    assert!(
        document["memberships"].get("coordinator").is_none(),
        "{document}"
    );
    let dogwood = document["languages"]
        .as_array()
        .expect("languages")
        .iter()
        .find(|language| language["name"] == "dogwood")
        .expect("dogwood is listed");
    assert_eq!(
        dogwood["conformance"],
        serde_json::json!({
            "gate": "permguard.language.conformance.v1",
            "production_ready": false,
            "open": ["golden_vectors", "fault_injection"]
        })
    );
    assert!(
        dogwood["descriptor_digest"]
            .as_str()
            .is_some_and(|digest| digest.starts_with("sha256:"))
    );
    assert_eq!(
        listed(&development),
        [("cedar", true), ("dogwood", true), ("rego", true)]
            .map(|(name, served)| (name.to_owned(), served))
            .into(),
        "development serves what it opted into"
    );

    let production = deployed_with(&[
        (SETTING_EXPERIMENTAL_DOGWOOD, "true"),
        (SETTING_ASSURANCE_PROFILE, "production"),
    ]);
    assert_eq!(
        listed(&production),
        [("cedar", true), ("dogwood", false), ("rego", true)]
            .map(|(name, served)| (name.to_owned(), served))
            .into(),
        "production serves only runtimes whose gate passes"
    );
    assert!(permguard_data_plane::authz::enabled(&production).requires_conformance());
    assert!(!permguard_data_plane::authz::enabled(&development).requires_conformance());
}

#[tokio::test]
async fn discovery_lists_the_temporal_interface_only_where_it_is_served() {
    use permguard_core::config::SETTING_EVENTS_ENABLED;

    let temporal = permguard_languages::temporal::INTERFACE;
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();

    let off = deployed();
    let server = ServerContext::new(identity(), &off, &storage, &audit);
    let context = PlaneContext::new(&server, "data");
    let (status, document) = get(
        permguard_data_plane_server::module()
            .http_routes(&context)
            .into_router(),
        "/.well-known/server-configuration",
    )
    .await;
    assert_eq!(status, 200);
    let document: serde_json::Value = serde_json::from_str(&document).expect("JSON");
    assert!(
        document["interfaces"][temporal].is_null(),
        "a plane that does not serve it does not name it: {document}"
    );

    // Half-said is refused at startup; a document is not even reached. Asserted here too, because
    // the two checks are what keep "advertised" and "served" the same set.
    let half = deployed_with(&[(SETTING_EVENTS_ENABLED, "true")]);
    let server = ServerContext::new(identity(), &half, &storage, &audit);
    let context = PlaneContext::new(&server, "data");
    let (status, document) = get(
        permguard_data_plane_server::module()
            .http_routes(&context)
            .into_router(),
        "/.well-known/server-configuration",
    )
    .await;
    assert_eq!(status, 200);
    let document: serde_json::Value = serde_json::from_str(&document).expect("JSON");
    assert!(
        document["interfaces"][temporal].is_null(),
        "half-configured is not served, so it is not advertised: {document}"
    );
}

/// WP-6.2c2b2: the HTTP pull is retired. A shared mode with its ledgers starts without any key
/// file; a configuration still naming the pull's producer keys is refused by name.
#[test]
fn a_shared_mode_needs_no_pull_keys_and_naming_them_is_refused() {
    use permguard_core::config::{
        SETTING_EVENTS_ENABLED, SETTING_EVENTS_PULL_MODE, SETTING_EXPERIMENTAL_DOGWOOD,
    };

    let module = permguard_data_plane_server::module();
    let shared = deployed_with(&[
        (SETTING_EVENTS_ENABLED, "true"),
        (SETTING_EXPERIMENTAL_DOGWOOD, "true"),
        (SETTING_EVENTS_PULL_MODE, "shared-bounded"),
    ])
    .with_pull_ledgers(vec![permguard_core::config::PullSubscription {
        zone: ZONE_ID.to_owned(),
        ledger: LEDGER_ID.to_owned(),
        event_types: Vec::new(),
    }]);
    module
        .startup_check(&shared)
        .expect("no key file is needed any more");
    let refused = module
        .startup_check(&shared.clone().with_pull_producer_keys(vec![
            permguard_core::decisions::EventProducerSource {
                path: "trust/peer.jwks".to_owned(),
                producer: "peer".to_owned(),
                zone: "zone-1".to_owned(),
                ledger: "ledger-1".to_owned(),
            },
        ]))
        .expect_err("the retired keys are refused");
    let said = refused.to_string();
    assert!(
        said.contains("dataPlane.events.pull.producer_keys"),
        "{said}"
    );
    assert!(said.contains("retired"), "{said}");
    // One ledger, one import.
    let ledger = permguard_core::config::PullSubscription {
        zone: ZONE_ID.to_owned(),
        ledger: LEDGER_ID.to_owned(),
        event_types: Vec::new(),
    };
    let twice = module
        .startup_check(
            &shared
                .clone()
                .with_pull_ledgers(vec![ledger.clone(), ledger.clone()]),
        )
        .expect_err("a ledger named twice");
    assert!(twice.to_string().contains("more than once"), "{twice}");
    // BUG-0129: a ledger named by its names imports nothing, so it is refused, naming the entry.
    for (zone, ledger_name, field) in [
        ("acme", LEDGER_ID, "ledgers[0].zone"),
        (ZONE_ID, "agent-governance", "ledgers[0].ledger"),
    ] {
        let named = module
            .startup_check(&shared.clone().with_pull_ledgers(vec![
                permguard_core::config::PullSubscription {
                    zone: zone.to_owned(),
                    ledger: ledger_name.to_owned(),
                    event_types: Vec::new(),
                },
            ]))
            .expect_err("a name is not an id");
        let said = named.to_string();
        assert!(said.contains(field), "{said}");
        assert!(said.contains("not an id"), "{said}");
    }
    // BUG-0133: a type filter the import never applies is refused.
    let filtered = module
        .startup_check(
            &shared.with_pull_ledgers(vec![permguard_core::config::PullSubscription {
                event_types: vec![permguard_core::domains::event::DOGWOOD_V1.to_owned()],
                ..ledger
            }]),
        )
        .expect_err("an inert filter");
    let said = filtered.to_string();
    assert!(said.contains("ledgers[0].event_types"), "{said}");
    assert!(said.contains("not applied"), "{said}");
}

/// A zone id and a ledger id, as the catalog mints them.
const ZONE_ID: &str = "0f8e2a10-2c4b-4d7e-9a61-3b5c7d9e1f20";
const LEDGER_ID: &str = "7a1c3e5f-9b2d-4f6a-8c0e-1d3f5a7b9c2e";

/// WP-7.2d (F-17): the aliases the configuration assigns are the ones the plane's lookups resolve
/// through — the gate, the decision path and the round all ask `store` — from the moment its
/// decider exists, under the mirrors root of the Plane's space.
#[test]
fn the_configured_aliases_are_what_the_plane_resolves_through() {
    let volume = std::env::temp_dir().join(format!("pg-module-aliases-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&volume);
    std::fs::create_dir_all(&volume).expect("the volume");
    let config = Config::from_layers(
        permguard_server::plane::build_settings("0.0.0-test"),
        vec![permguard_server::plane::SETTING_RUNTIME_PLANES],
        permguard_core::config::Layers {
            file: [(
                permguard_core::config::SETTING_WORKING_DIR.to_owned(),
                volume.display().to_string(),
            )]
            .into_iter()
            .collect(),
            ..Default::default()
        },
    )
    .expect("the test configuration builds")
    .with_mirror_aliases(vec![permguard_core::mirrors::MirrorAlias {
        zone: "acme".to_owned(),
        ledger: "main".to_owned(),
        authority: HostId::parse_hyphenated("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
            .expect("a host's id"),
    }])
    .expect("one alias");
    // The Data Plane's space on the volume, where its mirrors are.
    let (space, root) = permguard_host::spaces::testing::registered(
        &volume,
        "permguard://cluster.local/global/local-region/platform/data-plane/aliases",
    )
    .expect("the Data Plane's space");
    for authority in [0xaa, 0xbb] {
        let coordinator = HostId::from_bytes([authority; 16]);
        // Each coordinator's zone of the same name has its own id.
        let zone_id = ZoneId::from_bytes([authority; 16]);
        let path = permguard_mirror::layout::Mirror {
            tenant: permguard_core::identifier::Tenant::Platform,
            zone_id,
            ledger_id: LedgerId::from_bytes([0xbe; 16]),
        }
        .path(&root);
        std::fs::create_dir_all(&path).expect("the mirror");
        permguard_data_plane::authz::store::record(
            &path,
            &permguard_data_plane::authz::store::Identity {
                tenant: permguard_core::identifier::Tenant::Platform,
                zone_id,
                zone_name: "acme".to_owned(),
                ledger_id: LedgerId::from_bytes([0xbe; 16]),
                ledger_name: "main".to_owned(),
                server: format!("host:{}", coordinator.hex()),
                authority: Some(coordinator),
                task: Some(format!("m/{authority}")),
            },
        )
        .expect("the identity");
        confirm_fences(&path, coordinator);
    }
    assert!(
        permguard_data_plane::authz::store::find(&root, "acme", "main").is_none(),
        "contested until the plane assigns its aliases"
    );

    let volume = permguard_host_core::storage::volume::Volume::claim(
        &volume,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("the volume");
    let registration = permguard_host::composition::Host::builder()
        .contracts(permguard_host::membership::contracts::contracts())
        .volume(&volume)
        .space("data", space)
        .build()
        .register(permguard_data_plane_server::module().declaration(&config))
        .expect("the data plane registers");
    let storage = MemoryStorage::new();
    let audit = RecordingAuditSink::new();
    let server = ServerContext::new(identity(), &config, &storage, &audit)
        .with_plane_handles("data", std::sync::Arc::new(registration));
    let context = PlaneContext::new(&server, "data");
    let _decider = permguard_data_plane::authz::decider(&context);
    let found = permguard_data_plane::authz::store::find(&root, "acme", "main")
        .expect("the alias resolves the pair");
    assert_eq!(
        found.identity.authority,
        Some(HostId::from_bytes([0xbb; 16]))
    );
}

/// Iteration 02, WP-10.4: a Data Plane is linked to its coordinator by membership alone. A
/// configuration still naming a decision log server or an event destination is refused by name,
/// never believed in force.
#[test]
fn a_decision_log_server_or_an_event_destination_is_refused_as_retired() {
    use permguard_core::config::{SETTING_EVENTS_ENABLED, SETTING_EXPERIMENTAL_DOGWOOD};

    let module = permguard_data_plane_server::module();
    let plain = deployed_with(&[]);
    module
        .startup_check(&plain)
        .expect("a plane with neither starts");
    let server = plain
        .clone()
        .with_log_destination(
            Some(permguard_core::decisions::LogDestination {
                url: "https://control.example:6443".to_owned(),
                tls: permguard_core::mirrors::MirrorTls::default(),
            }),
            permguard_core::decisions::IncludeSection::default(),
        )
        .expect("the server parses");
    let said = module
        .startup_check(&server)
        .expect_err("the retired server is refused")
        .to_string();
    assert!(said.contains("dataPlane.decisions.log.server"), "{said}");
    assert!(said.contains("retired"), "{said}");

    // Refused with the temporal interface off as much as on.
    let off = plain
        .clone()
        .with_events_destination(Some(permguard_core::decisions::EventDestination {
            url: "https://control.example:6443".to_owned(),
            transport: "http".to_owned(),
            tls: permguard_core::mirrors::MirrorTls::default(),
        }))
        .expect("the destination parses");
    assert!(
        module
            .startup_check(&off)
            .expect_err("refused with events off")
            .to_string()
            .contains("dataPlane.events.destination")
    );

    let temporal = deployed_with(&[
        (SETTING_EVENTS_ENABLED, "true"),
        (SETTING_EXPERIMENTAL_DOGWOOD, "true"),
    ]);
    module
        .startup_check(&temporal)
        .expect("the temporal interface starts with no destination");
    let destination = temporal
        .with_events_destination(Some(permguard_core::decisions::EventDestination {
            url: "https://control.example:6443".to_owned(),
            transport: "http".to_owned(),
            tls: permguard_core::mirrors::MirrorTls::default(),
        }))
        .expect("the destination parses");
    let said = module
        .startup_check(&destination)
        .expect_err("the retired destination is refused")
        .to_string();
    assert!(said.contains("dataPlane.events.destination"), "{said}");
    assert!(said.contains("retired"), "{said}");
}

/// What the mirror at `path`'s coordinator `authority` confirmed of its fences in a round of this
/// boot just now, as a synchronization round keeps it: this test feeds the volume itself.
fn confirm_fences(path: &std::path::Path, authority: HostId) {
    let root = path
        .ancestors()
        .nth(6)
        .expect("a mirror lives at <root>/tenants/<tenant>/zones/<zone>/ledgers/<ledger>");
    permguard_mirror::fences::write(
        root,
        authority,
        &permguard_mirror::fences::Held::confirmed(Vec::new(), permguard_core::time::unix_now()),
    )
    .expect("the fences are kept");
}
