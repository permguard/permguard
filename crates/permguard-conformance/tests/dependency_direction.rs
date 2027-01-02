// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The dependency direction of the composition (`1-architecture-server.md`): a Plane depends on the
//! Host, never the reverse. The Host, and every workspace crate it reaches, reaches no concrete Plane
//! and no binary that composes one, through any path of the resolved graph, normal or build.
//! `task check:core-deps` and `task check:seams` hold the narrower rules; this one reads the
//! graph cargo itself resolved, so a Plane reached transitively is caught too.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use permguard_conformance::plane_names::shared_crates;

/// The crates a Plane is, or that compose one.
const ABOVE_THE_HOST: &[&str] = &[
    "permguard-audit-plane",
    "permguard-audit-plane-postgres-s3",
    "permguard-audit-plane-server",
    "permguard-authority-plane",
    "permguard-authority-plane-postgres-s3",
    "permguard-authority-plane-server",
    "permguard-control-plane",
    "permguard-control-plane-postgres-s3",
    "permguard-control-plane-server",
    "permguard-data-plane",
    "permguard-data-plane-server",
    "permguard-inventory-plane",
    "permguard-inventory-plane-postgres-s3",
    "permguard-inventory-plane-server",
    "permguard-platform-plane",
    "permguard-platform-plane-server",
    "permguard-all-in-one",
    "permguard-cli",
];

/// Every workspace package name, and the names it reaches through normal and build dependencies.
fn reached() -> BTreeMap<String, BTreeSet<String>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        // Every feature: a Plane reached only through one that is off by default still counts.
        // Not offline: with every feature, cargo reads the manifests of dependencies for other
        // platforms too, which a runner's cache may not hold; the lockfile still pins them all.
        .args([
            "metadata",
            "--format-version",
            "1",
            "--all-features",
            "--locked",
        ])
        .current_dir(&root)
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "cargo metadata: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cargo metadata is JSON");
    let names: BTreeMap<&str, &str> = metadata["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .map(|package| {
            (
                package["id"].as_str().expect("an id"),
                package["name"].as_str().expect("a name"),
            )
        })
        .collect();
    // Each node's direct edges, dev-dependencies left out: a test may compose anything.
    let edges: BTreeMap<&str, Vec<&str>> = metadata["resolve"]["nodes"]
        .as_array()
        .expect("the resolved graph")
        .iter()
        .map(|node| {
            let to = node["deps"]
                .as_array()
                .expect("deps")
                .iter()
                .filter(|dep| {
                    dep["dep_kinds"]
                        .as_array()
                        .expect("dep kinds")
                        .iter()
                        .any(|kind| kind["kind"].as_str() != Some("dev"))
                })
                .map(|dep| dep["pkg"].as_str().expect("a package id"))
                .collect();
            (node["id"].as_str().expect("a node id"), to)
        })
        .collect();
    let mut closures = BTreeMap::new();
    for member in metadata["workspace_members"]
        .as_array()
        .expect("members")
        .iter()
        .map(|member| member.as_str().expect("a member id"))
    {
        let mut seen = BTreeSet::new();
        let mut pending = vec![member];
        while let Some(id) = pending.pop() {
            for next in edges.get(id).into_iter().flatten() {
                if seen.insert(*next) {
                    pending.push(next);
                }
            }
        }
        closures.insert(
            names[member].to_owned(),
            seen.into_iter().map(|id| names[id].to_owned()).collect(),
        );
    }
    closures
}

#[test]
fn the_host_and_the_crates_beneath_it_reach_no_plane() {
    let closures = reached();
    // Beneath the Host: itself and every workspace crate it reaches, whatever they are named.
    let mut beneath: Vec<&str> = closures["permguard-host"]
        .iter()
        .filter(|name| closures.contains_key(name.as_str()))
        .map(String::as_str)
        .collect();
    beneath.push("permguard-host");
    for shared in ["permguard-core", "permguard-objects"] {
        assert!(beneath.contains(&shared), "{shared} is beneath the Host");
    }
    let mut problems = Vec::new();
    for crate_name in &beneath {
        for plane in ABOVE_THE_HOST {
            if closures[*crate_name].contains(*plane) {
                problems.push(format!("{crate_name} reaches {plane}"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "a Plane depends on the Host, never the reverse:\n  {}",
        problems.join("\n  ")
    );
    // The check reads a real graph: the Planes do reach the Host.
    for plane in [
        "permguard-authority-plane",
        "permguard-control-plane",
        "permguard-data-plane",
    ] {
        assert!(
            closures[plane].contains("permguard-host"),
            "{plane} composes on the Host"
        );
    }
}

/// The network and server stack: what only a server adapter, a listener or a network client links
/// (`11-refactoring/1-dependencies.md`, Target dependency layers).
const SERVER_STACK: &[&str] = &[
    "permguard-server",
    "permguard-transport",
    "permguard-telemetry",
    "axum",
    "tonic",
    "hyper",
    "tower-http",
    "opentelemetry",
];

/// What each layer may not reach, through any normal or build dependency, with every feature on.
/// A phase of the crate boundaries refactoring adds its rows when its split lands, so a boundary
/// once drawn cannot be crossed again unnoticed.
const LAYERS: &[(&str, &[&str])] = &[
    // The headless protocol, Host and evidence crates: no listener, no network stack.
    ("permguard-core", SERVER_STACK),
    ("permguard-objects", SERVER_STACK),
    ("permguard-notp", SERVER_STACK),
    ("permguard-host", SERVER_STACK),
    ("permguard-std", SERVER_STACK),
    ("permguard-stream", SERVER_STACK),
    ("permguard-decisions", SERVER_STACK),
    ("permguard-events", SERVER_STACK),
    // The clients of the two stores speak a protocol and know nobody who stores: no Host, no
    // stream, no Plane. What a Host or a Plane keeps on them is an adapter package's.
    ("permguard-postgres", STORE_CLIENT),
    ("permguard-s3", STORE_CLIENT),
    // The Host on PostgreSQL and S3 composes no Plane: a Host of any product opens it, and each
    // Plane adds its own stores from its own adapter.
    ("permguard-host-postgres-s3", SERVER_SIDE),
    ("permguard-host-postgres-s3", ABOVE_THE_HOST),
    // Nor does it bring what some Planes need of it and others do not, to no Host that needs none.
    ("permguard-host-postgres-s3", CAPABILITIES),
    ("permguard-host-postgres", CAPABILITIES),
    // The policy languages validate and evaluate; they serve nothing and call nobody (RD-6): the
    // contracts link no engine, and each engine links no other and never the catalogue that
    // carries it.
    ("permguard-languages", SERVER_STACK),
    ("permguard-language-core", LANGUAGE_CORE),
    // The evaluating contract is beneath the languages: neither it nor a language package links
    // the kernel that runs it, which selects a language and is never selected by one (phase 6).
    ("permguard-language-core", &["permguard-evaluator"]),
    ("permguard-language-cedar", &["permguard-evaluator"]),
    ("permguard-language-rego", &["permguard-evaluator"]),
    ("permguard-language-dogwood", &["permguard-evaluator"]),
    // The kernel is the decision alone, whatever language it selects: no Host, no store, no
    // ledger, no log, no client, no Plane, no server and no runtime.
    ("permguard-evaluator", SERVER_STACK),
    ("permguard-evaluator", NOT_A_DECISION),
    ("permguard-language-cedar", CEDAR_ENGINE),
    ("permguard-language-rego", REGO_ENGINE),
    ("permguard-language-dogwood", DOGWOOD_ENGINE),
    // A Plane's domain serves nothing (RD-1): its routes, module and binary are its server
    // package's.
    ("permguard-authority-plane", SERVER_STACK),
    // The Data Plane's domain listens nowhere and composes no server (RD-2), and links no network
    // client either (RD-12): its mirror is filled over the sessions of the tasks its Host serves.
    ("permguard-data-plane", SERVER_STACK),
    ("permguard-data-plane", NO_CLIENT),
    // The verified mirror opens no connection: who answers its pull is handed to it.
    ("permguard-mirror", SERVER_STACK),
    ("permguard-mirror", NO_CLIENT),
    ("permguard-mirror", NO_LANGUAGE),
    // Nor does the synchronization of the mirrors, which is client-neutral, and decides nothing:
    // what decides against a mirror hears of an advance through a trait.
    ("permguard-sync", SERVER_STACK),
    ("permguard-sync", NO_CLIENT),
    ("permguard-sync", NO_LANGUAGE),
    (
        "permguard-sync",
        &["permguard-evaluator", "permguard-language-core"],
    ),
    // The Control Plane's domain serves nothing and composes no other Plane (RD-3): the Authority
    // Plane is registered beside it by its server package.
    ("permguard-control-plane", CONTROL_PLANE_DOMAIN),
    // Nor does it link the object store's client: its ledgers in the bucket are its adapter's.
    (
        "permguard-control-plane",
        &[
            "permguard-s3",
            "permguard-net",
            "permguard-client",
            "permguard-peer-client",
            "permguard-outbound",
        ],
    ),
    // Generated contracts have one owner, and a domain selects none of them (RD-9): only an
    // adapter, a client's or a server's, speaks a wire.
    ("permguard-host", &["permguard-contracts"]),
    ("permguard-authority-plane", &["permguard-contracts"]),
    ("permguard-control-plane", &["permguard-contracts"]),
    // Offline volume administration has no server in it, and the command line links it and the
    // domain libraries: no server composition, listener, or telemetry (RD-13). Permguard Admin
    // links the command line, so its core follows.
    ("permguard-offline", SERVER_SIDE),
    ("permguard-cli", SERVER_SIDE),
    // The canonical primitives are nobody's runtime (RD-16): the language contracts compute their
    // digests and read the protocol's instant with them, and link no evidence store or stream.
    ("permguard-canonical", EVIDENCE_RUNTIME),
    (
        "permguard-canonical",
        &["permguard-core", "permguard-host", "permguard-objects"],
    ),
    ("permguard-language-core", EVIDENCE_RUNTIME),
    ("permguard-evaluator", EVIDENCE_RUNTIME),
    // The dedicated evaluation worker evaluates and nothing else: no server, no listener, no
    // client, no Host runtime and no async runtime of its own.
    ("permguard-evaluation-worker", SERVER_STACK),
    (
        "permguard-evaluation-worker",
        &[
            "permguard-data-plane",
            "permguard-runtime",
            "permguard-client",
            "permguard-peer-client",
            "permguard-outbound",
            "permguard-std",
            "tokio",
        ],
    ),
    // What every TLS endpoint shares is no endpoint: no listener, no client, no async runtime.
    ("permguard-tls", SERVER_STACK),
    (
        "permguard-tls",
        &[
            "permguard-host",
            "tokio",
            "permguard-client",
            "permguard-peer-client",
            "permguard-outbound",
        ],
    ),
    // A client speaks the request model and compiles no policy language (RD-6).
    ("permguard-client", NO_LANGUAGE),
];

/// What a Host holds only when one of its Planes needs it, and where it is kept on the backend.
const CAPABILITIES: &[&str] = &[
    "permguard-decisions",
    "permguard-events",
    "permguard-membership",
    "permguard-membership-postgres",
    "permguard-mirror",
    "permguard-notp",
    "permguard-stream",
    "permguard-stream-postgres-s3",
    "permguard-sync",
];

/// What the client of a store may not reach: the server stack, the Host and what is built on it,
/// and the owners' migrations.
const STORE_CLIENT: &[&str] = &[
    "permguard-server",
    "permguard-transport",
    "permguard-telemetry",
    "axum",
    "tonic",
    "tower-http",
    "opentelemetry",
    "permguard-database",
    "permguard-host",
    "permguard-host-postgres",
    "permguard-host-postgres-s3",
    "permguard-objects",
    "permguard-stream",
];

/// What the language contracts and the decision point's evaluating half may not reach: the server
/// stack, any engine package, the catalogue, any engine, and the JSON Schema validator only Rego
/// admits its input through.
const LANGUAGE_CORE: &[&str] = &[
    "permguard-server",
    "permguard-transport",
    "permguard-telemetry",
    "axum",
    "tonic",
    "hyper",
    "tower-http",
    "opentelemetry",
    "permguard-languages",
    "permguard-language-cedar",
    "permguard-language-rego",
    "permguard-language-dogwood",
    "cedar-policy",
    "cedar-policy-core",
    "regorus",
    "jsonschema",
    "dogwood-language",
];

/// What a decision does not need, and the kernel therefore never links, with any feature: the
/// Host and its runtime, the default implementations, the ledger and its synchronization, the
/// evidence logs, the clients and contracts, every Plane, an argument parser and an asynchronous
/// runtime.
const NOT_A_DECISION: &[&str] = &[
    "permguard-host",
    "permguard-runtime",
    "permguard-std",
    "permguard-offline",
    "permguard-data-plane",
    "permguard-data-plane-server",
    "permguard-control-plane",
    "permguard-control-plane-server",
    "permguard-authority-plane",
    "permguard-authority-plane-server",
    "permguard-embedded",
    "permguard-mirror",
    "permguard-sync",
    "permguard-notp",
    "permguard-decisions",
    "permguard-events",
    "permguard-stream",
    "permguard-client",
    "permguard-peer-client",
    "permguard-outbound",
    "permguard-contracts",
    "permguard-tls",
    "permguard-languages",
    "permguard-evaluation-worker",
    "clap",
    "tokio",
    "rustls",
];

/// What the Cedar engine package may not reach: the server stack, the other engines, the catalogue.
const CEDAR_ENGINE: &[&str] = &[
    "permguard-server",
    "permguard-transport",
    "permguard-telemetry",
    "axum",
    "tonic",
    "hyper",
    "tower-http",
    "opentelemetry",
    "permguard-languages",
    "permguard-language-rego",
    "permguard-language-dogwood",
    "regorus",
    "jsonschema",
    "dogwood-language",
];

/// What the Rego engine package may not reach: the server stack, the other engine packages and
/// engines, the catalogue.
const REGO_ENGINE: &[&str] = &[
    "permguard-server",
    "permguard-transport",
    "permguard-telemetry",
    "axum",
    "tonic",
    "hyper",
    "tower-http",
    "opentelemetry",
    "permguard-languages",
    "permguard-language-cedar",
    "permguard-language-dogwood",
    "cedar-policy",
    "cedar-policy-core",
    "dogwood-language",
];

/// What the Dogwood engine package may not reach: the server stack, the other engine packages, the
/// catalogue, and the Rego engine. Cedar is Dogwood's own: it lowers to it.
const DOGWOOD_ENGINE: &[&str] = &[
    "permguard-server",
    "permguard-transport",
    "permguard-telemetry",
    "axum",
    "tonic",
    "hyper",
    "tower-http",
    "opentelemetry",
    "permguard-languages",
    "permguard-language-cedar",
    "permguard-language-rego",
    "regorus",
    "jsonschema",
];

/// The evidence packages and the stream engine: what keeps records, which a package that only
/// computes over canonical bytes never links.
const EVIDENCE_RUNTIME: &[&str] = &[
    "permguard-decisions",
    "permguard-events",
    "permguard-stream",
];

/// What only a served process links: the server composition, the listeners, the telemetry
/// endpoints and exporters, and the three server adapters.
const SERVER_SIDE: &[&str] = &[
    "permguard-server",
    "permguard-transport",
    "permguard-telemetry",
    "permguard-authority-plane-server",
    "permguard-control-plane-server",
    "permguard-data-plane-server",
    "permguard-all-in-one",
    "tower-http",
    "opentelemetry",
];

/// What a package with no network client may not reach: the client library and what it
/// speaks to a peer with, the generated contracts, and the rustls stack only a client or a listener links.
const NO_CLIENT: &[&str] = &[
    "permguard-client",
    "permguard-peer-client",
    "permguard-outbound",
    "permguard-contracts",
    "rustls",
];

/// What a package that only speaks the request model may not reach: any policy language.
const NO_LANGUAGE: &[&str] = &[
    "permguard-languages",
    "permguard-language-cedar",
    "permguard-language-rego",
    "permguard-language-dogwood",
    "cedar-policy",
    "cedar-policy-core",
    "regorus",
    "jsonschema",
    "dogwood-language",
];

/// What the Control Plane's domain may not reach: the server stack, and the Authority Plane its
/// binary registers beside it.
const CONTROL_PLANE_DOMAIN: &[&str] = &[
    "permguard-server",
    "permguard-transport",
    "permguard-telemetry",
    "axum",
    "tonic",
    "hyper",
    "tower-http",
    "opentelemetry",
    "permguard-authority-plane",
    "permguard-authority-plane-server",
];

#[test]
fn each_layer_reaches_only_what_it_allows() {
    let closures = reached();
    let mut problems = Vec::new();
    for (package, forbidden) in LAYERS {
        let reached = closures
            .get(*package)
            .unwrap_or_else(|| panic!("{package} is a workspace member"));
        for name in *forbidden {
            if reached.contains(*name) {
                problems.push(format!("{package} reaches {name}"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "a layer reaches what it may not (11-refactoring, Target dependency layers):\n  {}",
        problems.join("\n  ")
    );
    // The check reads a real graph: a server composition does reach the stack it forbids.
    for name in SERVER_STACK {
        assert!(
            closures["permguard-all-in-one"].contains(*name),
            "the all-in-one reaches {name}"
        );
    }
}

/// What a build of `package` with only `features` links, through normal and build dependencies:
/// the packages `cargo tree` resolves for it, built by itself, by name.
fn carried_with(package: &str, features: &str) -> BTreeSet<String> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .args([
            "tree",
            // A coloured repeat marker is not the marker these read.
            "--color",
            "never",
            "--locked",
            "--package",
            package,
            "--no-default-features",
            "--features",
            features,
            "--edges",
            "normal,build",
            "--prefix",
            "none",
            "--format",
            "{lib}",
        ])
        .current_dir(&root)
        .output()
        .expect("cargo tree runs");
    assert!(
        output.status.success(),
        "cargo tree: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(|line| line.trim().replace('_', "-"))
        .filter(|name| !name.is_empty())
        .collect()
}

/// A language is a feature of the catalogue (RD-7): a build that names one links that engine and no
/// other, Cedar excepted for Dogwood, which lowers to it. Evaluating is a feature too (RD-6): a
/// build that only validates links no decision point, whichever language it carries, and one that
/// evaluates does.
#[test]
fn a_build_links_only_the_engines_it_carries() {
    let mut problems = Vec::new();
    for (features, carried, absent) in [
        (
            "cedar",
            &["permguard-language-cedar", "cedar-policy"][..],
            &[
                "permguard-language-rego",
                "permguard-language-dogwood",
                "regorus",
                "jsonschema",
                "dogwood-language",
                "permguard-evaluator",
            ][..],
        ),
        (
            "rego",
            &["permguard-language-rego", "regorus", "jsonschema"][..],
            &[
                "permguard-language-cedar",
                "permguard-language-dogwood",
                "cedar-policy",
                "cedar-policy-core",
                "dogwood-language",
                "permguard-evaluator",
            ][..],
        ),
        (
            "cedar,rego,evaluate",
            &["permguard-evaluator", "regorus", "cedar-policy"][..],
            &["permguard-language-dogwood", "dogwood-language"][..],
        ),
        (
            "dogwood",
            &["permguard-language-dogwood", "dogwood-language"][..],
            &[
                "permguard-language-cedar",
                "permguard-language-rego",
                "regorus",
                "jsonschema",
                "permguard-evaluator",
            ][..],
        ),
        (
            "dogwood,evaluate",
            &["permguard-language-dogwood", "permguard-evaluator"][..],
            &[
                "permguard-language-cedar",
                "permguard-language-rego",
                "regorus",
            ][..],
        ),
    ] {
        let linked = carried_with("permguard-languages", features);
        for name in carried {
            if !linked.contains(*name) {
                problems.push(format!("a `{features}` build does not link {name}"));
            }
        }
        for name in absent {
            if linked.contains(*name) {
                problems.push(format!("a `{features}` build links {name}"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "a build links exactly the engines it carries:\n  {}",
        problems.join("\n  ")
    );
}

/// The features `package`'s own build resolves for each workspace package it links, by name: what
/// `cargo tree` resolves when that package alone is built, as its release is.
fn features_of(package: &str) -> BTreeMap<String, BTreeSet<String>> {
    features_with(package, &[])
}

/// The same of `package` built with `selection`, the arguments that select its features.
fn features_with(package: &str, selection: &[&str]) -> BTreeMap<String, BTreeSet<String>> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .args([
            "tree",
            // A coloured repeat marker is not the marker these read.
            "--color",
            "never",
            "--locked",
            "--package",
            package,
            "--edges",
            "normal,build",
            "--prefix",
            "none",
            "--format",
            "{p}|{f}",
        ])
        .args(selection)
        .current_dir(&root)
        .output()
        .expect("cargo tree runs");
    assert!(
        output.status.success(),
        "cargo tree: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut features: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let Some((package, enabled)) = line.split_once('|') else {
            continue;
        };
        let name = package.split(' ').next().unwrap_or_default().to_owned();
        let enabled = enabled.trim().trim_end_matches("(*)").trim();
        features.entry(name).or_default().extend(
            enabled
                .split(',')
                .filter(|feature| !feature.is_empty())
                .map(str::to_owned),
        );
    }
    features
}

/// The Control Plane validates what a push carries and evaluates nothing (RD-6): its own build, the
/// domain's and the server's, carries every language and neither the decision point's evaluating
/// half (`permguard-evaluator`) nor the `evaluate` feature that brings it, the routing and the
/// supervised worker. The Data Plane's build carries both.
#[test]
fn the_control_plane_validates_without_evaluating() {
    let control = features_of("permguard-control-plane-server");
    let data = features_of("permguard-data-plane-server");
    let mut problems = Vec::new();
    for package in ["permguard-control-plane", "permguard-control-plane-server"] {
        if features_of(package).contains_key("permguard-evaluator") {
            problems.push(format!("{package} links permguard-evaluator"));
        }
    }
    if !data.contains_key("permguard-evaluator") {
        problems.push("the Data Plane does not link permguard-evaluator".to_owned());
    }
    for package in [
        "permguard-languages",
        "permguard-language-cedar",
        "permguard-language-dogwood",
        "permguard-language-rego",
    ] {
        match control.get(package) {
            None => problems.push(format!("the Control Plane does not link {package}")),
            Some(enabled) if enabled.contains("evaluate") => {
                problems.push(format!(
                    "the Control Plane builds {package} with `evaluate`"
                ));
            }
            Some(_) => {}
        }
        if !data
            .get(package)
            .is_some_and(|enabled| enabled.contains("evaluate"))
        {
            problems.push(format!(
                "the Data Plane builds {package} without `evaluate`"
            ));
        }
    }
    for language in ["cedar", "dogwood", "rego"] {
        if !control
            .get("permguard-languages")
            .is_some_and(|enabled| enabled.contains(language))
        {
            problems.push(format!("the Control Plane does not carry {language}"));
        }
    }
    assert!(
        problems.is_empty(),
        "the Control Plane validates and the Data Plane evaluates:\n  {}",
        problems.join("\n  ")
    );
}

/// The default implementations are selected by name (RD-17): `permguard-std` has no default
/// bundle, the workspace takes it with none, and every manifest that links it writes the exact
/// implementations it uses. So the one that can mint a certificate authority, `provision`, is in a
/// server's build, which serves the listeners it provisions, and in neither the headless runtime's
/// nor the command line's, which Permguard Admin links.
#[test]
fn the_default_implementations_are_selected_by_name() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read = |path: &Path| {
        std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
    };
    let mut problems = Vec::new();

    let own = read(&root.join("crates/permguard-std/Cargo.toml"));
    if !own.lines().any(|line| line.trim() == "default = []") {
        problems.push("permguard-std declares a default bundle".to_owned());
    }
    let workspace = read(&root.join("Cargo.toml"));
    if !workspace.lines().any(|line| {
        line.starts_with("permguard-std = ") && line.contains("default-features = false")
    }) {
        problems.push("the workspace takes permguard-std with its default features".to_owned());
    }
    let mut manifests = 0;
    for entry in std::fs::read_dir(root.join("crates")).expect("the crates directory") {
        let manifest = entry.expect("a crate directory").path().join("Cargo.toml");
        if !manifest.is_file() || manifest.ends_with("permguard-std/Cargo.toml") {
            continue;
        }
        for line in read(&manifest).lines() {
            // A package's own tests may name it by path to turn its features on; any other mention
            // is a dependency, and names its features.
            if line.starts_with("permguard-std") && !line.contains("features = [") {
                problems.push(format!(
                    "{} links permguard-std without naming its features: `{line}`",
                    manifest.display()
                ));
            }
            if line.starts_with("permguard-std") {
                manifests += 1;
            }
        }
    }
    assert!(manifests > 0, "no manifest links permguard-std");

    let selected = |package: &str| {
        features_of(package)
            .remove("permguard-std")
            .unwrap_or_default()
    };
    for package in ["permguard-runtime", "permguard-cli", "permguard-offline"] {
        if selected(package).contains("provision") {
            problems.push(format!("{package} builds permguard-std with `provision`"));
        }
    }
    if !selected("permguard-server").contains("provision") {
        problems.push("permguard-server builds permguard-std without `provision`".to_owned());
    }
    assert!(
        problems.is_empty(),
        "the default implementations are selected by name:\n  {}",
        problems.join("\n  ")
    );
}

/// A standalone Plane server links its own Plane's packages and no other's, whatever backend its
/// volume is on; the Control Plane's binary alone may serve the Authority Plane beside it, and only
/// the binary: a build of its package as a library links no Authority Plane.
#[test]
fn a_standalone_server_links_no_plane_but_its_own() {
    const PLANES: &[&str] = &[
        "audit-plane",
        "authority-plane",
        "control-plane",
        "data-plane",
        "inventory-plane",
        "platform-plane",
    ];
    let of = |plane: &str| format!("permguard-{plane}");
    let mut problems = Vec::new();
    for (server, features, planes) in [
        ("permguard-audit-plane-server", "bin", &["audit-plane"][..]),
        (
            "permguard-authority-plane-server",
            "bin",
            &["authority-plane"],
        ),
        (
            "permguard-control-plane-server",
            "bin",
            &["authority-plane", "control-plane"],
        ),
        ("permguard-control-plane-server", "", &["control-plane"]),
        ("permguard-data-plane-server", "bin", &["data-plane"]),
        (
            "permguard-inventory-plane-server",
            "bin",
            &["inventory-plane"],
        ),
        (
            "permguard-platform-plane-server",
            "bin",
            &["platform-plane"],
        ),
    ] {
        let linked = carried_with(server, features);
        for plane in planes {
            if !linked.contains(&of(plane)) {
                problems.push(format!("{server} (`{features}`) does not link {plane}"));
            }
        }
        for foreign in PLANES.iter().filter(|plane| !planes.contains(*plane)) {
            for name in linked.iter().filter(|name| name.starts_with(&of(foreign))) {
                problems.push(format!("{server} (`{features}`) links {name}"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "a standalone server serves its own Plane:\n  {}",
        problems.join("\n  ")
    );
}

/// No shared crate links the memberships of a Host, with any feature (ISO-001): they are a part of
/// it that a Plane brings, so a server whose Plane holds none links nothing of them. Nor do the
/// Planes that hold none, which follow nobody and admit no member (D-044).
#[test]
fn only_what_holds_memberships_links_them() {
    const MEMBERSHIPS: [&str; 2] = ["permguard-membership", "permguard-membership-server"];
    let linked = |package: &str| {
        features_with(package, &["--all-features"])
            .keys()
            .any(|name| MEMBERSHIPS.contains(&name.as_str()))
    };
    let mut problems = Vec::new();
    for package in shared_crates() {
        if linked(package) {
            problems.push(format!("the shared crate {package} links them"));
        }
    }
    for plane in ["audit", "authority", "inventory", "platform"] {
        let server = format!("permguard-{plane}-plane-server");
        if linked(&server) {
            problems.push(format!("{server}, whose Plane holds none, links them"));
        }
    }
    for package in [
        "permguard-all-in-one",
        "permguard-control-plane-server",
        "permguard-data-plane-server",
        "permguard-embedded",
    ] {
        if !linked(package) {
            problems.push(format!("{package} does not link them"));
        }
    }
    assert!(
        problems.is_empty(),
        "the memberships are brought by the Planes that hold them:\n  {}",
        problems.join("\n  ")
    );
}

/// The Host's runtime is headless (RD-15), its composition included: built by itself it links no
/// listener, no network client, no generated contract, no TLS stack and no telemetry exporter.
/// What reaches a network is an adapter a build composes: a server's build selects the KMS custody
/// of `permguard-offline`, which the runtime's own build leaves out and refuses by name.
#[test]
fn the_runtime_is_headless_and_a_server_composes_its_adapters() {
    let runtime = carried_with("permguard-runtime", "");
    let mut problems = Vec::new();
    for name in SERVER_STACK.iter().copied().chain([
        "permguard-client",
        "permguard-peer-client",
        "permguard-outbound",
        "permguard-contracts",
        "rustls",
        "tokio-rustls",
        "hyper-util",
        // The postgresql-s3 backend is a binary's to register: the runtime links neither store.
        "permguard-postgres",
        "permguard-s3",
        "permguard-host-postgres-s3",
        // No argument parser either: a command line is a binary's.
        "clap",
    ]) {
        if runtime.contains(name) {
            problems.push(format!("permguard-runtime, built by itself, links {name}"));
        }
    }
    for name in ["permguard-host", "permguard-offline"] {
        if !runtime.contains(name) {
            problems.push(format!("permguard-runtime does not link {name}"));
        }
    }
    // Nor the evidence engines: each Plane opens the streams it writes and keeps, and the runtime
    // runs them through the Host's traits, never knowing whose they are.
    for name in [
        "permguard-stream",
        "permguard-decisions",
        "permguard-events",
    ] {
        if runtime.contains(name) {
            problems.push(format!("permguard-runtime, built by itself, links {name}"));
        }
    }
    if features_of("permguard-runtime")
        .get("permguard-offline")
        .is_some_and(|enabled| enabled.contains("kms") || enabled.contains("pkcs11"))
    {
        problems.push("permguard-runtime selects a remote custody".to_owned());
    }
    // Nor does the server kit, by itself (phase 6): a remote custody and a command line are what
    // a binary selects, and every Permguard binary does.
    let server = features_of("permguard-server");
    if server
        .get("permguard-offline")
        .is_some_and(|enabled| enabled.contains("kms") || enabled.contains("pkcs11"))
        || server
            .get("permguard-server")
            .is_some_and(|enabled| enabled.contains("cli"))
    {
        problems.push("permguard-server selects a remote custody or a command line".to_owned());
    }
    for binary in [
        "permguard-all-in-one",
        "permguard-authority-plane-server",
        "permguard-control-plane-server",
        "permguard-data-plane-server",
    ] {
        let composed = features_of(binary);
        if !composed
            .get("permguard-offline")
            .is_some_and(|enabled| enabled.contains("kms"))
            || !composed
                .get("permguard-server")
                .is_some_and(|enabled| enabled.contains("cli"))
        {
            problems.push(format!(
                "{binary} does not compose the KMS custody and the command line"
            ));
        }
    }
    assert!(
        problems.is_empty(),
        "the runtime is headless and a server composes its adapters:\n  {}",
        problems.join("\n  ")
    );
}

/// What only a Plane that keeps evidence links (ISO-003, iteration 6 WP-04): the engine of its
/// streams and their records. The server kit asks a Plane's module how one of its streams is
/// checked; an embedded Host links what it keeps of them.
const EVIDENCE: &[&str] = &[
    "permguard-stream",
    "permguard-decisions",
    "permguard-events",
];

/// The Data Plane embedded over a Host composed for it (`permguard-embedded`) links the headless
/// runtime and no server: built by itself, no listener, no transport, no telemetry exporter, no
/// network client, no generated contract, no TLS stack and no argument parser. What dials out arrives
/// only with the adapter an application selects, the Authority refresh, and never a server's; a
/// shared Plane only with the feature that composes it, its domain and never its server; an engine of
/// evidence only with the feature of that evidence.
#[test]
fn an_embedded_host_links_no_server_and_only_the_adapters_it_selects() {
    let alone = carried_with("permguard-embedded", "");
    let refreshing = carried_with("permguard-embedded", "authority-refresh");
    let mut problems = Vec::new();
    for name in SERVER_STACK.iter().copied().chain([
        "permguard-client",
        "permguard-peer-client",
        "permguard-outbound",
        "permguard-contracts",
        "permguard-audit-plane",
        "permguard-inventory-plane",
        "rustls",
        "clap",
    ]) {
        if alone.contains(name) {
            problems.push(format!("permguard-embedded, built by itself, links {name}"));
        }
    }
    // The partition's shared Planes, beside the Data Plane: each its domain, never its server.
    for (feature, domain, server) in [
        (
            "audit-plane",
            "permguard-audit-plane",
            "permguard-audit-plane-server",
        ),
        (
            "inventory-plane",
            "permguard-inventory-plane",
            "permguard-inventory-plane-server",
        ),
    ] {
        let linked = carried_with("permguard-embedded", feature);
        if !linked.contains(domain) {
            problems.push(format!("with `{feature}`, it does not link {domain}"));
        }
        for name in [
            server,
            "permguard-server",
            "permguard-transport",
            "permguard-telemetry",
        ] {
            if linked.contains(name) {
                problems.push(format!("with `{feature}`, it links {name}"));
            }
        }
    }
    for (feature, kept) in [
        ("", &[][..]),
        (
            "decision-evidence",
            &["permguard-stream", "permguard-decisions"][..],
        ),
        (
            "event-evidence",
            &["permguard-stream", "permguard-events"][..],
        ),
    ] {
        let linked = carried_with("permguard-embedded", feature);
        for name in EVIDENCE {
            match (linked.contains(*name), kept.contains(name)) {
                (true, false) => problems.push(format!("with `{feature}`, it links {name}")),
                (false, true) => {
                    problems.push(format!("with `{feature}`, it does not link {name}"))
                }
                _ => {}
            }
        }
    }
    for name in [
        "permguard-runtime",
        "permguard-data-plane",
        "permguard-host",
    ] {
        if !alone.contains(name) {
            problems.push(format!("permguard-embedded does not link {name}"));
        }
    }
    // The member side is a client too: the peer channel's initiator, over the shared TLS policy.
    let member = carried_with("permguard-embedded", "membership");
    for (feature, linked) in [("authority-refresh", &refreshing), ("membership", &member)] {
        if !linked.contains("permguard-outbound") {
            problems.push(format!(
                "with `{feature}`, it does not link permguard-outbound"
            ));
        }
        for name in [
            // What a Host asks of other servers is not a client's library, with its surfaces.
            "permguard-client",
            "permguard-server",
            "permguard-transport",
            "permguard-telemetry",
        ] {
            if linked.contains(name) {
                problems.push(format!("with `{feature}`, it links {name}"));
            }
        }
    }
    if !member.contains("permguard-tls") {
        problems.push("with `membership`, it does not link permguard-tls".to_owned());
    }
    if features_of("permguard-embedded")
        .get("permguard-std")
        .is_some_and(|enabled| enabled.contains("provision"))
    {
        problems.push("permguard-embedded builds permguard-std with `provision`".to_owned());
    }
    assert!(
        problems.is_empty(),
        "an embedded Host links no server:\n  {}",
        problems.join("\n  ")
    );
}

/// The command line is a library a program embeds (phase 6): built with no feature it links no
/// engine, no Plane's domain that carries them, no completion generator, and never a server. A
/// language is a feature, as is the Authority Plane's domain, for the command that opens its stores
/// offline. The offline restore brings that domain and the Control Plane's, with every language it
/// validates, and `cli-bin` is the official binary whole.
#[test]
fn the_command_line_library_links_only_what_a_program_selects() {
    const CEDAR: &[&str] = &["permguard-language-cedar", "cedar-policy"];
    const REGO: &[&str] = &["permguard-language-rego", "regorus"];
    const DOGWOOD: &[&str] = &["permguard-language-dogwood", "dogwood-language"];
    const AUTHORITY: &[&str] = &["permguard-authority-plane"];
    const RESTORE: &[&str] = &["permguard-control-plane", "permguard-data-plane"];
    const COMPLETIONS: &[&str] = &["clap-complete"];
    let mut problems = Vec::new();
    for (features, carried, absent) in [
        (
            "",
            &[][..],
            &[CEDAR, REGO, DOGWOOD, AUTHORITY, RESTORE, COMPLETIONS][..],
        ),
        (
            "authority-plane",
            &[AUTHORITY][..],
            &[CEDAR, REGO, DOGWOOD, RESTORE, COMPLETIONS][..],
        ),
        (
            "cedar",
            &[CEDAR][..],
            &[
                REGO,
                &["permguard-language-dogwood"],
                AUTHORITY,
                RESTORE,
                COMPLETIONS,
            ][..],
        ),
        (
            "rego",
            &[REGO][..],
            &[CEDAR, DOGWOOD, AUTHORITY, RESTORE, COMPLETIONS][..],
        ),
        (
            "cedar,dogwood,rego,volume-restore",
            &[CEDAR, REGO, DOGWOOD, AUTHORITY, RESTORE][..],
            &[COMPLETIONS][..],
        ),
        (
            "cli-bin",
            &[CEDAR, REGO, DOGWOOD, AUTHORITY, RESTORE, COMPLETIONS][..],
            &[][..],
        ),
    ] {
        let linked = carried_with("permguard-cli", features);
        for name in carried.iter().flat_map(|names| names.iter()) {
            if !linked.contains(*name) {
                problems.push(format!("built with `{features}`, it does not link {name}"));
            }
        }
        for name in absent
            .iter()
            .flat_map(|names| names.iter())
            .chain(SERVER_SIDE)
        {
            if linked.contains(*name) {
                problems.push(format!("built with `{features}`, it links {name}"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "the command line library links what a program selects:\n  {}",
        problems.join("\n  ")
    );
}

/// The server is a kit until a program selects what it owns (phase 6): built with no feature it
/// links no argument parser and no OTLP exporter, and each Plane's adapter, as a library, links
/// the kit and no more. Whatever is selected, it links no engine of a Plane's evidence. A feature brings what it names: `cli` the parser, `otel` the exporter.
#[test]
fn the_server_kit_links_nothing_a_program_owns_until_it_is_selected() {
    const PARSER: &[&str] = &["clap"];
    const EXPORTER: &[&str] = &[
        "opentelemetry",
        "opentelemetry-otlp",
        "opentelemetry-sdk",
        "tracing-opentelemetry",
    ];
    let mut problems = Vec::new();
    for (package, features, carried, absent) in [
        (
            "permguard-server",
            "",
            &[][..],
            &[PARSER, EXPORTER, EVIDENCE][..],
        ),
        (
            "permguard-server",
            "cli",
            &[PARSER][..],
            &[EXPORTER, EVIDENCE][..],
        ),
        (
            "permguard-server",
            "otel",
            &[EXPORTER][..],
            &[PARSER, EVIDENCE][..],
        ),
        (
            "permguard-server",
            "signals,authority-refresh,kms",
            &[][..],
            &[PARSER, EXPORTER, EVIDENCE][..],
        ),
        (
            "permguard-authority-plane-server",
            "",
            &[][..],
            &[PARSER, EXPORTER, EVIDENCE][..],
        ),
        (
            "permguard-control-plane-server",
            "",
            &[][..],
            &[PARSER, EXPORTER][..],
        ),
        (
            "permguard-data-plane-server",
            "",
            &[][..],
            &[PARSER, EXPORTER][..],
        ),
        (
            "permguard-data-plane-server",
            "bin",
            &[PARSER, EXPORTER][..],
            &[][..],
        ),
    ] {
        let linked = carried_with(package, features);
        for name in carried.iter().flat_map(|names| names.iter()) {
            if !linked.contains(*name) {
                problems.push(format!(
                    "{package} built with `{features}` does not link {name}"
                ));
            }
        }
        for name in absent.iter().flat_map(|names| names.iter()) {
            if linked.contains(*name) {
                problems.push(format!("{package} built with `{features}` links {name}"));
            }
        }
        // The kit is what every one of them is built on.
        if !linked.contains("permguard-runtime") {
            problems.push(format!(
                "{package} built with `{features}` links no runtime"
            ));
        }
    }
    assert!(
        problems.is_empty(),
        "the server kit links what a program selects:\n  {}",
        problems.join("\n  ")
    );
}

/// The Data Plane is the evaluator and the request model until a capability is named (phase 6):
/// with no feature it links no Host, no ledger, no synchronization, no evidence and no
/// asynchronous runtime; each capability then brings its own packages and no other's, and none
/// brings a server, a transport, a telemetry exporter or a network client.
#[test]
fn the_data_plane_links_only_the_capabilities_it_selects() {
    const HOST: &[&str] = &["permguard-host", "tokio"];
    const LEDGER: &[&str] = &["permguard-mirror", "permguard-notp"];
    const SYNC: &[&str] = &["permguard-sync"];
    const DECISIONS: &[&str] = &["permguard-decisions"];
    const EVENTS: &[&str] = &["permguard-events"];
    const STREAM: &[&str] = &["permguard-stream"];
    // What no profile of the domain links, whatever it selects.
    const NEVER: &[&str] = &[
        "permguard-runtime",
        "permguard-std",
        "permguard-offline",
        "permguard-embedded",
        "permguard-data-plane-server",
        "permguard-control-plane",
        "permguard-authority-plane",
        "clap",
    ];
    let mut problems = Vec::new();
    for (features, carried, absent) in [
        (
            "",
            &[][..],
            &[HOST, LEDGER, SYNC, DECISIONS, EVENTS, STREAM][..],
        ),
        (
            "local-ledger",
            &[HOST, LEDGER][..],
            &[SYNC, DECISIONS, EVENTS, STREAM][..],
        ),
        (
            "sync",
            &[HOST, LEDGER, SYNC][..],
            &[DECISIONS, EVENTS, STREAM][..],
        ),
        (
            "decision-evidence",
            &[HOST, LEDGER, DECISIONS, STREAM][..],
            &[SYNC, EVENTS][..],
        ),
        (
            "event-evidence",
            &[HOST, LEDGER, EVENTS, STREAM][..],
            &[SYNC, DECISIONS][..],
        ),
        (
            "sync,decision-evidence,event-evidence",
            &[HOST, LEDGER, SYNC, DECISIONS, EVENTS, STREAM][..],
            &[][..],
        ),
    ] {
        let linked = carried_with("permguard-data-plane", features);
        for name in carried.iter().flat_map(|names| names.iter()) {
            if !linked.contains(*name) {
                problems.push(format!("built with `{features}`, it does not link {name}"));
            }
        }
        for name in absent
            .iter()
            .flat_map(|names| names.iter())
            .chain(NEVER)
            .chain(SERVER_STACK)
            .chain(NO_CLIENT)
            .chain(
                NO_LANGUAGE
                    .iter()
                    .filter(|name| **name != "permguard-languages"),
            )
        {
            if linked.contains(*name) {
                problems.push(format!("built with `{features}`, it links {name}"));
            }
        }
        // Every profile is the evaluator's: that is what the Data Plane decides with.
        if !linked.contains("permguard-evaluator") {
            problems.push(format!("built with `{features}`, it links no evaluator"));
        }
    }
    assert!(
        problems.is_empty(),
        "the Data Plane links the capabilities it selects:\n  {}",
        problems.join("\n  ")
    );
}

/// What a record, its chain and its signed batch do not need (phase 6): the Host and its runtime,
/// the default implementations, the stream engine, a ledger, a Plane, a client and an
/// asynchronous runtime.
const NOT_A_RECORD: &[&str] = &[
    "permguard-host",
    "permguard-host-core",
    "permguard-runtime",
    "permguard-std",
    "permguard-stream",
    "permguard-offline",
    "permguard-notp",
    "permguard-mirror",
    "permguard-sync",
    "permguard-data-plane",
    "permguard-control-plane",
    "permguard-authority-plane",
    "permguard-embedded",
    "permguard-client",
    "permguard-peer-client",
    "permguard-outbound",
    "permguard-contracts",
    "permguard-tls",
    "permguard-languages",
    "clap",
    "tokio",
    "rustls",
];

/// An evidence model is the record alone (phase 6): built with no feature it links no Host, no
/// stream engine and no decision point, and neither model links the other. A decision record's
/// answer from an evaluator's brings the kernel with no language, and still no Host. `stream` is the
/// only way either reaches a Host, and each does; the event model's `storage` (its temporal index)
/// brings the storage library beneath the Host, and no Host.
#[test]
fn an_evidence_model_links_no_host_until_a_runtime_is_selected() {
    let mut problems = Vec::new();
    for (package, features, other) in [
        ("permguard-decisions", "", "permguard-events"),
        ("permguard-decisions", "evaluator", "permguard-events"),
        ("permguard-events", "", "permguard-decisions"),
    ] {
        let linked = carried_with(package, features);
        for name in NOT_A_RECORD
            .iter()
            .chain(SERVER_STACK)
            .chain(LANGUAGE_CORE)
            .chain(&[other])
        {
            if linked.contains(*name) {
                problems.push(format!("{package} built with `{features}` links {name}"));
            }
        }
        let evaluates = linked.contains("permguard-evaluator");
        if evaluates != (features == "evaluator") {
            problems.push(format!(
                "{package} built with `{features}`: linking the evaluator is {evaluates}"
            ));
        }
    }
    // The check reads a real graph: a runtime half does reach the Host, and the registration the
    // stream engine.
    for (package, features, reached) in [
        (
            "permguard-decisions",
            "stream",
            &["permguard-host", "permguard-stream"][..],
        ),
        ("permguard-events", "storage", &["permguard-host-core"][..]),
        (
            "permguard-events",
            "stream",
            &["permguard-host", "permguard-stream"][..],
        ),
    ] {
        let linked = carried_with(package, features);
        for name in reached {
            if !linked.contains(*name) {
                problems.push(format!(
                    "{package} built with `{features}` does not link {name}"
                ));
            }
        }
    }
    if carried_with("permguard-events", "storage").contains("permguard-host") {
        problems.push("permguard-events built with `storage` links permguard-host".to_owned());
    }
    assert!(
        problems.is_empty(),
        "an evidence model is the record alone:\n  {}",
        problems.join("\n  ")
    );
}

/// The kernel selects its language (phase 6): built with none it links no engine at all, and with
/// one it links that language's package and engine and no other language's. Dogwood is none of
/// them: it decides against a history the kernel keeps none of, so no feature of the kernel links
/// it, and it is validated by its own package and decided by the Data Plane.
#[test]
fn the_evaluator_links_only_the_one_engine_it_selects() {
    const CEDAR: &[&str] = &["permguard-language-cedar"];
    const REGO: &[&str] = &["permguard-language-rego", "regorus", "jsonschema"];
    const DOGWOOD: &[&str] = &["permguard-language-dogwood", "dogwood-language"];
    let mut problems = Vec::new();
    for (features, carried, absent) in [
        (
            "",
            &[][..],
            &[CEDAR, REGO, DOGWOOD, &["cedar-policy", "cedar-policy-core"]][..],
        ),
        (
            "cedar",
            &["permguard-language-cedar", "cedar-policy"][..],
            &[REGO, DOGWOOD][..],
        ),
        (
            "rego",
            &["permguard-language-rego", "regorus"][..],
            &[CEDAR, DOGWOOD, &["cedar-policy", "cedar-policy-core"]][..],
        ),
        (
            "cedar,rego,threads",
            &["permguard-language-cedar", "permguard-language-rego"][..],
            &[DOGWOOD][..],
        ),
    ] {
        let linked = carried_with("permguard-evaluator", features);
        for name in carried {
            if !linked.contains(*name) {
                problems.push(format!("built with `{features}`, it does not link {name}"));
            }
        }
        for name in absent.iter().flat_map(|names| names.iter()) {
            if linked.contains(*name) {
                problems.push(format!("built with `{features}`, it links {name}"));
            }
        }
        for name in NOT_A_DECISION.iter().chain(SERVER_STACK) {
            if linked.contains(*name) {
                problems.push(format!("built with `{features}`, it links {name}"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "the evaluator links the decision alone and the engine it selects:\n  {}",
        problems.join("\n  ")
    );
}

/// A decision record and an event record are a normative model first (RD-14): built with no
/// feature, each package links no Host stream engine, which is what a verifier links; the stream
/// registration is the feature that brings it, and the event model's temporal index does not. The
/// Control Plane's domain registers the two streams and keeps what it receives on its Host's
/// consumer, so its build takes the registration and never the temporal index.
#[test]
fn an_evidence_model_links_no_stream_runtime_until_a_feature_asks() {
    let mut problems = Vec::new();
    for package in ["permguard-decisions", "permguard-events"] {
        if carried_with(package, "").contains("permguard-stream") {
            problems.push(format!(
                "{package}, the model alone, links permguard-stream"
            ));
        }
        if !carried_with(package, "stream").contains("permguard-stream") {
            problems.push(format!(
                "{package} with `stream` does not link permguard-stream"
            ));
        }
    }
    if carried_with("permguard-events", "storage").contains("permguard-stream") {
        problems.push("permguard-events with `storage` links permguard-stream".to_owned());
    }
    let control = features_of("permguard-control-plane");
    for package in ["permguard-decisions", "permguard-events"] {
        match control.get(package) {
            None => problems.push(format!("the Control Plane does not link {package}")),
            Some(enabled) => {
                if enabled.contains("storage") {
                    problems.push(format!("the Control Plane builds {package} with `storage`"));
                }
                if !enabled.contains("stream") {
                    problems.push(format!(
                        "the Control Plane builds {package} without `stream`"
                    ));
                }
            }
        }
    }
    assert!(
        problems.is_empty(),
        "an evidence model is selectable alone:
  {}",
        problems.join("\n  ")
    );
}

/// The embedded Data Plane carries the languages its application selects and no other, and none by
/// default (`11-refactoring/1-dependencies.md`, Feature and profile model): built by itself with
/// one language's feature, it links that engine, the decision point, and neither another engine
/// nor a server, a listener or a telemetry exporter.
#[test]
fn an_embedded_data_plane_links_only_the_languages_it_selects() {
    // What only a server or a network client links, and the default implementations an
    // application injects its own of.
    const NEVER: &[&str] = &[
        "permguard-server",
        "permguard-transport",
        "permguard-telemetry",
        "permguard-std",
        "permguard-client",
        "permguard-peer-client",
        "permguard-outbound",
        "permguard-contracts",
        "axum",
        "tonic",
        "hyper",
        "tower-http",
        "opentelemetry",
    ];
    let mut problems = Vec::new();
    for (features, carried, absent) in [
        (
            "",
            &["permguard-language-core", "permguard-evaluator"][..],
            &[
                "permguard-language-cedar",
                "permguard-language-rego",
                "permguard-language-dogwood",
                "cedar-policy",
                "regorus",
                "dogwood-language",
            ][..],
        ),
        (
            "cedar",
            &[
                "permguard-language-cedar",
                "cedar-policy",
                "permguard-evaluator",
            ][..],
            &[
                "permguard-language-rego",
                "permguard-language-dogwood",
                "regorus",
                "jsonschema",
                "dogwood-language",
            ][..],
        ),
        (
            "rego",
            &["permguard-language-rego", "regorus", "permguard-evaluator"][..],
            &[
                "permguard-language-cedar",
                "permguard-language-dogwood",
                "cedar-policy",
                "dogwood-language",
            ][..],
        ),
        (
            "dogwood",
            &["permguard-language-dogwood", "dogwood-language"][..],
            &[
                "permguard-language-cedar",
                "permguard-language-rego",
                "regorus",
                "jsonschema",
            ][..],
        ),
    ] {
        let linked = carried_with("permguard-data-plane", features);
        for name in carried {
            if !linked.contains(*name) {
                problems.push(format!("built with `{features}`, it does not link {name}"));
            }
        }
        for name in absent.iter().chain(NEVER) {
            if linked.contains(*name) {
                problems.push(format!("built with `{features}`, it links {name}"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "an embedded Data Plane links what its features select:\n  {}",
        problems.join("\n  ")
    );
}

/// The client library carries the transports its consumer selects and no other (RD-10): built for
/// REST alone it links no tonic and no generated contract, whatever surfaces it serves; built for
/// gRPC it links them, and the stubs of a server in neither case.
#[test]
fn a_client_links_only_the_transports_it_selects() {
    const SURFACES: &str = "catalog,notp,decisions,events,pdp,temporal,host,authority";
    // A member's half of a session dials out too, for its Host: it links the shared TLS policy, and
    // neither the listener side nor a server.
    let peer = carried_with("permguard-membership", "dial");
    assert!(
        peer.contains("permguard-tls")
            && !peer.contains("permguard-transport")
            && !peer.contains("permguard-server"),
        "the peer initiator links the TLS policy and no listener"
    );
    let rest = carried_with("permguard-client", &format!("http,{SURFACES}"));
    let grpc = carried_with("permguard-client", &format!("grpc,{SURFACES}"));
    let mut problems = Vec::new();
    // Axum is tonic's own, for the router its default features carry: a gRPC client links it
    // through tonic, and a REST client not at all.
    for name in ["tonic", "prost", "permguard-contracts", "axum", "hyper"] {
        if rest.contains(name) {
            problems.push(format!("built for REST alone, it links {name}"));
        }
        if !grpc.contains(name) {
            problems.push(format!("built for gRPC, it does not link {name}"));
        }
    }
    for linked in [&rest, &grpc] {
        for name in [
            "permguard-server",
            "permguard-transport",
            "permguard-languages",
            "cedar-policy",
            "regorus",
        ] {
            if linked.contains(name) {
                problems.push(format!("a client links {name}"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "a client links the transports it selects:\n  {}",
        problems.join("\n  ")
    );
}

/// A client of one Plane links no other's contract, no Host and no policy language (ISO-008): each
/// surface alone, over both transports, brings the contract of its own Plane. The request of a
/// decision is the languages' own type, whose crate links no engine.
#[test]
fn a_surface_of_the_client_links_the_contract_of_its_own_plane_alone() {
    const REQUEST: &str = "permguard-language-core";
    let mut problems = Vec::new();
    for (surface, contracts, beside) in [
        ("catalog", "control-client", &[][..]),
        ("notp", "control-client", &["permguard-mirror"][..]),
        ("decisions", "control-client", &[][..]),
        ("events", "control-client", &[][..]),
        ("pdp", "data-client", &[REQUEST][..]),
        ("temporal", "data-client", &[REQUEST][..]),
        ("authority", "authority-client", &[][..]),
        ("audit", "audit-client", &[][..]),
        ("inventory", "inventory-client", &[][..]),
        (
            "host",
            "host-client membership-client stream-client",
            &[][..],
        ),
        // A transport alone brings no Plane's.
        ("grpc", "", &[][..]),
    ] {
        let selected = format!("http,grpc,{surface}");
        let linked = features_with(
            "permguard-client",
            &["--no-default-features", "--features", &selected],
        );
        let spoken: Vec<&str> = linked
            .get("permguard-contracts")
            .into_iter()
            .flatten()
            .map(String::as_str)
            .filter(|feature| feature.ends_with("-client") || feature.ends_with("-server"))
            .collect();
        if spoken.join(" ") != contracts {
            problems.push(format!(
                "`{surface}` links the contracts `{}`, not `{contracts}`",
                spoken.join(" ")
            ));
        }
        let watched = NO_LANGUAGE.iter().copied().chain([
            REQUEST,
            "permguard-host",
            "permguard-mirror",
            "permguard-outbound",
        ]);
        for name in watched {
            if linked.contains_key(name) != beside.contains(&name) {
                let verb = if beside.contains(&name) {
                    "does not link"
                } else {
                    "links"
                };
                problems.push(format!("`{surface}` {verb} {name}"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "a client of one Plane links what that Plane's surface needs:\n  {}",
        problems.join("\n  ")
    );
}

/// The open-source workspace is closed over itself and the public registry (phase 6): every
/// package of the resolved graph, development dependencies included, is either a member kept
/// under this repository's root or a crate of crates.io. A path that leaves the repository is how
/// another edition's code would arrive, a proprietary one's included, and `deny.toml`, which
/// refuses a git source and an unknown registry, says nothing of a path.
#[test]
fn every_package_is_this_repository_s_or_the_public_registry_s() {
    const REGISTRY: &str = "registry+https://github.com/rust-lang/crates.io-index";
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--all-features",
            "--locked",
        ])
        .current_dir(&root)
        .output()
        .expect("cargo metadata runs");
    assert!(
        output.status.success(),
        "cargo metadata: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let metadata: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("cargo metadata is JSON");
    let workspace = Path::new(metadata["workspace_root"].as_str().expect("a root"))
        .canonicalize()
        .expect("the workspace root exists");

    let mut problems = Vec::new();
    let mut members = 0;
    for package in metadata["packages"].as_array().expect("packages") {
        let name = package["name"].as_str().expect("a name");
        match package["source"].as_str() {
            // No source: a path dependency, which stays under the repository's root.
            None => {
                members += 1;
                let manifest = Path::new(package["manifest_path"].as_str().expect("a manifest"));
                let inside = manifest
                    .canonicalize()
                    .is_ok_and(|manifest| manifest.starts_with(&workspace));
                if !inside {
                    problems.push(format!(
                        "{name} is a path dependency outside the repository: {}",
                        manifest.display()
                    ));
                }
            }
            Some(source) if source == REGISTRY => {}
            Some(source) => problems.push(format!("{name} comes from {source}")),
        }
    }
    // The check reads a real graph: the workspace's own packages are the path dependencies.
    assert!(
        members >= 36,
        "the workspace's packages are read: {members}"
    );
    assert!(
        problems.is_empty(),
        "the workspace reaches outside itself and the public registry:\n  {}",
        problems.join("\n  ")
    );
}
