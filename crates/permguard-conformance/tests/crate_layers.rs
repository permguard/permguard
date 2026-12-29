// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The layer of every crate of the workspace, and which crate may link which.
//!
//! | Layer | What it holds                                                                          |
//! | ----- | -------------------------------------------------------------------------------------- |
//! | L4    | the Plane servers, the binaries and the checks: what composes                          |
//! | L3    | the Planes' domains and their storage adapters, the server kit, the client, the embed  |
//! | L2    | the Host, its runtime, its storage, and the evidence and mirrors built on it           |
//! | L1    | the core, and infrastructure that knows no Host                                        |
//! | L0    | leaves: ids, contracts, and what links nothing of the workspace                        |
//!
//! | Rule                                                                                             |
//! | ------------------------------------------------------------------------------------------------ |
//! | Every crate has one layer, in [`LAYERS`]: a new one is refused until it is given one              |
//! | A crate links its own layer and those beneath, never one above                                   |
//! | An L4 crate links another L4 one only as a recorded composition, in [`COMPOSITIONS`]              |
//! | A Plane's packages are linked by that Plane's own and by recorded compositions, by nobody else    |
//! | [`APART`] names what a layer alone does not keep apart; [`KNOWN_EXCEPTIONS`] what still crosses it |
//!
//! What counts is a crate's declared dependencies, normal and build, the optional ones included:
//! an edge behind a feature is an edge. Dev-dependencies are left out, as a test may compose
//! anything; none of them reaches a build. `dependency_direction.rs` reads the resolved graph for
//! the narrower rules, transitive ones included.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

/// Every crate of the workspace, by layer, the lowest first.
const LAYERS: &[&[&str]] = &[
    // L0: ids, contracts, and leaves that link nothing of the workspace.
    &[
        "permguard-authority-contract",
        "permguard-canonical",
        "permguard-contracts",
        "permguard-id",
        "permguard-net",
        "permguard-owner-only",
    ],
    // L1: the core, the clients of a store, the TLS and transport every endpoint shares, the
    // policy languages and what evaluates them. None knows a Host.
    &[
        "permguard-core",
        "permguard-database",
        "permguard-evaluator",
        "permguard-language-cedar",
        "permguard-language-core",
        "permguard-language-dogwood",
        "permguard-language-rego",
        "permguard-languages",
        "permguard-notp",
        "permguard-objects",
        "permguard-postgres",
        "permguard-s3",
        "permguard-telemetry",
        "permguard-tls",
        "permguard-transport",
    ],
    // L2: the Host and what is built on it for every Plane.
    &[
        "permguard-decisions",
        "permguard-events",
        "permguard-host",
        "permguard-host-postgres",
        "permguard-host-postgres-s3",
        "permguard-mirror",
        "permguard-offline",
        "permguard-runtime",
        "permguard-std",
        "permguard-stream",
        "permguard-sync",
    ],
    // L3: each Plane's domain and its storage adapter, and the facades over the layers beneath.
    &[
        "permguard-audit-plane",
        "permguard-audit-plane-postgres-s3",
        "permguard-authority-plane",
        "permguard-authority-plane-postgres-s3",
        "permguard-client",
        "permguard-control-plane",
        "permguard-control-plane-postgres-s3",
        "permguard-data-plane",
        "permguard-embedded",
        "permguard-inventory-plane",
        "permguard-inventory-plane-postgres-s3",
        "permguard-platform-plane",
        "permguard-server",
    ],
    // L4: what is run.
    &[
        "permguard-all-in-one",
        "permguard-audit-plane-server",
        "permguard-authority-plane-server",
        "permguard-cli",
        "permguard-conformance",
        "permguard-control-plane-server",
        "permguard-data-plane-server",
        "permguard-evaluation-worker",
        "permguard-inventory-plane-server",
        "permguard-platform-plane-server",
    ],
];

/// The layer of what composes.
const COMPOSING: usize = 4;

/// The Planes: every package named `permguard-<plane>` or `permguard-<plane>-…` is that Plane's.
const PLANES: &[&str] = &[
    "audit-plane",
    "authority-plane",
    "control-plane",
    "data-plane",
    "inventory-plane",
    "platform-plane",
];

/// A crate that composes Planes that are not its own.
struct Composition {
    by: &'static str,
    of: &'static [&'static str],
    /// The one feature that may bring them, when the crate must build without them.
    only_under: Option<&'static str>,
}

const COMPOSITIONS: &[Composition] = &[
    // One process serving every Plane, each with its storage adapter.
    Composition {
        by: "permguard-all-in-one",
        of: &[
            "permguard-audit-plane-postgres-s3",
            "permguard-audit-plane-server",
            "permguard-authority-plane-postgres-s3",
            "permguard-authority-plane-server",
            "permguard-control-plane-postgres-s3",
            "permguard-control-plane-server",
            "permguard-data-plane-server",
            "permguard-inventory-plane-postgres-s3",
            "permguard-inventory-plane-server",
            "permguard-platform-plane-server",
        ],
        only_under: None,
    },
    // The Control Plane's binary may serve the Authority Plane beside it, as `runtime.planes`
    // selects (`2-security/8`, Where it runs). Only the binary: a build of the package as a
    // library, which another binary composes, links no Authority Plane.
    Composition {
        by: "permguard-control-plane-server",
        of: &[
            "permguard-authority-plane-postgres-s3",
            "permguard-authority-plane-server",
        ],
        only_under: Some("bin"),
    },
    // The operator's tool: offline administration of what the Planes keep, never a server.
    Composition {
        by: "permguard-cli",
        of: &[
            "permguard-audit-plane-postgres-s3",
            "permguard-authority-plane",
            "permguard-authority-plane-postgres-s3",
            "permguard-control-plane",
            "permguard-control-plane-postgres-s3",
            "permguard-inventory-plane-postgres-s3",
        ],
        only_under: None,
    },
    // A Data Plane in an application's process, with the shared Planes its features select.
    Composition {
        by: "permguard-embedded",
        of: &[
            "permguard-audit-plane",
            "permguard-data-plane",
            "permguard-inventory-plane",
        ],
        only_under: None,
    },
];

/// What must not link what, though the layers alone allow it.
struct Apart {
    from: &'static [&'static str],
    to: &'static str,
    why: &'static str,
}

const APART: &[Apart] = &[
    Apart {
        from: &["permguard-client", "permguard-mirror"],
        to: "permguard-host",
        why: "a program with no Host links them",
    },
    Apart {
        from: &[
            "permguard-audit-plane-server",
            "permguard-authority-plane-server",
            "permguard-control-plane-server",
            "permguard-data-plane-server",
            "permguard-inventory-plane-server",
            "permguard-platform-plane-server",
            "permguard-server",
        ],
        to: "permguard-client",
        why: "a server is not built from the client's library",
    },
];

/// The edges of [`APART`] that exist today, each owned by a later iteration. One that goes is
/// struck from here in the same change: a stale entry is refused, so a boundary once drawn cannot
/// be crossed again unnoticed.
const KNOWN_EXCEPTIONS: &[(&str, &str)] = &[
    // Decision S-006 (iteration 5): the credentials, certificates and clock the client and the
    // mirror take from the Host move beneath it, by a specification of their own.
    ("permguard-client", "permguard-host"),
    ("permguard-mirror", "permguard-host"),
    // The same design: what the server kit and the Audit Plane's server speak to a peer with is
    // the client's library today.
    ("permguard-audit-plane-server", "permguard-client"),
    ("permguard-server", "permguard-client"),
];

/// A crate's edge to another of the workspace, as its manifest declares it.
#[derive(Debug, Clone)]
struct Edge {
    to: String,
    /// The features that bring it, `None` when every build does.
    under: Option<BTreeSet<String>>,
}

/// Every crate of the workspace and its edges, in name order.
type Graph = BTreeMap<String, Vec<Edge>>;

/// The workspace as `cargo metadata` declares it: normal and build dependencies, whatever their
/// platform, the optional ones with the features that bring them.
fn workspace() -> Graph {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let output = Command::new(cargo)
        .args(["metadata", "--format-version", "1", "--no-deps", "--locked"])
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
    let packages = metadata["packages"].as_array().expect("packages");
    let members: BTreeSet<&str> = packages
        .iter()
        .map(|package| text(&package["name"]))
        .collect();
    packages
        .iter()
        .map(|package| {
            let edges = package["dependencies"]
                .as_array()
                .expect("dependencies")
                .iter()
                .filter(|dependency| {
                    dependency["kind"].as_str() != Some("dev")
                        && members.contains(text(&dependency["name"]))
                })
                .map(|dependency| Edge {
                    to: text(&dependency["name"]).to_owned(),
                    under: dependency["optional"]
                        .as_bool()
                        .expect("optional or not")
                        .then(|| bringing(package, text(&dependency["name"]))),
                })
                .collect();
            (text(&package["name"]).to_owned(), edges)
        })
        .collect()
}

fn text(value: &serde_json::Value) -> &str {
    value.as_str().expect("text")
}

/// The features of `package` that bring its optional dependency `name`: by `dep:name`, by a
/// feature of it, or by its bare name.
fn bringing(package: &serde_json::Value, name: &str) -> BTreeSet<String> {
    package["features"]
        .as_object()
        .expect("features")
        .iter()
        .filter(|(_, enabled)| {
            enabled.as_array().expect("a feature").iter().any(|entry| {
                let entry = text(entry);
                entry == name
                    || entry.strip_prefix("dep:") == Some(name)
                    || entry
                        .split_once('/')
                        .is_some_and(|(dependency, _)| dependency == name)
            })
        })
        .map(|(feature, _)| feature.clone())
        .collect()
}

/// The layer `name` is given, if any.
fn layer(name: &str) -> Option<usize> {
    LAYERS.iter().position(|crates| crates.contains(&name))
}

/// The Plane whose package `name` is, if it is one's.
fn plane(name: &str) -> Option<&'static str> {
    let rest = name.strip_prefix("permguard-")?;
    PLANES.iter().copied().find(|plane| {
        rest.strip_prefix(plane)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('-'))
    })
}

/// Everything `graph` does that the rules refuse, one sentence each.
fn problems(graph: &Graph) -> Vec<String> {
    let mut problems = Vec::new();
    for name in graph.keys().filter(|name| layer(name).is_none()) {
        problems.push(format!("{name} has no layer: give it one in LAYERS"));
    }
    let mut given = BTreeSet::new();
    for name in LAYERS.iter().copied().flatten() {
        if !given.insert(name) {
            problems.push(format!("{name} is given two layers"));
        }
        if !graph.contains_key(*name) {
            problems.push(format!(
                "{name} has a layer and is no crate of the workspace"
            ));
        }
    }
    for (from, edges) in graph {
        for edge in edges {
            problems.extend(refused(from, edge));
        }
    }
    let links = |from: &str, to: &str| {
        graph
            .get(from)
            .is_some_and(|edges| edges.iter().any(|edge| edge.to == to))
    };
    for composition in COMPOSITIONS {
        for of in composition.of {
            if !links(composition.by, of) {
                problems.push(format!(
                    "{} no longer composes {of}: strike it from COMPOSITIONS",
                    composition.by
                ));
            }
        }
    }
    for (from, to) in KNOWN_EXCEPTIONS {
        if !links(from, to) {
            problems.push(format!(
                "{from} no longer links {to}: strike it from KNOWN_EXCEPTIONS"
            ));
        }
    }
    problems
}

/// Why the rules refuse `edge` of `from`, if they do.
fn refused(from: &str, edge: &Edge) -> Vec<String> {
    let to = edge.to.as_str();
    let (Some(above), Some(beneath)) = (layer(from), layer(to)) else {
        // Refused already, as a crate with no layer.
        return Vec::new();
    };
    let mut why = Vec::new();
    if beneath > above {
        why.push(format!(
            "{from} (L{above}) links {to} (L{beneath}), a layer above its own"
        ));
    }
    let composition = COMPOSITIONS
        .iter()
        .find(|composition| composition.by == from && composition.of.contains(&to));
    match composition {
        Some(composition) => {
            if let Some(feature) = composition.only_under
                && edge.under != Some(BTreeSet::from([feature.to_owned()]))
            {
                why.push(format!(
                    "{from} composes {to} outside its feature `{feature}`"
                ));
            }
        }
        None if above == COMPOSING && beneath == COMPOSING => why.push(format!(
            "{from} links {to}, and both compose: no composition is recorded"
        )),
        None if plane(to).is_some() && plane(from) != plane(to) => why.push(format!(
            "{from} links {to}, a package of a Plane not its own: no composition is recorded"
        )),
        None => {}
    }
    if let Some(apart) = APART
        .iter()
        .find(|apart| apart.from.contains(&from) && apart.to == to)
        && !KNOWN_EXCEPTIONS.contains(&(from, to))
    {
        why.push(format!("{from} links {to}: {}", apart.why));
    }
    why
}

#[test]
fn every_crate_has_a_layer_and_links_only_what_it_allows() {
    let problems = problems(&workspace());
    assert!(
        problems.is_empty(),
        "the layers of the workspace are crossed:\n  {}",
        problems.join("\n  ")
    );
}

/// The check refuses what it says it does, each on the real workspace with one thing changed: a
/// rule that stopped working would pass every workspace.
#[test]
fn each_rule_refuses_what_crosses_it() {
    let always = |to: &str| Edge {
        to: to.to_owned(),
        under: None,
    };
    let changed = |change: &dyn Fn(&mut Graph)| {
        let mut graph = workspace();
        change(&mut graph);
        problems(&graph)
    };
    let added = |from: &str, to: &str| {
        changed(&|graph| graph.get_mut(from).expect("a crate").push(always(to)))
    };
    let removed = |from: &str, to: &str| {
        changed(&|graph| {
            graph
                .get_mut(from)
                .expect("a crate")
                .retain(|edge| edge.to != to);
        })
    };

    assert_eq!(
        changed(&|graph| {
            graph.insert("permguard-new".to_owned(), vec![always("permguard-host")]);
        }),
        ["permguard-new has no layer: give it one in LAYERS"]
    );
    assert_eq!(
        changed(&|graph| {
            graph.remove("permguard-id");
        }),
        ["permguard-id has a layer and is no crate of the workspace"]
    );
    assert_eq!(
        added("permguard-s3", "permguard-host"),
        ["permguard-s3 (L1) links permguard-host (L2), a layer above its own"]
    );
    assert_eq!(
        added("permguard-cli", "permguard-data-plane-server"),
        [
            "permguard-cli links permguard-data-plane-server, and both compose: no composition is \
             recorded"
        ]
    );
    assert_eq!(
        added(
            "permguard-inventory-plane-server",
            "permguard-control-plane-postgres-s3"
        ),
        [
            "permguard-inventory-plane-server links permguard-control-plane-postgres-s3, a package \
             of a Plane not its own: no composition is recorded"
        ]
    );
    // What every server links may bring none of the Planes with it.
    assert_eq!(
        added("permguard-server", "permguard-audit-plane"),
        [
            "permguard-server links permguard-audit-plane, a package of a Plane not its own: no \
             composition is recorded"
        ]
    );
    assert_eq!(
        added("permguard-data-plane-server", "permguard-client"),
        [
            "permguard-data-plane-server links permguard-client: a server is not built from the \
             client's library"
        ]
    );
    // Not optional any more, and optional under a second feature too.
    for under in [
        None,
        Some(BTreeSet::from(["bin".to_owned(), "extra".to_owned()])),
    ] {
        assert_eq!(
            changed(&|graph| {
                graph
                    .get_mut("permguard-control-plane-server")
                    .expect("a crate")
                    .iter_mut()
                    .filter(|edge| edge.to == "permguard-authority-plane-server")
                    .for_each(|edge| edge.under.clone_from(&under));
            }),
            [
                "permguard-control-plane-server composes permguard-authority-plane-server outside \
                 its feature `bin`"
            ]
        );
    }
    assert_eq!(
        removed("permguard-all-in-one", "permguard-platform-plane-server"),
        [
            "permguard-all-in-one no longer composes permguard-platform-plane-server: strike it \
             from COMPOSITIONS"
        ]
    );
    assert_eq!(
        removed("permguard-client", "permguard-host"),
        ["permguard-client no longer links permguard-host: strike it from KNOWN_EXCEPTIONS"]
    );
}
