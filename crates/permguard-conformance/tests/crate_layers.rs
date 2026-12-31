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
//! | A test names a Plane not its own only from what composes, in [`TEST_COMPOSITIONS`]                |
//! | [`APART`] names what a layer alone does not keep apart; [`KNOWN_EXCEPTIONS`] what still crosses it |
//!
//! What counts is a crate's declared dependencies, normal and build, the optional ones included:
//! an edge behind a feature is an edge. Of the dev-dependencies, those on a Plane's packages and on
//! what composes them count too, and no other: they reach no build, and still a manifest that names
//! a package stops resolving when the package goes. So a Plane is removed by deleting its packages
//! and its line in each composition (ISO-012). `build_graphs.rs` reads what each build holds once
//! resolved, and `dependency_direction.rs` the narrower rules, transitive ones included.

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

/// The Planes: every package named `permguard-<plane>` or `permguard-<plane>-…` is that Plane's,
/// and so is each of [`OF_A_PLANE`].
const PLANES: &[&str] = &[
    "audit-plane",
    "authority-plane",
    "control-plane",
    "data-plane",
    "inventory-plane",
    "platform-plane",
];

/// The packages of a Plane whose name does not say it.
const OF_A_PLANE: &[(&str, &str)] = &[
    // The executable an embedded Data Plane starts to evaluate policies apart from its own
    // process: nothing else starts it, and it goes with the Data Plane.
    ("permguard-evaluation-worker", "data-plane"),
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

/// The Planes a composition names in its tests alone, beside those it composes: what the tests of
/// more than one Plane, which live beside it, drive or read directly.
const TEST_COMPOSITIONS: &[(&str, &[&str])] = &[
    (
        "permguard-all-in-one",
        &[
            "permguard-audit-plane",
            "permguard-authority-plane",
            "permguard-cli",
            "permguard-data-plane",
            "permguard-embedded",
            "permguard-inventory-plane",
        ],
    ),
    (
        "permguard-cli",
        &[
            "permguard-audit-plane",
            "permguard-authority-plane-server",
            "permguard-inventory-plane",
        ],
    ),
    // The checks of the whole workspace: the Authority Plane's contract against what it serves.
    (
        "permguard-conformance",
        &[
            "permguard-authority-plane",
            "permguard-authority-plane-server",
        ],
    ),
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

/// An edge of [`APART`] that exists today, and the package of iteration 6 that ends it.
struct Exception {
    from: &'static str,
    to: &'static str,
    until: &'static str,
}

/// The edges of [`APART`] that exist today, each owned by a package of iteration 6. One that goes
/// is struck from here in the same change: a stale entry is refused, so a boundary once drawn
/// cannot be crossed again unnoticed.
const KNOWN_EXCEPTIONS: &[Exception] = &[
    // The credentials, certificates and clock the client takes from the Host move beneath it in
    // WP-03; its `peer` and `host` features keep the Host until the memberships' records are in a
    // crate of their own.
    Exception {
        from: "permguard-client",
        to: "permguard-host",
        until: "WP-05",
    },
    Exception {
        from: "permguard-mirror",
        to: "permguard-host",
        until: "WP-03",
    },
    // What the server kit and the Audit Plane's server speak to a peer with is the client's
    // library today.
    Exception {
        from: "permguard-audit-plane-server",
        to: "permguard-client",
        until: "WP-03",
    },
    Exception {
        from: "permguard-server",
        to: "permguard-client",
        until: "WP-03",
    },
];

/// A crate's edge to another of the workspace, as its manifest declares it.
#[derive(Debug, Clone)]
struct Edge {
    to: String,
    /// The features that bring it, `None` when every build does.
    under: Option<BTreeSet<String>>,
    /// Whether it is a dev-dependency: named by the tests alone.
    test: bool,
}

/// Every crate of the workspace and its edges, in name order.
type Graph = BTreeMap<String, Vec<Edge>>;

/// The workspace as `cargo metadata` declares it: every dependency on another of its crates,
/// whatever its platform, the optional ones with the features that bring them.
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
                    // A package names itself in its tests to turn its own features on.
                    dependency["name"] != package["name"]
                        && members.contains(text(&dependency["name"]))
                })
                .map(|dependency| Edge {
                    to: text(&dependency["name"]).to_owned(),
                    under: dependency["optional"]
                        .as_bool()
                        .expect("optional or not")
                        .then(|| bringing(package, text(&dependency["name"]))),
                    test: dependency["kind"].as_str() == Some("dev"),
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
    if let Some((_, plane)) = OF_A_PLANE.iter().find(|(package, _)| *package == name) {
        return Some(plane);
    }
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
    let named = |from: &str, to: &str, test: bool| {
        graph
            .get(from)
            .is_some_and(|edges| edges.iter().any(|edge| edge.to == to && edge.test == test))
    };
    let links = |from: &str, to: &str| named(from, to, false);
    for (package, _) in OF_A_PLANE {
        if !graph.contains_key(*package) {
            problems.push(format!(
                "{package} is given a Plane and is no crate of the workspace"
            ));
        }
    }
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
    for (by, of) in TEST_COMPOSITIONS {
        for to in of.iter().filter(|to| !named(by, to, true)) {
            problems.push(format!(
                "{by} no longer composes {to} in its tests: strike it from TEST_COMPOSITIONS"
            ));
        }
    }
    for Exception { from, to, until } in KNOWN_EXCEPTIONS {
        if !links(from, to) {
            problems.push(format!(
                "{from} no longer links {to}: strike it from KNOWN_EXCEPTIONS ({until})"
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
    if edge.test {
        return refused_in_tests(from, to).into_iter().collect();
    }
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
        && !KNOWN_EXCEPTIONS
            .iter()
            .any(|known| known.from == from && known.to == to)
    {
        why.push(format!("{from} links {to}: {}", apart.why));
    }
    why
}

/// Why the rules refuse that `from` names `to` in its tests, if they do: a package of a Plane, or
/// one that composes several, is named by that Plane's own and by what composes it.
fn refused_in_tests(from: &str, to: &str) -> Option<String> {
    let composes = COMPOSITIONS.iter().any(|composition| composition.by == to);
    if (plane(to).is_none() && !composes) || (plane(to).is_some() && plane(from) == plane(to)) {
        return None;
    }
    let recorded = COMPOSITIONS
        .iter()
        .map(|composition| (composition.by, composition.of))
        .chain(TEST_COMPOSITIONS.iter().copied())
        .any(|(by, of)| by == from && of.contains(&to));
    (!recorded).then(|| {
        format!(
            "{from} names {to} in its tests, a package of a Plane not its own: a test that crosses \
             two Planes lives beside what composes them"
        )
    })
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
        test: false,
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
                .retain(|edge| edge.to != to || edge.test);
        })
    };
    let tested = |from: &str, to: &str| {
        changed(&|graph| {
            graph.get_mut(from).expect("a crate").push(Edge {
                test: true,
                ..always(to)
            });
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
        [
            "permguard-client no longer links permguard-host: strike it from KNOWN_EXCEPTIONS (WP-05)"
        ]
    );

    // The tests: another Plane's package, or what composes several, whoever names it.
    let crossing = |from: &str, to: &str| {
        vec![format!(
            "{from} names {to} in its tests, a package of a Plane not its own: a test that crosses \
             two Planes lives beside what composes them"
        )]
    };
    for (from, to) in [
        ("permguard-data-plane", "permguard-control-plane-server"),
        ("permguard-control-plane-server", "permguard-data-plane"),
        ("permguard-server", "permguard-embedded"),
        ("permguard-host", "permguard-inventory-plane"),
        ("permguard-control-plane", "permguard-evaluation-worker"),
        ("permguard-data-plane-server", "permguard-all-in-one"),
    ] {
        assert_eq!(tested(from, to), crossing(from, to), "{from} -> {to}");
    }
    // Its own Plane's, a shared crate's, and a composition's own.
    for (from, to) in [
        ("permguard-data-plane-server", "permguard-data-plane"),
        ("permguard-evaluation-worker", "permguard-data-plane"),
        ("permguard-id", "permguard-server"),
        ("permguard-embedded", "permguard-inventory-plane"),
    ] {
        assert_eq!(tested(from, to), Vec::<String>::new(), "{from} -> {to}");
    }
    assert_eq!(
        changed(&|graph| {
            graph
                .get_mut("permguard-conformance")
                .expect("a crate")
                .retain(|edge| edge.to != "permguard-authority-plane");
        }),
        [
            "permguard-conformance no longer composes permguard-authority-plane in its tests: \
             strike it from TEST_COMPOSITIONS"
        ]
    );
}
