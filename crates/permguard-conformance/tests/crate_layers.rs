// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The layer of every crate of the workspace, and which crate may link which.
//!
//! | Layer | What it holds                                                                          |
//! | ----- | -------------------------------------------------------------------------------------- |
//! | L4    | the Plane servers, the binaries and the checks: what composes                          |
//! | L3    | the Planes' domains and their storage adapters, the server kit, the client, the embed  |
//! | L2    | the Host, its runtime, its storage, the evidence and the synchronization of mirrors    |
//! | L1    | the core, what is beneath the Host, and infrastructure that knows none                 |
//! | L0    | leaves: ids, contracts, and what links nothing of the workspace                        |
//!
//! | Rule                                                                                             |
//! | ------------------------------------------------------------------------------------------------ |
//! | Every crate has one layer, in [`LAYERS`]: a new one is refused until it is given one              |
//! | A crate links its own layer and those beneath, never one above                                   |
//! | An L4 crate links another L4 one only as a recorded composition, in [`COMPOSITIONS`]              |
//! | A Plane's packages are linked by that Plane's own and by recorded compositions, by nobody else    |
//! | A test names a Plane not its own only from what composes, in [`TEST_COMPOSITIONS`]                |
//! | What keeps a capability on the backend is linked by what composes, in [`COMPOSED`]                |
//! | [`APART`] names what a layer alone does not keep apart; an edge between them is refused  |
//!
//! What counts is a crate's declared dependencies, normal and build, the optional ones included:
//! an edge behind a feature is an edge. Of the dev-dependencies, those on a Plane's packages and on
//! what composes them count too, and no other: they reach no build, and still a manifest that names
//! a package stops resolving when the package goes. A file taken from another crate by its path,
//! `#[path]` or `include!`, is an edge as well, though no manifest says it. So a Plane is removed by
//! deleting its packages and its line in each composition (ISO-012). `build_graphs.rs` reads what each build holds once
//! resolved, and `dependency_direction.rs` the narrower rules, transitive ones included.

#![allow(clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

use permguard_conformance::planes::{OF_A_PLANE, plane_of};
use permguard_conformance::taken_files::{Taken, taken};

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
    // L1: the core, what the Host shares with a program that runs none, the clients of a store,
    // the TLS and transport every endpoint shares, how a peer is spoken to, the policy languages and
    // what evaluates them, and the mirror of a ledger. None knows a Host.
    &[
        "permguard-core",
        "permguard-database",
        "permguard-evaluator",
        "permguard-host-core",
        "permguard-language-cedar",
        "permguard-language-core",
        "permguard-language-dogwood",
        "permguard-language-rego",
        "permguard-languages",
        "permguard-mirror",
        "permguard-notp",
        "permguard-objects",
        "permguard-peer-client",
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
        "permguard-membership",
        "permguard-membership-postgres",
        "permguard-offline",
        "permguard-outbound",
        "permguard-runtime",
        "permguard-std",
        "permguard-stream",
        "permguard-stream-postgres-s3",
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
        "permguard-membership-server",
        "permguard-stream-server",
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
    // The operator's tool: offline administration of what the Planes keep, never a server. It reads
    // of the Data Plane what that declares of its space for a backup. The library links the
    // Authority Plane for the program that selects its commands.
    Composition {
        by: "permguard-cli",
        of: &["permguard-authority-plane"],
        only_under: Some("authority-plane"),
    },
    Composition {
        by: "permguard-cli",
        of: &[
            "permguard-audit-plane-postgres-s3",
            "permguard-authority-plane-postgres-s3",
            "permguard-control-plane",
            "permguard-control-plane-postgres-s3",
            "permguard-data-plane",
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
            "permguard-control-plane",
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

/// Where the backend keeps what some Planes need and others do not: the binary that serves such a
/// Plane links it beside that Plane, which says it needs it, so no crate beneath brings it to a
/// server that does not.
const COMPOSED: &[&str] = &[
    "permguard-membership-postgres",
    "permguard-stream-postgres-s3",
];

/// What must not link what, though the layers alone allow it.
struct Apart {
    from: &'static [&'static str],
    to: &'static str,
    why: &'static str,
}

const APART: &[Apart] = &[
    Apart {
        from: &["permguard-client"],
        to: "permguard-host",
        why: "a program with no Host links it",
    },
    Apart {
        from: &["permguard-client"],
        to: "permguard-outbound",
        why: "what a Host asks of other servers brings the Host with it",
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
    problems
}

/// Everything the rules refuse of the files `taken` by their path: each is an edge its manifest
/// does not declare, and no feature is known to bring it.
fn taken_problems(taken: &[Taken]) -> Vec<String> {
    taken
        .iter()
        .flat_map(|file| {
            let edge = Edge {
                to: file.from.clone(),
                under: None,
                test: file.test,
            };
            refused(&file.by, &edge).into_iter().map(|why| {
                format!(
                    "{}:{}: by the path of a file, {why}",
                    file.source, file.line
                )
            })
        })
        .collect()
}

/// Why the rules refuse `edge` of `from`, if they do.
fn refused(from: &str, edge: &Edge) -> Vec<String> {
    let to = edge.to.as_str();
    if edge.test {
        return refused_in_tests(from, to).into_iter().collect();
    }
    let mut why = Vec::new();
    // A crate with no layer is refused as such, and what it links by the other rules.
    let layers = layer(from).zip(layer(to));
    if let Some((above, beneath)) = layers
        && beneath > above
    {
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
        None if layers == Some((COMPOSING, COMPOSING)) => why.push(format!(
            "{from} links {to}, and both compose: no composition is recorded"
        )),
        None if plane_of(to).is_some() && plane_of(from) != plane_of(to) => why.push(format!(
            "{from} links {to}, a package of a Plane not its own: no composition is recorded"
        )),
        None => {}
    }
    if COMPOSED.contains(&to) && layer(from) != Some(COMPOSING) {
        why.push(format!(
            "{from} links {to}, which the binary of a Plane that needs it links"
        ));
    }
    if let Some(apart) = APART
        .iter()
        .find(|apart| apart.from.contains(&from) && apart.to == to)
    {
        why.push(format!("{from} links {to}: {}", apart.why));
    }
    why
}

/// Why the rules refuse that `from` names `to` in its tests, if they do: a package of a Plane, or
/// one that composes several, is named by that Plane's own and by what composes it.
fn refused_in_tests(from: &str, to: &str) -> Option<String> {
    let composes = COMPOSITIONS.iter().any(|composition| composition.by == to);
    if (plane_of(to).is_none() && !composes)
        || (plane_of(to).is_some() && plane_of(from) == plane_of(to))
    {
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
    let mut problems = problems(&workspace());
    let taken = taken(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .expect("every source of the workspace reads");
    // Read whole: the tests share helpers by their path, and none found is none looked for.
    assert!(taken.len() > 10, "only {} files taken", taken.len());
    problems.extend(taken_problems(&taken));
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
    // Nor may the mirror, which a program with no Host fills.
    assert_eq!(
        added("permguard-mirror", "permguard-host"),
        ["permguard-mirror (L1) links permguard-host (L2), a layer above its own"]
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
    // A Plane added is one by its name: nobody links it, whatever is not said of it yet.
    let treaty = |from: &str, test: bool| {
        changed(&|graph| {
            graph.insert("permguard-treaty-plane-server".to_owned(), Vec::new());
            graph.get_mut(from).expect("a crate").push(Edge {
                test,
                ..always("permguard-treaty-plane-server")
            });
        })
    };
    assert_eq!(
        treaty("permguard-host", false),
        [
            "permguard-treaty-plane-server has no layer: give it one in LAYERS",
            "permguard-host links permguard-treaty-plane-server, a package of a Plane not its own: \
             no composition is recorded",
        ]
    );
    assert_eq!(
        treaty("permguard-control-plane", true),
        [
            "permguard-treaty-plane-server has no layer: give it one in LAYERS",
            "permguard-control-plane names permguard-treaty-plane-server in its tests, a package \
             of a Plane not its own: a test that crosses two Planes lives beside what composes them",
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
        added("permguard-client", "permguard-host"),
        ["permguard-client links permguard-host: a program with no Host links it"]
    );

    // What the Control Plane alone needs of the backend: no other Plane's adapter brings it, nor
    // the backend itself.
    for from in [
        "permguard-control-plane-postgres-s3",
        "permguard-host-postgres-s3",
    ] {
        assert_eq!(
            added(from, "permguard-membership-postgres"),
            [format!(
                "{from} links permguard-membership-postgres, which the binary of a Plane that \
                 needs it links"
            )]
        );
    }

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

/// A file taken by its path is found however it is taken, and held to the rules of a dependency.
#[test]
fn a_file_taken_from_another_crate_is_an_edge() {
    let root = Path::new(env!("CARGO_TARGET_TMPDIR")).join("crate-layers-taken");
    let _ = std::fs::remove_dir_all(&root);
    for (path, text) in [
        ("permguard-host/Cargo.toml", ""),
        (
            "permguard-host/src/lib.rs",
            "// include_str!(\"../../permguard-data-plane/src/a.rs\")\n\
             const A: &str = include_str!(\"../../permguard-data-plane/src/a.rs\");\n\
             #[cfg(test)]\nmod tests {\n    \
             include!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/../permguard-control-plane/x.rs\"));\n}\n\
             const B: &[u8] = include_bytes!(\"../../../contracts/openapi/host.json\");\n\
             fn path() { let path = \"../permguard-data-plane\"; }\n\
             #[cfg(test)]\nmod suite;\n",
        ),
        (
            "permguard-host/src/suite.rs",
            "#[path = \"../../permguard-data-plane/tests/support/a.rs\"]\nmod a;",
        ),
        (
            "permguard-host/build.rs",
            "include!(\"../permguard-control-plane/build.rs\");",
        ),
        ("permguard-data-plane/Cargo.toml", ""),
        (
            "permguard-data-plane/tests/a.rs",
            "#[cfg_attr(unix, path = \"../../permguard-control-plane/tests/support/a.rs\")]\n\
             mod a;\n#[path = \"../../permguard-data-plane/tests/support/a.rs\"]\nmod own;\n\
             #[path = \"../../permguard-host/tests/support/a.rs\"]\nmod shared;\n",
        ),
        ("permguard-control-plane/Cargo.toml", ""),
        ("permguard-control-plane/src/lib.rs", ""),
    ] {
        let path = root.join("crates").join(path);
        std::fs::create_dir_all(path.parent().expect("a folder")).expect("the folder");
        std::fs::write(&path, text).expect("the file");
    }
    let taken = taken(&root).expect("the sources read");
    std::fs::remove_dir_all(&root).expect("the folder is removed");

    let not_its_own = "a package of a Plane not its own";
    let of_a_test = "a test that crosses two Planes lives beside what composes them";
    assert_eq!(
        taken_problems(&taken),
        [
            format!(
                "crates/permguard-data-plane/tests/a.rs:1: by the path of a file, \
                 permguard-data-plane names permguard-control-plane in its tests, {not_its_own}: \
                 {of_a_test}"
            ),
            "crates/permguard-host/build.rs:1: by the path of a file, permguard-host (L2) \
                 links permguard-control-plane (L3), a layer above its own"
                .to_owned(),
            format!(
                "crates/permguard-host/build.rs:1: by the path of a file, permguard-host links \
                 permguard-control-plane, {not_its_own}: no composition is recorded"
            ),
            "crates/permguard-host/src/lib.rs:2: by the path of a file, permguard-host (L2) \
                 links permguard-data-plane (L3), a layer above its own"
                .to_owned(),
            format!(
                "crates/permguard-host/src/lib.rs:2: by the path of a file, permguard-host links \
                 permguard-data-plane, {not_its_own}: no composition is recorded"
            ),
            format!(
                "crates/permguard-host/src/lib.rs:5: by the path of a file, permguard-host names \
                 permguard-control-plane in its tests, {not_its_own}: {of_a_test}"
            ),
            format!(
                "crates/permguard-host/src/suite.rs:1: by the path of a file, permguard-host names \
                 permguard-data-plane in its tests, {not_its_own}: {of_a_test}"
            ),
        ]
    );
    // What is shared is taken by whoever tests with it.
    assert!(taken.iter().any(|file| file.from == "permguard-host"));
}
