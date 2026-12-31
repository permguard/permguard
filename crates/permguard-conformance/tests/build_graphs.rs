// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The crates of the workspace each build holds, and the features each is built with (ISO-001):
//! one list for each server, for each Plane's server as a library, for each binary, for the client
//! under each of its features, and for the embedded library and the command line's under theirs.
//!
//! | Rule                                                                                                |
//! | --------------------------------------------------------------------------------------------------- |
//! | A build holds what its list says and nothing else: a crate or a feature not listed is refused       |
//! | What it holds today beyond its list is recorded, with the package of iteration 6 that takes it away |
//! | What a list or a record names and the build no longer holds is refused: both only say what is so    |
//! | A released binary is resolved with the flags of the command that releases it, read from there       |
//! | Each released binary has a command of its own: one that names two ships in each what the other asks |
//! | Every package with a program is in some build, and every Plane's server as a library too            |
//! | Every feature of the client, of the server kit, of the embedded library and of the command line too |
//!
//! `cargo tree` resolves each build, normal and build dependencies alone and for every platform, so
//! that a dependency of one platform is not missed on another. What a crate may link by its
//! manifest is `crate_layers.rs`.

#![allow(clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A crate, `permguard-` left out, and the features of it that are turned on, between spaces.
type Held = (&'static str, &'static str);

/// How a build selects the features of its package.
#[derive(Clone, Copy)]
enum Selected {
    /// As the command that releases it does.
    Released,
    /// By its defaults.
    Default,
    /// These alone, between spaces.
    Only(&'static str),
}

/// One build, what it is to hold, and what it holds beyond that until a package of iteration 6
/// takes it away.
struct Build {
    package: &'static str,
    selected: Selected,
    holds: &'static [&'static [Held]],
    until: &'static [(&'static str, &'static [Held])],
}

impl Build {
    fn name(&self) -> String {
        match self.selected {
            Selected::Released | Selected::Default => self.package.to_owned(),
            Selected::Only("") => format!("{} with no feature", self.package),
            Selected::Only(features) => format!("{} with {features}", self.package),
        }
    }
}

/// What every server is: the Host, its runtime, the server kit and what they stand on, with the
/// contracts of the Host, of its health and of the tokens it asks the Authority Plane for.
const KIT: &[Held] = &[
    ("authority-contract", ""),
    ("canonical", ""),
    (
        "contracts",
        "authority authority-client health health-client health-server host host-client host-server",
    ),
    ("core", ""),
    ("host", ""),
    ("host-core", ""),
    ("id", ""),
    ("objects", ""),
    ("offline", ""),
    ("owner-only", ""),
    ("peer-client", "authority grpc http resolve"),
    ("runtime", ""),
    ("server", ""),
    ("std", "audit keys metrics provision secrets storage"),
    ("telemetry", ""),
    ("tls", ""),
    ("transport", ""),
];

/// What the kit speaks to a peer with: the client's library, with the contracts and the mirror it
/// brings whatever is asked of it.
const CLIENT_UNTIL_03: &[Held] = &[
    ("client", "authority grpc http peer shared-planes"),
    ("contracts", "control control-client data data-client"),
    ("language-core", ""),
    ("mirror", ""),
    ("notp", ""),
];
const CONTROL_CLIENT_UNTIL_03: &[Held] = &[
    ("client", "authority grpc http peer shared-planes"),
    ("contracts", "control-client data data-client"),
    ("mirror", ""),
];
const DATA_CLIENT_UNTIL_03: &[Held] = &[
    ("client", "authority grpc http peer shared-planes"),
    ("contracts", "control control-client"),
];
/// The same in a binary, which also reads the Platform Plane's document with it.
const REFRESH_UNTIL_03: &[Held] = &[("client", "authority-refresh")];

/// The evidence engines and the file catalog, which the runtime and the kit link for the Planes
/// that keep them.
const EVIDENCE_UNTIL_04: &[Held] = &[
    ("decisions", "stream"),
    ("events", "storage stream"),
    ("std", "catalog"),
    ("stream", ""),
];
/// The same but for the stream engine, which the shared backend's adapter links too.
const EVIDENCE_UNTIL_04_STREAM_ASIDE: &[Held] = &[
    ("decisions", "stream"),
    ("events", "storage stream"),
    ("std", "catalog"),
];
const STREAM_UNTIL_06: &[Held] = &[("stream", "")];
const CATALOG_UNTIL_04: &[Held] = &[("std", "catalog")];

/// What a binary adds to the kit: its command line, its signals, its custodies and its exporter.
const BINARY: &[Held] = &[
    ("net", ""),
    ("offline", "kms"),
    ("server", "authority-refresh cli kms otel signals"),
];

/// A Plane's tables, which its domain declares.
const TABLES: &[Held] = &[("database", ""), ("postgres", "")];
/// The `postgresql-s3` backend of the Host.
const SHARED_BACKEND: &[Held] = &[("host-postgres", ""), ("host-postgres-s3", ""), ("s3", "")];

const AUDIT: &[Held] = &[
    ("audit-plane", ""),
    ("audit-plane-server", ""),
    ("contracts", "audit audit-server"),
];
const AUTHORITY: &[Held] = &[
    ("authority-plane", ""),
    ("authority-plane-server", ""),
    ("contracts", "authority-server"),
];
/// The Control Plane validates the policies it is given and evaluates none, and consumes the
/// decisions and the events its members ship.
const CONTROL: &[Held] = &[
    ("contracts", "control control-server"),
    ("control-plane", ""),
    ("control-plane-server", ""),
    ("decisions", "stream"),
    ("events", "stream"),
    ("language-cedar", ""),
    ("language-core", ""),
    ("language-dogwood", ""),
    ("language-rego", ""),
    ("languages", "cedar dogwood rego"),
    ("notp", ""),
    ("stream", ""),
];
const DATA: &[Held] = &[
    ("contracts", "data data-client data-server"),
    (
        "data-plane",
        "cedar decision-evidence dogwood event-evidence local-ledger rego sync",
    ),
    ("data-plane-server", ""),
    ("decisions", "evaluator stream"),
    ("evaluator", "threads"),
    ("events", "storage stream"),
    ("language-cedar", "evaluate"),
    ("language-core", ""),
    ("language-dogwood", "evaluate"),
    ("language-rego", "evaluate"),
    ("languages", "cedar dogwood evaluate rego"),
    ("mirror", ""),
    ("notp", ""),
    ("stream", ""),
    ("sync", ""),
];
const INVENTORY: &[Held] = &[
    ("contracts", "inventory inventory-server"),
    ("inventory-plane", ""),
    ("inventory-plane-server", ""),
];
const PLATFORM: &[Held] = &[("platform-plane", ""), ("platform-plane-server", "")];

/// The policy languages, evaluating.
const LANGUAGES: &[Held] = &[
    ("evaluator", "threads"),
    ("language-cedar", "evaluate"),
    ("language-core", ""),
    ("language-dogwood", "evaluate"),
    ("language-rego", "evaluate"),
    ("languages", "cedar dogwood evaluate rego"),
];

/// What the client is under every feature.
const CLIENT: &[Held] = &[
    ("authority-contract", ""),
    ("canonical", ""),
    ("client", ""),
    ("core", ""),
    ("host-core", ""),
    ("id", ""),
    ("objects", ""),
    ("owner-only", ""),
    ("peer-client", ""),
    ("tls", ""),
];
/// The client's transports, both of them.
const TRANSPORTS: &[Held] = &[("peer-client", "grpc http resolve")];
/// Every surface of the client, over both transports.
const CLIENT_FULL: &[Held] = &[
    (
        "client",
        "audit authority authority-refresh catalog decisions documents events full grpc host http \
         inventory notp pdp temporal",
    ),
    (
        "contracts",
        "audit audit-client authority authority-client control control-client data data-client host \
         host-client inventory inventory-client",
    ),
    ("language-core", ""),
    ("mirror", ""),
    ("net", ""),
    ("notp", ""),
    ("peer-client", "authority grpc http resolve"),
];
/// What the client links whatever is asked of it, no transport chosen.
const TRANSFER_UNTIL_03: &[Held] = &[("language-core", ""), ("mirror", ""), ("notp", "")];
const HOST_UNTIL_03: &[Held] = &[("host", "")];
const HOST_UNTIL_05: &[Held] = &[("host", "")];
/// The contracts the `grpc` transport brings whatever surface is asked of it.
const CONTROL_CONTRACT: &[Held] = &[("contracts", "control control-client")];
const DATA_CONTRACT: &[Held] = &[("contracts", "data data-client")];

/// What the command line's library is, whatever it is built with.
const COMMANDS: &[Held] = &[
    ("cli", ""),
    ("decisions", "stream"),
    ("evaluator", "threads"),
    ("events", "stream"),
    ("host", ""),
    ("host-core", ""),
    ("languages", "evaluate"),
    ("offline", "kms"),
    ("std", "secrets"),
    ("stream", ""),
];
/// The Authority Plane's domain, for the `authority` commands that run beside no server, with the
/// tables it declares.
const AUTHORITY_COMMANDS_UNTIL_10: &[Held] =
    &[("authority-plane", ""), ("database", ""), ("postgres", "")];

/// What the embedded library is with no feature: the decision path over a verified local mirror,
/// on the Host the application composes.
const EMBEDDED: &[Held] = &[
    ("authority-contract", ""),
    ("canonical", ""),
    ("core", ""),
    ("data-plane", "local-ledger"),
    ("embedded", ""),
    ("evaluator", "threads"),
    ("host", ""),
    ("host-core", ""),
    ("id", ""),
    ("language-core", ""),
    ("languages", "evaluate"),
    ("mirror", ""),
    ("notp", ""),
    ("objects", ""),
    ("offline", ""),
    ("owner-only", ""),
    ("runtime", ""),
    ("std", "audit keys secrets storage"),
];

const BUILDS: &[Build] = &[
    // The servers, as they are released.
    Build {
        package: "permguard-audit-plane-server",
        selected: Selected::Released,
        holds: &[
            KIT,
            BINARY,
            TABLES,
            SHARED_BACKEND,
            AUDIT,
            &[
                ("audit-plane-postgres-s3", ""),
                ("audit-plane-server", "bin default"),
            ],
        ],
        until: &[
            ("WP-03", CLIENT_UNTIL_03),
            ("WP-03", REFRESH_UNTIL_03),
            ("WP-04", EVIDENCE_UNTIL_04_STREAM_ASIDE),
            ("WP-06", STREAM_UNTIL_06),
        ],
    },
    Build {
        package: "permguard-authority-plane-server",
        selected: Selected::Released,
        holds: &[
            KIT,
            BINARY,
            TABLES,
            SHARED_BACKEND,
            AUTHORITY,
            &[
                ("authority-plane-postgres-s3", ""),
                ("authority-plane-server", "bin default"),
            ],
        ],
        until: &[
            ("WP-03", CLIENT_UNTIL_03),
            ("WP-03", REFRESH_UNTIL_03),
            ("WP-04", EVIDENCE_UNTIL_04_STREAM_ASIDE),
            ("WP-06", STREAM_UNTIL_06),
        ],
    },
    Build {
        package: "permguard-control-plane-server",
        selected: Selected::Released,
        holds: &[
            KIT,
            BINARY,
            TABLES,
            SHARED_BACKEND,
            CONTROL,
            &[
                ("control-plane-postgres-s3", ""),
                ("control-plane-server", "bin default"),
            ],
        ],
        until: &[
            ("WP-03", CONTROL_CLIENT_UNTIL_03),
            ("WP-03", REFRESH_UNTIL_03),
            ("WP-04", &[("events", "storage")]),
            ("WP-04", CATALOG_UNTIL_04),
            // The Authority Plane the binary may serve beside it (`runtime.planes`).
            ("WP-09", AUTHORITY),
            ("WP-09", &[("authority-plane-postgres-s3", "")]),
        ],
    },
    Build {
        package: "permguard-data-plane-server",
        selected: Selected::Released,
        holds: &[KIT, BINARY, DATA, &[("data-plane-server", "bin default")]],
        until: &[
            ("WP-03", DATA_CLIENT_UNTIL_03),
            ("WP-03", REFRESH_UNTIL_03),
            ("WP-04", CATALOG_UNTIL_04),
        ],
    },
    Build {
        package: "permguard-inventory-plane-server",
        selected: Selected::Released,
        holds: &[
            KIT,
            BINARY,
            TABLES,
            SHARED_BACKEND,
            INVENTORY,
            &[
                ("inventory-plane-postgres-s3", ""),
                ("inventory-plane-server", "bin default"),
            ],
        ],
        until: &[
            ("WP-03", CLIENT_UNTIL_03),
            ("WP-03", REFRESH_UNTIL_03),
            ("WP-04", EVIDENCE_UNTIL_04_STREAM_ASIDE),
            ("WP-06", STREAM_UNTIL_06),
        ],
    },
    Build {
        package: "permguard-platform-plane-server",
        selected: Selected::Released,
        holds: &[
            KIT,
            BINARY,
            PLATFORM,
            &[("platform-plane-server", "bin default")],
        ],
        until: &[
            ("WP-03", CLIENT_UNTIL_03),
            ("WP-03", REFRESH_UNTIL_03),
            ("WP-04", EVIDENCE_UNTIL_04),
        ],
    },
    // Every Plane in one process.
    Build {
        package: "permguard-all-in-one",
        selected: Selected::Released,
        holds: &[
            KIT,
            BINARY,
            TABLES,
            SHARED_BACKEND,
            AUDIT,
            AUTHORITY,
            CONTROL,
            DATA,
            INVENTORY,
            PLATFORM,
            &[
                ("all-in-one", ""),
                ("audit-plane-postgres-s3", ""),
                ("audit-plane-server", "bin"),
                ("authority-plane-postgres-s3", ""),
                ("authority-plane-server", "bin"),
                ("control-plane-postgres-s3", ""),
                ("control-plane-server", "bin"),
                ("data-plane-server", "bin"),
                ("inventory-plane-postgres-s3", ""),
                ("inventory-plane-server", "bin"),
                ("platform-plane-server", "bin"),
            ],
        ],
        until: &[
            (
                "WP-03",
                &[
                    ("client", "authority grpc http peer shared-planes"),
                    ("contracts", "control-client"),
                ],
            ),
            ("WP-03", REFRESH_UNTIL_03),
            ("WP-04", CATALOG_UNTIL_04),
        ],
    },
    // The operator's command line: every surface of the client, every language, and what it does
    // offline on the stores of every Plane, on either backend.
    Build {
        package: "permguard-cli",
        selected: Selected::Released,
        holds: &[
            CLIENT,
            CLIENT_FULL,
            COMMANDS,
            LANGUAGES,
            TABLES,
            SHARED_BACKEND,
            &[
                (
                    "cli",
                    "cedar cli-bin default dogwood rego shared-backend volume-restore",
                ),
                ("audit-plane", ""),
                ("audit-plane-postgres-s3", ""),
                ("authority-plane", ""),
                ("authority-plane-postgres-s3", ""),
                ("control-plane", ""),
                ("control-plane-postgres-s3", ""),
                ("inventory-plane", ""),
                ("inventory-plane-postgres-s3", ""),
            ],
        ],
        until: &[("WP-04", CATALOG_UNTIL_04)],
    },
    // The worker an embedded Data Plane starts: the languages and nothing else.
    Build {
        package: "permguard-evaluation-worker",
        selected: Selected::Default,
        holds: &[
            LANGUAGES,
            &[
                ("authority-contract", ""),
                ("canonical", ""),
                ("core", ""),
                ("evaluation-worker", "cedar default dogwood rego"),
                ("id", ""),
                ("objects", ""),
            ],
        ],
        until: &[],
    },
    // The server kit, and each Plane's server as the library another binary composes.
    Build {
        package: "permguard-server",
        selected: Selected::Only(""),
        holds: &[KIT],
        until: &[("WP-03", CLIENT_UNTIL_03), ("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-server",
        selected: Selected::Only("authority-refresh cli kms otel signals"),
        holds: &[KIT, BINARY],
        until: &[
            ("WP-03", CLIENT_UNTIL_03),
            ("WP-03", REFRESH_UNTIL_03),
            ("WP-04", EVIDENCE_UNTIL_04),
        ],
    },
    // The custody no released binary selects.
    Build {
        package: "permguard-server",
        selected: Selected::Only("pkcs11"),
        holds: &[KIT, &[("offline", "pkcs11"), ("server", "pkcs11")]],
        until: &[("WP-03", CLIENT_UNTIL_03), ("WP-04", EVIDENCE_UNTIL_04)],
    },
    // A Plane with a database of its own, as those of the Enterprise platform.
    Build {
        package: "permguard-server",
        selected: Selected::Only("database"),
        holds: &[KIT, TABLES, &[("server", "database")]],
        until: &[("WP-03", CLIENT_UNTIL_03), ("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-audit-plane-server",
        selected: Selected::Only(""),
        holds: &[KIT, TABLES, AUDIT],
        until: &[("WP-03", CLIENT_UNTIL_03), ("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-authority-plane-server",
        selected: Selected::Only(""),
        holds: &[KIT, TABLES, AUTHORITY],
        until: &[("WP-03", CLIENT_UNTIL_03), ("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-control-plane-server",
        selected: Selected::Only(""),
        holds: &[KIT, TABLES, CONTROL],
        until: &[
            ("WP-03", CONTROL_CLIENT_UNTIL_03),
            ("WP-04", &[("events", "storage")]),
            ("WP-04", CATALOG_UNTIL_04),
        ],
    },
    Build {
        package: "permguard-data-plane-server",
        selected: Selected::Only(""),
        holds: &[KIT, DATA],
        until: &[("WP-03", DATA_CLIENT_UNTIL_03), ("WP-04", CATALOG_UNTIL_04)],
    },
    Build {
        package: "permguard-inventory-plane-server",
        selected: Selected::Only(""),
        holds: &[KIT, TABLES, INVENTORY],
        until: &[("WP-03", CLIENT_UNTIL_03), ("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-platform-plane-server",
        selected: Selected::Only(""),
        holds: &[KIT, PLATFORM],
        until: &[("WP-03", CLIENT_UNTIL_03), ("WP-04", EVIDENCE_UNTIL_04)],
    },
    // The client's library, under each of its features (ISO-008).
    Build {
        package: "permguard-client",
        selected: Selected::Only(""),
        holds: &[CLIENT],
        until: &[("WP-03", TRANSFER_UNTIL_03), ("WP-03", HOST_UNTIL_03)],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http"),
        holds: &[CLIENT, &[("client", "http"), ("peer-client", "http")]],
        until: &[("WP-03", TRANSFER_UNTIL_03), ("WP-03", HOST_UNTIL_03)],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("grpc"),
        holds: &[
            CLIENT,
            &[
                ("client", "grpc"),
                ("contracts", ""),
                ("peer-client", "grpc resolve"),
            ],
        ],
        until: &[
            ("WP-03", TRANSFER_UNTIL_03),
            ("WP-03", HOST_UNTIL_03),
            ("WP-03", CONTROL_CONTRACT),
            ("WP-03", DATA_CONTRACT),
        ],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc catalog"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            CONTROL_CONTRACT,
            &[("client", "catalog grpc http")],
        ],
        until: &[
            ("WP-03", TRANSFER_UNTIL_03),
            ("WP-03", HOST_UNTIL_03),
            ("WP-03", DATA_CONTRACT),
        ],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc notp"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            CONTROL_CONTRACT,
            &[("client", "grpc http notp"), ("mirror", ""), ("notp", "")],
        ],
        until: &[
            ("WP-03", &[("language-core", "")]),
            ("WP-03", HOST_UNTIL_03),
            ("WP-03", DATA_CONTRACT),
        ],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc decisions"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            CONTROL_CONTRACT,
            &[("client", "decisions grpc http")],
        ],
        until: &[
            ("WP-03", TRANSFER_UNTIL_03),
            ("WP-03", HOST_UNTIL_03),
            ("WP-03", DATA_CONTRACT),
        ],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc events"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            CONTROL_CONTRACT,
            &[("client", "decisions events grpc http")],
        ],
        until: &[
            ("WP-03", TRANSFER_UNTIL_03),
            ("WP-03", HOST_UNTIL_03),
            ("WP-03", DATA_CONTRACT),
        ],
    },
    // The request is the languages' own type: it links no engine.
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc pdp"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            DATA_CONTRACT,
            &[("client", "grpc http pdp"), ("language-core", "")],
        ],
        until: &[
            ("WP-03", &[("mirror", ""), ("notp", "")]),
            ("WP-03", HOST_UNTIL_03),
            ("WP-03", CONTROL_CONTRACT),
        ],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc temporal"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            DATA_CONTRACT,
            &[("client", "grpc http temporal"), ("language-core", "")],
        ],
        until: &[
            ("WP-03", &[("mirror", ""), ("notp", "")]),
            ("WP-03", HOST_UNTIL_03),
            ("WP-03", CONTROL_CONTRACT),
        ],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc authority"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            &[
                ("client", "authority grpc http"),
                ("contracts", "authority authority-client"),
                ("peer-client", "authority"),
            ],
        ],
        until: &[
            ("WP-03", TRANSFER_UNTIL_03),
            ("WP-03", HOST_UNTIL_03),
            ("WP-03", CONTROL_CONTRACT),
            ("WP-03", DATA_CONTRACT),
        ],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc audit"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            &[("client", "audit grpc http"), ("contracts", "")],
        ],
        until: &[
            ("WP-03", TRANSFER_UNTIL_03),
            ("WP-03", HOST_UNTIL_03),
            ("WP-03", CONTROL_CONTRACT),
            ("WP-03", DATA_CONTRACT),
        ],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc inventory"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            &[("client", "grpc http inventory"), ("contracts", "")],
        ],
        until: &[
            ("WP-03", TRANSFER_UNTIL_03),
            ("WP-03", HOST_UNTIL_03),
            ("WP-03", CONTROL_CONTRACT),
            ("WP-03", DATA_CONTRACT),
        ],
    },
    // The Operations API of a Host.
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc host"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            &[
                ("client", "grpc host http"),
                ("contracts", "host host-client"),
            ],
        ],
        until: &[
            ("WP-03", TRANSFER_UNTIL_03),
            ("WP-05", HOST_UNTIL_05),
            ("WP-03", CONTROL_CONTRACT),
            ("WP-03", DATA_CONTRACT),
        ],
    },
    // Every Plane's published documents, by its own name.
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc documents"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            CONTROL_CONTRACT,
            DATA_CONTRACT,
            &[
                ("client", "documents grpc http"),
                (
                    "contracts",
                    "audit audit-client authority authority-client inventory inventory-client",
                ),
            ],
        ],
        until: &[("WP-03", TRANSFER_UNTIL_03), ("WP-03", HOST_UNTIL_03)],
    },
    // What a server reads the Platform and the Authority Plane with, and reaches a peer with.
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc authority-refresh"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            &[
                ("client", "authority-refresh grpc http"),
                ("contracts", "authority authority-client"),
                ("net", ""),
            ],
        ],
        until: &[
            ("WP-03", TRANSFER_UNTIL_03),
            ("WP-03", HOST_UNTIL_03),
            ("WP-03", CONTROL_CONTRACT),
            ("WP-03", DATA_CONTRACT),
        ],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc shared-planes"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            &[
                ("client", "authority grpc http shared-planes"),
                ("contracts", "authority authority-client"),
                ("peer-client", "authority"),
            ],
        ],
        until: &[
            ("WP-03", TRANSFER_UNTIL_03),
            ("WP-03", HOST_UNTIL_03),
            ("WP-03", CONTROL_CONTRACT),
            ("WP-03", DATA_CONTRACT),
        ],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("peer"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            &[
                ("client", "authority grpc http peer shared-planes"),
                ("contracts", "authority authority-client host host-client"),
                ("peer-client", "authority"),
            ],
        ],
        until: &[
            ("WP-03", TRANSFER_UNTIL_03),
            ("WP-05", HOST_UNTIL_05),
            ("WP-03", CONTROL_CONTRACT),
            ("WP-03", DATA_CONTRACT),
        ],
    },
    // Every surface, as the command line and Permguard Admin link it.
    Build {
        package: "permguard-client",
        selected: Selected::Only("full"),
        holds: &[CLIENT, CLIENT_FULL],
        until: &[("WP-05", HOST_UNTIL_05)],
    },
    // The embedded library, with no feature (ISO-009) and with each.
    Build {
        package: "permguard-embedded",
        selected: Selected::Only(""),
        holds: &[EMBEDDED],
        until: &[("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("cedar"),
        holds: &[
            EMBEDDED,
            &[
                ("data-plane", "cedar"),
                ("embedded", "cedar"),
                ("language-cedar", "evaluate"),
                ("languages", "cedar"),
            ],
        ],
        until: &[("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("dogwood"),
        holds: &[
            EMBEDDED,
            &[
                ("data-plane", "dogwood"),
                ("embedded", "dogwood"),
                ("language-dogwood", "evaluate"),
                ("languages", "dogwood"),
            ],
        ],
        until: &[("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("rego"),
        holds: &[
            EMBEDDED,
            &[
                ("data-plane", "rego"),
                ("embedded", "rego"),
                ("language-rego", "evaluate"),
                ("languages", "rego"),
            ],
        ],
        until: &[("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("sync"),
        holds: &[
            EMBEDDED,
            &[("data-plane", "sync"), ("embedded", "sync"), ("sync", "")],
        ],
        until: &[("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("decision-evidence"),
        holds: &[
            EMBEDDED,
            &[
                ("data-plane", "decision-evidence"),
                ("decisions", "evaluator stream"),
                ("embedded", "decision-evidence"),
                ("stream", ""),
            ],
        ],
        until: &[
            ("WP-04", &[("events", "storage stream")]),
            ("WP-04", CATALOG_UNTIL_04),
        ],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("event-evidence"),
        holds: &[
            EMBEDDED,
            &[
                ("data-plane", "event-evidence"),
                ("embedded", "event-evidence"),
                ("events", "storage stream"),
                ("stream", ""),
            ],
        ],
        until: &[
            ("WP-04", &[("decisions", "stream")]),
            ("WP-04", CATALOG_UNTIL_04),
        ],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("authority-refresh"),
        holds: &[
            EMBEDDED,
            &[
                ("client", "authority-refresh http"),
                ("embedded", "authority-refresh"),
                ("net", ""),
                ("peer-client", "http resolve"),
                ("tls", ""),
            ],
        ],
        until: &[("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("membership"),
        holds: &[
            EMBEDDED,
            &[
                ("client", "authority grpc http peer shared-planes"),
                ("contracts", "authority authority-client host host-client"),
                ("embedded", "membership"),
                ("peer-client", "authority grpc http resolve"),
                ("tls", ""),
            ],
        ],
        until: &[
            ("WP-03", CONTROL_CONTRACT),
            ("WP-03", DATA_CONTRACT),
            ("WP-04", EVIDENCE_UNTIL_04),
        ],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("shared-planes"),
        holds: &[
            EMBEDDED,
            &[
                ("client", "authority http shared-planes"),
                ("embedded", "shared-planes"),
                ("peer-client", "authority http"),
                ("tls", ""),
            ],
        ],
        until: &[("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("kms"),
        holds: &[
            EMBEDDED,
            &[("embedded", "kms"), ("net", ""), ("offline", "kms")],
        ],
        until: &[("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("pkcs11"),
        holds: &[EMBEDDED, &[("embedded", "pkcs11"), ("offline", "pkcs11")]],
        until: &[("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("audit-plane"),
        holds: &[
            EMBEDDED,
            TABLES,
            &[("audit-plane", ""), ("embedded", "audit-plane")],
        ],
        until: &[("WP-04", EVIDENCE_UNTIL_04)],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("inventory-plane"),
        holds: &[
            EMBEDDED,
            TABLES,
            &[("embedded", "inventory-plane"), ("inventory-plane", "")],
        ],
        until: &[("WP-04", EVIDENCE_UNTIL_04)],
    },
    // The command line's library, as a program embeds it: with each language, and as Permguard
    // Admin selects it.
    Build {
        package: "permguard-cli",
        selected: Selected::Only(""),
        holds: &[CLIENT, CLIENT_FULL, COMMANDS],
        until: &[
            ("WP-04", CATALOG_UNTIL_04),
            ("WP-10", AUTHORITY_COMMANDS_UNTIL_10),
        ],
    },
    Build {
        package: "permguard-cli",
        selected: Selected::Only("cedar"),
        holds: &[
            CLIENT,
            CLIENT_FULL,
            COMMANDS,
            &[
                ("cli", "cedar"),
                ("language-cedar", "evaluate"),
                ("languages", "cedar"),
            ],
        ],
        until: &[
            ("WP-04", CATALOG_UNTIL_04),
            ("WP-10", AUTHORITY_COMMANDS_UNTIL_10),
        ],
    },
    Build {
        package: "permguard-cli",
        selected: Selected::Only("dogwood"),
        holds: &[
            CLIENT,
            CLIENT_FULL,
            COMMANDS,
            &[
                ("cli", "dogwood"),
                ("language-dogwood", "evaluate"),
                ("languages", "dogwood"),
            ],
        ],
        until: &[
            ("WP-04", CATALOG_UNTIL_04),
            ("WP-10", AUTHORITY_COMMANDS_UNTIL_10),
        ],
    },
    Build {
        package: "permguard-cli",
        selected: Selected::Only("rego"),
        holds: &[
            CLIENT,
            CLIENT_FULL,
            COMMANDS,
            &[
                ("cli", "rego"),
                ("language-rego", "evaluate"),
                ("languages", "rego"),
            ],
        ],
        until: &[
            ("WP-04", CATALOG_UNTIL_04),
            ("WP-10", AUTHORITY_COMMANDS_UNTIL_10),
        ],
    },
    Build {
        package: "permguard-cli",
        selected: Selected::Only("pkcs11"),
        holds: &[
            CLIENT,
            CLIENT_FULL,
            COMMANDS,
            &[("cli", "pkcs11"), ("offline", "pkcs11")],
        ],
        until: &[
            ("WP-04", CATALOG_UNTIL_04),
            ("WP-10", AUTHORITY_COMMANDS_UNTIL_10),
        ],
    },
    // Admin runs the `authority` commands too: it selects the feature WP-10 puts them under, and
    // this list keeps what that feature brings.
    Build {
        package: "permguard-cli",
        selected: Selected::Only("cedar dogwood rego volume-restore"),
        holds: &[
            CLIENT,
            CLIENT_FULL,
            COMMANDS,
            LANGUAGES,
            TABLES,
            &[
                ("authority-plane", ""),
                ("cli", "cedar dogwood rego volume-restore"),
                ("control-plane", ""),
            ],
        ],
        until: &[("WP-04", CATALOG_UNTIL_04)],
    },
];

/// The packages whose every feature is in some build of [`BUILDS`], and the features that are not
/// for a program: a test alone turns them on.
const WHOLE: &[(&str, &[&str])] = &[
    // The storage library's named crash points.
    ("permguard-cli", &["crash-points"]),
    ("permguard-client", &[]),
    ("permguard-embedded", &[]),
    ("permguard-server", &[]),
];

/// The packages whose programs are run from the repository and never shipped.
const HARNESSES: &[&str] = &["permguard-conformance"];

/// The files that hold a command building what is released, or what the lab runs in its place.
const RELEASES: &[&str] = &[
    ".github/workflows/release-build.yml",
    "lab/compose/Dockerfile",
    "scripts/build-cross.sh",
];

/// The files whose command builds every binary at once: WP-09 gives each server a command of its
/// own, here and in the labs.
const MERGED: &[(&str, &str)] = &[
    ("WP-09", ".github/workflows/release-build.yml"),
    ("WP-09", "lab/compose/Dockerfile"),
    ("WP-09", "scripts/build-cross.sh"),
];

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn cargo() -> Command {
    let mut command = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned()));
    command.current_dir(repository());
    command
}

fn output(command: &mut Command) -> String {
    let output = command.output().expect("cargo runs");
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("text")
}

/// A crate of the workspace, `permguard-` left out, and with a feature of it, or without for the
/// crate itself.
type Fact = (String, Option<String>);

fn facts<'a>(crates: impl IntoIterator<Item = (&'a str, &'a str)>) -> BTreeSet<Fact> {
    let mut facts = BTreeSet::new();
    for (name, features) in crates {
        facts.insert((name.to_owned(), None));
        for feature in features.split_whitespace() {
            facts.insert((name.to_owned(), Some(feature.to_owned())));
        }
    }
    facts
}

fn said((name, feature): &Fact) -> String {
    match feature {
        None => format!("permguard-{name}"),
        Some(feature) => format!("permguard-{name}/{feature}"),
    }
}

/// What the build of `package` with the flags `flags` holds, as `cargo tree` resolves it.
fn resolved(package: &str, flags: &[String]) -> BTreeSet<Fact> {
    let printed = output(
        cargo()
            .args(["tree", "--locked", "--color", "never", "--package", package])
            .args(flags)
            .args(["--target", "all", "--edges", "normal,build"])
            .args(["--prefix", "none", "--format", "{p}|{f}"]),
    );
    read_tree(&printed)
}

/// What `cargo tree` printed, the workspace's own crates alone, each line `<name> <version> …|<features>`.
fn read_tree(printed: &str) -> BTreeSet<Fact> {
    let mut held = BTreeMap::<&str, String>::new();
    for line in printed.lines() {
        let Some((package, features)) = line.split_once('|') else {
            continue;
        };
        let Some(name) = package
            .split_whitespace()
            .next()
            .and_then(|name| name.strip_prefix("permguard-"))
        else {
            continue;
        };
        // A crate printed before is marked `(*)`.
        let features = features.trim_end_matches("(*)").replace(',', " ");
        let held = held.entry(name).or_default();
        held.push(' ');
        held.push_str(&features);
    }
    facts(
        held.iter()
            .map(|(name, features)| (*name, features.as_str())),
    )
}

/// What is wrong with `resolved`, the graph of `build`.
fn problems(build: &Build, resolved: &BTreeSet<Fact>) -> Vec<String> {
    let name = build.name();
    let allowed = facts(build.holds.iter().copied().flatten().copied());
    let mut recorded = BTreeMap::<Fact, &str>::new();
    let mut problems = Vec::new();
    for (until, held) in build.until {
        for fact in facts(held.iter().copied()) {
            if allowed.contains(&fact) {
                // A feature recorded of a crate that stays names the crate too.
                if fact.1.is_some() {
                    problems.push(format!(
                        "{name}: {} is allowed, and recorded until {until}: strike it from one",
                        said(&fact)
                    ));
                }
            } else if !resolved.contains(&fact) {
                problems.push(format!(
                    "{name} no longer holds {}: strike it from what {until} takes away",
                    said(&fact)
                ));
            }
            recorded.insert(fact, until);
        }
    }
    for fact in allowed.difference(resolved) {
        problems.push(format!(
            "{name} does not hold {}: strike it from its list",
            said(fact)
        ));
    }
    for fact in resolved {
        if !allowed.contains(fact) && !recorded.contains_key(fact) {
            problems.push(format!("{name} holds {}: not allowed to it", said(fact)));
        }
    }
    problems
}

/// What `build` holds beyond its list, by the package of iteration 6 that takes it away.
fn beyond(build: &Build) -> BTreeMap<&'static str, BTreeSet<Fact>> {
    let allowed = facts(build.holds.iter().copied().flatten().copied());
    let mut beyond = BTreeMap::<&str, BTreeSet<Fact>>::new();
    for (until, held) in build.until {
        beyond.entry(until).or_default().extend(
            facts(held.iter().copied())
                .into_iter()
                .filter(|fact| !allowed.contains(fact)),
        );
    }
    beyond
}

/// A `cargo build` of a release, or of what stands in its place.
#[derive(Debug, PartialEq, Eq)]
struct ReleaseCommand {
    packages: Vec<String>,
    /// How it selects their features: `--features`, `--no-default-features`, `--all-features`.
    flags: Vec<String>,
}

/// The words by which cargo builds a program, wherever they are in its command.
const BUILDING: &[&str] = &["build", "b", "zigbuild", "rustc"];

/// The `cargo build` and `cargo zigbuild` commands of `text`, a script, a workflow or a
/// Dockerfile: continued lines joined, and the arrays of a script put in their place. Panics on a
/// command that builds and that it cannot read, `cargo +stable build` or `cargo auditable build`
/// as a package it does not know: one written in another way is not taken for none.
fn release_commands(text: &str) -> Vec<ReleaseCommand> {
    let joined = text
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n")
        .replace("\\\n", " ");
    let mut arrays = BTreeMap::new();
    for line in joined.lines() {
        if let Some((name, rest)) = line.trim().split_once("=(")
            && let Some(words) = rest.strip_suffix(')')
        {
            arrays.insert(format!("\"${{{name}[@]}}\""), words.to_owned());
        }
    }
    let mut commands = Vec::new();
    for line in joined.lines().flat_map(|line| line.split("&&")) {
        let mut line = line.trim().to_owned();
        for (reference, words) in &arrays {
            line = line.replace(reference.as_str(), words);
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let Some(at) = words
            .windows(2)
            .position(|pair| pair[0] == "cargo" && matches!(pair[1], "build" | "zigbuild"))
        else {
            // `cargo`, by its path or by a variable too, and what builds after it.
            let named = words.iter().position(|word| {
                let word = word.trim_matches(|c| matches!(c, '"' | '\'' | '$' | '{' | '}'));
                let word = word.rsplit('/').next().unwrap_or(word);
                word.eq_ignore_ascii_case("cargo")
            });
            assert!(
                !named.is_some_and(|at| words[at + 1..].iter().any(|word| BUILDING.contains(word))),
                "not read: `{line}`"
            );
            continue;
        };
        let mut command = ReleaseCommand {
            packages: Vec::new(),
            flags: Vec::new(),
        };
        let mut rest = words[at + 2..].iter();
        while let Some(word) = rest.next() {
            let mut value = || {
                let value = rest.next().expect("a value after its flag");
                assert!(
                    !value.contains('$'),
                    "not read: `{word} {value}` in `{line}`"
                );
                (*value).to_owned()
            };
            match *word {
                "-p" | "--package" => command.packages.push(value()),
                "--features" | "-F" => {
                    let features = value();
                    command.flags.extend(["--features".to_owned(), features]);
                }
                "--no-default-features" | "--all-features" => {
                    command.flags.push((*word).to_owned());
                }
                "--target" | "--bin" => {
                    rest.next();
                }
                "--release" | "--locked" => {}
                other => panic!("not read: `{other}` in `{line}`"),
            }
        }
        assert!(!command.packages.is_empty(), "no package read in `{line}`");
        commands.push(command);
    }
    commands
}

/// What the release commands say: each package with its flags, and what is wrong with them.
fn released(files: &[(&str, String)]) -> (BTreeMap<String, Vec<String>>, Vec<String>) {
    let mut packages = BTreeMap::<String, Vec<String>>::new();
    let mut problems = Vec::new();
    let mut built = Vec::<(&str, BTreeSet<String>)>::new();
    for (file, text) in files {
        let commands = release_commands(text);
        let merged = commands.iter().any(|command| command.packages.len() > 1);
        match MERGED.iter().find(|(_, known)| known == file) {
            Some((until, _)) if !merged => problems.push(format!(
                "{file} builds each package by a command of its own: strike it from MERGED ({until})"
            )),
            None if merged => problems.push(format!(
                "{file} builds more than one package by one command, which ships in each the \
                 features the others ask for"
            )),
            _ => {}
        }
        let mut names = BTreeSet::new();
        for command in commands {
            for package in command.packages {
                match packages.get(&package) {
                    Some(flags) if *flags != command.flags => problems.push(format!(
                        "{file} builds {package} with {:?}, and another release with {flags:?}",
                        command.flags
                    )),
                    _ => {
                        packages.insert(package.clone(), command.flags.clone());
                    }
                }
                names.insert(package);
            }
        }
        built.push((file, names));
    }
    for (file, names) in &built {
        for package in packages.keys().filter(|package| !names.contains(*package)) {
            problems.push(format!(
                "{file} does not build {package}, which another releases"
            ));
        }
    }
    let listed: BTreeSet<&str> = BUILDS
        .iter()
        .filter(|build| matches!(build.selected, Selected::Released))
        .map(|build| build.package)
        .collect();
    for package in packages
        .keys()
        .filter(|name| !listed.contains(name.as_str()))
    {
        problems.push(format!("{package} is released and has no list in BUILDS"));
    }
    for package in listed.iter().filter(|name| !packages.contains_key(**name)) {
        problems.push(format!(
            "{package} is listed as released and no command builds it"
        ));
    }
    (packages, problems)
}

fn release_files() -> Vec<(&'static str, String)> {
    RELEASES
        .iter()
        .map(|file| {
            let text = std::fs::read_to_string(repository().join(file))
                .unwrap_or_else(|error| panic!("{file}: {error}"));
            (*file, text)
        })
        .collect()
}

/// The graph of every build of [`BUILDS`], in their order, several resolved at once.
fn graphs() -> Vec<BTreeSet<Fact>> {
    let (released, _) = released(&release_files());
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(4, usize::from);
    let mut graphs: Vec<(usize, BTreeSet<Fact>)> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let at = next.fetch_add(1, Ordering::Relaxed);
                        let Some(build) = BUILDS.get(at) else { break };
                        let flags = match build.selected {
                            Selected::Released => {
                                released.get(build.package).cloned().unwrap_or_default()
                            }
                            Selected::Default => Vec::new(),
                            Selected::Only(features) => vec![
                                "--no-default-features".to_owned(),
                                "--features".to_owned(),
                                features.to_owned(),
                            ],
                        };
                        done.push((at, resolved(build.package, &flags)));
                    }
                    done
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|worker| worker.join().expect("a build is resolved"))
            .collect()
    });
    graphs.sort_by_key(|(at, _)| *at);
    graphs.into_iter().map(|(_, graph)| graph).collect()
}

/// The packages of the workspace, as `cargo metadata` describes them.
fn metadata() -> serde_json::Value {
    let printed =
        output(cargo().args(["metadata", "--format-version", "1", "--no-deps", "--locked"]));
    serde_json::from_str(&printed).expect("JSON")
}

/// The packages of `metadata` that must be in a build and are in none: each with a program, but
/// for [`HARNESSES`], and each Plane's server as a library.
fn missing(metadata: &serde_json::Value) -> Vec<String> {
    let built = |package: &str, program: bool| {
        BUILDS.iter().any(|build| {
            // A program is built as it is released, or by its defaults.
            build.package == package && matches!(build.selected, Selected::Only(_)) != program
        })
    };
    let mut problems = Vec::new();
    for package in metadata["packages"].as_array().expect("packages") {
        let name = package["name"].as_str().expect("a name");
        let has = |kind: &str| {
            package["targets"]
                .as_array()
                .expect("targets")
                .iter()
                .flat_map(|target| target["kind"].as_array().expect("kinds"))
                .any(|of| of == kind)
        };
        if has("bin") && !HARNESSES.contains(&name) && !built(name, true) {
            problems.push(format!(
                "{name} has a program and is in no build: give it a list in BUILDS"
            ));
        }
        if has("lib") && name.ends_with("-plane-server") && !built(name, false) {
            problems.push(format!(
                "{name} is a Plane's server and is in no build as a library: give it a list in BUILDS"
            ));
        }
    }
    problems
}

/// The features of [`WHOLE`] no build of `graphs` turns on.
fn unlisted(metadata: &serde_json::Value, graphs: &[BTreeSet<Fact>]) -> Vec<String> {
    let mut problems = Vec::new();
    for (package, aside) in WHOLE {
        let features = metadata["packages"]
            .as_array()
            .expect("packages")
            .iter()
            .find(|candidate| candidate["name"] == *package)
            .and_then(|package| package["features"].as_object())
            .unwrap_or_else(|| panic!("{package} is a package with features"));
        let name = package.strip_prefix("permguard-").expect("a crate's name");
        let built: BTreeSet<&str> = BUILDS
            .iter()
            .zip(graphs)
            .filter(|(build, _)| build.package == *package)
            .flat_map(|(_, graph)| graph)
            .filter(|(held, _)| held == name)
            .filter_map(|(_, feature)| feature.as_deref())
            .collect();
        for feature in features.keys() {
            match (
                built.contains(feature.as_str()),
                aside.contains(&feature.as_str()),
            ) {
                (false, false) => problems.push(format!(
                    "{package}/{feature} is in no build: give it a list in BUILDS"
                )),
                (true, true) => problems.push(format!(
                    "{package}/{feature} is in a build, and in WHOLE as in none"
                )),
                _ => {}
            }
        }
    }
    problems
}

#[test]
fn every_build_holds_only_what_is_allowed_to_it() {
    let graphs = graphs();
    let mut problems: Vec<String> = BUILDS
        .iter()
        .zip(&graphs)
        .flat_map(|(build, graph)| problems(build, graph))
        .collect();
    let metadata = metadata();
    problems.extend(missing(&metadata));
    problems.extend(unlisted(&metadata, &graphs));
    assert!(
        problems.is_empty(),
        "the builds of the workspace hold what they should not, or their lists are stale:\n  {}",
        problems.join("\n  ")
    );
    // What is left, read with `--nocapture`.
    let mut left = BTreeMap::<&str, (usize, usize)>::new();
    for build in BUILDS {
        for (until, facts) in beyond(build) {
            let (builds, held) = left.entry(until).or_default();
            *builds += 1;
            *held += facts.len();
        }
    }
    for (until, (builds, held)) in left {
        println!("{until}: {held} crates and features to take from {builds} builds");
    }
}

#[test]
fn the_release_builds_what_is_listed_each_by_its_own_command() {
    let (_, problems) = released(&release_files());
    assert!(
        problems.is_empty(),
        "the release commands and the lists of builds disagree:\n  {}",
        problems.join("\n  ")
    );
}

/// The check refuses what it says it does.
#[test]
fn each_rule_refuses_what_crosses_it() {
    const BUILD: Build = Build {
        package: "permguard-a-server",
        selected: Selected::Only("one"),
        holds: &[
            &[("a-server", "one"), ("core", "")],
            &[("std", "audit keys")],
        ],
        until: &[
            ("WP-03", &[("client", "http")]),
            ("WP-04", &[("std", "catalog")]),
        ],
    };
    let refused = |printed: &str| problems(&BUILD, &read_tree(printed));
    let printed = "permguard-a-server v0.1.0 (/src/a)|one\n\
                   permguard-core v0.1.0 (/src/core)|\n\
                   serde v1.0.0|derive,std\n\
                   permguard-std v0.1.0 (/src/std)|audit,catalog\n\
                   permguard-std v0.1.0 (/src/std)|keys (*)\n\
                   permguard-client v0.1.0 (/src/client)|http\n";
    assert_eq!(refused(printed), Vec::<String>::new());
    assert_eq!(
        refused(&format!("{printed}permguard-stream v0.1.0 (/src/stream)|")),
        ["permguard-a-server with one holds permguard-stream: not allowed to it"]
    );
    assert_eq!(
        refused(&printed.replace("|audit,catalog", "|audit,catalog,secrets")),
        ["permguard-a-server with one holds permguard-std/secrets: not allowed to it"]
    );
    assert_eq!(
        refused(&printed.replace("|audit,catalog", "|audit")),
        [
            "permguard-a-server with one no longer holds permguard-std/catalog: strike it from what \
             WP-04 takes away"
        ]
    );
    assert_eq!(
        refused(&printed.replace("|audit,catalog", "|catalog")),
        ["permguard-a-server with one does not hold permguard-std/audit: strike it from its list"]
    );
    const TWICE: Build = Build {
        until: &[
            ("WP-03", &[("client", "http")]),
            ("WP-04", &[("std", "audit catalog")]),
        ],
        ..BUILD
    };
    assert_eq!(
        problems(&TWICE, &read_tree(printed)),
        [
            "permguard-a-server with one: permguard-std/audit is allowed, and recorded until WP-04: \
             strike it from one"
        ]
    );
}

/// A server or a program added is refused before it is released, and a feature of the kit no build
/// turns on.
#[test]
fn what_no_build_holds_is_refused() {
    let mut metadata = metadata();
    assert_eq!(missing(&metadata), [""; 0]);
    let packages = metadata["packages"].as_array_mut().expect("packages");
    for (name, kinds) in [
        ("permguard-treaty-plane-server", &["lib", "bin"][..]),
        ("permguard-auditor", &["bin"]),
        ("permguard-treaty-plane", &["lib"]),
    ] {
        let targets: Vec<_> = kinds
            .iter()
            .map(|kind| serde_json::json!({ "kind": [kind] }))
            .collect();
        packages.push(serde_json::json!({ "name": name, "targets": targets }));
    }
    assert_eq!(
        missing(&metadata),
        [
            "permguard-treaty-plane-server has a program and is in no build: give it a list in \
             BUILDS",
            "permguard-treaty-plane-server is a Plane's server and is in no build as a library: \
             give it a list in BUILDS",
            "permguard-auditor has a program and is in no build: give it a list in BUILDS",
        ]
    );

    let server = metadata["packages"]
        .as_array_mut()
        .expect("packages")
        .iter_mut()
        .find(|package| package["name"] == "permguard-server")
        .expect("the server kit");
    server["features"]["treaty"] = serde_json::json!([]);
    let graphs: Vec<_> = BUILDS
        .iter()
        .map(|build| {
            let until = build.until.iter().flat_map(|(_, held)| held.iter());
            facts(build.holds.iter().copied().flatten().chain(until).copied())
        })
        .collect();
    assert_eq!(
        unlisted(&metadata, &graphs),
        ["permguard-server/treaty is in no build: give it a list in BUILDS"]
    );
}

#[test]
fn a_release_command_is_read_as_it_is_written() {
    let commands = |text: &str| release_commands(text);
    let command = |packages: &[&str], flags: &[&str]| ReleaseCommand {
        packages: packages.iter().map(|name| (*name).to_owned()).collect(),
        flags: flags.iter().map(|flag| (*flag).to_owned()).collect(),
    };
    // A script's array, a workflow's continued lines, a Dockerfile's chain.
    assert_eq!(
        commands(
            "packages=(--package a --package b)\n# cargo build --package z\n\
             cargo zigbuild --release --locked --target \"${target}\" \"${packages[@]}\"\n"
        ),
        [command(&["a", "b"], &[])]
    );
    assert_eq!(
        commands("  cargo build --release --locked --target \"${T}\" \\\n    --package a\n"),
        [command(&["a"], &[])]
    );
    assert_eq!(
        commands(
            "RUN --mount=type=cache,target=/x cargo build --release -p a --bin a \\\n && cargo \
             build --release -p b --no-default-features --features one,two && cp a b\n"
        ),
        [
            command(&["a"], &[]),
            command(&["b"], &["--no-default-features", "--features", "one,two"])
        ]
    );
    for unread in [
        "cargo build --release --package \"${package}\"",
        "cargo build --release",
        "cargo build --release --workspace",
        "cargo +stable build --release --package permguard-new",
        "RUN x=y cargo auditable build --release --package permguard-new",
        "\"${CARGO}\" build --release --package permguard-new",
        "/usr/bin/cargo b --release --package permguard-new",
        "cargo --locked build --package permguard-new",
    ] {
        assert!(
            std::panic::catch_unwind(|| release_commands(unread)).is_err(),
            "{unread}"
        );
    }

    // What installs a tool, and what tests, builds no program that is released.
    assert_eq!(
        commands("run: cargo install --locked cargo-zigbuild\nrun: cargo test --locked\n"),
        []
    );

    // On the real files, with one thing changed.
    let problems = |file: &str, change: &dyn Fn(&str) -> String| {
        let files: Vec<_> = release_files()
            .into_iter()
            .map(|(name, text)| {
                let text = if name == file { change(&text) } else { text };
                (name, text)
            })
            .collect();
        released(&files).1
    };
    let lab = "lab/compose/Dockerfile";
    assert_eq!(
        problems(lab, &|text| text.replace(
            "-p permguard-data-plane-server --bin permguard-data-plane",
            ""
        )),
        [
            "lab/compose/Dockerfile does not build permguard-data-plane-server, which another releases"
        ]
    );
    let one_each = |_: &str| {
        BUILDS
            .iter()
            .filter(|build| matches!(build.selected, Selected::Released))
            .map(|build| format!("cargo build --release -p {}\n", build.package))
            .collect::<String>()
    };
    assert_eq!(
        problems(lab, &one_each),
        [
            "lab/compose/Dockerfile builds each package by a command of its own: strike it from \
             MERGED (WP-09)"
        ]
    );
    assert_eq!(
        problems(lab, &|text| format!(
            "{text}\nRUN cargo build --release -p permguard-new\n"
        ))
        .last()
        .map(String::as_str),
        Some("permguard-new is released and has no list in BUILDS")
    );
}
