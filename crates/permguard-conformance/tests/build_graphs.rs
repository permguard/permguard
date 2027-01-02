// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The crates of the workspace each build holds, and the features each is built with (ISO-001):
//! one list for each server, for each Plane's server as a library, for each binary, for the client,
//! what speaks to a peer and what a Host asks of others under each of their features, for what is
//! beneath the Host, and for the embedded library and the command line's under theirs.
//!
//! | Rule                                                                                                |
//! | --------------------------------------------------------------------------------------------------- |
//! | A build holds what its list says and nothing else: a crate or a feature not listed is refused       |
//! | What it holds today beyond its list is recorded, with the package of iteration 6 that takes it away |
//! | What a list or a record names and the build no longer holds is refused: both only say what is so    |
//! | A released binary is resolved with the flags of the command that releases it, read from there       |
//! | Each released binary has a command of its own: one that names two ships in each what the other asks |
//! | Each released binary is in one group of `scripts/release-groups.sh`, which says the job that builds it |
//! | Every package with a program is in some build, and every Plane's server as a library too            |
//! | Every feature of each library with a list, of the server kit and of the command line too            |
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
        "authority authority-client health health-client health-server host host-server",
    ),
    ("core", ""),
    ("host", ""),
    ("host-core", ""),
    ("id", ""),
    ("objects", ""),
    ("offline", ""),
    ("outbound", "registration shared-planes svid"),
    ("owner-only", ""),
    ("peer-client", "authority grpc http resolve"),
    ("runtime", ""),
    ("server", ""),
    ("std", "audit keys metrics provision secrets storage"),
    ("telemetry", ""),
    ("tls", ""),
    ("transport", ""),
];

/// The memberships of a Host and how a member reaches the Control Plane it follows, a part the two
/// Planes that hold one bring, over the contract of their own.
const MEMBERSHIPS: &[Held] = &[
    ("contracts", "membership membership-client"),
    ("membership", "dial"),
];

/// Their routes on the Host's two APIs, which the servers of the two bring with them.
const MEMBERSHIP_ROUTES: &[Held] = &[
    ("contracts", "membership-server"),
    ("membership-server", ""),
];

/// The reads of a Host's streams, which the two Planes that write or keep one bring.
const STREAM_READS: &[Held] = &[("contracts", "stream stream-server"), ("stream-server", "")];

/// What a binary adds to the kit: its command line, its signals, its custodies and its exporter.
const BINARY: &[Held] = &[
    ("net", ""),
    ("offline", "kms"),
    ("outbound", "authority-refresh"),
    ("server", "authority-refresh cli kms otel signals"),
];

/// A Plane's tables, which its domain declares.
const TABLES: &[Held] = &[("database", ""), ("postgres", "")];
/// The `postgresql-s3` backend of the Host.
const SHARED_BACKEND: &[Held] = &[("host-postgres", ""), ("host-postgres-s3", ""), ("s3", "")];
/// What the Control Plane needs of that backend, and no other Plane: where the memberships and the
/// streams of its spaces are kept.
const SHARED_CAPABILITIES: &[Held] = &[("membership-postgres", ""), ("stream-postgres-s3", "")];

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
    ("client", ""),
    ("core", ""),
    ("host-core", ""),
    ("id", ""),
    ("objects", ""),
    ("owner-only", ""),
    ("peer-client", ""),
    ("tls", ""),
];
/// What is beneath the Host: its files, keys, certificates, signed documents and tokens.
const HOST_CORE: &[Held] = &[
    ("authority-contract", ""),
    ("core", ""),
    ("host-core", ""),
    ("id", ""),
    ("objects", ""),
    ("owner-only", ""),
];
/// What speaks to a peer, over neither transport.
const PEER_CLIENT: &[Held] = &[("peer-client", ""), ("tls", "")];
/// What a Host asks of others, before any of it is selected: the Host it asks for.
const OUTBOUND: &[Held] = &[("canonical", ""), ("host", ""), ("outbound", "")];
/// The client's transports, both of them.
const TRANSPORTS: &[Held] = &[("peer-client", "grpc http resolve")];
/// Every surface of the client, over both transports.
const CLIENT_FULL: &[Held] = &[
    ("canonical", ""),
    (
        "client",
        "audit authority catalog control data decisions events full grpc host http inventory notp \
         pdp temporal",
    ),
    (
        "contracts",
        "audit audit-client authority authority-client control control-client data data-client host \
         host-client inventory inventory-client membership membership-client stream stream-client",
    ),
    ("language-core", ""),
    ("mirror", ""),
    ("notp", ""),
    ("peer-client", "authority grpc http resolve"),
];
/// The contract of the Plane a surface is of, over gRPC.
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
    ("net", ""),
    ("offline", "kms"),
    ("outbound", "authority-refresh"),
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
        until: &[],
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
        until: &[],
    },
    Build {
        package: "permguard-control-plane-server",
        selected: Selected::Released,
        holds: &[
            KIT,
            BINARY,
            TABLES,
            SHARED_BACKEND,
            SHARED_CAPABILITIES,
            CONTROL,
            MEMBERSHIPS,
            MEMBERSHIP_ROUTES,
            STREAM_READS,
            &[
                ("control-plane-postgres-s3", ""),
                ("control-plane-server", "bin default"),
            ],
        ],
        until: &[
            // The Authority Plane the binary may serve beside it (`runtime.planes`).
            ("WP-09", AUTHORITY),
            ("WP-09", &[("authority-plane-postgres-s3", "")]),
        ],
    },
    Build {
        package: "permguard-data-plane-server",
        selected: Selected::Released,
        holds: &[
            KIT,
            BINARY,
            DATA,
            MEMBERSHIPS,
            MEMBERSHIP_ROUTES,
            STREAM_READS,
            &[("data-plane-server", "bin default")],
        ],
        until: &[],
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
        until: &[],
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
        until: &[],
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
            SHARED_CAPABILITIES,
            AUDIT,
            AUTHORITY,
            CONTROL,
            DATA,
            MEMBERSHIPS,
            MEMBERSHIP_ROUTES,
            STREAM_READS,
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
        until: &[],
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
            SHARED_CAPABILITIES,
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
                ("data-plane", "decision-evidence local-ledger"),
                ("decisions", "evaluator"),
                ("inventory-plane", ""),
                ("inventory-plane-postgres-s3", ""),
            ],
        ],
        until: &[],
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
        until: &[],
    },
    Build {
        package: "permguard-server",
        selected: Selected::Only("authority-refresh cli kms otel signals"),
        holds: &[KIT, BINARY],
        until: &[],
    },
    // The custody no released binary selects.
    Build {
        package: "permguard-server",
        selected: Selected::Only("pkcs11"),
        holds: &[KIT, &[("offline", "pkcs11"), ("server", "pkcs11")]],
        until: &[],
    },
    // A Plane with a database of its own, as those of the Enterprise platform.
    Build {
        package: "permguard-server",
        selected: Selected::Only("database"),
        holds: &[KIT, TABLES, &[("server", "database")]],
        until: &[],
    },
    Build {
        package: "permguard-audit-plane-server",
        selected: Selected::Only(""),
        holds: &[KIT, TABLES, AUDIT],
        until: &[],
    },
    Build {
        package: "permguard-authority-plane-server",
        selected: Selected::Only(""),
        holds: &[KIT, TABLES, AUTHORITY],
        until: &[],
    },
    Build {
        package: "permguard-control-plane-server",
        selected: Selected::Only(""),
        holds: &[
            KIT,
            TABLES,
            CONTROL,
            MEMBERSHIPS,
            MEMBERSHIP_ROUTES,
            STREAM_READS,
        ],
        until: &[],
    },
    Build {
        package: "permguard-data-plane-server",
        selected: Selected::Only(""),
        holds: &[KIT, DATA, MEMBERSHIPS, MEMBERSHIP_ROUTES, STREAM_READS],
        until: &[],
    },
    Build {
        package: "permguard-inventory-plane-server",
        selected: Selected::Only(""),
        holds: &[KIT, TABLES, INVENTORY],
        until: &[],
    },
    Build {
        package: "permguard-platform-plane-server",
        selected: Selected::Only(""),
        holds: &[KIT, PLATFORM],
        until: &[],
    },
    // The client's library, under each of its features (ISO-008).
    Build {
        package: "permguard-client",
        selected: Selected::Only(""),
        holds: &[CLIENT],
        until: &[],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http"),
        holds: &[CLIENT, &[("client", "http"), ("peer-client", "http")]],
        until: &[],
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
        until: &[],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc catalog"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            CONTROL_CONTRACT,
            &[("client", "catalog control grpc http")],
        ],
        until: &[],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc notp"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            CONTROL_CONTRACT,
            &[
                ("client", "control grpc http notp"),
                ("mirror", ""),
                ("notp", ""),
            ],
        ],
        until: &[],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc decisions"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            CONTROL_CONTRACT,
            &[("client", "control decisions grpc http")],
        ],
        until: &[],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc events"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            CONTROL_CONTRACT,
            &[("client", "control decisions events grpc http")],
        ],
        until: &[],
    },
    // The request is the languages' own type: it links no engine.
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc pdp"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            DATA_CONTRACT,
            &[
                ("canonical", ""),
                ("client", "data grpc http pdp"),
                ("language-core", ""),
            ],
        ],
        until: &[],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc temporal"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            DATA_CONTRACT,
            &[
                ("canonical", ""),
                ("client", "data grpc http temporal"),
                ("language-core", ""),
            ],
        ],
        until: &[],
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
        until: &[],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc audit"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            &[
                ("client", "audit grpc http"),
                ("contracts", "audit audit-client"),
            ],
        ],
        until: &[],
    },
    Build {
        package: "permguard-client",
        selected: Selected::Only("http grpc inventory"),
        holds: &[
            CLIENT,
            TRANSPORTS,
            &[
                ("client", "grpc http inventory"),
                ("contracts", "inventory inventory-client"),
            ],
        ],
        until: &[],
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
                (
                    "contracts",
                    "host host-client membership membership-client stream stream-client",
                ),
            ],
        ],
        until: &[],
    },
    // Every surface, as the command line and Permguard Admin link it.
    Build {
        package: "permguard-client",
        selected: Selected::Only("full"),
        holds: &[CLIENT, CLIENT_FULL],
        until: &[],
    },
    // How a peer is spoken to, with each transport and the token exchange: the contract of the tokens
    // alone, and only where it is asked for over gRPC.
    Build {
        package: "permguard-peer-client",
        selected: Selected::Only("http"),
        holds: &[HOST_CORE, PEER_CLIENT, &[("peer-client", "http")]],
        until: &[],
    },
    Build {
        package: "permguard-peer-client",
        selected: Selected::Only("grpc"),
        holds: &[
            HOST_CORE,
            PEER_CLIENT,
            &[("contracts", ""), ("peer-client", "grpc resolve")],
        ],
        until: &[],
    },
    Build {
        package: "permguard-peer-client",
        selected: Selected::Only("http authority"),
        holds: &[HOST_CORE, PEER_CLIENT, &[("peer-client", "authority http")]],
        until: &[],
    },
    Build {
        package: "permguard-peer-client",
        selected: Selected::Only("grpc authority"),
        holds: &[
            HOST_CORE,
            PEER_CLIENT,
            &[
                ("contracts", "authority authority-client"),
                ("peer-client", "authority grpc resolve"),
            ],
        ],
        until: &[],
    },
    Build {
        package: "permguard-peer-client",
        selected: Selected::Only("resolve"),
        holds: &[HOST_CORE, PEER_CLIENT, &[("peer-client", "resolve")]],
        until: &[],
    },
    // What a Host asks of others, under each of its features: never the client.
    Build {
        package: "permguard-outbound",
        selected: Selected::Only("authority-refresh"),
        holds: &[
            HOST_CORE,
            PEER_CLIENT,
            OUTBOUND,
            &[
                ("net", ""),
                ("outbound", "authority-refresh"),
                ("peer-client", "http resolve"),
            ],
        ],
        until: &[],
    },
    Build {
        package: "permguard-outbound",
        selected: Selected::Only("registration"),
        holds: &[
            HOST_CORE,
            PEER_CLIENT,
            OUTBOUND,
            &[
                ("outbound", "registration"),
                ("peer-client", "authority http"),
            ],
        ],
        until: &[],
    },
    Build {
        package: "permguard-outbound",
        selected: Selected::Only("svid"),
        holds: &[
            HOST_CORE,
            PEER_CLIENT,
            OUTBOUND,
            &[
                ("contracts", ""),
                ("outbound", "svid"),
                ("peer-client", "grpc resolve"),
            ],
        ],
        until: &[],
    },
    Build {
        package: "permguard-outbound",
        selected: Selected::Only("shared-planes"),
        holds: &[
            HOST_CORE,
            PEER_CLIENT,
            OUTBOUND,
            &[
                ("outbound", "registration shared-planes"),
                ("peer-client", "authority http"),
            ],
        ],
        until: &[],
    },
    // The memberships of a Host, a part that reaches nobody, and with the member's half of a session.
    Build {
        package: "permguard-membership",
        selected: Selected::Only(""),
        holds: &[
            HOST_CORE,
            &[("canonical", ""), ("host", ""), ("membership", "")],
        ],
        until: &[],
    },
    Build {
        package: "permguard-membership",
        selected: Selected::Only("dial"),
        holds: &[
            HOST_CORE,
            PEER_CLIENT,
            OUTBOUND,
            MEMBERSHIPS,
            &[
                ("contracts", "authority authority-client"),
                ("outbound", "registration svid"),
                ("peer-client", "authority grpc http resolve"),
            ],
        ],
        until: &[],
    },
    // What is beneath the Host, and the verified mirror: neither links it, nor what speaks to a peer.
    Build {
        package: "permguard-host-core",
        selected: Selected::Only(""),
        holds: &[HOST_CORE],
        until: &[],
    },
    Build {
        package: "permguard-mirror",
        selected: Selected::Only(""),
        holds: &[HOST_CORE, &[("mirror", ""), ("notp", "")]],
        until: &[],
    },
    // The embedded library, with no feature (ISO-009) and with each.
    Build {
        package: "permguard-embedded",
        selected: Selected::Only(""),
        holds: &[EMBEDDED],
        until: &[],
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
        until: &[],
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
        until: &[],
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
        until: &[],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("sync"),
        holds: &[
            EMBEDDED,
            &[("data-plane", "sync"), ("embedded", "sync"), ("sync", "")],
        ],
        until: &[],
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
        until: &[],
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
        until: &[],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("authority-refresh"),
        holds: &[
            EMBEDDED,
            &[
                ("embedded", "authority-refresh"),
                ("net", ""),
                ("outbound", "authority-refresh"),
                ("peer-client", "http resolve"),
                ("tls", ""),
            ],
        ],
        until: &[],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("membership"),
        holds: &[
            EMBEDDED,
            MEMBERSHIPS,
            &[
                ("contracts", "authority authority-client"),
                ("embedded", "membership"),
                ("outbound", "registration svid"),
                ("peer-client", "authority grpc http resolve"),
                ("tls", ""),
            ],
        ],
        until: &[],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("shared-planes"),
        holds: &[
            EMBEDDED,
            &[
                ("embedded", "shared-planes"),
                ("outbound", "registration shared-planes"),
                ("peer-client", "authority http"),
                ("tls", ""),
            ],
        ],
        until: &[],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("kms"),
        holds: &[
            EMBEDDED,
            &[("embedded", "kms"), ("net", ""), ("offline", "kms")],
        ],
        until: &[],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("pkcs11"),
        holds: &[EMBEDDED, &[("embedded", "pkcs11"), ("offline", "pkcs11")]],
        until: &[],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("audit-plane"),
        holds: &[
            EMBEDDED,
            TABLES,
            &[("audit-plane", ""), ("embedded", "audit-plane")],
        ],
        until: &[],
    },
    Build {
        package: "permguard-embedded",
        selected: Selected::Only("inventory-plane"),
        holds: &[
            EMBEDDED,
            TABLES,
            &[("embedded", "inventory-plane"), ("inventory-plane", "")],
        ],
        until: &[],
    },
    // The command line's library, as a program embeds it: with each language, and as Permguard
    // Admin selects it.
    Build {
        package: "permguard-cli",
        selected: Selected::Only(""),
        holds: &[CLIENT, CLIENT_FULL, COMMANDS],
        until: &[("WP-10", AUTHORITY_COMMANDS_UNTIL_10)],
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
        until: &[("WP-10", AUTHORITY_COMMANDS_UNTIL_10)],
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
        until: &[("WP-10", AUTHORITY_COMMANDS_UNTIL_10)],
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
        until: &[("WP-10", AUTHORITY_COMMANDS_UNTIL_10)],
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
        until: &[("WP-10", AUTHORITY_COMMANDS_UNTIL_10)],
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
                ("data-plane", "decision-evidence local-ledger"),
                ("decisions", "evaluator"),
            ],
        ],
        until: &[],
    },
];

/// The packages whose every feature is in some build of [`BUILDS`], and the features that are not
/// for a program: a test alone turns them on.
const WHOLE: &[(&str, &[&str])] = &[
    // The storage library's named crash points.
    ("permguard-cli", &["crash-points"]),
    ("permguard-client", &[]),
    ("permguard-embedded", &[]),
    ("permguard-host-core", &["crash-points", "test-support"]),
    ("permguard-membership", &["test-support"]),
    ("permguard-mirror", &[]),
    ("permguard-outbound", &[]),
    ("permguard-peer-client", &[]),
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
        if commands.iter().any(|command| command.packages.len() > 1) {
            problems.push(format!(
                "{file} builds more than one package by one command, which ships in each the \
                 features the others ask for"
            ));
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

/// The groups of `scripts/release-groups.sh`: each row's group, package and binary.
fn grouped(script: &str) -> Vec<[String; 3]> {
    let (_, rest) = script.split_once("<<'GROUPS'\n").expect("the table");
    let (table, _) = rest.split_once("\nGROUPS\n").expect("its end");
    table
        .lines()
        .map(|row| {
            let words: Vec<String> = row.split_whitespace().map(str::to_owned).collect();
            words
                .try_into()
                .unwrap_or_else(|_| panic!("not read: `{row}`"))
        })
        .collect()
}

/// What is wrong with the groups of `script`, when the release builds `packages` and
/// `configuration`, of `GoReleaser`, packages what it imports.
fn misgrouped(
    script: &str,
    packages: &BTreeSet<&str>,
    metadata: &serde_json::Value,
    configuration: &str,
) -> Vec<String> {
    let mut problems = Vec::new();
    let rows = grouped(script);
    let mut groups = BTreeMap::<&str, Vec<&str>>::new();
    for [group, package, binary] in &rows {
        groups.entry(package).or_default().push(group);
        if !packages.contains(package.as_str()) {
            problems.push(format!("{package} is in {group} and is not released"));
        }
        let programs: Vec<&str> = metadata["packages"]
            .as_array()
            .expect("packages")
            .iter()
            .filter(|candidate| candidate["name"] == package.as_str())
            .flat_map(|package| package["targets"].as_array().expect("targets"))
            .filter(|target| target["kind"][0] == "bin")
            .filter_map(|target| target["name"].as_str())
            .collect();
        if programs != [binary] {
            problems.push(format!("{package} makes {programs:?}, and not {binary}"));
        }
    }
    for package in packages {
        match groups.get(package).map_or(&[][..], Vec::as_slice) {
            [] => problems.push(format!("{package} is released and is in no group")),
            [_] => {}
            twice => problems.push(format!("{package} is in {}", twice.join(" and in "))),
        }
    }
    let binaries: BTreeSet<&str> = rows.iter().map(|[_, _, binary]| binary.as_str()).collect();
    let shipped: BTreeSet<&str> = configuration
        .lines()
        .filter_map(|line| {
            line.trim()
                .strip_prefix("path: prebuilt/{{ .Os }}_{{ .Arch }}/")
        })
        .collect();
    for binary in shipped.symmetric_difference(&binaries) {
        problems.push(format!(
            "{binary} is not in the groups and in the archives alike"
        ));
    }
    problems
}

/// A release builds each target by one job for each group: together the groups are the released
/// binaries, none twice and none missing, and a server added is refused until one holds it.
#[test]
fn the_groups_of_a_release_are_its_binaries_each_once() {
    let read = |file: &str| std::fs::read_to_string(repository().join(file)).expect(file);
    let (script, archives) = (read("scripts/release-groups.sh"), read(".goreleaser.yaml"));
    let (packages, _) = released(&release_files());
    let packages: BTreeSet<&str> = packages.keys().map(String::as_str).collect();
    let metadata = metadata();
    assert_eq!(
        misgrouped(&script, &packages, &metadata, &archives),
        [""; 0]
    );

    let row = grouped(&script)
        .into_iter()
        .find(|[_, package, _]| package == "permguard-audit-plane-server")
        .expect("the Audit Plane's row");
    let line = script
        .lines()
        .find(|line| line.split_whitespace().eq(row.iter()))
        .expect("its line");
    let changed = |to: &str| {
        let script = script.replace(line, to);
        misgrouped(&script, &packages, &metadata, &archives)
    };
    // Twice, in no group, and with the name of another's binary.
    assert_eq!(
        changed(&format!(
            "{line}\ncommand-line {} permguard-audit-plane",
            row[1]
        )),
        ["permguard-audit-plane-server is in other-servers and in command-line"]
    );
    assert_eq!(
        changed("command-line permguard-cli permguard"),
        [
            "permguard-audit-plane-server is released and is in no group",
            "permguard-cli is in command-line and in command-line",
            "permguard-audit-plane is not in the groups and in the archives alike",
        ]
    );
    assert_eq!(
        changed(&format!("{} {} permguard-auditor", row[0], row[1])),
        [
            "permguard-audit-plane-server makes [\"permguard-audit-plane\"], and not permguard-auditor",
            "permguard-audit-plane is not in the groups and in the archives alike",
            "permguard-auditor is not in the groups and in the archives alike",
        ]
    );
    // A server released and not grouped, and one grouped and not released.
    let mut more = packages.clone();
    more.insert("permguard-treaty-plane-server");
    assert_eq!(
        misgrouped(&script, &more, &metadata, &archives),
        ["permguard-treaty-plane-server is released and is in no group"]
    );
    let mut fewer = packages.clone();
    fewer.remove("permguard-audit-plane-server");
    assert_eq!(
        misgrouped(&script, &fewer, &metadata, &archives),
        ["permguard-audit-plane-server is in other-servers and is not released"]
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
            "cargo build --release --locked -p permguard-data-plane-server \
             --bin permguard-data-plane",
            "true"
        )),
        [
            "lab/compose/Dockerfile does not build permguard-data-plane-server, which another releases"
        ]
    );
    // One command of one release that builds two: each ships what the other asks for.
    for (file, command) in [
        (
            ".github/workflows/release-build.yml",
            "cargo build --release --locked --target \"${TARGET}\" --package ",
        ),
        (lab, "cargo build --release --locked -p "),
        (
            "scripts/build-cross.sh",
            "cargo zigbuild --release --locked --target \"${target}\" --package ",
        ),
    ] {
        let merged = problems(file, &|text| {
            let two = format!("{command}permguard-cli --package ");
            let text = text.replace(&format!("{command}permguard-data-plane-server"), "true #");
            let changed = text.replace(
                &format!("{command}permguard-cli"),
                &format!("{two}permguard-data-plane-server"),
            );
            assert!(changed.contains(&two), "{file} holds `{command}`");
            changed
        });
        assert_eq!(
            merged,
            [format!(
                "{file} builds more than one package by one command, which ships in each the \
                 features the others ask for"
            )]
        );
    }
    assert_eq!(
        problems(lab, &|text| format!(
            "{text}\nRUN cargo build --release -p permguard-new\n"
        ))
        .last()
        .map(String::as_str),
        Some("permguard-new is released and has no list in BUILDS")
    );
}
