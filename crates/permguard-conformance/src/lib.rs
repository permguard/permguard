// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The conformance harness: what every plane must prove the same way, written once.
//!
//! | Module                     | Proves                                                                                                                   |
//! | -------------------------- | ------------------------------------------------------------------------------------------------------------------------ |
//! | [`authority_plane`]        | the external Authority Plane profile: the runtime contract checked against a URL, with the DPoP vectors (ARCH-014)       |
//! | [`bench`]                  | the release benchmark: what a release measured, on what, and the capacity read off it (TS-3)                             |
//! | [`parity`]                 | a request answered over REST and over gRPC gets the same `{class, code}` or the same canonical value                     |
//! | [`fault`]                  | how a test asks for an fsync failure, a full disk or a clock jump                                                        |
//! | [`ports`]                  | the loopback ports of the servers a test starts, never handed to two processes at once                                   |
//! | [`contracts`]              | the checked-in schemas, CBOR registries and code ownership match the code                                                |
//! | [`schema`]                 | a REST wire type and its OpenAPI schema agree both ways                                                                  |
//! | [`boundaries`]             | every untrusted decoder is registered, bounded and fuzzed, and nothing registered is dangling                            |
//! | [`dal`]                    | a source reaches durable state through a store contract, a listed backend, or a listed package                           |
//! | [`catalog_writers`]        | only the catalog facade, inside the WP-3.6 transaction, calls the catalog's writing methods                              |
//! | [`audit_openings`]         | each place that opens the audit trails is recorded with the actions it gives them                                        |
//! | [`metrics`]                | every metric an alert or a lab dashboard reads is one the server records, and the server declares none it never records  |
//! | [`literals`]               | no Rust string literal holds a run of eight spaces between two words, a lost line continuation                           |
//! | [`vocabulary`]             | no tracked file names a replaced name, outside the CHANGELOG, but a word that keeps another meaning (D25)                |
//! | [`identifiers`]            | no crate but `permguard-id` writes, tests or splits a Permguard ID by hand (D-022)                                       |
//! | [`plane_names`]            | the shared crates name no Plane, outside what is kept on purpose and what a package is to remove (ISO-003)               |
//! | [`planes`]                 | which package is of which Plane, one definition for every check that asks                                                |
//! | [`taken_files`]            | a file a crate takes from another by its path is an edge between them, held to the layers' rules (ISO-012)               |
//! | `tests/crash.rs`           | a spool and a journal killed with `SIGKILL` at random points reopen to a valid chain and `STATE`                         |
//! | `tests/log_fields.rs`      | no log field carries a payload, credential, principal or tenant name (P10 classification)                                |
//! | `tests/release_scripts.rs` | the release's provenance verification, archive extraction and rebuild comparison behave as the release builder relies on |
//!
//! The crate is a test dependency only. Nothing shipped links it, so it may start servers, spawn
//! processes and inject faults freely. Its commands, `permguard-bench` and `permguard-conformance`,
//! run the release benchmark and the external profiles from the repository.

pub mod audit_openings;
pub mod authority_plane;
pub mod bench;
pub mod boundaries;
pub mod catalog_writers;
pub mod contracts;
pub mod dal;
pub mod durability;
pub mod fault;
pub mod identifiers;
pub mod literals;
pub mod metrics;
pub mod mutations;
pub mod parity;
pub mod plane_names;
pub mod planes;
pub mod ports;
pub mod schema;
mod source_tokens;
pub mod taken_files;
pub mod vocabulary;
