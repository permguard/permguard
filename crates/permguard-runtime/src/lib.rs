#![forbid(unsafe_code)]
#![deny(clippy::all, clippy::unwrap_used, clippy::expect_used)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The headless runtime of a Host (the crate boundaries refactoring, RD-15): what a Host runs for
//! itself, off the request path, whoever serves it.
//!
//! | Module          | What it runs                                                                  |
//! | --------------- | ----------------------------------------------------------------------------- |
//! | [`composition`] | the Host opened on its volume, its Planes registered, the server host run     |
//! | [`host`]        | the server host that starts every service, waits, and ends them in order      |
//! | [`planes`]      | the configuration sections and the streams of the Planes a composition runs   |
//! | [`banner`]      | the text a start announces the build with                                     |
//! | [`time`]        | the clock's observer and its periodic pass, and the key rings' clock          |
//! | [`credential`] | the Host's and its spaces' credentials, warned of near their end, recorded   |
//! | [`checkpoints`] | the audit trails' sealing sweep                                               |
//! | [`objectives`]  | readiness held while a measured lag or headroom is past its objective         |
//! | [`stream_gc`]   | the streams' garbage collection                                               |
//! | [`shipping`]    | the streams an incomplete drain left, and the local ship tasks                |
//! | [`registering`] | the Host's registrations, its shipping and its reports, under one job         |
//! | [`audit_ship`]  | the Host's trails shipped to its Audit Plane, then a heartbeat                |
//! | [`reporting`]   | the Host's report to its Inventory Plane, else a heartbeat                    |
//! | [`memberships`] | the member side's pass: sync, shipping and import                             |
//! | [`dormancy`]    | members silent past their thresholds suspended, then revoked                  |
//! | [`drain`]       | what a Host ships as it stops, and the receipt of a recovery drain            |
//! | [`zone`]        | the zone keys a member receives and confirms                                  |
//! | [`join`]        | each Data Plane joining its Control Plane at start, inside its grants         |
//! | [`tasks`]       | the owner of what a start leaves running, ended on every way out             |
//! | [`witness`]     | the external witness a silent key change is checked against                   |
//!
//! Nothing here listens, connects or exports: each service takes the Host's handles it works on,
//! and runs on the Tokio runtime of whoever calls it. What reaches the network, the peer sessions,
//! a KMS and the Authority Plane, is an adapter the build composes: the server's, in a server.

pub mod audit_ship;
pub mod backend_ready;
pub mod banner;
pub mod checkpoints;
pub mod composition;
pub mod credential;
pub mod dormancy;
pub mod drain;
pub mod host;
pub mod imports;
pub mod join;
pub mod memberships;
pub mod objectives;
pub mod planes;
pub mod registering;
pub mod reporting;
pub mod shipping;
pub mod storage_quota;
pub mod stream_gc;
mod streams;
mod task_slots;
pub mod tasks;
pub mod time;
pub mod witness;
pub mod zone;

pub use composition::{
    AuthorityObserving, AuthoritySource, Composition, MembershipsPart, ReloadHandler,
    StreamReadsPart,
};
