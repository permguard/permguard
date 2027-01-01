// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Permguard server host, its service registry, and the command line that drives them.
//!
//! The crate carries no branding and picks no implementation. [`App`] is handed a
//! [`ProductIdentity`](permguard_core::ProductIdentity) and the collaborators it should run against, so a
//! downstream binary presents its own product, reuses [`Command`] as-is, adds commands of its own by
//! flattening it into a larger `clap` enum, and registers its own
//! [`Service`](permguard_core::Service) implementations.

#![forbid(unsafe_code)]
#![deny(clippy::all, clippy::unwrap_used, clippy::expect_used)]

pub mod app;
/// The Authority Plane's key set and status lists, fetched by `permguard-outbound` (RD-11); named
/// here where the composition wires it.
#[cfg(feature = "authority-refresh")]
pub use permguard_outbound::authority_refresh;
pub use permguard_runtime::banner;
/// What a Host serves beside its Planes, named here where the composition selects it.
pub use permguard_runtime::{MembershipsPart, StreamReadsPart};
/// The services a Host runs for itself are `permguard-runtime`'s (RD-15), named here where the
/// composition starts them.
pub use permguard_runtime::{
    checkpoints, dormancy, memberships, objectives, shipping, stream_gc, time, witness, zone,
};
#[cfg(feature = "cli")]
pub mod command;
pub use permguard_offline::custody;
/// A Plane's database of its own, checked at start, as the Enterprise Planes keep one.
#[cfg(feature = "database")]
pub mod database;
pub mod host;
pub mod host_api;
pub mod logging;
/// Offline volume administration: `permguard-offline`'s, named here where the server uses it.
pub use permguard_offline::volume as offline;
pub mod plane;
#[cfg(feature = "cli")]
pub mod prestop;
#[cfg(feature = "signals")]
pub mod signal;
/// A space's X.509-SVID and the published Identity Sources that name it, read over the network.
#[cfg(feature = "authority-refresh")]
pub mod svid;
pub mod wire;

pub use app::{App, VerifiedTree};
pub use banner::Banner;
#[cfg(feature = "cli")]
pub use command::{Action, AuditCommand, Cli, Command, KeysCommand, ServeArgs, VolumeCommand};
pub use host::{DefaultServerHost, LAST_START_KEY};
pub use host_api::{OperationsApiService, PeerApiService};
pub use plane::{PlaneModule, PlaneServer, addresses_for_plane, build_settings};
