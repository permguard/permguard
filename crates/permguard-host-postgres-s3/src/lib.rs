// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The `postgresql-s3` backend of a Host (iteration 03, WP-28.1): one database and one bucket a
//! process, opened from the configuration, every store of the Host over them, and the stores each
//! Plane of the process adds.
//!
//! The runtime links neither: a build hands it what opens the backend, as it hands it the KMS
//! custody, and the runtime composes the Host from the [`Shared`] it answers. This package names no
//! Plane and no capability the Planes share: the adapter package of each says what it adds, an
//! [`Owner`], and a binary links those of the Planes it serves, with what they need, and no other.
//!
//! | A process                             | Registers                                      |
//! | ------------------------------------- | ---------------------------------------------- |
//! | a Host whose Planes keep nothing here | [`open`]: the Host's own stores and tables     |
//! | a Host serving Planes kept here       | [`open_with`], with the [`Owner`] of each      |
//!
//! | Step     | What it does                                                                         |
//! | -------- | ------------------------------------------------------------------------------------ |
//! | database | TLS verified against the CA named, or the system's roots; the tables of the Host and of each Plane composed checked ([`schemas`]) |
//! | bucket   | TLS likewise; the store must refuse a replacement before it is used (decision X112)  |
//! | secrets  | the database's password and the bucket's keys resolved from the secret store, by reference |
//!
//! | Module      | What it is                                                                          |
//! | ----------- | ----------------------------------------------------------------------------------- |
//! | [`backup`]  | the backups: the barrier, the manifest of the rows and the objects, its verification |
//! | [`import`]  | a stopped volume carried into an empty backend, the Host's stores and each Plane's  |
//! | [`restore`] | the offline restore: the fence, the marker, what a clone and a removed space leave  |

pub mod backup;
mod connection;
mod days;
pub mod import;
mod owner;
mod prefix;
pub mod restore;
mod stores;
#[cfg(all(unix, feature = "test-support"))]
pub mod testing;

use anyhow::Result;

use permguard_core::Config;
use permguard_core::secrets::SecretStore;
use permguard_host::backend::Shared;

pub use connection::{Connected, connect, database, mode};
pub use owner::{Handle, InPart, Owner, OwnerOf, Stores, Unpaused, never_dormant, schemas, served};
/// The checks of the tables' versions, which refuse a database an earlier release set up.
pub use permguard_host_postgres::database as tables;
/// The registry of spaces the backend keeps, read as it is.
pub use permguard_host_postgres::host_state::SharedSpaces;
pub use prefix::{DEPLOYMENT_MARKER, claim_home, claim_prefix};
pub use stores::{audit, shared, trails};

/// Opens the backend `config` names for a Host whose Planes keep nothing on it, and makes every
/// store of the Host over it: what such a Host's binary registers as its shared backend.
pub fn open(config: &Config, secrets: Option<&dyn SecretStore>) -> Result<Shared> {
    open_with(&[])(config, secrets)
}

/// What a binary linking `owners` registers as its shared backend: the backend `config` names,
/// opened, with every store of the Host over it and those each of `owners` the configuration serves
/// adds ([`served`]).
pub fn open_with(
    owners: &'static [Owner],
) -> impl Fn(&Config, Option<&dyn SecretStore>) -> Result<Shared> + Send + Sync + 'static {
    move |config, secrets| {
        let served = served(config, owners)?;
        shared(&connect(config, secrets, &served)?, &served)
    }
}

/// 16 bytes of the system's random source, as text: a name no other process draws, for what an owner's
/// stores must tell apart from another instance's.
pub fn drawn() -> Result<String> {
    use permguard_objects::crypto::random::{SystemEntropy, bytes};

    let drawn: zeroize::Zeroizing<[u8; 16]> =
        bytes(&SystemEntropy).map_err(|error| anyhow::anyhow!("drawing a name: {error}"))?;
    Ok(permguard_core::encoding::hex(drawn.as_slice()))
}
