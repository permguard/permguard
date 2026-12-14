#![forbid(unsafe_code)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Platform Plane (`req1-iam-community.md` Platform Plane): one per partition,
//! `…/platform-plane`, the installation's entry point for discovery. It names, from its
//! configuration, the partition's one Authority Plane, one Audit Plane and one Inventory Plane, and
//! publishes them read only: every Host and every client starts there.
//!
//! | Rule              | Here                                                                       |
//! | ----------------- | -------------------------------------------------------------------------- |
//! | configuration     | `platformPlane`, read whole at start; its own identifier from its attestation, never a setting ([`Platform::compose`]) |
//! | read only         | one document, the same at both paths; no route changes anything, no gRPC   |
//! | no secret         | a projection of named fields, never the file (`permguard_host::platform::document`) |
//! | starts alone      | no token, no membership, no storage of its own                             |
//!
//! It is no orchestrator: it registers, provisions, starts and deletes no Plane, holds no tenant,
//! decides nothing, and is never asked during a decision. Its routes, its module and its binary are
//! `permguard-platform-plane-server`'s.

use permguard_core::Config;
use permguard_core::identifier::Identifier;
use permguard_core::planes::discovery::PlaneId;
use permguard_core::platform::{PlatformPlaneConfig, PlatformRecord};
use permguard_host::attestation::{self, PLATFORM_PLANE};
use permguard_host::platform::document;

/// The id `runtime.planes` selects it by.
pub const PLANE: &str = PlaneId::PLATFORM.as_str();
/// Its name in logs and metrics.
pub const COMPONENT: &str = PlaneId::PLATFORM.public_name();

/// The document the Platform Plane serves, built once at start from its configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    record: PlatformRecord,
    document: Vec<u8>,
}

impl Platform {
    /// The Platform Plane of `config`'s attestation, publishing what `section` names: its own
    /// identifier from its attestation, of the kind `platform-plane`, giving the org and partition
    /// every Plane it names must be of. A change is a deployment: the process starts again with
    /// the new file.
    pub fn compose(config: &Config, section: &PlatformPlaneConfig) -> Result<Self, String> {
        let own = own_identifier(config)?;
        let record = document::publish(section, &own)?;
        let document = document::encode(&record)?;
        Ok(Self { record, document })
    }

    /// What it publishes, as every Host holds it.
    pub fn record(&self) -> &PlatformRecord {
        &self.record
    }

    /// The document, as both paths serve it.
    pub fn document(&self) -> &[u8] {
        &self.document
    }
}

/// The Platform Plane's own identifier: the one URI SAN of its attestation's certificate, of the
/// kind `platform-plane`.
pub fn own_identifier(config: &Config) -> Result<Identifier, String> {
    attestation::own_identifier(config, &PLATFORM_PLANE)
}

/// What the Platform Plane requires before the process starts: an attestation, unless
/// `autogenerate` writes the development one, and a section that names Planes of its own org and
/// partition, checked against that attestation, or under `autogenerate` the one provisioning
/// writes. Without its `platformPlane` section it is dormant, as every Plane given no address is:
/// it has no listener and publishes nothing.
pub fn startup_check(config: &Config, section: Option<&PlatformPlaneConfig>) -> Result<(), String> {
    let Some(section) = section else {
        return Ok(());
    };
    if section.attestation().is_none() && !config.autogenerate() {
        return Err(
            "`platformPlane.attestation` is required: the Platform Plane proves who it is by it, \
             under every Host's `platform.anchor`, and its listener serves it"
                .to_owned(),
        );
    }
    // Under `autogenerate` with no attestation yet, the one provisioning is about to write: its
    // section is checked against it all the same, and refused at start when wrong.
    let own = match attestation::attested_identifier(config, &PLATFORM_PLANE)? {
        Some(own) => own,
        None => PLATFORM_PLANE
            .development_identifier
            .ok_or_else(|| "the Platform Plane has no development identifier".to_owned())
            .and_then(|text| Identifier::parse(text).map_err(|error| error.to_string()))?,
    };
    section
        .check_own(&own)
        .map_err(|error| format!("{error:#}"))
}

#[cfg(test)]
mod tests;
