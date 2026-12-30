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
//! | configuration     | `platformPlane`, read whole at start; its own identifier from its credential, never a setting ([`Platform::compose`]) |
//! | infrastructure    | `infrastructure.sources`, required, but under `autogenerate` the development CA's ([`startup_check`]) |
//! | read only         | one document, the same at both paths; no route changes anything, no gRPC   |
//! | no secret         | a projection of named fields, never the file (`permguard_host::platform::document`) |
//! | starts alone      | no token, no membership, no storage of its own                             |
//!
//! It is no orchestrator: it registers, provisions, starts and deletes no Plane, holds no tenant,
//! decides nothing, and is never asked during a decision. Its routes, its module and its binary are
//! `permguard-platform-plane-server`'s.

use permguard_core::Config;
use permguard_core::identifier::PermguardId;
use permguard_core::planes::discovery::PlaneName;
use permguard_core::platform::{PlatformPlaneConfig, PlatformRecord};
use permguard_host::credential::{self, PLATFORM_PLANE};
use permguard_host::platform::document;

/// The id `runtime.planes` selects it by.
pub const PLANE: &str = PlaneName::PLATFORM.as_str();
/// Its name in logs and metrics.
pub const COMPONENT: &str = PlaneName::PLATFORM.public_name();

/// The document the Platform Plane serves, built once at start from its configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Platform {
    record: PlatformRecord,
    document: Vec<u8>,
}

impl Platform {
    /// The Platform Plane of `config`'s credential, publishing what `section` names: its own
    /// identifier from its credential, of the kind `platform-plane`, giving the org and partition
    /// every Plane it names must be of, and the infrastructure's sources, under `autogenerate` the
    /// development CA's when it names none. A change is a deployment: the process starts again
    /// with the new file.
    pub fn compose(config: &Config, section: &PlatformPlaneConfig) -> Result<Self, String> {
        let own = own_identifier(config)?;
        let infrastructure = section
            .infrastructure_or_development(config.autogenerate())
            .map_err(|error| format!("{error:#}"))?;
        let record = document::publish(section, &own, infrastructure)?;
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

/// The Platform Plane's own identifier: the one URI SAN of its credential's certificate, of the
/// kind `platform-plane`.
pub fn own_identifier(config: &Config) -> Result<PermguardId, String> {
    credential::own_identifier(config, &PLATFORM_PLANE)
}

/// What the Platform Plane requires before the process starts: a credential, unless `autogenerate`
/// writes the development one; `infrastructure.sources`, unless `autogenerate` names the
/// development CA's; and a section that names Planes of its own org and partition, checked against
/// that credential, or under `autogenerate` the one provisioning writes. Without its
/// `platformPlane` section it is dormant, as every Plane given no address is: it has no listener
/// and publishes nothing.
pub fn startup_check(config: &Config, section: Option<&PlatformPlaneConfig>) -> Result<(), String> {
    let Some(section) = section else {
        return Ok(());
    };
    if section.credential().is_none() && !config.autogenerate() {
        return Err(
            "`platformPlane.credential` is required: the Platform Plane proves who it is by it, \
             under every Host's `platform.anchor`, and its listener serves it"
                .to_owned(),
        );
    }
    section
        .infrastructure_or_development(config.autogenerate())
        .map_err(|error| format!("{error:#}"))?;
    // Under `autogenerate` with no credential yet, the one provisioning is about to write: its
    // section is checked against it all the same, and refused at start when wrong.
    let own = match credential::own_identifier_if_any(config, &PLATFORM_PLANE)? {
        Some(own) => own,
        None => PLATFORM_PLANE
            .development_identifier
            .ok_or_else(|| "the Platform Plane has no development identifier".to_owned())
            .and_then(|text| PermguardId::parse(text).map_err(|error| error.to_string()))?,
    };
    section
        .check_own(&own)
        .map_err(|error| format!("{error:#}"))?;
    if config.autogenerate() {
        names_the_host_s(config, section)?;
    }
    Ok(())
}

/// Under `autogenerate`, the record names the Audit and Inventory Planes the Host names in
/// development (WP-11): the name each one's configuration states or its volume keeps, the one the
/// development Authority Plane seeds their identities from. A Plane whose credential is stated is
/// named by it, and one run elsewhere by its own process: neither is checked here.
fn names_the_host_s(config: &Config, section: &PlatformPlaneConfig) -> Result<(), String> {
    use permguard_core::planes::settings::PlaneSettingKeys;

    for (plane, keys, space, named) in [
        (
            "audit",
            PlaneSettingKeys::AUDIT,
            credential::AUDIT_PLANE,
            section.audit().identifier(),
        ),
        (
            "inventory",
            PlaneSettingKeys::INVENTORY,
            credential::INVENTORY_PLANE,
            section.inventory().identifier(),
        ),
    ] {
        let setting = format!("{plane}Plane.name");
        let hosted = credential::runs_here(config, plane, keys);
        match credential::in_development(config, &space, hosted)? {
            credential::InDevelopment::Named(identifier) if identifier != *named => {
                return Err(format!(
                    "platformPlane.{plane}.identifier names `{named}`, but this Host names {} \
                     `{identifier}` in development ({setting}, or the name its volume keeps): \
                     the record names the Plane that runs, so state one name in both",
                    space.what
                ));
            }
            credential::InDevelopment::Generated => {
                return Err(format!(
                    "platformPlane.{plane}.identifier names `{named}`, but {} runs here with no \
                     name: this start would name it with a UUID v7 the record does not name; \
                     state {setting} as the record's name",
                    space.what
                ));
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
