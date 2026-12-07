// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Plane is configured by: its listeners, in a section of its own, and its business
//! settings, in a typed section beside it.
//!
//! | Where                 | What                         | Read by                              |
//! | --------------------- | ---------------------------- | ------------------------------------ |
//! | `fixturePlane:`       | listeners and their TLS      | the kit, through [`KEYS`]            |
//! | `PERMGUARD_FIXTURE_*` | the same, as environment     | the kit, through [`KEYS`]            |
//! | `fixture:`            | the business settings        | the Plane, as [`FixtureSettings`]    |

use permguard_core::planes::settings::{PlaneSection, PlaneSettingKeys};
use serde::Deserialize;

/// The Plane's listener and TLS keys, `PERMGUARD_FIXTURE_HTTP_ADDR` and the rest, spelled the way
/// the first-party Planes spell theirs.
pub const KEYS: PlaneSettingKeys =
    permguard_core::plane_setting_keys!("fixture", "PERMGUARD_FIXTURE");

/// The configuration-file section the keys are read from.
pub const SECTION: PlaneSection = PlaneSection {
    name: "fixturePlane",
    keys: KEYS,
};

/// What the Plane's business needs to know, parsed and validated before anything starts.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureSettings {
    /// What the ping route answers with.
    pub greeting: String,
}

impl Default for FixtureSettings {
    fn default() -> Self {
        Self {
            greeting: "pong".to_owned(),
        }
    }
}

impl permguard_core::ConfigSection for FixtureSettings {
    const NAME: &'static str = "fixture";

    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.greeting.trim().is_empty(),
            "`greeting` names what the ping route answers, and is empty"
        );
        Ok(())
    }
}
