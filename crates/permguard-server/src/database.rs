// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Plane's database, attached to its composition (knowledge: Enterprise 03-database § 4).
//!
//! The Plane's `<plane>Database:` section is claimed through the kit, so its keys travel through
//! the same layers as every other setting: the file, the environment, the command line. Before
//! anything binds, the check opens the Plane's schema and serves it only at the build's version:
//! under `auto` it migrates first, under `manual` it refuses and names the command.

use anyhow::Context as _;
use permguard_core::Config;
use permguard_core::planes::discovery::plane_enabled;
use permguard_database::settings::{section_settings, settings};
use permguard_database::{PlaneDatabase, apart, schema};
use permguard_postgres::Database;

use crate::App;

/// `app` with `plane`'s database: its section claimed, its keys declared, and its check at start.
pub fn attach(app: App, plane: PlaneDatabase) -> App {
    let keys = plane.keys;
    app.with_declared_settings(keys.settings())
        .with_section_settings(keys.section, move |value| section_settings(value, &keys))
        .with_startup_check(move |config| apart(|| check(config, &plane)))
}

/// The check: a Plane not selected, or with no database, has nothing to check.
fn check(config: &Config, plane: &PlaneDatabase) -> anyhow::Result<()> {
    if !plane_enabled(config, plane.plane) {
        return Ok(());
    }
    let Some(settings) = settings(config, plane)? else {
        tracing::info!(
            event.name = "database.none",
            plane = plane.plane,
            "the {} Plane names no database: it keeps nothing",
            plane.title
        );
        return Ok(());
    };
    let profile = config.assurance().profile();
    let mode = settings.mode(&plane.keys, profile)?;
    let database =
        Database::connect(settings.connection(plane.schema.name)?).with_context(|| {
            format!(
                "connecting the {} Plane to its schema `{}`, {}",
                plane.title,
                plane.schema.name,
                settings.target()
            )
        })?;
    let applied = schema::check(
        &database,
        &plane.schema,
        mode,
        permguard_database::command::COMMAND,
    )
    .with_context(|| {
        format!(
            "the {} Plane's schema `{}`, {}, migrations `{}`",
            plane.title,
            plane.schema.name,
            settings.target(),
            mode.as_str()
        )
    })?;
    tracing::info!(
        event.name = "database.ready",
        plane = plane.plane,
        schema = plane.schema.name,
        version = plane.schema.known(),
        applied = ?applied,
        migrations = mode.as_str(),
        "the {} Plane's schema is at this build's version",
        plane.title
    );
    Ok(())
}
