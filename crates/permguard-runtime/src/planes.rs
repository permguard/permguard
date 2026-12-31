// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a composition wires for the Planes it runs, whoever serves them: the registration of the
//! streams they declare.
//!
//! One implementation for a server, which serves its Planes on listeners, and for an application
//! that embeds one with none.

use anyhow::Result;

/// The streams one selected Plane declares, with how its records name it.
pub struct DeclaredStreams {
    /// The Plane, as a refusal names it.
    pub description: &'static str,
    /// Every stream it declares under the configuration, enabled or not.
    pub streams: Vec<permguard_host::streams::StreamDescriptor>,
}

/// Registers every stream every selected Plane declares, once — a validation pass, by design: the
/// registry lives for this check and is dropped with it. What it buys is that the first collision
/// between two declared streams is a refusal at startup rather than a runtime surprise on a volume.
///
/// Every stream is named by the versioned layout, and a nesting between two names is refused
/// outright. Nothing is written: the Host's stream engine keeps each stream in its Plane's space
/// (`req1-iam-community.md` Files on the volume).
pub fn register_streams(planes: Vec<DeclaredStreams>) -> Result<()> {
    let mut registry = permguard_host::streams::StreamRegistry::new();
    for plane in planes {
        for descriptor in plane.streams {
            // A disabled stream is declared — discovery lists it as disabled — but it owns no
            // directory and registers nothing: only writers can collide.
            if !descriptor.enabled {
                continue;
            }
            registry.register(descriptor).map_err(|refused| {
                anyhow::anyhow!(
                    "registering the streams of the {}: {refused}",
                    plane.description
                )
            })?;
        }
    }

    Ok(())
}
