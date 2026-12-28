// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Platform Plane as a process of its own (`req1-iam-community.md` Platform Plane): one Server
//! hosting the Platform Plane alone, the first a partition starts, which every Host and client
//! reads the partition's Authority, Audit and Inventory Plane from. The all-in-one binary registers
//! the same module beside its Planes.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use permguard_core::{ProductIdentity, brand, build};
use permguard_server::plane::{PlaneServer, addresses_for_plane, build_settings};

const BINARY_NAME: &str = "permguard-platform-plane";
const PRODUCT_NAME: &str = "Permguard Platform Plane";
const PRODUCT_ABOUT: &str = "Permguard platform plane";

// The runtime is built once the configuration is read, sized for every pool it asks for.
fn main() -> ExitCode {
    let identity = ProductIdentity::new(
        BINARY_NAME,
        PRODUCT_NAME,
        brand::PERMGUARD_TAGLINE,
        PRODUCT_ABOUT,
        brand::PERMGUARD_ART,
    );

    PlaneServer::new(identity, build_settings(build::VERSION))
        .with_plane(
            permguard_platform_plane_server::module(),
            addresses_for_plane("platform").expect("platform plane addresses are known"),
        )
        .run_on_own_runtime()
}
