// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane as a process of its own (`req1-iam-community.md` Inventory Plane): one
//! Server hosting the Inventory Plane alone, the one the Platform Plane names, where every Host of
//! the partition reports what it runs. The all-in-one binary registers the same module beside its
//! Planes.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use permguard_core::{ProductIdentity, brand, build};
use permguard_server::plane::{PlaneServer, addresses_for_plane, build_settings};

const BINARY_NAME: &str = "permguard-inventory-plane";
const PRODUCT_NAME: &str = "Permguard Inventory Plane";
const PRODUCT_ABOUT: &str = "Permguard inventory plane";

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
        // The postgresql-s3 backend, when the configuration names it.
        .with_shared_backend(permguard_host_postgres_s3::open_with(&[
            permguard_inventory_plane_postgres_s3::PLANE,
        ]))
        .with_plane(
            permguard_inventory_plane_server::module(),
            addresses_for_plane("inventory").expect("inventory plane addresses are known"),
        )
        .run_on_own_runtime()
}
