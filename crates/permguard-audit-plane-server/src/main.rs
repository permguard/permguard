// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit Plane as a process of its own (`req1-iam-community.md` Audit Plane): one Server
//! hosting the Audit Plane, which reads the platform record from the Platform Plane every Host
//! names. The all-in-one binary registers the same module beside its Planes.

#![forbid(unsafe_code)]

use std::process::ExitCode;

use permguard_core::{ProductIdentity, brand, build};
use permguard_server::plane::{PlaneServer, addresses_for_plane, build_settings};

const BINARY_NAME: &str = "permguard-audit-plane";
const PRODUCT_NAME: &str = "Permguard Audit Plane";
const PRODUCT_ABOUT: &str = "Permguard audit plane";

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
        // The postgresql-s3 backend, when the configuration names it: the Host's stores and this
        // Plane's.
        .with_shared_backend(permguard_host_postgres_s3::open_with(&[
            permguard_audit_plane_postgres_s3::PLANE,
        ]))
        .with_plane(
            permguard_audit_plane_server::module(),
            addresses_for_plane("audit").expect("audit plane addresses are known"),
        )
        .run_on_own_runtime()
}
