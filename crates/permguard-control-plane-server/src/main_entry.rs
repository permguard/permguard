// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

use std::process::ExitCode;

use permguard_core::{ProductIdentity, brand, build};
use permguard_server::plane::{PlaneServer, addresses_for_plane, build_settings};

const BINARY_NAME: &str = "permguard-control-plane";
const PRODUCT_NAME: &str = "Permguard Control Plane";
const PRODUCT_ABOUT: &str = "Permguard control plane";

// The runtime is built once the configuration is read, sized for every pool it asks for.
fn main() -> ExitCode {
    // The control plane validates pushed policies with the engines' own parsers: a panic among
    // them is reported by where it happened, never by its words.
    permguard_languages::guard::report_panics_without_their_words();

    let identity = ProductIdentity::new(
        BINARY_NAME,
        PRODUCT_NAME,
        brand::PERMGUARD_TAGLINE,
        PRODUCT_ABOUT,
        brand::PERMGUARD_ART,
    );

    PlaneServer::new(identity, build_settings(build::VERSION))
        // The postgresql-s3 backend, when the configuration names it (iteration 03, WP-28.1): the Host's
        // stores, those of the two Planes below, and what the Control Plane needs.
        .with_shared_backend(permguard_host_postgres_s3::open_with(&[
            permguard_membership_postgres::OWNER,
            permguard_stream_postgres_s3::OWNER,
            permguard_authority_plane_postgres_s3::PLANE,
            permguard_control_plane_postgres_s3::PLANE,
        ]))
        // The Authority Plane beside the others (`2-security/8` Where it runs): `runtime.planes`
        // selects which of them this process serves.
        .with_plane(
            permguard_authority_plane_server::module(),
            addresses_for_plane("authority").expect("authority plane addresses are known"),
        )
        .with_plane(
            permguard_control_plane_server::module(),
            addresses_for_plane("control").expect("control plane addresses are known"),
        )
        .run_on_own_runtime()
}
