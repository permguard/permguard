// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

use std::process::ExitCode;

use permguard_core::{ProductIdentity, brand, build};
use permguard_server::plane::{PlaneServer, addresses_for_plane, build_settings};

const BINARY_NAME: &str = "permguard-all-in-one";
const PRODUCT_NAME: &str = "Permguard";
const PRODUCT_ABOUT: &str = "Permguard all-in-one runtime";

fn main() -> ExitCode {
    // A process started as a supervised evaluation worker answers frames and exits — before a
    // runtime starts a thread per core it would never use, each charged to its address-space limit.
    permguard_data_plane_server::serve_if_worker();
    permguard_data_plane_server::report_panics_without_their_words();

    serve()
}

// The runtime is built once the configuration is read, sized for every pool it asks for.
fn serve() -> ExitCode {
    let identity = ProductIdentity::new(
        BINARY_NAME,
        PRODUCT_NAME,
        brand::PERMGUARD_TAGLINE,
        PRODUCT_ABOUT,
        brand::PERMGUARD_ART,
    );
    PlaneServer::new(identity, build_settings(build::VERSION))
        // The postgresql-s3 backend, when the configuration names it (iteration 03, WP-28.1): the Host's
        // stores, those of every Plane below that keeps its state there, and what those Planes need; the
        // Platform and the Data Plane keep none.
        .with_shared_backend(permguard_host_postgres_s3::open_with(&[
            permguard_membership_postgres::OWNER,
            permguard_stream_postgres_s3::OWNER,
            permguard_authority_plane_postgres_s3::PLANE,
            permguard_control_plane_postgres_s3::PLANE,
            permguard_audit_plane_postgres_s3::PLANE,
            permguard_inventory_plane_postgres_s3::PLANE,
        ]))
        // The Platform Plane first: it needs no other Plane, and every Host of the process reads
        // the partition's Authority, Audit and Inventory Plane from it (`req1-iam-community.md`
        // Platform Plane, Starts alone).
        .with_plane(
            permguard_platform_plane_server::module(),
            addresses_for_plane("platform").expect("platform plane addresses are known"),
        )
        // The Authority Plane beside the others (`2-security/8` Where it runs): `runtime.planes`
        // selects which of them this process serves.
        .with_plane(
            permguard_authority_plane_server::module(),
            addresses_for_plane("authority").expect("authority plane addresses are known"),
        )
        // The Audit Plane, dormant without a listener of its own: it serves only when the
        // platform record names it (`req1-iam-community.md` Audit Plane).
        .with_plane(
            permguard_audit_plane_server::module(),
            addresses_for_plane("audit").expect("audit plane addresses are known"),
        )
        .with_plane(
            permguard_control_plane_server::module(),
            addresses_for_plane("control").expect("control plane addresses are known"),
        )
        .with_plane(
            permguard_data_plane_server::module(),
            addresses_for_plane("data").expect("data plane addresses are known"),
        )
        // The Inventory Plane, where every Host of the partition reports what it runs: dormant
        // without its section, as every Plane given no address is.
        .with_plane(
            permguard_inventory_plane_server::module(),
            addresses_for_plane("inventory").expect("inventory plane addresses are known"),
        )
        .run_on_own_runtime()
}
