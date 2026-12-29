// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The `postgresql-s3` backend as the command line works on it: whatever process keeps its state
//! there, a stopped server's whole database and bucket, so every Plane of the Community Edition
//! that keeps its state on the backend is composed, where a server composes its own.

use permguard_host_postgres_s3::Plane;

/// Every Plane that keeps its state on the backend, in the order their tables are migrated, the
/// Host's before them (`1-architecture/8` The schema, by owner): what `permguard database` reports
/// and migrates, what an import carries and what a backup is verified over.
pub const PLANES: &[Plane] = &[
    permguard_authority_plane_postgres_s3::PLANE,
    permguard_control_plane_postgres_s3::PLANE,
    permguard_audit_plane_postgres_s3::PLANE,
    permguard_inventory_plane_postgres_s3::PLANE,
];
