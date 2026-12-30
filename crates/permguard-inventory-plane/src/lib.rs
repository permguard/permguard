#![forbid(unsafe_code)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane (`req1-iam-community.md` Inventory Plane): one per partition, the one its
//! Platform Plane names, used by every cluster of the partition. Every Host reports there what it
//! runs, with its own token, by `inventory.report`; administrators read the partition from it by
//! region, cluster, Host and space, where each one answers, and the tenants each one serves.
//!
//! | Rule                 | Here                                                                     |
//! | -------------------- | ------------------------------------------------------------------------ |
//! | one per partition    | not ready unless the platform record names it, `infrastructure_mismatch`; one in its `history` serves reads only ([`Standing`]) |
//! | bound                | a report's `host` and `host_id` are its token's `sub` and its name       |
//! | the token, twice     | each report is checked against the token of its own call when it is accepted and again in the step that keeps it |
//! | ordered, idempotent  | by Host: a higher generation, then a higher sequence of one boot, then the last to arrive; the same report again changes nothing |
//! | endpoints            | the Host's `peer` and each space's `endpoint`, as the report states them: an address says where, never who |
//! | liveness             | `live`; `stale` after three `inventory.report_interval`; `dead` after `inventory.host_dead_after` |
//! | one cluster each     | an identifier whose spaces report two Control Planes is flagged `cluster_split` |
//! | usage                | each tenant's `bytes`, and the differences of `decisions` and `events` between reports, summed |
//! | infrastructure       | `inventory.read`, a platform operation: a principal of type `application` never sees where its zones run |
//!
//! It is advisory and eventually consistent: never a source for authorization, revocation,
//! uniqueness or liveness, which stay with the Authority Plane and the memberships, and nothing
//! reads its usage to allow or refuse. Its routes, its module and its binary are
//! `permguard-inventory-plane-server`'s.

pub mod database;
pub mod hosts;
mod inventory;
pub mod plane;
pub mod views;

pub use inventory::{Inventory, Liveness, SELECTOR_PLANE, Standing, to_registration};

use permguard_core::planes::discovery::PlaneName;

/// The id `runtime.planes` selects it by.
pub const PLANE: &str = PlaneName::INVENTORY.as_str();
/// Its name in logs and metrics.
pub const COMPONENT: &str = PlaneName::INVENTORY.public_name();

#[cfg(test)]
mod tests;
