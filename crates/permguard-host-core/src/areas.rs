// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The directories of a volume whose files the storage library tells from the others: what the
//! gate lets a write use of the quota depends on them ([`crate::storage::gate`]). Whoever writes
//! below one of them reads its name here.

/// The area of the Host's audit trails, below `host/` and below each space.
pub const AUDIT: &str = "audit";
/// The area below the volume's root that every space keeps its files under, `spaces/<plane_id>/`.
pub const SPACES: &str = "spaces";
