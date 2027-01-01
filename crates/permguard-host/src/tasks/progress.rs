// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a member says of one resource of a task it runs: a line of its progress report.

use permguard_objects::digest::Digest;

/// The most resources one progress report carries (WP-4.4, owner decision).
pub const MAX_PROGRESS_RESOURCES: usize = 256;

/// One resource of a progress report, as the member states it (WP-4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgressResource {
    pub resource: String,
    pub state: String,
    pub frontier: Option<String>,
    pub checkpoint_digest: Option<Digest>,
    pub verified_at: Option<u64>,
    pub reason: Option<String>,
}
