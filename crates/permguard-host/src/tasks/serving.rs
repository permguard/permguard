// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Who serves a resource under a Host's memberships, as the Planes that coordinate them read it.

use permguard_core::authz::Resource;
use permguard_core::identifier::{HostId, host_id};

use super::import::OriginSet;

/// A member as the reads of the Planes that coordinate it name it (owner decision of 2026-11-15):
/// the id the coordinator bound to its Host id at the first approval, and its name. What a reader
/// joins a record's Host id to, without a members list of its own.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct MemberName {
    #[serde(with = "host_id::hyphenated")]
    pub member_id: HostId,
    pub name: String,
}

/// Who serves a resource under this Host's memberships, and what was observed of them: the Host
/// API answers it (WP-4.4).
pub trait ServingMembers: Send + Sync {
    /// The members this Host coordinates whose `policy.mirror` task covers `resource`.
    fn serving_members(
        &self,
        resource: &Resource,
    ) -> Vec<permguard_host_core::operations::membership::ServingMemberView>;

    /// The required origins of `resource` for `events.import` (WP-6.2c1, owner decision of
    /// 2026-10-19): the members this Host coordinates whose `events.ship` task covers it.
    fn import_origins(&self, resource: &Resource) -> Result<OriginSet, String> {
        let _ = resource;
        Ok(OriginSet::default())
    }

    /// The member this Host coordinates whose Host id is `host_id`, active or suspended, by the
    /// id and the name its record carries; `None` for a Host id no membership names.
    fn member_named(&self, host_id: &HostId) -> Option<MemberName> {
        let _ = host_id;
        None
    }
}
