// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How an Audit Plane stands toward the platform record its Host holds (`req1-iam-community.md`
//! Platform Plane, One partition, one set; Changing the Audit Plane).
//!
//! | The record                      | [`Standing`]  | Serves                                            |
//! | ------------------------------- | ------------- | ------------------------------------------------- |
//! | names it, active                | `Active`      | registrations, batches and reads                  |
//! | lists it in its `history`       | `ReadOnly`    | reads only: writes refused `infrastructure_mismatch` |
//! | neither, or no record held      | `NotNamed`    | nothing: not ready (`infrastructure_mismatch`)    |
//!
//! It is read again at every call, never kept: a Host that follows a succession moves this Plane
//! to `history` at once, and its writes stop with it.

use permguard_core::identifier::PermguardId;
use permguard_core::platform::PlatformRecord;

/// How an Audit Plane stands toward its Host's platform record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The record names it: the partition's active Audit Plane.
    Active,
    /// The record lists it in its `history`: it answers reads of what it holds, and nothing else.
    ReadOnly,
    /// The record neither names it nor lists it, or the Host holds no record: it serves nothing.
    NotNamed,
}

impl Standing {
    /// How `own` stands toward `record`.
    pub fn of(own: &PermguardId, record: Option<&PlatformRecord>) -> Self {
        let Some(record) = record else {
            return Self::NotNamed;
        };
        let audit = record.audit();
        if &audit.identifier == own {
            Self::Active
        } else if audit.history.iter().any(|former| &former.identifier == own) {
            Self::ReadOnly
        } else {
            Self::NotNamed
        }
    }

    /// Whether it answers reads.
    pub fn reads(self) -> bool {
        matches!(self, Self::Active | Self::ReadOnly)
    }

    /// Why it is not ready, when it is not: what its health says.
    pub fn not_ready(self, own: &PermguardId) -> Option<String> {
        (self == Self::NotNamed).then(|| {
            format!(
                "infrastructure_mismatch: the platform record names `{own}` neither as the \
                 partition's Audit Plane nor in its history"
            )
        })
    }
}
