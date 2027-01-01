// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host answers another Host it refuses: a session, a registration, a batch of its audit
//! trail, a report of its inventory.

use permguard_core::codes;

/// A code, and why in words that stay on this Host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    /// What the peer is told.
    pub code: &'static str,
    /// What the audit record and the log say; never sent.
    pub reason: String,
}

impl Refusal {
    pub(crate) fn session(reason: impl Into<String>) -> Self {
        Self {
            code: codes::host::SESSION_REFUSED,
            reason: reason.into(),
        }
    }

    pub(crate) fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            code: codes::common::UNAVAILABLE,
            reason: reason.into(),
        }
    }

    pub(crate) fn forbidden(reason: impl Into<String>) -> Self {
        Self {
            code: codes::common::FORBIDDEN,
            reason: reason.into(),
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.reason)
    }
}

impl std::error::Error for Refusal {}
