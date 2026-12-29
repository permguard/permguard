// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The changes `operations.dual_control` holds, and their approvals.

use serde::{Deserialize, Serialize};

/// One approval of a plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanApproval {
    /// The approver as its principal is written (`permguard_core::authz::Principal`): a Permguard
    /// ID for a token's `sub`, but `cert:sha256:<hex>` for the Host's recovery certificate, so a
    /// text and not a Permguard ID.
    pub principal: String,
    /// RFC 3339.
    pub approved_at: String,
    /// Whether it no longer stands, and so counts for nothing.
    pub lapsed: bool,
}

/// A change `operations.dual_control` holds until a principal other than the one that asked it
/// approves it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    pub plan_id: String,
    /// The change planned: the audit action it is recorded under.
    pub operation: String,
    /// What an approver holds, the change's operation, on `resource`.
    pub approved_with: String,
    pub resource: String,
    /// The key of what it changes: a source's `<tenant>/<name>`, a Data Plane's identifier. Not
    /// a Permguard ID, since a source's key is none.
    pub target: String,
    /// The change asked, but its plan.
    pub request: serde_json::Value,
    /// The planner, who alone runs it, as its principal is written: a text and not a Permguard
    /// ID, as [`PlanApproval::principal`].
    pub principal: String,
    /// RFC 3339.
    pub expires: String,
    pub approvals_required: u64,
    pub approvals: Vec<PlanApproval>,
    /// `pending`, `ready`, `consumed` or `expired`.
    pub status: String,
}
