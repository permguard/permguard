// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A task of the Plane's own, `fixture.report`: a member's fixture reports how many receipts it
//! issued, and its coordinator's answers how many it took note of.
//!
//! The contract is all the Host is told: the task's name, who provides it, and that a grant of it
//! makes no kind of membership. From it a coordinator of the same server lets the task be granted
//! and approved and routes its messages to [`Reports`]; a server without this Plane refuses the
//! same grant as `task_unserved`, naming the task.

use std::sync::Arc;

use permguard_core::codes::common::INVALID_ARGUMENT;
use permguard_host::composition::{CompositionError, Registration};
use permguard_host::membership::contracts::Contract;
use permguard_host::membership::record::{Role, TaskType};
use permguard_host::membership::task::{TaskContext, TaskHandler};
use permguard_host::refusal::Refusal;
use serde::{Deserialize, Serialize};

/// The task: named `<plane>.<verb>`, provided by the member that has something to report.
pub static REPORT: Contract = Contract {
    task_type: TaskType::named("fixture.report"),
    version: 1,
    provider: Role::Member,
    kind: None,
    // What a stream the task shipped would be sealed under: a ring of the Plane that provides it.
    ring: crate::evidence::RING,
    messages: "permguard_external_plane_fixture::reports: a report, answered with what was noted",
};

/// One message of the task and its answer, JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub receipts: u64,
}

/// The coordinator's side: notes each report.
struct Reports;

impl TaskHandler for Reports {
    fn handle(&self, context: &TaskContext, body: &[u8]) -> Result<Vec<u8>, Refusal> {
        let refused = |error: serde_json::Error| Refusal {
            code: INVALID_ARGUMENT,
            reason: error.to_string(),
        };
        let report: Report = serde_json::from_slice(body).map_err(refused)?;
        tracing::info!(
            event.name = "fixture.reported",
            component = crate::COMPONENT,
            member = %context.member.hyphenated(),
            receipts = report.receipts,
            "a member reported the receipts it issued"
        );
        serde_json::to_vec(&report).map_err(refused)
    }
}

/// Answers the task's messages from now on. Whether a coordinator of this server reaches them: one
/// that coordinates nothing, the edition here, opens no task session.
pub fn serve(registration: &Registration) -> Result<bool, CompositionError> {
    registration.serve_task(REPORT.task_type, REPORT.version, Arc::new(Reports))
}
