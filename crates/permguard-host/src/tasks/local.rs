// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The task a Host gives itself: a Host that runs both sides of a task runs it in its own process,
//! under no membership.

use super::member::MemberTask;

/// The membership id the local task carries: the nil UUID, which no membership is ever minted
/// with.
pub const LOCAL_MEMBERSHIP: [u8; 16] = [0; 16];

/// The local task's id.
pub const LOCAL_TASK: &str = "local";

/// Whether `task` is the local task.
pub fn is_local(task: &MemberTask) -> bool {
    task.membership_id == LOCAL_MEMBERSHIP && task.task_id == LOCAL_TASK
}
