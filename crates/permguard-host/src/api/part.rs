// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The facade as a capability of the whole Host works over it: its own operations are mutations of
//! the Host, which the facade runs, plans, answers again and receipts for it as it does its own.

use std::ops::Deref;
use std::sync::Arc;

use permguard_core::Refusal;
use permguard_core::authz::Principal;
use permguard_host_core::ids::OperationId;
use permguard_host_core::operations::host::Receipt;
use serde::Serialize;
use serde::de::DeserializeOwned;

use super::plans::{Issue, Issued};
use super::replay::{Plan, ReplayError};
use super::{HostApi, Mutation};
use crate::operations::mutation::{Applied, Applying, Engine, Failure};

/// What the facade does for a part of the Host, beside what it answers everybody.
///
/// Nothing here authorizes: a part first admits its caller ([`HostApi::admit`] and those beside it).
/// A part that works over one is trusted as the Host is ([`HostPart`]): whoever composes the binary
/// chooses it, and a Plane that brings a part reaches what the part is handed, this among it.
///
/// [`HostPart`]: crate::composition::HostPart
#[derive(Clone, Debug)]
pub struct PartApi(pub(super) Arc<HostApi>);

/// The facade itself, which authorizes every call.
impl Deref for PartApi {
    type Target = Arc<HostApi>;

    fn deref(&self) -> &Arc<HostApi> {
        &self.0
    }
}

impl PartApi {
    /// The facade `api`, for the parts of its Host. For composition roots and tests only.
    pub fn over(api: Arc<HostApi>) -> Self {
        Self(api)
    }

    /// The mutation engine, or the refusal a mutation without one answers.
    pub fn mutations(&self) -> Result<&dyn Engine, Refusal> {
        self.0.mutations()
    }

    /// Runs one mutation of `principal` through the transaction: once per `(principal, request id)`
    /// inside the window, the same request answered with what the first attempt committed, and the
    /// same request id under another request refused. `check` validates against the current state
    /// once a retry is answered and before the intent; `apply` is the part's own mutation;
    /// `reconciled` rebuilds the answer of an operation recovery committed without one.
    #[allow(clippy::too_many_arguments)]
    pub fn transact<T, R>(
        &self,
        domain: &'static str,
        principal: &Principal,
        operation: &'static str,
        action: &'static str,
        mutation: &Mutation,
        request: &R,
        target: Option<String>,
        check: impl FnMut() -> Result<(), Refusal>,
        apply: impl FnMut(&Applying<'_>) -> Result<Applied<T>, Failure<Refusal>>,
        reconciled: impl FnOnce(OperationId, u64, Option<String>) -> Result<T, Refusal>,
    ) -> Result<T, Refusal>
    where
        T: Serialize + DeserializeOwned,
        R: Serialize,
    {
        self.0.transact(
            domain, principal, operation, action, mutation, request, target, check, apply,
            reconciled,
        )
    }

    /// Returns or rejects an existing mutation before the part performs external I/O. `None` means
    /// no completed request exists, and it may do its preparatory work before [`Self::transact`].
    #[allow(clippy::too_many_arguments)]
    pub fn replayed<T, R>(
        &self,
        domain: &'static str,
        principal: &Principal,
        operation: &'static str,
        action: &'static str,
        mutation: &Mutation,
        request: &R,
        target: Option<String>,
        reconciled: impl FnOnce(OperationId, u64, Option<String>) -> Result<T, Refusal>,
    ) -> Result<Option<T>, Refusal>
    where
        T: Serialize + DeserializeOwned,
        R: Serialize,
    {
        self.0.replayed(
            domain, principal, operation, action, mutation, request, target, reconciled,
        )
    }

    /// Mints a plan inside the plan step's operation: its id, nonce and digest, its receipt
    /// signed under `host.operations`, the plan kept for its run and its approvals.
    pub fn issue_plan(
        &self,
        applying: &Applying<'_>,
        issue: Issue<'_>,
        now: u64,
    ) -> Result<Issued, Refusal> {
        self.0.issue_plan(applying, issue, now)
    }

    /// The plan the receipt `presented` stands for, held for `principal`: the very receipt the
    /// plan step answered, not run, not expired, with every approval it requires.
    pub fn presented_plan(
        &self,
        principal: &Principal,
        presented: &str,
        now: u64,
    ) -> Result<Plan, Refusal> {
        self.0.presented_plan(principal, presented, now)
    }

    /// Marks the plan `plan_id` of `principal` consumed, in the operation `applying` names: a plan
    /// is run once.
    pub fn consume_plan(
        &self,
        applying: &Applying<'_>,
        principal: &Principal,
        plan_id: &str,
    ) -> Result<(), ReplayError> {
        self.0.replay.consume(applying, principal, plan_id)
    }

    /// Mints the receipt of the operation `operation_id`, which produced `revision`.
    pub fn receipt(&self, operation_id: OperationId, revision: u64) -> Receipt {
        self.0.receipt(operation_id, revision)
    }
}
