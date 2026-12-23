// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What every change of a management API answers (`req1-iam-community.md` Management APIs): how
//! far it went, and whether the Audit Plane witnessed it.

use serde::{Deserialize, Serialize};

use permguard_host::operations::mutation::Failure;

use super::ChangeError;

/// What every change answers (Management APIs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManagementAnswer {
    pub operation_id: String,
    /// `committed`, or `dry_run`.
    pub state: String,
    /// The owner's revision the change left; the one held, for a dry run.
    pub revision: u64,
    pub tokens_revoked: u64,
    /// `bounded`: no Plane acknowledges a source.
    pub propagation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounded_at: Option<String>,
    pub witnessed: bool,
}

/// What carries the answer of a change (Management APIs), whose `witnessed` the change's commit
/// decides: `None` for what answers none.
pub(crate) trait Answered {
    fn answer(&mut self) -> Option<&mut ManagementAnswer>;
}

impl Answered for ManagementAnswer {
    fn answer(&mut self) -> Option<&mut ManagementAnswer> {
        Some(self)
    }
}

/// A change that answers in its `answer`.
macro_rules! answers_in_its_answer {
    ($($kind:ty),* $(,)?) => {
        $(impl Answered for $kind {
            fn answer(&mut self) -> Option<&mut ManagementAnswer> {
                Some(&mut self.answer)
            }
        })*
    };
}

answers_in_its_answer!(
    super::identity_sources::SourceAnswer,
    super::identity_sources::ApplyAnswer,
    super::identity_sources::SourceDeleted,
    super::TokenRevoked,
    super::plans::PlanApproved,
    super::revocations::HostRevoked,
    super::revocations::KeysReported,
    super::identities::IdentityAnswer,
    super::identities::IdentitiesAnswer,
    super::identities::AttachAnswer,
    super::identities::CredentialAnswer,
);

/// A change that answers none: no `witnessed` to give, an offline bootstrap and what the Plane
/// does of its own among them.
macro_rules! answers_none {
    ($($kind:ty),* $(,)?) => {
        $(impl Answered for $kind {
            fn answer(&mut self) -> Option<&mut ManagementAnswer> {
                None
            }
        })*
    };
}

answers_none!(
    (),
    u64,
    super::identities::Bootstrapped,
    super::fetched::Kept,
    crate::identity_sources::IdentitySource,
);

impl<V> Answered for (ManagementAnswer, V) {
    fn answer(&mut self) -> Option<&mut ManagementAnswer> {
        Some(&mut self.0)
    }
}

pub(super) fn state_failure(error: crate::state::StateError) -> Failure<ChangeError> {
    match error {
        crate::state::StateError::Invalid(detail) => Failure::Refused(ChangeError::Invalid(detail)),
        crate::state::StateError::Unavailable(detail) => {
            Failure::Indeterminate(ChangeError::Unavailable(detail))
        }
    }
}
