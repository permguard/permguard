// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What every change of a management API answers (`req1-iam-community.md` Management APIs): how
//! far it went, and whether the Audit Plane witnessed it.

use permguard_authority_contract::management::{
    AttachAnswer, IdentitiesAnswer, IdentityAnswer, IdentitySourceAnswer, IdentitySourceDeleted,
    IdentitySourcesApplied, ManagementAnswer, TokenRevoked,
};
use permguard_authority_contract::revocations::HostRevoked;
use permguard_host::operations::mutation::Failure;

use super::ChangeError;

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
    IdentitySourceAnswer,
    IdentitySourcesApplied,
    IdentitySourceDeleted,
    TokenRevoked,
    super::plans::PlanApproved,
    HostRevoked,
    super::revocations::KeysReported,
    IdentityAnswer,
    IdentitiesAnswer,
    AttachAnswer,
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
    super::deletion::TenantRemoved,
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
