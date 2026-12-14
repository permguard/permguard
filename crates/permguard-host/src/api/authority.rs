// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's Host identity this Host trusts, on the Host API (`req1-iam-community.md`
//! Who the server is, Another Host identity of the Authority Plane): `permguard host authority
//! trust`, two steps under `identity.admin` on the Host, the plan approved by another principal
//! while `operations.dual_control` is in force (`regulated`), each a security mutation of the
//! domain `authority` recorded in the Host's trail.
//!
//! | Route                                 | Answer                                                    |
//! | ------------------------------------- | --------------------------------------------------------- |
//! | `POST /host/v1/authority/trust/plan`  | the plan, bound to the fingerprint and to the one trusted now |
//! | `POST /host/v1/authority/trust/run`   | the receipt; the Host trusts the fingerprint, the key sets of another identity dropped and fetched again |
//!
//! The confirmation is given before the first contact, or in place of the identity trusted: a new
//! installation of the Authority Plane needs it, a `dr` keeps the Host identity and does not.

use permguard_core::idempotency::Idempotency;
use serde::{Deserialize, Serialize};

use permguard_core::authz::{Actor, operations};
use permguard_core::{ErrorClass, codes};

use super::{HostApi, Mutation, Planned, Receipt, Refusal, rfc3339};
use crate::audit::{AUDIT_AUTHORITY_TRUST_PLANNED, AUDIT_AUTHORITY_TRUSTED};
use crate::authz::AuthorityTrust;
use crate::operations::mutation::{Applied, Failure};
use crate::operations::plan::AUTHORITY_TRUST;

/// The mutation domain of what the Host trusts of the Authority Plane.
pub const DOMAIN: &str = "authority";
/// The plan step's operation.
pub const TRUST_PLAN: &str = "authority.trust.plan";
/// The run step's operation.
pub const TRUST_RUN: &str = "authority.trust.run";
/// The most bytes of a reason.
const MAX_REASON_BYTES: usize = 256;
/// How the plan names "no identity trusted yet".
const NONE: &str = "none";

/// `POST /host/v1/authority/trust/plan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanAuthorityTrust {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The first fingerprint of the Authority Plane's Host identity to trust.
    pub identity: String,
    /// Why: printable text of 1 to 256 bytes, kept in the audit.
    pub reason: String,
}

/// `POST /host/v1/authority/trust/run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunAuthorityTrust {
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
    /// The receipt the plan step answered.
    pub receipt: String,
}

/// What a run answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorityTrusted {
    pub receipt: Receipt,
    /// The fingerprint the Host trusts from now on.
    pub identity: String,
    /// The one it trusted before, when it trusted one.
    pub previous: Option<String>,
}

/// What a plan holds as its target: the fingerprint, and the one trusted when it was made, which
/// the run finds again or refuses, so no plan replaces an identity it was not made against.
struct Trust {
    identity: String,
    previous: Option<String>,
}

impl Trust {
    fn target(&self) -> String {
        format!(
            "{}\n{}",
            self.identity,
            self.previous.as_deref().unwrap_or(NONE)
        )
    }

    fn parse(target: &str) -> Option<Self> {
        let (identity, previous) = target.split_once('\n')?;
        Some(Self {
            identity: identity.to_owned(),
            previous: (previous != NONE).then(|| previous.to_owned()),
        })
    }
}

impl HostApi {
    /// This facade confirming the Authority Plane's Host identity `trust` holds.
    pub fn with_authority(mut self, trust: std::sync::Arc<AuthorityTrust>) -> Self {
        self.authority = Some(trust);
        self
    }

    /// The trust this Host verifies the Authority Plane's tokens with, or why there is none.
    fn authority(&self) -> Result<&std::sync::Arc<AuthorityTrust>, Refusal> {
        self.authority.as_ref().ok_or_else(|| {
            Refusal::new(
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                "this Host holds no trust of an Authority Plane",
            )
        })
    }

    /// `POST /host/v1/authority/trust/plan`.
    pub async fn plan_authority_trust(
        &self,
        actor: &Actor,
        plan: PlanAuthorityTrust,
    ) -> Result<Planned, Refusal> {
        let admitted = self.admit(actor, operations::IDENTITY_ADMIN)?;
        let trust = self.authority()?;
        crate::authz::authority::check_fingerprint(&plan.identity).map_err(invalid)?;
        if plan.reason.is_empty()
            || plan.reason.len() > MAX_REASON_BYTES
            || plan.reason.chars().any(char::is_control)
        {
            return Err(invalid(format!(
                "`reason` is printable text of 1 to {MAX_REASON_BYTES} bytes"
            )));
        }
        let wanted = Trust {
            identity: plan.identity.clone(),
            previous: trust.identity(),
        };
        if wanted.previous.as_deref() == Some(wanted.identity.as_str()) {
            return Err(Refusal::new(
                ErrorClass::Conflict,
                codes::common::CONFLICT,
                "this Host trusts that Host identity of the Authority Plane already",
            ));
        }
        let now = self.time.now_secs();
        let mutation = Mutation {
            idempotency: plan.idempotency.clone(),
            expected_revision: None,
        };
        self.transact(
            DOMAIN,
            &admitted.principal,
            TRUST_PLAN,
            AUDIT_AUTHORITY_TRUST_PLANNED,
            &mutation,
            &plan,
            Some(plan.identity.clone()),
            || Ok(()),
            |applying| {
                let parameters = [
                    ("reason", plan.reason.as_str()),
                    ("previous", wanted.previous.as_deref().unwrap_or(NONE)),
                ];
                let issued = self
                    .issue_plan(
                        applying,
                        super::plans::Issue {
                            kind: AUTHORITY_TRUST,
                            internal: AUTHORITY_TRUST,
                            stored_target: wanted.target(),
                            target: wanted.identity.clone(),
                            revision: 0,
                            parameters: &parameters,
                            principal: &admitted.principal,
                        },
                        now,
                    )
                    .map_err(Failure::Refused)?;
                Ok(Applied {
                    revision: 0,
                    target: Some(wanted.identity.clone()),
                    value: Planned {
                        plan_id: issued.plan.plan_id,
                        plan_digest: issued.plan_digest,
                        expires: rfc3339(issued.expires),
                        revision: 0,
                        receipt: issued.receipt,
                        approvals_required: issued.approvals_required,
                    },
                })
            },
            // A plan leaves no trace in the trust, so recovery never commits one: it is marked
            // failed, and the plan, which nobody was answered, expires unused.
            |_, _, _| Err(super::unreachable_reconciliation(TRUST_PLAN)),
        )
    }

    /// `POST /host/v1/authority/trust/run`.
    pub async fn run_authority_trust(
        &self,
        actor: &Actor,
        run: RunAuthorityTrust,
    ) -> Result<AuthorityTrusted, Refusal> {
        let admitted = self.admit(actor, operations::IDENTITY_ADMIN)?;
        let trust = self.authority()?;
        let mutation = Mutation {
            idempotency: run.idempotency.clone(),
            expected_revision: None,
        };
        let now = self.time.now_secs();
        let presented = || -> Result<(super::replay::Plan, Trust), Refusal> {
            let plan = self.presented_plan(&admitted.principal, &run.receipt, now)?;
            let wanted = Trust::parse(&plan.target)
                .filter(|_| plan.operation == AUTHORITY_TRUST)
                .ok_or_else(|| {
                    Refusal::new(
                        ErrorClass::NotFound,
                        codes::host::PLAN_UNKNOWN,
                        "no plan of that id is held to trust an Authority Plane's Host identity",
                    )
                })?;
            Ok((plan, wanted))
        };
        // The identity the Host trusts is the one the plan was made against.
        let current = || -> Result<(), Refusal> {
            let (_, wanted) = presented()?;
            let held = trust.identity();
            if held == wanted.previous || held.as_deref() == Some(wanted.identity.as_str()) {
                Ok(())
            } else {
                Err(Refusal::new(
                    ErrorClass::Conflict,
                    codes::host::REVISION_MISMATCH,
                    "this Host trusts another Host identity of the Authority Plane than the plan \
                     was made against: plan again",
                ))
            }
        };
        let identity = presented().ok().map(|(_, wanted)| wanted.identity);
        self.transact(
            DOMAIN,
            &admitted.principal,
            TRUST_RUN,
            AUDIT_AUTHORITY_TRUSTED,
            &mutation,
            &run,
            identity,
            current,
            |applying| {
                current().map_err(Failure::Refused)?;
                let (plan, wanted) = presented().map_err(Failure::Refused)?;
                // A security mutation of the Host's own space: it takes the next number of its
                // `security_seq` (Restore and clone).
                self.mutations()
                    .map_err(Failure::Refused)?
                    .security_seq(applying, &crate::spaces::PlaneId::HOST)
                    .map_err(|why| {
                        Failure::Refused(Refusal::new(
                            ErrorClass::Unavailable,
                            codes::common::UNAVAILABLE,
                            why,
                        ))
                    })?;
                trust.trust_identity(&wanted.identity).map_err(|why| {
                    Failure::Refused(Refusal::new(
                        ErrorClass::Unavailable,
                        codes::common::UNAVAILABLE,
                        why,
                    ))
                })?;
                if let Err(error) =
                    self.replay
                        .consume(applying, &admitted.principal, &plan.plan_id)
                {
                    tracing::warn!(
                        event.name = "host.plan_unconsumed",
                        component = super::COMPONENT,
                        error = %error,
                        "a run plan could not be marked consumed; the Host identity is trusted"
                    );
                }
                tracing::warn!(
                    event.name = "authz.authority_identity_confirmed",
                    component = super::COMPONENT,
                    identity = %wanted.identity,
                    previous = wanted.previous.as_deref().unwrap_or(NONE),
                    "an operator confirmed the Authority Plane's Host identity this Host trusts"
                );
                Ok(Applied {
                    revision: 0,
                    target: Some(wanted.identity.clone()),
                    value: AuthorityTrusted {
                        receipt: self.receipt(applying.operation_id(), 0),
                        identity: wanted.identity,
                        previous: wanted.previous,
                    },
                })
            },
            // The trust took the fingerprint before the journal could say so: the run answers as
            // applied when the Host trusts it.
            |operation_id, revision, target| {
                let identity = target
                    .filter(|identity| trust.identity().as_deref() == Some(identity.as_str()))
                    .ok_or_else(|| super::unreachable_reconciliation(TRUST_RUN))?;
                Ok(AuthorityTrusted {
                    receipt: self.receipt(operation_id, revision),
                    identity,
                    previous: None,
                })
            },
        )
    }
}

/// The security mutation `host authority trust` makes, as `restore reconcile` replays it
/// (`req1-iam-community.md` Restore and clone): its record's target is the fingerprint trusted,
/// the whole mutation.
pub const TRUSTED: &str = AUDIT_AUTHORITY_TRUSTED;

/// What a `host authority trust` record replays: the Host identity of the Authority Plane the
/// Host trusts from then on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trusted {
    pub identity: String,
}

fn decode_trusted(record: &[u8]) -> Result<Trusted, String> {
    let identity = std::str::from_utf8(record)
        .map_err(|_| "the fingerprint recorded is not text".to_owned())?;
    crate::authz::authority::check_fingerprint(identity)?;
    Ok(Trusted {
        identity: identity.to_owned(),
    })
}

/// Registers the Host's security mutation type of `host authority trust` in `registry`.
pub fn register(
    registry: &mut permguard_core::security::MutationRegistry<Trusted>,
) -> Result<(), permguard_core::security::RegistryError> {
    registry.register(permguard_core::security::MutationType {
        name: TRUSTED,
        version: 1,
        decode: decode_trusted,
    })
}

fn invalid(detail: impl Into<String>) -> Refusal {
    Refusal::new(
        ErrorClass::Validation,
        codes::common::INVALID_ARGUMENT,
        detail,
    )
}

#[cfg(test)]
mod tests;
