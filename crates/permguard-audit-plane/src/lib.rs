#![forbid(unsafe_code)]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit Plane (`req1-iam-community.md` Audit Plane): one active per partition, the one its
//! Platform Plane names, `…/audit-plane/<name>`, keeping the audit trails every Host of the partition
//! ships, its own and each space's, whatever cluster they serve.
//!
//! ```text
//! a Host's registration  ─▶ [`AuditPlane::register_keys`]: the Host's `host.operations` keys,
//!                           each space bound to its Host and to the credential key its call
//!                           proves, checked against the token of its call
//! audit.ship batch       ─▶ [`Stream::accept`]: on a call of its own, checked against that
//!                           call's token and the key it proves, at acceptance and in the commit;
//!                           verified, kept first, acknowledged
//!                           a record or seal no registered key verifies, or a batch under a
//!                           revoked key ─▶ the quarantine
//! revocations            ─▶ [`AuditPlane::learn`]: the Hosts and keys the Authority Plane
//!                           revoked, every `revocation.refresh`
//! audit.read             ─▶ the tenant's trails, a trail's records, its export, the query
//!                           across its trails; `audit.read` on `plane/audit/*`: each Host's
//!                           liveness, its gaps and its forks
//! ```
//!
//! | Rule                 | Here                                                                         |
//! | -------------------- | ---------------------------------------------------------------------------- |
//! | named, or not ready  | [`Standing`]: active, read only in the record's `history`, or not ready (`infrastructure_mismatch`) |
//! | bound to its call    | a batch and a registration against the token of their own call, as a unary call's (expiry, status list, degraded lists): at acceptance and at commit; a stream closed once its own token expired |
//! | bound to its key     | a trail ships only on a call proving the credential key its registration here proved, not revoked |
//! | degraded             | no write once the Authority Plane's revocations are unread for `revocation.max_staleness` |
//! | backup barrier       | every write held by the Host's backup barrier as a mutation is: refused retryably while it holds |
//! | kept first           | a batch is stored before its acknowledgement; a batch kept is acknowledged again |
//! | complete             | a trail starts with its first record, its anchor or a handover; anything else is a gap |
//! | fork                 | a batch that does not continue the trail is refused and kept in the quarantine with its digest |
//! | verified             | every seal under the Host's registered `host.operations` keys, every record chained; a record past the last seal names a registered key |
//! | read by tenant       | a tenant's trails whole, with their seals: never a trail filtered for it    |
//! | filed, not reached   | the Host's trails and a Plane's are filed under `platform`, read only with `audit.read` on `plane/audit` too, never by a caller of type `application` ([`store::Reach`], D-007) |
//! | liveness             | per Host, `live`, `stale` after three `audit.ship_interval`, `dead` after `audit.host_dead_after` |
//!
//! The Audit Plane never reaches into a Host: every batch comes on a connection the Host opened.
//! A deleted tenant's trails stay: Community's Audit Plane removes no trail. How a batch, a
//! registration and a heartbeat travel, the `audit.ship` membership task on the Peer API, is the
//! composition's; its routes and module are `permguard-audit-plane-server`'s, and [`Upkeep`] the
//! pass beside whatever serves it, a server's listeners or an embedding application.

pub mod database;
pub mod ingest;
pub mod plane;
pub mod reads;
pub mod recovery;
pub mod registrations;
pub mod standing;
pub mod store;
pub mod trail;
mod upkeep;

pub use ingest::{Call, Registration, Stream};
pub use plane::{AuditPlane, AuditStores, Composition, Settings};
pub use standing::Standing;
pub use upkeep::Upkeep;

use permguard_core::planes::discovery::PlaneId;

/// The id `runtime.planes` selects it by.
pub const PLANE: &str = PlaneId::AUDIT.as_str();
/// Its name in logs and metrics.
pub const COMPONENT: &str = PlaneId::AUDIT.public_name();

/// Why the Audit Plane refuses a call: an answer of the API, or a denial of the caller.
#[derive(Debug, Clone)]
pub enum Refusal {
    Api(permguard_core::ApiError),
    Denied(permguard_core::AccessDenial),
}

impl Refusal {
    /// The stable code it is answered with.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Api(error) => error.code(),
            Self::Denied(denial) => denial.code(),
        }
    }

    pub(crate) fn api(
        class: permguard_core::ErrorClass,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self::Api(permguard_core::ApiError::new(class, code, message))
    }

    /// The store did not answer: nothing is known of the call.
    pub(crate) fn unavailable(error: impl std::fmt::Display) -> Self {
        Self::api(
            permguard_core::ErrorClass::Unavailable,
            permguard_core::codes::common::UNAVAILABLE,
            "the Audit Plane's store does not answer",
        )
        .with_internal(error.to_string())
    }

    fn with_internal(self, detail: String) -> Self {
        match self {
            Self::Api(error) => Self::Api(error.with_internal(detail)),
            denied => denied,
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Api(error) => write!(f, "{}: {}", error.code(), error.message()),
            Self::Denied(denial) => write!(f, "{}: {}", denial.code(), denial.message()),
        }
    }
}

impl From<permguard_core::AccessDenial> for Refusal {
    fn from(denial: permguard_core::AccessDenial) -> Self {
        Self::Denied(denial)
    }
}

impl From<permguard_core::ApiError> for Refusal {
    fn from(error: permguard_core::ApiError) -> Self {
        Self::Api(error)
    }
}

/// The Audit Plane's refusal as the Host's Peer API answers it.
impl From<Refusal> for permguard_host::api::Refusal {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Api(error) => Self::Api(error),
            Refusal::Denied(denial) => Self::Denied(denial),
        }
    }
}

#[cfg(test)]
mod tests;
