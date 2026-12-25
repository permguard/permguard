// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A tenant's fence (`req1-iam-community.md`, Tenants): what a Control Plane and the Data Planes
//! that follow it serve of one tenant.
//!
//! | State       | What is served of the tenant                                                       |
//! | ----------- | ---------------------------------------------------------------------------------- |
//! | `open`      | what the tokens allow                                                              |
//! | `suspended` | reads by a principal of type `administration`, audit reads, collection, the fence |
//! | `deleting`  | the deletion sequence, audit reads, garbage collection and `tenants.fence`         |
//!
//! The deletion sequence deletes the tenant's ledgers and zones, so it lists them, by name and id:
//! under `deleting` that listing is a step of it, served as deleting them is, while every other
//! read of the tenant, its policies, decisions, events and evidence, is refused.
//!
//! `open` and `suspended` go to each other, either goes to `deleting`, and `deleting` is final.
//! A fence has a generation that only rises: a Data Plane acknowledges a generation, never a
//! state. A fence is checked against the resource each call names, never against the token's
//! selector, so a selector that covers the tenant among others reaches it no further than its
//! fence serves.

use std::fmt;

use crate::AccessDenial;
use crate::codes;
use crate::identifier::{ObjectKind, Tenant, TenantType, administration_principal};

/// The state of a tenant's fence.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum FenceState {
    /// Every call the tokens allow: a tenant never fenced is open, at generation 0.
    #[default]
    Open,
    Suspended,
    Deleting,
}

impl FenceState {
    /// Reads a state as the API and the CLI write it.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "open" => Some(Self::Open),
            "suspended" => Some(Self::Suspended),
            "deleting" => Some(Self::Deleting),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Suspended => "suspended",
            Self::Deleting => "deleting",
        }
    }

    /// Whether a fence in this state may be set to `next`: `open` and `suspended` to each other,
    /// either to `deleting`; `deleting` is left only by `gc tenant run`. Setting a state to itself
    /// is no change, and refused as any other.
    pub fn may_become(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Open, Self::Suspended | Self::Deleting)
                | (Self::Suspended, Self::Open | Self::Deleting)
        )
    }

    /// Whether this state serves `call`.
    pub fn serves(self, call: FencedCall) -> bool {
        match (self, call) {
            (Self::Open, _)
            | (_, FencedCall::Fence | FencedCall::AuditRead | FencedCall::Collection) => true,
            (
                Self::Suspended,
                FencedCall::Read { administration } | FencedCall::Listing { administration },
            ) => administration,
            // The deletion sequence lists the ledgers and zones it deletes, and deletes them.
            (Self::Deleting, FencedCall::Listing { .. } | FencedCall::Deletion) => true,
            _ => false,
        }
    }
}

impl fmt::Display for FenceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What a call is, as a fence reads it: the fence decides on this, never on a token's selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FencedCall {
    /// `tenants.fence` itself, always served.
    Fence,
    /// An audit read, `audit.read`.
    AuditRead,
    /// Garbage collection, `gc.manage`, `gc tenant` among it.
    Collection,
    /// A read of the tenant's data; `administration` when the caller is a principal of type
    /// `administration`, an `identity` or a `workload`, the only reader a suspended tenant serves.
    /// An application of either type, a Host and a Plane are not one.
    Read { administration: bool },
    /// A listing or a get of the tenant's zones and ledgers, their names and ids: a read, and under
    /// `deleting` a step of the deletion sequence, which lists what it deletes.
    Listing { administration: bool },
    /// A step of the deletion sequence: deleting a ledger or a zone, removing a deleted ledger's
    /// mirror.
    Deletion,
    /// Anything else: a write, a decision, an event, a stream run.
    Other,
}

impl FencedCall {
    /// What a call under `operation` is to a fence, by a caller whose token's `permguard_tenant`
    /// gives `tenant_type` and whose `sub` names `object_kind` in its identity pool, each `None`
    /// when it names none; a step of the deletion sequence is named by its caller,
    /// [`FencedCall::Deletion`].
    pub fn of(
        operation: &str,
        tenant_type: Option<TenantType>,
        object_kind: Option<ObjectKind>,
    ) -> Self {
        use crate::authz::operations::{self, Class};
        match operation {
            operations::TENANTS_FENCE => Self::Fence,
            operations::AUDIT_READ => Self::AuditRead,
            operations::GC_MANAGE => Self::Collection,
            _ if operations::class(operation) == Some(Class::Read) => Self::Read {
                administration: administration_principal(tenant_type, object_kind),
            },
            _ => Self::Other,
        }
    }

    /// What a listing or a get of the tenant's zones and ledgers is to a fence, by a caller of
    /// `tenant_type` and `object_kind`, as [`FencedCall::of`] reads them.
    pub fn listing(tenant_type: Option<TenantType>, object_kind: Option<ObjectKind>) -> Self {
        Self::Listing {
            administration: administration_principal(tenant_type, object_kind),
        }
    }
}

/// A tenant's fence as a Control Plane sends it to its Data Planes with the mirrors: the tenant,
/// its state and the generation a Data Plane acknowledges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fenced {
    pub tenant: Tenant,
    pub state: FenceState,
    pub generation: u64,
}

impl Fenced {
    /// The refusal of a call about this tenant its fence does not serve: `403`, `tenant_fenced`.
    pub fn refusal(&self) -> AccessDenial {
        refused(self.tenant, self.state)
    }
}

/// The refusal of a call about `tenant`, fenced `state`, that the state does not serve.
pub fn refused(tenant: Tenant, state: FenceState) -> AccessDenial {
    AccessDenial::Forbidden {
        code: codes::iam::TENANT_FENCED,
        message: format!(
            "the tenant `{tenant}` is fenced `{state}` on this Plane: it serves no such call of it"
        ),
    }
}

/// The barrier a replica is excluded from a deletion on (`tenants fence exclude`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Barrier {
    /// The replica stopped, as the caller states it: recorded with the caller's name.
    Stopped,
    /// The replica's last mirror round older, on the Control Plane's clock, than the
    /// `expire_after` it reported in that round plus `time.max_clock_skew`.
    Expired,
}

impl Barrier {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "stopped" => Some(Self::Stopped),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Expired => "expired",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_and_suspended_go_to_each_other_and_deleting_is_final() {
        use FenceState::*;
        for (from, to, allowed) in [
            (Open, Suspended, true),
            (Suspended, Open, true),
            (Open, Deleting, true),
            (Suspended, Deleting, true),
            (Deleting, Open, false),
            (Deleting, Suspended, false),
            (Deleting, Deleting, false),
            (Open, Open, false),
            (Suspended, Suspended, false),
        ] {
            assert_eq!(from.may_become(to), allowed, "{from} to {to}");
        }
    }

    #[test]
    fn each_state_serves_what_its_row_says() {
        use FenceState::*;
        use FencedCall::*;
        let calls = [
            Fence,
            AuditRead,
            Collection,
            Read {
                administration: true,
            },
            Read {
                administration: false,
            },
            Listing {
                administration: true,
            },
            Listing {
                administration: false,
            },
            Deletion,
            Other,
        ];
        assert!(calls.iter().all(|call| Open.serves(*call)));
        let suspended: Vec<bool> = calls.iter().map(|call| Suspended.serves(*call)).collect();
        assert_eq!(
            suspended,
            [true, true, true, true, false, true, false, false, false]
        );
        // `deleting` serves the deletion sequence only: the listing of what it deletes and the
        // deletion, never another read of the tenant, an administrator's included.
        let deleting: Vec<bool> = calls.iter().map(|call| Deleting.serves(*call)).collect();
        assert_eq!(
            deleting,
            [true, true, true, false, false, true, true, true, false]
        );
    }

    /// D-001: a suspended tenant serves its reads to a principal of type `administration`, an
    /// `identity` or a `workload`, never to an application of that type, a Host or a Plane.
    #[test]
    fn only_a_person_or_a_workload_of_type_administration_reads_a_suspended_tenant() {
        use crate::authz::operations;
        for (tenant_type, object_kind, served) in [
            (
                Some(TenantType::Administration),
                Some(ObjectKind::Identity),
                true,
            ),
            (
                Some(TenantType::Administration),
                Some(ObjectKind::Workload),
                true,
            ),
            (
                Some(TenantType::Administration),
                Some(ObjectKind::Application),
                false,
            ),
            (
                Some(TenantType::Application),
                Some(ObjectKind::Identity),
                false,
            ),
            (
                Some(TenantType::Application),
                Some(ObjectKind::Application),
                false,
            ),
            (None, None, false),
        ] {
            let read = FencedCall::of(operations::CATALOG_READ, tenant_type, object_kind);
            let listing = FencedCall::listing(tenant_type, object_kind);
            assert_eq!(
                (
                    FenceState::Suspended.serves(read),
                    FenceState::Suspended.serves(listing)
                ),
                (served, served),
                "{tenant_type:?} {object_kind:?}"
            );
        }
    }

    #[test]
    fn a_refusal_is_tenant_fenced() {
        let denial = refused(Tenant::Platform, FenceState::Suspended);
        assert_eq!(
            (denial.code(), denial.http_status()),
            (codes::iam::TENANT_FENCED, 403)
        );
    }
}
