// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The authorization model (WP-2.4, `req1-iam-community.md` Partitions and tenants, Resource
//! profile, Roles): resources, selectors, principals, the token's elements, the actor a request
//! acts as, and the grants that decide.
//!
//! ```text
//! Resource = host
//!          | plane/<plane>
//!          | plane/<plane>/tenant/<tenant>
//!          | plane/<control|data>/tenant/<tenant>/profile/native/zone/<zone_id>
//!          | plane/<control|data>/tenant/<tenant>/profile/native/zone/<zone_id>/ledger/<ledger_id>
//!
//! Selector = a Resource, optionally ending in /*
//!          | plane/<control|data>/tenant/<tenant>/profile/native/*   every native resource of a tenant
//!          | plane/<plane>/tenant/*                                  every tenant, `platform` included
//! contains(selector, resource) ⇔ the selector names the resource, or one above it and ends in /*,
//!                                segment by segment
//!
//! authorize(actor, operation, resource, type) =
//!     authenticated(actor)
//!     ∧ ∃ active grant: grant.principal = actor.principal
//!                     ∧ grant.operation = operation
//!                     ∧ contains(grant.selector, resource)
//!                     ∧ grant.resource_type ∈ { type, "*" }
//! ```
//!
//! There are no deny grants: absence of an allow is deny. A request names one concrete resource;
//! wildcards exist only in grants. The model is pure data here, so every crate agrees on what a
//! selector contains; the store that holds the grants, the mapper that produces an actor and the
//! handle a Plane authorizes through are `permguard-host`'s.
//!
//! The resource profile `native` is checked and kept nowhere: a resource names its tenant, zone and
//! ledger, and its text writes `profile/native` between the tenant and the zone, so a zone has one
//! canonical form. Another profile, none where a zone follows, and `profile/*` are refused.
//!
//! [`ActorContext`] is immutable after the transport boundary and is the sole input to
//! authorization: one typed [`Principal`], the pair (`iss`, `sub`) for a token's bearer. A
//! certificate's common name or distinguished name is a label, never a principal.

mod assignments;
mod claims;

use std::collections::BTreeSet;
use std::fmt;

use crate::AccessDenial;
use crate::codes;
use crate::identifier::{LedgerId, PermguardId, Tenant, TenantType, ZoneId};

pub use assignments::{Assignment, AssignmentError, AssignmentReason, resolve};
pub use claims::TenantClaim;

/// The operations this release's routes check, closed: a grant naming another is refused at
/// issue and ignored at load (owner decision, 2026-10-06). A later package adds the operations
/// its routes check. A Plane of another repository declares its own beside them, each named
/// under it and applying under it alone ([`operations::plane_of`], HX-6, owner decision of
/// 2026-12-07).
pub mod operations {
    /// Read the catalog of zones and ledgers.
    pub const CATALOG_READ: &str = "catalog.read";
    /// Create, rename and delete zones and ledgers.
    pub const CATALOG_WRITE: &str = "catalog.write";
    /// Push policy to a ledger over NOTP.
    pub const POLICY_PUSH: &str = "policy.push";
    /// Ask a Data Plane for a decision.
    pub const DECISION_EVALUATE: &str = "decision.evaluate";
    /// Submit an occurrence to the temporal interface.
    pub const EVENT_SUBMIT: &str = "event.submit";
    /// Read the Authority Plane's identities, their credentials, never a secret, and the
    /// permissions attached to them (`req1-iam-community.md` Manage identities and permissions).
    pub const IDENTITIES_READ: &str = "identities.read";
    /// Create, change, suspend, resume and delete identities, attach and detach permissions, and
    /// apply a file of identities.
    pub const IDENTITIES_WRITE: &str = "identities.write";
    /// List the tokens the Authority Plane issued (`2-security/5`).
    pub const TOKENS_READ: &str = "tokens.read";
    /// Revoke a token the Authority Plane issued (`2-security/5`).
    pub const TOKENS_REVOKE: &str = "tokens.revoke";
    /// Read the lifecycle of the Host, its Planes and its services: `GET /host/v1/status`
    /// (WP-2.5, owner decision of 2026-10-06).
    pub const LIFECYCLE_READ: &str = "lifecycle.read";
    /// List the key rings the Host composes: `GET /host/v1/keys`. One ring's public set is
    /// public keys, served without a grant.
    pub const KEYS_READ: &str = "keys.read";
    /// Read the effective configuration and its revisions.
    pub const CONFIG_READ: &str = "config.read";
    /// Read the Host identity (WP-2.2) and its ring bindings (WP-2.3).
    pub const IDENTITY_READ: &str = "identity.read";
    /// Rotate the Host identity, and reset it when the memberships exist: the "identity grant"
    /// of the blueprint, granted only explicitly (WP-2.2, owner decision of 2026-10-08).
    pub const IDENTITY_ADMIN: &str = "identity.admin";
    /// Rotate and revoke the Host's key rings, `host.identity` excepted: the "key grant" of the
    /// blueprint, granted only explicitly (WP-3.1, owner decision of 2026-10-08).
    pub const KEYS_ADMIN: &str = "keys.admin";
    /// List and read the memberships, their grants, requests and sessions (WP-4.1).
    pub const MEMBERSHIP_READ: &str = "membership.read";
    /// Administer the Host's memberships: synchronise one, replace or retire a coordinator, accept
    /// an import's gaps; the "membership grant" of the blueprint, granted only explicitly (WP-4.1).
    /// Grants, approvals and revocations take `members.grant`, `members.approve` and
    /// `members.revoke`.
    pub const MEMBERSHIP_ADMIN: &str = "membership.admin";
    /// Read the audit trails of a resource: their records, checkpoints and exports (WP-3.7,
    /// owner decision of 2026-10-11).
    pub const AUDIT_READ: &str = "audit.read";
    /// Checkpoint an audit trail of a resource on demand, up to its last record: the Host signs
    /// under `host.operations` on the caller's request (BUG-0081).
    pub const AUDIT_CHECKPOINT: &str = "audit.checkpoint";
    /// Read the Host's streams: their descriptors, frontiers, records, signers, subscriptions,
    /// gaps and anchors (WP-5.7).
    pub const STREAMS_READ: &str = "streams.read";
    /// Read where each run of a stream stands, its sequences and acknowledgements, and no record:
    /// what the drain controller reads of the streams its members ship (D-646).
    pub const FRONTIER_READ: &str = "frontier.read";
    /// Read the decision and event evidence the Control Plane serves, on the exact ledger
    /// (WP-6.3c, `1-control-plane.md` plane public API).
    pub const EVIDENCE_READ: &str = "evidence.read";
    /// Prepare, finalize and abort an application-consistent backup of the Host's volume
    /// (WP-7.8, `6-command-line/2-command-line-commands.md` backup).
    pub const BACKUP_MANAGE: &str = "backup.manage";
    /// List the snapshot manifests the Host knows (WP-7.8).
    pub const BACKUP_READ: &str = "backup.read";
    /// Plan and run a garbage-collection job on the Operations API, on the scope it sweeps
    /// (WP-7.11b, `6-command-line/2-command-line-commands.md` garbage collection).
    pub const GC_MANAGE: &str = "gc.manage";
    /// Create, rename and delete zones on a Control Plane.
    pub const ZONES_WRITE: &str = "zones.write";
    /// Fence a tenant on a Control Plane: `open`, `suspended`, `deleting`.
    pub const TENANTS_FENCE: &str = "tenants.fence";
    /// Read the Identity Sources the Authority Plane admits credentials from (`req1-iam-community.md`
    /// Register the CA as an Identity Source).
    pub const IDENTITY_SOURCES_READ: &str = "identity-sources.read";
    /// Create, update, disable, enable, retire, delete and apply Identity Sources.
    pub const IDENTITY_SOURCES_WRITE: &str = "identity-sources.write";
    /// Read the permission catalogue and the identities that hold a permission (Permissions).
    pub const PERMISSIONS_READ: &str = "permissions.read";
    /// Create grants a membership is requested under.
    pub const MEMBERS_GRANT: &str = "members.grant";
    /// Approve or reject membership requests.
    pub const MEMBERS_APPROVE: &str = "members.approve";
    /// Suspend, resume and revoke grants and memberships.
    pub const MEMBERS_REVOKE: &str = "members.revoke";
    /// Join a membership inside a grant and open its task sessions.
    pub const MEMBERS_JOIN: &str = "members.join";
    /// Enroll a Host's identity key with a coordinator.
    pub const HOSTS_ENROLL: &str = "hosts.enroll";
    /// Report a revoked Host's keys to the Authority Plane.
    pub const KEYS_REPORT: &str = "keys.report";
    /// Read the infrastructure the Inventory Plane holds.
    pub const INVENTORY_READ: &str = "inventory.read";
    /// The task: a member pulls its coordinator's ledgers.
    pub const POLICY_MIRROR: &str = "policy.mirror";
    /// The task: a member imports its coordinator's event history.
    pub const EVENTS_IMPORT: &str = "events.import";
    /// The task: a member receives its zones' key material.
    pub const ZONE_SECRETS: &str = "zone.secrets";
    /// The task: a member ships its decision logs to its coordinator.
    pub const DECISIONS_SHIP: &str = "decisions.ship";
    /// The task: a member ships its events to its coordinator.
    pub const EVENTS_SHIP: &str = "events.ship";
    /// The task: a Host ships its trails to its Audit Plane.
    pub const AUDIT_SHIP: &str = "audit.ship";
    /// The task: a Host reports what it runs to its Inventory Plane.
    pub const INVENTORY_REPORT: &str = "inventory.report";

    /// Every registered operation.
    pub const ALL: &[&str] = &[
        CATALOG_READ,
        CATALOG_WRITE,
        POLICY_PUSH,
        DECISION_EVALUATE,
        EVENT_SUBMIT,
        IDENTITIES_READ,
        IDENTITIES_WRITE,
        TOKENS_READ,
        TOKENS_REVOKE,
        LIFECYCLE_READ,
        KEYS_READ,
        CONFIG_READ,
        IDENTITY_READ,
        IDENTITY_ADMIN,
        KEYS_ADMIN,
        MEMBERSHIP_READ,
        MEMBERSHIP_ADMIN,
        AUDIT_READ,
        AUDIT_CHECKPOINT,
        STREAMS_READ,
        FRONTIER_READ,
        EVIDENCE_READ,
        BACKUP_MANAGE,
        BACKUP_READ,
        GC_MANAGE,
        ZONES_WRITE,
        TENANTS_FENCE,
        IDENTITY_SOURCES_READ,
        IDENTITY_SOURCES_WRITE,
        PERMISSIONS_READ,
        MEMBERS_GRANT,
        MEMBERS_APPROVE,
        MEMBERS_REVOKE,
        MEMBERS_JOIN,
        HOSTS_ENROLL,
        KEYS_REPORT,
        INVENTORY_READ,
        POLICY_MIRROR,
        EVENTS_IMPORT,
        ZONE_SECRETS,
        DECISIONS_SHIP,
        EVENTS_SHIP,
        AUDIT_SHIP,
        INVENTORY_REPORT,
    ];

    /// Whether `operation` is registered.
    pub fn is_registered(operation: &str) -> bool {
        ALL.contains(&operation)
    }

    /// How far an operation reaches (Partitions and tenants): what a principal's type and a Host's
    /// or a Plane's entry allow. Never the [`Class`] of a credential or a public grant.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum Reach {
        /// The infrastructure and the tenants' lifecycle: type `administration`'s alone in Community.
        Platform,
        /// The work inside a zone: a principal of type `application` holds it in its own tenant.
        Zone,
        /// What acts through an enrollment, a registration or a membership: Hosts and Planes only.
        Member,
    }

    impl Reach {
        pub fn as_str(self) -> &'static str {
            match self {
                Self::Platform => "platform",
                Self::Zone => "zone",
                Self::Member => "member",
            }
        }
    }

    /// The reach of a registered operation, `None` for one that is not registered. Every
    /// operation of [`ALL`] has one, which a test holds.
    pub fn reach(operation: &str) -> Option<Reach> {
        Some(match operation {
            CATALOG_READ | CATALOG_WRITE | POLICY_PUSH | DECISION_EVALUATE | EVENT_SUBMIT
            | EVIDENCE_READ | AUDIT_READ => Reach::Zone,
            MEMBERS_JOIN | HOSTS_ENROLL | KEYS_REPORT | POLICY_MIRROR | EVENTS_IMPORT
            | ZONE_SECRETS | DECISIONS_SHIP | EVENTS_SHIP | AUDIT_SHIP | INVENTORY_REPORT => {
                Reach::Member
            }
            ZONES_WRITE
            | TENANTS_FENCE
            | IDENTITIES_READ
            | IDENTITIES_WRITE
            | IDENTITY_SOURCES_READ
            | IDENTITY_SOURCES_WRITE
            | PERMISSIONS_READ
            | TOKENS_READ
            | TOKENS_REVOKE
            | MEMBERS_GRANT
            | MEMBERS_APPROVE
            | MEMBERS_REVOKE
            | INVENTORY_READ
            | LIFECYCLE_READ
            | CONFIG_READ
            | KEYS_READ
            | KEYS_ADMIN
            | IDENTITY_READ
            | IDENTITY_ADMIN
            | MEMBERSHIP_READ
            | MEMBERSHIP_ADMIN
            | STREAMS_READ
            | FRONTIER_READ
            | AUDIT_CHECKPOINT
            | BACKUP_READ
            | BACKUP_MANAGE
            | GC_MANAGE => Reach::Platform,
            _ => return None,
        })
    }

    /// What an operation does to what it is granted on: the class decides whether a public grant
    /// may name it, and under which assurance profile (BUG-0202, BUG-0318).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Class {
        /// Reads state: the catalog, the lifecycle, a configuration, a trail, a stream.
        Read,
        /// Asks a Data Plane for a decision: reads the policies, changes nothing.
        Decide,
        /// Changes what is decided or recorded: the catalog, the policies, the event history.
        Write,
        /// Administers who may call and the Host's custody: identities, Identity Sources and
        /// permissions, tokens, the Host's identity, the key rings, the memberships, the backups,
        /// the collection of garbage and the tenants' fences (Configure): held in `production`
        /// through a certificate or an SVID only.
        Administrative,
    }

    /// The class of a registered operation, `None` for one that is not registered. Every
    /// operation of [`ALL`] has one, which a test holds: an operation added later is classified
    /// when it is added, never left to a default.
    pub fn class(operation: &str) -> Option<Class> {
        Some(match operation {
            CATALOG_READ | LIFECYCLE_READ | KEYS_READ | CONFIG_READ | IDENTITY_READ
            | MEMBERSHIP_READ | AUDIT_READ | STREAMS_READ | FRONTIER_READ | EVIDENCE_READ
            | BACKUP_READ | INVENTORY_READ | POLICY_MIRROR | EVENTS_IMPORT | ZONE_SECRETS => {
                Class::Read
            }
            DECISION_EVALUATE => Class::Decide,
            CATALOG_WRITE | POLICY_PUSH | EVENT_SUBMIT | ZONES_WRITE | MEMBERS_GRANT
            | MEMBERS_APPROVE | MEMBERS_REVOKE | MEMBERS_JOIN | HOSTS_ENROLL | KEYS_REPORT
            | DECISIONS_SHIP | EVENTS_SHIP | AUDIT_SHIP | INVENTORY_REPORT => Class::Write,
            IDENTITIES_READ
            | IDENTITIES_WRITE
            | IDENTITY_SOURCES_READ
            | IDENTITY_SOURCES_WRITE
            | PERMISSIONS_READ
            | TOKENS_READ
            | TOKENS_REVOKE
            | IDENTITY_ADMIN
            | KEYS_ADMIN
            | MEMBERSHIP_ADMIN
            | BACKUP_MANAGE
            | GC_MANAGE
            | AUDIT_CHECKPOINT
            | TENANTS_FENCE => Class::Administrative,
            _ => return None,
        })
    }

    /// Whether a public grant may never name `operation`, whatever the profile: who may call, the
    /// Host's identity, its rings, its memberships, its backups and its collection are
    /// administered by an authenticated principal only (`2-security/6`, BUG-0202).
    pub fn never_public(operation: &str) -> bool {
        class(operation) == Some(Class::Administrative)
    }

    /// The Planes no operation of a Plane's own is named under: the Host's and the first-party
    /// Planes'. The first segment of a registered operation is reserved too, by [`plane_of`].
    const RESERVED_PLANES: &[&str] = &["host", "authority", "control", "data"];

    /// The longest operation of a Plane's own, in bytes.
    const MAX_PLANE_OPERATION: usize = 128;

    /// The Plane an operation of a Plane's own belongs to: `reme` for `reme.rules.write` (HX-6).
    ///
    /// `None` for a registered operation and for one not shaped `<plane>.<verb>`: the plane 1 or
    /// more of `a-z 0-9 - _` starting with a letter, never the Host's, a first-party Plane's or
    /// the first segment of a registered operation (`catalog`, `audit`...); the verb 1 or more of
    /// `a-z 0-9 - _ .`, not ending in `.`; the whole at most 128 bytes. Such an operation applies
    /// under `plane/<plane>` alone ([`super::operation_fits`]), so it never reaches another
    /// Plane's resources or the Host's.
    pub fn plane_of(operation: &str) -> Option<&str> {
        if operation.len() > MAX_PLANE_OPERATION || is_registered(operation) {
            return None;
        }
        let (plane, verb) = operation.split_once('.')?;
        let plane_ok = plane.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
            && plane
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'));
        let verb_ok = !verb.is_empty()
            && !verb.ends_with('.')
            && verb.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
            });
        let reserved = RESERVED_PLANES.contains(&plane)
            || ALL
                .iter()
                .any(|registered| registered.split('.').next() == Some(plane));
        (plane_ok && verb_ok && !reserved).then_some(plane)
    }

    /// An operation a Plane of another repository declares (HX-6): named `<plane>.<verb>`,
    /// applying under `plane/<plane>` alone, of the class that decides whether a public grant may
    /// name it, as a registered operation's does.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct PlaneOperation {
        pub name: &'static str,
        pub class: Class,
    }

    impl PlaneOperation {
        pub const fn new(name: &'static str, class: Class) -> Self {
            Self { name, class }
        }
    }

    /// Every operation one process knows: the registered ones, and those its Planes declared
    /// (HX-6). What its public grants are checked against.
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct Known {
        planes: Vec<PlaneOperation>,
    }

    impl Known {
        /// The registered operations and `planes`; one not shaped as a Plane's own is left out,
        /// and the Host refuses the Plane that declared it when it registers.
        pub fn new(planes: impl IntoIterator<Item = PlaneOperation>) -> Self {
            let mut planes: Vec<PlaneOperation> = planes
                .into_iter()
                .filter(|operation| plane_of(operation.name).is_some())
                .collect();
            planes.sort_by_key(|operation| operation.name);
            planes.dedup_by_key(|operation| operation.name);
            Self { planes }
        }

        /// The class of `operation`, registered or declared; `None` for one this process does not
        /// know.
        pub fn class(&self, operation: &str) -> Option<Class> {
            class(operation).or_else(|| {
                self.planes
                    .iter()
                    .find(|declared| declared.name == operation)
                    .map(|declared| declared.class)
            })
        }

        /// Whether this process knows `operation`.
        pub fn contains(&self, operation: &str) -> bool {
            self.class(operation).is_some()
        }

        /// Whether a public grant may never name `operation`: an administrative one, registered
        /// or declared.
        pub fn never_public(&self, operation: &str) -> bool {
            self.class(operation) == Some(Class::Administrative)
        }

        /// The operations the Planes declared, by name.
        pub fn planes(&self) -> &[PlaneOperation] {
            &self.planes
        }
    }
}

/// The resource types a grant may name, closed like the operations.
pub mod resource_types {
    pub const HOST: &str = "host";
    pub const PLANE: &str = "plane";
    pub const TENANT: &str = "tenant";
    pub const ZONE: &str = "zone";
    pub const LEDGER: &str = "ledger";
    /// Every type: the one wildcard a grant may carry.
    pub const ANY: &str = "*";

    /// Every registered type, the wildcard included.
    pub const ALL: &[&str] = &[HOST, PLANE, TENANT, ZONE, LEDGER, ANY];

    /// Whether `resource_type` is registered.
    pub fn is_registered(resource_type: &str) -> bool {
        ALL.contains(&resource_type)
    }

    /// How deep a type sits in the tree: the Host, a Plane, a tenant, a zone, a ledger.
    pub(super) fn depth(resource_type: &str) -> Option<usize> {
        [HOST, PLANE, TENANT, ZONE, LEDGER]
            .iter()
            .position(|known| *known == resource_type)
    }
}

/// The longest identifier a resource component may be: a canonical UUID with room to spare.
const MAX_COMPONENT: usize = 128;

/// The one resource profile of Community, written between the tenant and the zone: required,
/// fixed in the code, never configured, and kept in no [`Resource`].
const NATIVE: &str = "native";

/// The Planes whose resources go down to the zone and the ledger, under the resource profile.
const ZONE_PLANES: [&str; 2] = ["control", "data"];

/// The Plane a bare `plane/<plane>` selector of covers whole: `plane/authority` is the whole
/// Authority Plane, every `plane/authority/tenant/<tenant>` included, whose selectors never take
/// `/*`.
const AUTHORITY: &str = "authority";

/// One concrete resource, always relative to the Host that authorizes it: the Host, a Plane, a
/// tenant on a Plane, and on a Control or Data Plane a zone of that tenant and a ledger of it.
///
/// A resource read from text keeps the words it was written with: the published grammar names a
/// zone and a ledger by any one component, not by a UUID alone. One built here is built from ids.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Resource {
    Host,
    Plane {
        plane: String,
    },
    Tenant {
        plane: String,
        tenant: Tenant,
    },
    Zone {
        plane: String,
        tenant: Tenant,
        zone_id: String,
    },
    Ledger {
        plane: String,
        tenant: Tenant,
        zone_id: String,
        ledger_id: String,
    },
}

impl Resource {
    /// The Host itself.
    pub fn host() -> Self {
        Self::Host
    }

    /// A Plane, by its id.
    pub fn plane(plane: impl Into<String>) -> Self {
        Self::Plane {
            plane: plane.into(),
        }
    }

    /// One tenant's part of a Plane.
    pub fn plane_tenant(plane: impl Into<String>, tenant: Tenant) -> Self {
        Self::Tenant {
            plane: plane.into(),
            tenant,
        }
    }

    /// A zone of a tenant on a Control or Data Plane, by their ids.
    pub fn zone(plane: impl Into<String>, tenant: Tenant, zone_id: ZoneId) -> Self {
        Self::Zone {
            plane: plane.into(),
            tenant,
            zone_id: zone_id.to_string(),
        }
    }

    /// A ledger of a zone of a tenant on a Control or Data Plane, by their ids.
    pub fn ledger(
        plane: impl Into<String>,
        tenant: Tenant,
        zone_id: ZoneId,
        ledger_id: LedgerId,
    ) -> Self {
        Self::Ledger {
            plane: plane.into(),
            tenant,
            zone_id: zone_id.to_string(),
            ledger_id: ledger_id.to_string(),
        }
    }

    /// The registered type of this resource.
    pub fn resource_type(&self) -> &'static str {
        match self {
            Self::Host => resource_types::HOST,
            Self::Plane { .. } => resource_types::PLANE,
            Self::Tenant { .. } => resource_types::TENANT,
            Self::Zone { .. } => resource_types::ZONE,
            Self::Ledger { .. } => resource_types::LEDGER,
        }
    }

    /// The Plane this resource belongs to; `None` for the Host.
    pub fn plane_id(&self) -> Option<&str> {
        match self {
            Self::Host => None,
            Self::Plane { plane }
            | Self::Tenant { plane, .. }
            | Self::Zone { plane, .. }
            | Self::Ledger { plane, .. } => Some(plane),
        }
    }

    /// The tenant this resource names; `None` for the Host and a Plane, which name none.
    pub fn tenant(&self) -> Option<Tenant> {
        match self {
            Self::Host | Self::Plane { .. } => None,
            Self::Tenant { tenant, .. }
            | Self::Zone { tenant, .. }
            | Self::Ledger { tenant, .. } => Some(*tenant),
        }
    }

    /// The tenant the records of this resource are filed under (`req1-iam-community.md` Tenants
    /// on the volume, The platform's): the one it names, `platform` for the Host and a Plane,
    /// which name none. A record of a principal of type `administration` that names no zone
    /// names `plane/<plane>`, never `plane/<plane>/tenant/platform`, so it is filed under
    /// `platform` and read by none of type `application`: filing is not reach, and
    /// [`TokenGrant::check`] refuses such a principal every resource that names no tenant.
    pub fn filed_under(&self) -> Tenant {
        self.tenant().unwrap_or(Tenant::Platform)
    }

    /// The zone this resource is or lies in, by its id.
    pub fn zone_id(&self) -> Option<&str> {
        match self {
            Self::Zone { zone_id, .. } | Self::Ledger { zone_id, .. } => Some(zone_id),
            _ => None,
        }
    }

    /// The resource directly above this one; `None` for the Host and a Plane, the tree's roots.
    pub fn parent(&self) -> Option<Resource> {
        match self {
            Self::Host | Self::Plane { .. } => None,
            Self::Tenant { plane, .. } => Some(Self::plane(plane.clone())),
            Self::Zone { plane, tenant, .. } => Some(Self::plane_tenant(plane.clone(), *tenant)),
            Self::Ledger {
                plane,
                tenant,
                zone_id,
                ..
            } => Some(Self::Zone {
                plane: plane.clone(),
                tenant: *tenant,
                zone_id: zone_id.clone(),
            }),
        }
    }

    /// Whether this resource is `other`, or lies above it, level by level.
    pub fn is_at_or_above(&self, other: &Resource) -> bool {
        let mut at = Some(other.clone());
        while let Some(resource) = at {
            if &resource == self {
                return true;
            }
            at = resource.parent();
        }
        false
    }

    /// Reads a resource from its text form, refusing anything that is not exactly one of its
    /// shapes: today's `plane/<plane>/zone/…`, a zone without the resource profile, another
    /// profile than `native` and a zone below a Plane that holds none among them.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let parts: Vec<&str> = text.split('/').collect();
        resource_of(&parts).map_err(|reason| ParseError::new(Parsed::Resource, text, reason))
    }
}

/// The resource `parts` spell, or why they spell none.
fn resource_of(parts: &[&str]) -> Result<Resource, Reason> {
    for part in parts {
        component(part)?;
    }
    match parts {
        ["host"] => Ok(Resource::Host),
        ["plane", plane] => Ok(Resource::plane(*plane)),
        ["plane", plane, "tenant", tenant] => {
            Ok(Resource::plane_tenant(*plane, tenant_of(tenant)?))
        }
        [
            "plane",
            plane,
            "tenant",
            tenant,
            "profile",
            profile,
            "zone",
            zone,
            below @ ..,
        ] => {
            let plane = zone_plane(plane)?;
            profile_of(profile)?;
            let tenant = tenant_of(tenant)?;
            match below {
                [] => Ok(Resource::Zone {
                    plane: plane.to_owned(),
                    tenant,
                    zone_id: (*zone).to_owned(),
                }),
                ["ledger", ledger] => Ok(Resource::Ledger {
                    plane: plane.to_owned(),
                    tenant,
                    zone_id: (*zone).to_owned(),
                    ledger_id: (*ledger).to_owned(),
                }),
                _ => Err(Reason::Shape),
            }
        }
        ["plane", plane, "tenant", _, "profile", profile, rest @ ..] => {
            zone_plane(plane)?;
            profile_of(profile)?;
            Err(if rest.is_empty() {
                Reason::ProfileAlone
            } else {
                Reason::Shape
            })
        }
        ["plane", plane, "tenant", _, "profile"] => {
            zone_plane(plane)?;
            Err(Reason::ProfileOther)
        }
        ["plane", plane, "tenant", _, "zone", ..] => {
            zone_plane(plane)?;
            Err(Reason::ProfileRequired)
        }
        ["plane", _, "zone", ..] => Err(Reason::TenantRequired),
        _ => Err(Reason::Shape),
    }
}

/// A Plane that holds zones: the profile, the zone and the ledger are only theirs.
fn zone_plane(plane: &str) -> Result<&str, Reason> {
    ZONE_PLANES
        .contains(&plane)
        .then_some(plane)
        .ok_or(Reason::ProfileNotHere)
}

/// The resource profile: `native`, and nothing else.
fn profile_of(profile: &str) -> Result<(), Reason> {
    (profile == NATIVE)
        .then_some(())
        .ok_or(Reason::ProfileOther)
}

/// A tenant in its canonical form.
fn tenant_of(text: &str) -> Result<Tenant, Reason> {
    Tenant::parse(text).ok_or(Reason::Tenant)
}

fn component(part: &str) -> Result<(), Reason> {
    let allowed = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':');
    if part.is_empty() || part.len() > MAX_COMPONENT || !part.chars().all(allowed) {
        return Err(Reason::Component);
    }
    Ok(())
}

impl fmt::Display for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host => f.write_str("host"),
            Self::Plane { plane } => write!(f, "plane/{plane}"),
            Self::Tenant { plane, tenant } => write!(f, "plane/{plane}/tenant/{tenant}"),
            Self::Zone {
                plane,
                tenant,
                zone_id,
            } => write!(
                f,
                "plane/{plane}/tenant/{tenant}/profile/{NATIVE}/zone/{zone_id}"
            ),
            Self::Ledger {
                plane,
                tenant,
                zone_id,
                ledger_id,
            } => write!(
                f,
                "plane/{plane}/tenant/{tenant}/profile/{NATIVE}/zone/{zone_id}/ledger/{ledger_id}"
            ),
        }
    }
}

/// What a refused text was read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parsed {
    Resource,
    Selector,
    Principal,
}

impl Parsed {
    fn noun(self) -> &'static str {
        match self {
            Self::Resource => "a resource",
            Self::Selector => "a selector",
            Self::Principal => "a principal",
        }
    }
}

/// Why a resource, a selector or a principal did not read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// Not one of the shapes the tree allows: a diagonal selector, a wildcard inside a path, an
    /// unknown level.
    Shape,
    /// A component is empty, too long, or holds a character outside `A-Z a-z 0-9 - _ . :`.
    Component,
    /// A tenant that is not `platform` or an Account ID.
    Tenant,
    /// Today's `plane/<plane>/zone/…`: a zone names its tenant and the resource profile first.
    TenantRequired,
    /// A zone without the resource profile before it.
    ProfileRequired,
    /// A profile other than `native`, `profile/*` included: never read as `native`.
    ProfileOther,
    /// A profile, a zone or a ledger below a Plane that holds no zones.
    ProfileNotHere,
    /// The profile alone, with no zone after it: a resource names a zone, a selector `/*`.
    ProfileAlone,
    /// `plane/authority/tenant/<tenant>/*`: an Authority Plane tenant's selector takes no `/*`.
    AuthorityTenantWildcard,
    /// A principal that is not one of its forms.
    Principal,
}

impl Reason {
    fn sentence(self) -> &'static str {
        match self {
            Self::Shape => {
                "expected `host`, `plane/<plane>`, `plane/<plane>/tenant/<tenant>` or, on a Control \
                 or Data Plane, `plane/<plane>/tenant/<tenant>/profile/native/zone/<zone>[/ledger/<ledger>]`; \
                 a selector may end in `/*`"
            }
            Self::Component => "a component is 1 to 128 characters of `A-Z a-z 0-9 - _ . :`",
            Self::Tenant => {
                "a tenant is `platform` or an Account ID, exactly 16 decimal digits, the first not `0`"
            }
            Self::TenantRequired => {
                "a zone names its tenant and the resource profile first: \
                 `plane/<plane>/tenant/<tenant>/profile/native/zone/<zone>`"
            }
            Self::ProfileRequired => "a zone follows the resource profile, `profile/native`",
            Self::ProfileOther => {
                "the resource profile is `native`, and nothing else: another profile and \
                 `profile/*` are never read as `native`"
            }
            Self::ProfileNotHere => {
                "only a Control or Data Plane takes a resource profile, a zone and a ledger"
            }
            Self::ProfileAlone => {
                "the resource profile names no resource alone: a zone follows it, or `/*` in a \
                 selector"
            }
            Self::AuthorityTenantWildcard => {
                "`plane/authority/tenant/<tenant>` never takes `/*`: `plane/authority` covers it"
            }
            Self::Principal => {
                "a principal is `anonymous`, `cli`, `cert:sha256:<64 lower-case hex>` or an \
                 identifier in its canonical form"
            }
        }
    }
}

/// A text refused as a resource, a selector or a principal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    parsed: Parsed,
    text: String,
    reason: Reason,
}

impl ParseError {
    fn new(parsed: Parsed, text: &str, reason: Reason) -> Self {
        Self {
            parsed,
            text: text.to_owned(),
            reason,
        }
    }

    pub fn parsed(&self) -> Parsed {
        self.parsed
    }

    pub fn reason(&self) -> Reason {
        self.reason
    }

    /// The stable code of the refusal: `invalid_selector` for a selector, `invalid_argument` for a
    /// resource or a principal.
    pub fn code(&self) -> &'static str {
        match self.parsed {
            Parsed::Selector => codes::host::INVALID_SELECTOR,
            Parsed::Resource | Parsed::Principal => codes::common::INVALID_ARGUMENT,
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "`{}` is not {}: {}",
            self.text,
            self.parsed.noun(),
            self.reason.sentence()
        )
    }
}

impl std::error::Error for ParseError {}

/// What a grant or a token's element applies to, compared segment by segment, never as text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Selector {
    /// One resource and nothing below it; `plane/authority` alone is the whole Authority Plane.
    Exactly(Resource),
    /// One resource and everything below it: `<resource>/*`.
    Under(Resource),
    /// Every native resource of one tenant on a Control or Data Plane, its zones and their
    /// ledgers, and no other profile: `plane/<plane>/tenant/<tenant>/profile/native/*`.
    Native { plane: String, tenant: Tenant },
    /// Everything of every tenant, `platform` included, on one Plane: `plane/<plane>/tenant/*`,
    /// accepted only in the management entry of `…/tenant-plane`.
    EveryTenant { plane: String },
}

/// What a selector covers at or under one resource, by how it grows from there.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Cover {
    /// That resource alone.
    Point(Resource),
    /// That resource and everything below it.
    Cone(Resource),
    /// Everything below that resource, not the resource itself.
    Below(Resource),
}

impl Selector {
    /// Exactly `resource`, and nothing below it.
    pub fn exactly(resource: Resource) -> Self {
        Self::Exactly(resource)
    }

    /// `resource` and everything below it: the `/*` form.
    pub fn under(resource: Resource) -> Self {
        Self::Under(resource)
    }

    /// Reads a selector from its text form: a resource, optionally ending in `/*`, the native
    /// resources of a tenant, `…/profile/native/*`, or every tenant of a Plane, `…/tenant/*`.
    pub fn parse(text: &str) -> Result<Self, ParseError> {
        let refused = |reason| ParseError::new(Parsed::Selector, text, reason);
        let Some(prefix) = text.strip_suffix("/*") else {
            return resource_of(&text.split('/').collect::<Vec<_>>())
                .map(Self::Exactly)
                .map_err(refused);
        };
        let parts: Vec<&str> = prefix.split('/').collect();
        match parts.as_slice() {
            ["plane", plane, "tenant"] => {
                component(plane).map_err(refused)?;
                Ok(Self::EveryTenant {
                    plane: (*plane).to_owned(),
                })
            }
            ["plane", plane, "tenant", tenant, "profile", profile] => {
                for part in &parts {
                    component(part).map_err(refused)?;
                }
                let plane = zone_plane(plane).map_err(refused)?;
                profile_of(profile).map_err(refused)?;
                Ok(Self::Native {
                    plane: plane.to_owned(),
                    tenant: tenant_of(tenant).map_err(refused)?,
                })
            }
            ["plane", AUTHORITY, "tenant", _] => Err(refused(Reason::AuthorityTenantWildcard)),
            _ => resource_of(&parts).map(Self::Under).map_err(refused),
        }
    }

    /// The Plane this selector applies under; `None` for the Host's.
    pub fn plane(&self) -> Option<&str> {
        match self {
            Self::Exactly(resource) | Self::Under(resource) => resource.plane_id(),
            Self::Native { plane, .. } | Self::EveryTenant { plane } => Some(plane),
        }
    }

    /// The resource an exact or `/*` selector names; `None` for the native and every-tenant forms,
    /// which name a set.
    pub fn resource(&self) -> Option<&Resource> {
        match self {
            Self::Exactly(resource) | Self::Under(resource) => Some(resource),
            Self::Native { .. } | Self::EveryTenant { .. } => None,
        }
    }

    /// Whether this is an administrative selector of a Control or Data Plane (Resource profile,
    /// Above the profile): one that does not name `profile/native`, so it stops above the profile
    /// and covers every profile, any Enterprise adds included. A zone operation on one is given
    /// only to a principal of type `administration` and to the management entry of
    /// `…/tenant-plane`.
    pub fn is_administrative(&self) -> bool {
        let names_profile = match self {
            Self::Native { .. } => true,
            Self::Exactly(resource) | Self::Under(resource) => resource.zone_id().is_some(),
            Self::EveryTenant { .. } => false,
        };
        self.plane()
            .is_some_and(|plane| ZONE_PLANES.contains(&plane))
            && !names_profile
    }

    /// Whether it covers what lies below where it starts.
    pub fn covers_descendants(&self) -> bool {
        !matches!(self, Self::Exactly(resource) if !self.is_whole_authority_plane(resource))
    }

    /// Whether this is `plane/authority` alone, which covers every tenant of the Authority Plane.
    fn is_whole_authority_plane(&self, resource: &Resource) -> bool {
        matches!(self, Self::Exactly(_))
            && matches!(resource, Resource::Plane { plane } if plane == AUTHORITY)
    }

    /// What this selector covers at or under `scope`, or `None` when it covers nothing there.
    fn within(&self, scope: &Resource) -> Option<Cover> {
        match self {
            Self::Exactly(resource) if self.is_whole_authority_plane(resource) => {
                Self::Under(resource.clone()).within(scope)
            }
            Self::Exactly(resource) => scope
                .is_at_or_above(resource)
                .then(|| Cover::Point(resource.clone())),
            Self::Under(resource) if scope.is_at_or_above(resource) => {
                Some(Cover::Cone(resource.clone()))
            }
            Self::Under(resource) => resource
                .is_at_or_above(scope)
                .then(|| Cover::Cone(scope.clone())),
            Self::Native { plane, tenant } => {
                let root = Resource::plane_tenant(plane.clone(), *tenant);
                if scope.is_at_or_above(&root) {
                    Some(Cover::Below(root))
                } else {
                    (root.is_at_or_above(scope)).then(|| Cover::Cone(scope.clone()))
                }
            }
            Self::EveryTenant { plane } => match scope {
                Resource::Plane { plane: at } if at == plane => Some(Cover::Below(scope.clone())),
                _ if scope.plane_id() == Some(plane.as_str()) && scope.tenant().is_some() => {
                    Some(Cover::Cone(scope.clone()))
                }
                _ => None,
            },
        }
    }

    /// Whether `resource` is covered: this selector names it, or names one above it and descends.
    pub fn contains(&self, resource: &Resource) -> bool {
        match self.within(resource) {
            Some(Cover::Point(at) | Cover::Cone(at)) => &at == resource,
            Some(Cover::Below(_)) | None => false,
        }
    }

    /// Whether anything this selector covers lies at or under `scope`.
    pub fn reaches(&self, scope: &Resource) -> bool {
        self.within(scope).is_some()
    }

    /// Whether this selector covers a resource of `resource_type`, or of any type for
    /// [`resource_types::ANY`], at or under `scope`.
    pub fn reaches_type_under(&self, scope: &Resource, resource_type: &str) -> bool {
        let Some(cover) = self.within(scope) else {
            return false;
        };
        if resource_type == resource_types::ANY {
            return true;
        }
        let Some(wanted) = resource_types::depth(resource_type) else {
            return false;
        };
        let depth = |resource: &Resource| resource_types::depth(resource.resource_type());
        match cover {
            Cover::Point(at) => depth(&at) == Some(wanted),
            // Nothing lies under the Host in the tree.
            Cover::Cone(Resource::Host) => wanted == 0,
            Cover::Cone(at) => depth(&at).is_some_and(|own| wanted >= own),
            Cover::Below(at) => depth(&at).is_some_and(|own| wanted > own),
        }
    }

    /// Whether this selector covers `scope` and everything below it whole.
    pub fn covers_whole(&self, scope: &Resource) -> bool {
        self.within(scope) == Some(Cover::Cone(scope.clone()))
    }

    /// Whether everything `other` selects, this selects too.
    pub fn covers(&self, other: &Selector) -> bool {
        if self == other {
            return true;
        }
        match other {
            Self::Exactly(resource) if other.is_whole_authority_plane(resource) => {
                self.covers_whole(resource)
            }
            Self::Exactly(resource) => self.contains(resource),
            Self::Under(resource) => self.covers_whole(resource),
            Self::Native { plane, tenant } => {
                self.covers_whole(&Resource::plane_tenant(plane.clone(), *tenant))
            }
            Self::EveryTenant { plane } => self.covers_whole(&Resource::plane(plane.clone())),
        }
    }

    /// Whether some resource is covered by both selectors.
    pub fn overlaps(&self, other: &Selector) -> bool {
        match other {
            Self::Exactly(resource) if other.is_whole_authority_plane(resource) => {
                self.reaches(resource)
            }
            Self::Exactly(resource) => self.contains(resource),
            Self::Under(resource) => self.reaches(resource),
            Self::Native { plane, tenant } => {
                let root = Resource::plane_tenant(plane.clone(), *tenant);
                match self.within(&root) {
                    None => false,
                    Some(Cover::Point(at)) => at != root,
                    Some(_) => true,
                }
            }
            Self::EveryTenant { plane } => {
                let foreign = |resource: &Resource| resource.tenant().is_some();
                match self.within(&Resource::plane(plane.clone())) {
                    None => false,
                    Some(Cover::Point(at)) => foreign(&at),
                    Some(Cover::Cone(at)) => at.tenant().is_none() || foreign(&at),
                    Some(Cover::Below(at)) => at.tenant().is_none() || foreign(&at),
                }
            }
        }
    }
}

impl fmt::Display for Selector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exactly(resource) => write!(f, "{resource}"),
            Self::Under(resource) => write!(f, "{resource}/*"),
            Self::Native { plane, tenant } => {
                write!(f, "plane/{plane}/tenant/{tenant}/profile/{NATIVE}/*")
            }
            Self::EveryTenant { plane } => write!(f, "plane/{plane}/tenant/*"),
        }
    }
}

/// Whether `selector` lies inside `tenant` (tenant containment): it names that tenant, on any
/// Plane, `plane/<plane>/tenant/<tenant>…` or `plane/authority/tenant/<tenant>`. A selector that
/// names no tenant, `plane/control/*`, or every tenant, `plane/data/tenant/*`, lies outside every
/// single tenant. Compared on the typed tenant, never on text, so `tenant/app` never contains
/// `tenant/application2`.
pub fn contained(tenant: Tenant, selector: &Selector) -> bool {
    match selector {
        Selector::Exactly(resource) | Selector::Under(resource) => {
            resource.tenant() == Some(tenant)
        }
        Selector::Native { tenant: own, .. } => *own == tenant,
        Selector::EveryTenant { .. } => false,
    }
}

/// Whether a grant of `operation` on `selector` can ever allow anything: the selector contains at
/// least one resource of the kinds the operation applies to (iteration 02, `2-security/6` Grant
/// coherence). A Plane's own operation fits under that Plane alone; any other unregistered
/// operation fits nothing.
pub fn operation_fits(operation: &str, selector: &Selector) -> bool {
    use operations as op;
    let host = selector.plane().is_none();
    let plane = |wanted: &[&str]| {
        selector
            .plane()
            .is_some_and(|plane| wanted.is_empty() || wanted.contains(&plane))
    };
    match operation {
        op::IDENTITIES_READ
        | op::IDENTITIES_WRITE
        | op::IDENTITY_SOURCES_READ
        | op::IDENTITY_SOURCES_WRITE
        | op::PERMISSIONS_READ
        | op::TOKENS_READ
        | op::TOKENS_REVOKE
        | op::KEYS_REPORT => plane(&["authority"]),
        op::IDENTITY_READ
        | op::IDENTITY_ADMIN
        | op::KEYS_ADMIN
        | op::CONFIG_READ
        | op::LIFECYCLE_READ
        | op::BACKUP_READ
        | op::BACKUP_MANAGE => host,
        // A Plane's rings are read under it, a key bundle's resource a Plane's (WP-3.4).
        op::KEYS_READ | op::AUDIT_READ | op::AUDIT_CHECKPOINT | op::STREAMS_READ => {
            host || plane(&[])
        }
        op::FRONTIER_READ => plane(&[]),
        op::GC_MANAGE => plane(&[]),
        op::CATALOG_READ
        | op::CATALOG_WRITE
        | op::POLICY_PUSH
        | op::EVIDENCE_READ
        | op::ZONES_WRITE
        | op::TENANTS_FENCE
        | op::POLICY_MIRROR
        | op::EVENTS_IMPORT
        | op::ZONE_SECRETS => plane(&["control"]),
        op::DECISION_EVALUATE | op::EVENT_SUBMIT | op::DECISIONS_SHIP | op::EVENTS_SHIP => {
            plane(&["data"])
        }
        op::MEMBERS_GRANT | op::MEMBERS_APPROVE | op::MEMBERS_REVOKE => plane(&["control", "data"]),
        // The Host's memberships, and a space's grants and memberships on the space's selector
        // (Grants and delegation: the operation each `host members` command asks).
        op::MEMBERSHIP_READ | op::MEMBERSHIP_ADMIN => host || plane(&["control", "data"]),
        op::MEMBERS_JOIN => plane(&["control", "data", "audit", "inventory"]),
        op::HOSTS_ENROLL => plane(&["control", "audit", "inventory"]),
        op::AUDIT_SHIP => plane(&["audit"]),
        op::INVENTORY_READ | op::INVENTORY_REPORT => plane(&["inventory"]),
        // A Plane's own operation applies under that Plane alone (HX-6).
        _ => op::plane_of(operation).is_some_and(|own| plane(&[own])),
    }
}

/// Who a request acts as: nobody, the Host's bootstrap certificate, the holder of a volume for an
/// offline command, or a token's subject together with the issuer that vouched for it, the pair
/// (`iss`, `sub`), so the same subject under two Authority Planes names two principals.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Principal {
    /// A request that presented no credential: it holds only the grants the configuration
    /// declares public, and no mapper rule may produce it.
    Anonymous,
    /// The Host's recovery principal, `permguard host grants bootstrap`: a certificate, by the
    /// SHA-256 of its DER in lower-case hex, holding the per-Host operations on its own Host.
    Bootstrap(String),
    /// Whoever holds the volume an offline command runs on: such a command authenticates nobody
    /// (BUG-0100).
    Offline,
    /// A workload or a principal of the Authority Plane, by its identifier: every token's `sub`
    /// (`req1-iam-community.md` Every caller has an identifier).
    Identifier {
        /// The Authority Plane that vouched for it, by its identifier, `…/authority-plane`, never
        /// its issuer URL: what every record keeps beside the identifier, so a new URL changes no
        /// principal.
        issuer: String,
        identifier: PermguardId,
    },
}

impl Principal {
    /// The Host's bootstrap certificate, by `fingerprint`: 64 lower-case hex characters.
    pub fn bootstrap(fingerprint: &str) -> Result<Self, ParseError> {
        let hex = fingerprint.len() == 64
            && fingerprint
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
        hex.then(|| Self::Bootstrap(fingerprint.to_owned()))
            .ok_or_else(|| ParseError::new(Parsed::Principal, fingerprint, Reason::Principal))
    }

    /// The principal a token of `issuer` names by its `sub`: an identifier in its canonical form;
    /// any other subject is refused.
    pub fn of_subject(issuer: impl Into<String>, subject: &str) -> Result<Self, ParseError> {
        PermguardId::parse(subject)
            .map(|identifier| Self::identified(issuer, identifier))
            .map_err(|_| {
                let shown: String = subject
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(64)
                    .collect();
                ParseError::new(Parsed::Principal, &shown, Reason::Principal)
            })
    }

    /// The subject `identifier`, as a token of `issuer` names it.
    pub fn identified(issuer: impl Into<String>, identifier: PermguardId) -> Self {
        Self::Identifier {
            issuer: issuer.into(),
            identifier,
        }
    }

    /// The Authority Plane that vouched for a token's subject, by its identifier; `None` for a
    /// principal no token names.
    pub fn issuer(&self) -> Option<&str> {
        match self {
            Self::Identifier { issuer, .. } => Some(issuer),
            Self::Anonymous | Self::Bootstrap(_) | Self::Offline => None,
        }
    }

    /// Whether this is the reserved anonymous principal.
    pub fn is_anonymous(&self) -> bool {
        matches!(self, Self::Anonymous)
    }
}

/// The subject as records and logs name it: `anonymous`, `cert:sha256:<hex>`, `cli` or the
/// identifier. The issuer is [`Principal::issuer`].
impl fmt::Display for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Anonymous => f.write_str("anonymous"),
            Self::Bootstrap(fingerprint) => write!(f, "cert:sha256:{fingerprint}"),
            Self::Offline => f.write_str("cli"),
            Self::Identifier { identifier, .. } => write!(f, "{identifier}"),
        }
    }
}

/// How an actor was authenticated, for the audit trail and the log, never for authorization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Authentication {
    /// An mTLS certificate whose fingerprint the bootstrap commitment names.
    Certificate,
    /// An access token the Authority Plane signed (`2-security/8`): what the actor may do is the
    /// token's elements.
    AccessToken,
}

/// How a token is bound to its holder's key, its `cnf`: exactly one confirmation, since no token
/// is issued without one.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Confirmation {
    /// `cnf.x5t#S256`: the certificate's thumbprint, proved by that certificate on mTLS.
    Certificate(String),
    /// `cnf.jkt`: the key's thumbprint (RFC 7638), proved by a DPoP proof on TLS.
    Key(String),
}

/// One element of a token's `authorization_details` of the scope type (RFC 9396, section 9.1),
/// read: a selector and the operations on it, never a permission. A Plane allows an operation only when
/// one element holds both it and a selector that covers the resource. It is written and read as
/// the contract's element, `permguard_authority_contract::claims::AuthorizationDetail`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationDetail {
    /// Where the operations apply.
    pub selector: Selector,
    /// The operations, `actions` on the wire. One outside the registry matches no route, so it
    /// allows nothing.
    pub actions: BTreeSet<String>,
}

impl AuthorizationDetail {
    /// Whether this element allows `operation` on `resource`: it holds the operation among its
    /// actions, and its selector covers the resource, segment by segment.
    pub fn covers(&self, operation: &str, resource: &Resource) -> bool {
        self.actions.contains(operation) && self.selector.contains(resource)
    }

    /// The one element of the token `/token` gives a person or a workload whose assignments give
    /// it nothing toward the Authority Plane (`req1-iam-community.md` Identities and permissions,
    /// Its own identity): [`WHOAMI`] on `plane/authority`, on `plane/authority/tenant/<tenant>`
    /// for a tenant's principal or application.
    pub fn own_identity(tenant: Option<Tenant>) -> Self {
        let plane = "authority";
        let resource = match tenant {
            Some(tenant) => Resource::plane_tenant(plane, tenant),
            None => Resource::plane(plane),
        };
        Self {
            selector: Selector::exactly(resource),
            actions: BTreeSet::from([WHOAMI.to_owned()]),
        }
    }
}

/// What the token of a caller whose assignments give it nothing toward the Authority Plane holds
/// (`req1-iam-community.md` Identities and permissions, Its own identity). No operation of the
/// registry, under the Authority Plane's reserved name: no permission or assignment gives it, no
/// route asks it, so it allows nothing; the Authority Plane serves such a token the caller's own
/// identity and assignments (`whoami`), which any principal reads without `identities.read`, and
/// nothing else.
pub const WHOAMI: &str = "authority.whoami";

/// Whether `details` hold [`WHOAMI`] alone: a token that reads only its bearer's own identity.
pub fn reads_only_its_own_identity(details: &[AuthorizationDetail]) -> bool {
    !details.is_empty()
        && details
            .iter()
            .all(|detail| detail.actions.iter().all(|action| action == WHOAMI))
}

impl AuthorizationDetail {
    /// The element as the contract writes it.
    pub fn written(&self) -> permguard_authority_contract::claims::AuthorizationDetail {
        permguard_authority_contract::claims::AuthorizationDetail::scope(
            self.selector.to_string(),
            self.actions.iter().cloned().collect(),
        )
    }
}

impl serde::Serialize for AuthorizationDetail {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.written().serialize(serializer)
    }
}

/// Reads an element of the scope type: another `type`, a field the type does not define, a
/// selector that does not read and no action are each refused.
impl<'de> serde::Deserialize<'de> for AuthorizationDetail {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use permguard_authority_contract::claims::{self, SCOPE_TYPE};
        use serde::de::Error as _;

        let written = claims::AuthorizationDetail::deserialize(deserializer)?;
        if written.detail_type != SCOPE_TYPE {
            return Err(D::Error::custom(format!(
                "an element of type `{}`, not `{SCOPE_TYPE}`",
                written.detail_type
            )));
        }
        let selector = Selector::parse(&written.selector).map_err(D::Error::custom)?;
        if written.actions.is_empty() {
            return Err(D::Error::custom("an element with no action"));
        }
        Ok(Self {
            selector,
            actions: written.actions.into_iter().collect(),
        })
    }
}

/// What an access token lets its bearer do (`2-security/8`): its elements, the tenant it stays
/// inside, the audience and the key it was verified for, and the status list it was checked
/// against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenGrant {
    /// The elements of the scope type the token carries, at most [`MAX_TOKEN_SCOPES`].
    pub details: Vec<AuthorizationDetail>,
    /// `permguard_tenant`, for an `identity`, a `workload` or an `application` of an identity pool:
    /// every resource it reaches lies inside that tenant, unless its type is `administration`
    /// (`req1-iam-community.md` What a Plane checks, step 7). `None` for a Host or a Plane, decided
    /// by its elements alone.
    pub tenant: Option<TenantClaim>,
    /// The `aud` the token was verified for: the identifier of the Plane or Host it was sent to.
    pub audience: String,
    /// How the token is bound to its holder's key.
    pub confirmation: Confirmation,
    /// `exp`: a long session is checked against it again at every lease renewal.
    pub expires_at: u64,
    /// The status list it was found `VALID` in was older than `revocation.max_staleness`: the Plane
    /// runs degraded, and the token allows `decision.evaluate` alone (`req1-iam-community.md`
    /// When the Authority Plane is unreachable).
    pub degraded: bool,
    pub jti: String,
    /// The status list the token was found `VALID` in: its `uri`, `iat` and the SHA-256 of its
    /// bytes, what a decision record names (WP-12.5).
    pub list_uri: String,
    pub list_iat: u64,
    pub list_digest: [u8; 32],
    /// The token's index in that list, `status.status_list.idx`: what an approval records to
    /// read the token's standing again when the plan runs (BUG-0099).
    pub list_index: u64,
}

/// The most scopes an identity holds, and the most elements a token carries.
pub const MAX_TOKEN_SCOPES: usize = 64;

/// The status list version an access token was found `VALID` in, as a decision or event record
/// names it (iteration 02, WP-12.5): never the token.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TokenStatusRef {
    /// The list's `uri`, the token's `status.status_list.uri`.
    pub uri: String,
    /// The list token's `iat`.
    pub iat: u64,
    /// `sha256:` and the hex SHA-256 of the list token's bytes.
    pub digest: String,
}

impl TokenGrant {
    /// The status list version this token was checked against.
    pub fn status_ref(&self) -> TokenStatusRef {
        TokenStatusRef {
            uri: self.list_uri.clone(),
            iat: self.list_iat,
            digest: format!(
                "sha256:{}",
                self.list_digest
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ),
        }
    }
}

impl Actor {
    /// The type the actor's token carries in `permguard_tenant`, its identity record's: `None` for a
    /// Host or a Plane, whose token carries none, and for an actor that acted by no token.
    pub fn tenant_type(&self) -> Option<crate::identifier::TenantType> {
        match self {
            Self::Authenticated(context) => context
                .token()
                .and_then(|grant| grant.tenant.as_ref())
                .map(|claim| claim.r#type),
            _ => None,
        }
    }

    /// The object kind the actor's `sub` names in its identity pool, `identity`, `workload` or
    /// `application`: `None` for a Host, a Plane and an actor that acted by no token. With
    /// [`Actor::tenant_type`], what [`crate::identifier::administration_principal`] reads.
    pub fn object_kind(&self) -> Option<crate::identifier::ObjectKind> {
        match self {
            Self::Authenticated(context) => match context.authorization_principal() {
                Principal::Identifier { identifier, .. } => identifier.object_kind(),
                _ => None,
            },
            _ => None,
        }
    }

    /// The status list version the actor's access token was checked against, when it acted by one.
    pub fn token_status(&self) -> Option<TokenStatusRef> {
        match self {
            Self::Authenticated(context) => context.token().map(TokenGrant::status_ref),
            _ => None,
        }
    }
}

/// Whether `operation` on `resource` is a per-Host operation on a Host's own resources: the Host
/// itself, or a Plane's resource for an operation that applies to one (its rings, audit, streams,
/// collection). What a Host's bootstrap principal reaches (`2-security/8`); never an evaluation,
/// an event, the catalog or the Authority Plane's identities.
pub fn per_host_reach(operation: &str, resource: &Resource) -> bool {
    use operations as op;
    matches!(
        operation,
        op::IDENTITY_READ
            | op::IDENTITY_ADMIN
            | op::KEYS_READ
            | op::KEYS_ADMIN
            | op::MEMBERSHIP_READ
            | op::MEMBERSHIP_ADMIN
            | op::CONFIG_READ
            | op::LIFECYCLE_READ
            | op::BACKUP_READ
            | op::BACKUP_MANAGE
            | op::AUDIT_READ
            | op::AUDIT_CHECKPOINT
            | op::STREAMS_READ
            | op::FRONTIER_READ
            | op::GC_MANAGE
    ) && match resource {
        Resource::Host => operation_fits(operation, &Selector::exactly(Resource::Host)),
        _ => operation_fits(operation, &Selector::under(resource.clone())),
    }
}

/// Why a verified token does not allow an operation on a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenRefusal {
    /// No element holds the operation with a selector that covers the resource.
    NotGranted,
    /// The resource lies outside the tenant of the token's `permguard_tenant`: `tenant_forbidden`.
    OutsideTenant,
    /// The status lists are older than `revocation.max_staleness`, and the operation is not
    /// `decision.evaluate`: the Plane's state, never the token's, so `503`.
    Degraded,
}

impl TokenRefusal {
    /// The answer to a caller refused for this reason, the token of `principal` asking `operation`.
    pub fn denial(self, principal: &Principal, operation: &str) -> AccessDenial {
        match self {
            Self::NotGranted => AccessDenial::forbidden(format!(
                "the token of `{principal}` carries no scope for `{operation}` on the resource asked"
            )),
            Self::OutsideTenant => AccessDenial::Forbidden {
                code: codes::iam::TENANT_FORBIDDEN,
                message: format!(
                    "the token of `{principal}` reaches only resources of its own tenant"
                ),
            },
            Self::Degraded => AccessDenial::pending(
                "this Plane's status lists are older than revocation.max_staleness: it serves \
                 decision.evaluate alone until it reads them again",
            ),
        }
    }
}

impl TokenGrant {
    /// Whether the token allows `operation` on `resource` ([`TokenGrant::check`]).
    pub fn permits(&self, operation: &str, resource: &Resource) -> bool {
        self.check(operation, resource).is_ok()
    }

    /// Whether the token allows `operation` on `resource`: one element holds the operation and
    /// covers the resource, elements never joined; the resource inside the token's tenant; and the
    /// Plane not degraded, but for `decision.evaluate`.
    pub fn check(&self, operation: &str, resource: &Resource) -> Result<(), TokenRefusal> {
        self.serves(operation)?;
        if !self
            .details
            .iter()
            .any(|detail| detail.covers(operation, resource))
        {
            return Err(TokenRefusal::NotGranted);
        }
        self.inside_tenant(resource)
    }

    /// Whether the token allows `operation` on something at or under `scope`.
    pub fn permits_anywhere_under(&self, operation: &str, scope: &Resource) -> bool {
        self.check_anywhere_under(operation, scope).is_ok()
    }

    /// [`TokenGrant::permits_anywhere_under`], answering why not: for a principal of type
    /// `application`, something of its own tenant lies at or under `scope`, the Host or a Plane
    /// holding every tenant's resources.
    pub fn check_anywhere_under(
        &self,
        operation: &str,
        scope: &Resource,
    ) -> Result<(), TokenRefusal> {
        self.serves(operation)?;
        if !self.allows(operation, |selector| selector.reaches(scope)) {
            return Err(TokenRefusal::NotGranted);
        }
        match scope {
            Resource::Host | Resource::Plane { .. } => Ok(()),
            _ => self.inside_tenant(scope),
        }
    }

    /// Whether the token allows `operation` on everything under `scope`, whole.
    pub fn permits_whole(&self, operation: &str, scope: &Resource) -> bool {
        self.check_whole(operation, scope).is_ok()
    }

    /// [`TokenGrant::permits_whole`], answering why not.
    pub fn check_whole(&self, operation: &str, scope: &Resource) -> Result<(), TokenRefusal> {
        self.serves(operation)?;
        if !self.allows(operation, |selector| selector.covers_whole(scope)) {
            return Err(TokenRefusal::NotGranted);
        }
        self.inside_tenant(scope)
    }

    /// Whether one element holds `operation` with a selector that covers the whole of `selector`,
    /// elements never joined, `selector` inside the token's tenant, and the Plane not degraded:
    /// what a membership task asks, a task type being an operation, on the task's selector
    /// (`req1-iam-community.md` Roles, Tasks are operations).
    pub fn check_selector(&self, operation: &str, selector: &Selector) -> Result<(), TokenRefusal> {
        self.serves(operation)?;
        if !self.allows(operation, |held| held.covers(selector)) {
            return Err(TokenRefusal::NotGranted);
        }
        match self.tenant {
            Some(claim)
                if claim.r#type != TenantType::Administration && !contained(claim.id, selector) =>
            {
                Err(TokenRefusal::OutsideTenant)
            }
            _ => Ok(()),
        }
    }

    /// Whether `resource` lies inside the token's tenant: always for a token without
    /// `permguard_tenant` or of type `administration`; for any other, only a resource
    /// of that tenant, never the Host or a Plane, which are the platform's.
    fn inside_tenant(&self, resource: &Resource) -> Result<(), TokenRefusal> {
        match self.tenant {
            None => Ok(()),
            Some(claim) if claim.r#type == TenantType::Administration => Ok(()),
            Some(claim) if resource.tenant() == Some(claim.id) => Ok(()),
            Some(_) => Err(TokenRefusal::OutsideTenant),
        }
    }

    /// Whether a degraded Plane still serves `operation`: `decision.evaluate` alone.
    fn serves(&self, operation: &str) -> Result<(), TokenRefusal> {
        if self.degraded && operation != operations::DECISION_EVALUATE {
            return Err(TokenRefusal::Degraded);
        }
        Ok(())
    }

    /// The operations the token carries, every element together.
    pub fn actions(&self) -> BTreeSet<&str> {
        self.details
            .iter()
            .flat_map(|detail| detail.actions.iter().map(String::as_str))
            .collect()
    }

    fn allows(&self, operation: &str, selected: impl Fn(&Selector) -> bool) -> bool {
        self.details
            .iter()
            .any(|detail| detail.actions.contains(operation) && selected(&detail.selector))
    }
}

impl Authentication {
    /// How the actor was authenticated, as the trail spells it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Certificate => "certificate",
            Self::AccessToken => "access_token",
        }
    }
}

/// Who a request acts as, established once at the authentication boundary and immutable after.
///
/// What authorization reads is the authenticated principal alone: its issuer and subject, how it
/// was authenticated, and the audience and key its token was verified for; never a DPoP, TLS or
/// SPIFFE detail. The display label is what a log line shows; it never reaches grant lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActorContext {
    principal: Principal,
    authentication: Authentication,
    display: Option<String>,
    /// The token's grant, when the actor is an access token's bearer (WP-12.2).
    token: Option<std::sync::Arc<TokenGrant>>,
}

impl ActorContext {
    /// An actor the mapper produced, authenticated by `authentication`, with `display` for the log.
    pub fn new(
        principal: Principal,
        authentication: Authentication,
        display: Option<String>,
    ) -> Self {
        Self {
            principal,
            authentication,
            display,
            token: None,
        }
    }

    /// The bearer of an access token: its subject, acting within `grant` (WP-12.2).
    pub fn of_token(principal: Principal, grant: TokenGrant) -> Self {
        Self {
            principal,
            authentication: Authentication::AccessToken,
            display: None,
            token: Some(std::sync::Arc::new(grant)),
        }
    }

    /// The token's grant, when the actor bears one.
    pub fn token(&self) -> Option<&TokenGrant> {
        self.token.as_deref()
    }

    /// The principal grant lookup uses.
    pub fn authorization_principal(&self) -> &Principal {
        &self.principal
    }

    /// The issuer that vouched for the actor's token; `None` for an actor no token names.
    pub fn issuer(&self) -> Option<&str> {
        self.principal.issuer()
    }

    /// The audience the actor's token was verified for.
    pub fn audience(&self) -> Option<&str> {
        self.token().map(|grant| grant.audience.as_str())
    }

    /// How the actor's token is bound to its key.
    pub fn confirmation(&self) -> Option<&Confirmation> {
        self.token().map(|grant| &grant.confirmation)
    }

    /// How the actor was authenticated.
    pub fn authentication(&self) -> Authentication {
        self.authentication
    }

    /// A label for a person; never an identifier.
    pub fn display(&self) -> Option<&str> {
        self.display.as_deref()
    }
}

/// What a caller whose certificate maps to no principal is told (BUG-0066): what would map it.
pub const UNMAPPED: &str = "the certificate presented maps to no principal: a certificate acts only as the Host's \
                 bootstrap principal, committed with `permguard host grants bootstrap`; any other \
                 caller presents an access token of the Authority Plane";

/// What the transport established about a request's caller: an authenticated actor, nobody, or
/// a credential no rule maps.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Actor {
    /// A credential a mapper rule accepted.
    Authenticated(ActorContext),
    /// No credential presented: the reserved `anonymous` principal, with the public grants only.
    Anonymous,
    /// A credential was presented and no rule maps it: unauthenticated, whatever the public
    /// grants say, so a stranger's certificate never widens to the public ones.
    Unmapped {
        /// Why, for the log: the credential's kind and what it carried.
        reason: String,
    },
}

impl Actor {
    /// The principal grant lookup uses, or the denial a lookup must answer with instead.
    pub fn principal(&self) -> Result<Principal, AccessDenial> {
        match self {
            Self::Authenticated(context) => Ok(context.authorization_principal().clone()),
            Self::Anonymous => Ok(Principal::Anonymous),
            Self::Unmapped { .. } => Err(AccessDenial::unauthenticated(UNMAPPED)),
        }
    }

    /// The denial for an actor without a grant: 401 for nobody, 403 for somebody.
    pub fn without_grant(&self) -> AccessDenial {
        match self {
            Self::Authenticated(_) => AccessDenial::forbidden(
                "this principal holds no grant for the operation on this resource",
            ),
            Self::Anonymous => AccessDenial::unauthenticated(
                "this operation requires an authenticated principal with a grant",
            ),
            Self::Unmapped { .. } => AccessDenial::unauthenticated(UNMAPPED),
        }
    }

    /// [`Actor::without_grant`], naming the caller's principal and the operation, both its own.
    /// Never the resource: one resolved from a name the caller gave would tell what exists
    /// outside its scope, and an unknown name and a foreign one must be refused alike.
    pub fn without_grant_for(&self, operation: &str) -> AccessDenial {
        match self {
            Self::Authenticated(context) if context.token().is_some() => {
                AccessDenial::forbidden(format!(
                    "the token of `{}` carries no scope for `{operation}` on the resource asked",
                    context.authorization_principal()
                ))
            }
            Self::Authenticated(context) => AccessDenial::forbidden(format!(
                "`{}` holds no grant for `{operation}` on the resource asked",
                context.authorization_principal()
            )),
            _ => self.without_grant(),
        }
    }

    /// A label for the log: the display name, the principal, or what went wrong; a principal a
    /// token named with its issuer beside it, since a principal is the pair (`iss`, `sub`).
    pub fn label(&self) -> String {
        match self {
            Self::Authenticated(context) => {
                let principal = context.authorization_principal();
                let name = context
                    .display()
                    .map_or_else(|| principal.to_string(), str::to_owned);
                match principal.issuer() {
                    Some(issuer) => format!("{name} (issuer {issuer})"),
                    None => name,
                }
            }
            Self::Anonymous => Principal::Anonymous.to_string(),
            Self::Unmapped { reason } => format!("unmapped: {reason}"),
        }
    }
}

/// One active allow, as `authorize` reads it: a grant record's operations and types, unfolded.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Allow {
    pub principal: Principal,
    pub operation: String,
    pub selector: Selector,
    pub resource_type: String,
}

impl Allow {
    /// Whether this allow lets `principal` do `operation` on `resource`.
    pub fn permits(&self, principal: &Principal, operation: &str, resource: &Resource) -> bool {
        &self.principal == principal
            && self.operation == operation
            && self.selector.contains(resource)
            && (self.resource_type == resource_types::ANY
                || self.resource_type == resource.resource_type())
    }

    /// Whether this allow selects a resource of its type at or under `scope`: the selector
    /// reaches there, and its type is one found there (BUG-0392). An allow of `plane` on
    /// `plane/control/*` selects nothing under a zone, which holds zones and ledgers only.
    fn reaches_typed_under(&self, scope: &Resource) -> bool {
        self.selector.reaches_type_under(scope, &self.resource_type)
    }
}

/// The active allows at one revision: what `authorize` decides from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowSet {
    allows: Vec<Allow>,
    revision: u64,
}

impl AllowSet {
    /// A set at `revision`.
    pub fn new(allows: Vec<Allow>, revision: u64) -> Self {
        Self { allows, revision }
    }

    /// The grant-store revision this set was built at.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Every allow.
    pub fn allows(&self) -> &[Allow] {
        &self.allows
    }

    /// Adds every allow of `other`.
    pub fn extend(&mut self, other: &AllowSet) {
        self.allows.extend(other.allows.iter().cloned());
    }

    /// Whether `principal` may do `operation` on `resource`: deny by default.
    pub fn permits(&self, principal: &Principal, operation: &str, resource: &Resource) -> bool {
        self.allows
            .iter()
            .any(|allow| allow.permits(principal, operation, resource))
    }

    /// Whether `principal` holds any allow for `operation` at or under `scope`: the first stage
    /// of a lookup that resolves a name, which must be refused before any lookup for a principal
    /// with nothing there.
    pub fn permits_anywhere_under(
        &self,
        principal: &Principal,
        operation: &str,
        scope: &Resource,
    ) -> bool {
        self.allows.iter().any(|allow| {
            &allow.principal == principal
                && allow.operation == operation
                && allow.reaches_typed_under(scope)
        })
    }

    /// Whether `principal` may do `operation` on everything under `scope`, so an unknown name
    /// there is honestly not found rather than indistinguishable from out of scope.
    pub fn permits_whole(&self, principal: &Principal, operation: &str, scope: &Resource) -> bool {
        self.allows.iter().any(|allow| {
            &allow.principal == principal
                && allow.operation == operation
                && allow.resource_type == resource_types::ANY
                && allow.selector.covers_whole(scope)
        })
    }
}

/// What a request presents at the authentication boundary, and the listener it came on: what the
/// connection's handshake verified, the bearer token, how the listener proves a caller's key, and
/// the identifiers the listener answers as.
#[derive(Debug, Clone, Copy)]
pub struct Presented<'a> {
    /// The certificate the connection's handshake verified, when it showed one.
    pub peer: Option<&'a crate::PeerIdentity>,
    /// The token of the request's `Authorization` header.
    pub bearer: Option<&'a str>,
    /// How the listener proves the key a token's `cnf` names (Accept or refuse).
    pub profile: ListenerProfile,
    /// The identifiers the listener answers as: a token's `aud` is one of them, or the token is
    /// refused (`req1-iam-community.md` What a Plane checks, step 5).
    pub audiences: &'a [PermguardId],
    /// How the `Authorization` header carried the token: `Bearer`, or `DPoP` with a proof.
    pub scheme: TokenScheme,
    /// The request's DPoP proof (RFC 9449): the `DPoP` header on HTTP, the `dpop` metadata on gRPC.
    pub dpop: Option<&'a str>,
    /// The request a DPoP proof signs, when the transport knows it.
    pub request: Option<RequestLine<'a>>,
    /// The listener's public URL (`public_url`): what a DPoP proof's `htu` is compared with, joined
    /// to the request's path, never what the request says its host was.
    pub public_url: Option<&'a str>,
}

/// How a request's `Authorization` header carries its access token (`req1-iam-community.md` Token
/// profiles): `Bearer <JWT>` (RFC 6750) or `DPoP <JWT>` with a proof of the key (RFC 9449).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TokenScheme {
    #[default]
    Bearer,
    Dpop,
}

/// The request a DPoP proof signs (`req1-iam-community.md` What a Plane checks): its method, `POST`
/// on gRPC, and the path of its operation, which the Plane joins to its own public URL to compare
/// with the proof's `htu`, never to what the request says its host was; on gRPC
/// `/<service>/<method>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestLine<'a> {
    pub method: &'a str,
    pub path: &'a str,
}

impl<'a> Presented<'a> {
    /// `peer` and `bearer`, on a TLS listener that answers as no identifier: what a caller with no
    /// token presents, or a token no Plane here is the audience of.
    pub fn new(peer: Option<&'a crate::PeerIdentity>, bearer: Option<&'a str>) -> Self {
        Self {
            peer,
            bearer,
            profile: ListenerProfile::Tls,
            audiences: &[],
            scheme: TokenScheme::Bearer,
            dpop: None,
            request: None,
            public_url: None,
        }
    }

    /// The same, on a listener of `profile` answering as `audiences`.
    #[must_use]
    pub fn on(self, profile: ListenerProfile, audiences: &'a [PermguardId]) -> Self {
        Self {
            profile,
            audiences,
            ..self
        }
    }

    /// The same, with the scheme its token came under, its DPoP proof and the request it signs.
    #[must_use]
    pub fn proving(
        self,
        scheme: TokenScheme,
        dpop: Option<&'a str>,
        request: Option<RequestLine<'a>>,
    ) -> Self {
        Self {
            scheme,
            dpop,
            request,
            ..self
        }
    }

    /// The same, on a listener reached at `public_url`.
    #[must_use]
    pub fn at(self, public_url: Option<&'a str>) -> Self {
        Self { public_url, ..self }
    }
}

/// What establishes who a request acts as: the Host's credential mapper, behind the transport.
///
/// The transport asks it once per request, with what the request presented and the listener it
/// came on, and attaches the answer to the request; nothing after the boundary can change it.
pub trait Authenticator: Send + Sync {
    /// Who the request acts as. Nothing presented is [`Actor::Anonymous`]; a credential no rule
    /// maps is [`Actor::Unmapped`]; a token that fails verification is a denial.
    fn authenticate(&self, presented: &Presented<'_>) -> Result<Actor, AccessDenial>;

    /// Whether a bearer token presented to this authenticator can authenticate a caller: what a
    /// listener that accepts tokens can address a signed response to (BUG-0183). No by default.
    fn verifies_bearer_tokens(&self) -> bool {
        false
    }

    /// The `DPoP-Nonce` this replica's DPoP proofs carry now (RFC 9449, section 8): what a
    /// `use_dpop_nonce` refusal gives the caller, and what every answer to a `DPoP` request
    /// carries. None for an authenticator that verifies no DPoP proof.
    fn dpop_nonce(&self) -> Option<String> {
        None
    }
}

/// Whether the listener a request arrived on can authenticate a caller at all, by a client
/// certificate it verifies or a bearer token it accepts and verifies (BUG-0183): what discovery
/// reads before it offers what only an authenticated caller can be given, a signed response. The
/// transport attaches it to every request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ListenerAuthenticates(pub bool);

/// How the listener a request arrived on proves a caller's key (`req1-iam-community.md` Token
/// profiles, Accept or refuse): the listener decides which proof a token's `cnf` needs, never the
/// token. The transport attaches it to every request, outside the authentication boundary, which
/// reads it; a request that carries none is on a TLS listener, the default `client_auth: none`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ListenerProfile {
    /// `client_auth: none`: TLS, a key proved by a DPoP proof (`cnf.jkt`); never a token without
    /// `cnf`.
    #[default]
    Tls,
    /// `client_auth: credential`: mTLS, a key proved by the certificate on the connection
    /// (`cnf.x5t#S256`).
    Credential,
}

/// The first stage of every route's authorization, asked by the transport before a request's body
/// or the names in its path are read (`2-security/8` Authorization): whether the actor holds
/// `operation` anywhere at or under `scope`. The handler then decides precisely, on the resource
/// it resolves; this only keeps a caller with no standing from being answered anything else.
pub trait Admission: Send + Sync {
    fn may_act_under(
        &self,
        actor: &Actor,
        operation: &str,
        scope: &Resource,
    ) -> Result<(), AccessDenial>;
}

/// Checks a URL a Host fetches from, the Authority Plane's: `https`, or `http` where plain HTTP is
/// allowed; a host; no credentials, no fragment. Answers why it is not one.
pub fn check_service_url(url: &str, allow_http: bool) -> Result<(), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("`{url}` is not an absolute URL"))?;
    match scheme {
        "https" => {}
        "http" if allow_http => {}
        "http" => {
            return Err(format!(
                "`{url}` is plain HTTP, accepted only under the `development` profile"
            ));
        }
        _ => return Err(format!("`{url}` is neither https nor http")),
    }
    check_service_rest(url, rest)
}

/// Checks where a Host fetches the Authority Plane's keys and lists from (`authority.endpoint`,
/// owner decision of 2026-11-15): `https` or `grpcs`, or `http` and `grpc` where plain transport
/// is allowed; a host; no credentials, no fragment. Answers why it is not one.
pub fn check_authority_endpoint(url: &str, allow_plain: bool) -> Result<(), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| format!("`{url}` is not an absolute URL"))?;
    match scheme {
        "https" | "grpcs" => {}
        "http" | "grpc" if allow_plain => {}
        "http" | "grpc" => {
            return Err(format!(
                "`{url}` is in the clear, accepted only under the `development` profile"
            ));
        }
        _ => return Err(format!("`{url}` is neither https, grpcs, http nor grpc")),
    }
    check_service_rest(url, rest)
}

/// What follows the scheme of a service URL: a host, no credentials, no fragment, no whitespace.
fn check_service_rest(url: &str, rest: &str) -> Result<(), String> {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() {
        return Err(format!("`{url}` names no host"));
    }
    if authority.contains('@') {
        return Err(format!("`{url}` carries credentials"));
    }
    if url.contains('#') {
        return Err(format!("`{url}` carries a fragment"));
    }
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("`{url}` carries whitespace"));
    }
    Ok(())
}

/// One `host.authz.public[]` entry: what anybody may do, declared and never journaled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicGrantRule {
    pub operations: Vec<String>,
    pub selector: Selector,
    pub resource_types: Vec<String>,
}

/// The `host` section's public grants, typed.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostAuth {
    pub public: Vec<PublicGrantRule>,
    /// The operations the grants were checked against, which class each one (HX-6).
    pub known: operations::Known,
}

impl HostAuth {
    /// The relaxations the public grants amount to: any grant is `authz.public`, and one naming a
    /// write operation is `authz.public_write` too. Published in the assurance block, so a
    /// deployment that lets anybody act says so where its posture is read.
    pub fn relaxations(&self) -> Vec<crate::assurance::Relaxation> {
        use crate::assurance::Relaxation;

        let mut in_force = Vec::new();
        if !self.public.is_empty() {
            in_force.push(Relaxation::AuthzPublic);
        }
        if self.public.iter().any(|grant| {
            grant
                .operations
                .iter()
                .any(|operation| self.known.class(operation) == Some(operations::Class::Write))
        }) {
            in_force.push(Relaxation::AuthzPublicWrite);
        }
        in_force
    }

    /// Refuses the first public grant `assurance` does not permit, naming its entry and the
    /// operation: from `production` upward a write operation (BUG-0318), under `regulated` any
    /// grant at all. Checked before anything binds, as every other relaxation is.
    pub fn check(&self, assurance: &crate::assurance::Assurance) -> Result<(), String> {
        use crate::assurance::Relaxation;

        for (position, grant) in self.public.iter().enumerate() {
            let at = format!("host.authz.public[{position}]");
            if !assurance.permits(Relaxation::AuthzPublic) {
                return Err(format!(
                    "{at} grants without a credential, which the `{}` assurance profile does not \
                    permit: `{}` is in force; every request names its principal, so remove the \
                    public grants and give the callers a credential",
                    assurance.profile(),
                    Relaxation::AuthzPublic.forbidden_by(),
                ));
            }
            if let Some(write) = grant
                .operations
                .iter()
                .find(|operation| self.known.class(operation) == Some(operations::Class::Write))
                && !assurance.permits(Relaxation::AuthzPublicWrite)
            {
                return Err(format!(
                    "{at}.operations names `{write}`, a write operation, which the `{}` assurance \
                    profile does not grant without a credential: `{}` is in force; give the \
                    callers a token, or state `assurance.profile: development` on a developer's \
                    machine",
                    assurance.profile(),
                    Relaxation::AuthzPublicWrite.forbidden_by(),
                ));
            }
        }
        Ok(())
    }
}

/// The authenticator of a deployment with no rules: nothing presented is anonymous, anything
/// presented is unmapped. The default every surface decides with, so a composition that forgot
/// its mapper is closed to credentials, never open to them.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoRules;

impl Authenticator for NoRules {
    fn authenticate(&self, presented: &Presented<'_>) -> Result<Actor, AccessDenial> {
        match (presented.peer, presented.bearer) {
            (None, None) => Ok(Actor::Anonymous),
            (Some(peer), _) => Ok(Actor::Unmapped {
                reason: format!(
                    "certificate sha256:{} presented to a deployment with no credential rule",
                    peer.fingerprint()
                ),
            }),
            (None, Some(_)) => Err(AccessDenial::unauthenticated(
                "this deployment accepts no bearer token",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_authority_contract::claims::SCOPE_TYPE;

    use super::*;

    /// A zone by a word, as the published grammar and its vectors name one.
    fn zone_of(plane: &str, tenant: Tenant, zone: &str) -> Resource {
        let text = format!("plane/{plane}/tenant/{tenant}/profile/native/zone/{zone}");
        Resource::parse(&text).expect("a zone")
    }

    /// A ledger by a word, as [`zone_of`].
    fn ledger_of(plane: &str, tenant: Tenant, zone: &str, ledger: &str) -> Resource {
        let text =
            format!("plane/{plane}/tenant/{tenant}/profile/native/zone/{zone}/ledger/{ledger}");
        Resource::parse(&text).expect("a ledger")
    }

    /// A zone and a ledger are named by their ids, which is what the text writes.
    #[test]
    fn a_resource_writes_the_ids_it_is_built_from() {
        const ZONE: &str = "01a00000-0000-7000-8000-00000000000a";
        const LEDGER: &str = "01a00000-0000-7000-8000-00000000000b";
        let zone = ZoneId::parse(ZONE).expect("a zone's id");
        let ledger = LedgerId::parse(LEDGER).expect("a ledger's id");
        assert_eq!(
            Resource::zone("control", Tenant::Platform, zone),
            zone_of("control", Tenant::Platform, ZONE)
        );
        assert_eq!(
            Resource::ledger("data", Tenant::Platform, zone, ledger),
            ledger_of("data", Tenant::Platform, ZONE, LEDGER)
        );
    }

    /// `req1-iam-community.md` Identities and permissions, Its own identity: what reads its own
    /// identity is no operation of the registry, no Plane's own, given by no permission or
    /// assignment and fitting no resource, so it allows nothing on any route; its element lies
    /// inside a tenant's principal's tenant.
    #[test]
    fn whoami_is_no_operation_and_allows_nothing() {
        assert!(!operations::is_registered(WHOAMI));
        assert_eq!(operations::plane_of(WHOAMI), None, "the Authority's name");
        assert!(
            Assignment::parse(
                &format!("{WHOAMI}@plane/authority"),
                &permguard_authority_contract::permissions::catalog().permissions
            )
            .is_err(),
            "no assignment gives it"
        );
        let tenant = Tenant::parse("platform").expect("a tenant");
        let element = AuthorizationDetail::own_identity(Some(tenant));
        assert_eq!(
            element.selector.to_string(),
            "plane/authority/tenant/platform"
        );
        assert!(contained(tenant, &element.selector));
        assert!(!operation_fits(WHOAMI, &element.selector));
        let workload = AuthorizationDetail::own_identity(None);
        assert_eq!(workload.selector.to_string(), "plane/authority");
        assert!(reads_only_its_own_identity(std::slice::from_ref(&workload)));
        let mut more = workload;
        more.actions.insert(operations::IDENTITIES_READ.to_owned());
        assert!(!reads_only_its_own_identity(&[more]));
        assert!(!reads_only_its_own_identity(&[]));
    }

    /// Where the Authority Plane's keys and lists are fetched (owner decision of 2026-11-15): over
    /// TLS on either transport, in the clear on either under `development` alone, and never a URL
    /// that carries credentials or names no host; the issuer stays an HTTP(S) URL.
    #[test]
    fn the_authority_endpoint_takes_either_transport_and_the_issuer_stays_http() {
        for url in ["https://authority:8443", "grpcs://authority:8443"] {
            assert!(check_authority_endpoint(url, false).is_ok(), "{url}");
        }
        for url in ["http://127.0.0.1:8443", "grpc://127.0.0.1:8443"] {
            assert!(check_authority_endpoint(url, true).is_ok(), "{url}");
            let refused = check_authority_endpoint(url, false).expect_err("in the clear");
            assert!(refused.contains("development"), "{refused}");
        }
        for url in [
            "ftp://authority",
            "authority:8443",
            "grpcs://",
            "grpcs://user:secret@authority:8443",
            "grpcs://authority:8443#x",
        ] {
            assert!(check_authority_endpoint(url, true).is_err(), "{url}");
        }
        assert!(check_service_url("grpcs://authority:8443", true).is_err());
        assert!(check_service_url("https://authority:8443", false).is_ok());
    }

    /// WP-11.6, `2-security/6` Grant coherence: each operation fits the selectors that contain a
    /// resource it applies to, and no other.
    #[test]
    fn a_grant_fits_only_where_its_operation_applies() {
        let fits = |operation: &str, selector: &str| {
            operation_fits(operation, &Selector::parse(selector).expect("a selector"))
        };
        for (operation, fitting, not) in [
            (
                operations::IDENTITIES_WRITE,
                vec!["plane/authority", "plane/authority/*"],
                vec!["plane/data/*", "host"],
            ),
            (
                operations::IDENTITY_READ,
                vec!["host", "host/*"],
                vec!["plane/control/*", "plane/authority"],
            ),
            (
                operations::AUDIT_READ,
                vec![
                    "host",
                    "plane/data/*",
                    "plane/control/tenant/platform/profile/native/zone/z",
                    "plane/authority",
                ],
                vec![],
            ),
            (operations::GC_MANAGE, vec!["plane/control/*"], vec!["host"]),
            (
                operations::MEMBERSHIP_READ,
                vec!["host", "plane/control/tenant/platform/*", "plane/data/*"],
                vec!["plane/authority", "plane/audit/*"],
            ),
            (
                operations::CATALOG_READ,
                vec![
                    "plane/control/*",
                    "plane/control/tenant/platform/profile/native/zone/billing/ledger/l",
                ],
                vec!["plane/data/*", "host"],
            ),
            (
                operations::DECISION_EVALUATE,
                vec![
                    "plane/data/*",
                    "plane/data/tenant/platform/profile/native/zone/billing/*",
                ],
                vec!["plane/control/*", "host/*", "plane/authority"],
            ),
        ] {
            for selector in fitting {
                assert!(fits(operation, selector), "{operation} on {selector}");
            }
            for selector in not {
                assert!(!fits(operation, selector), "{operation} on {selector}");
            }
        }
        assert!(!fits("nothing.registered", "host"));
    }

    /// WP-6.3c: the evidence reads' operation is registered, so a grant naming it is accepted at
    /// issue and loaded.
    #[test]
    fn evidence_read_is_a_registered_operation() {
        assert_eq!(operations::EVIDENCE_READ, "evidence.read");
        assert!(operations::is_registered(operations::EVIDENCE_READ));
        assert_eq!(
            operations::ALL
                .iter()
                .filter(|held| **held == operations::EVIDENCE_READ)
                .count(),
            1
        );
    }

    /// WP-7.8: the backup operations are registered, once each, as the command table names them.
    #[test]
    fn the_backup_operations_are_registered() {
        for (operation, name) in [
            (operations::BACKUP_MANAGE, "backup.manage"),
            (operations::BACKUP_READ, "backup.read"),
        ] {
            assert_eq!(operation, name);
            assert_eq!(
                operations::ALL
                    .iter()
                    .filter(|held| **held == operation)
                    .count(),
                1
            );
        }
    }

    /// The issuer of the tokens these tests' principals bear.
    const ISSUER: &str = "https://authority:8443";

    /// The workload `name` of the tenant `platform`.
    fn principal(name: &str) -> Principal {
        Principal::of_subject(
            ISSUER,
            &format!(
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/{name}"
            ),
        )
        .expect("a principal")
    }

    fn allow(name: &str, operation: &str, selector: &str, resource_type: &str) -> Allow {
        Allow {
            principal: principal(name),
            operation: operation.to_owned(),
            selector: Selector::parse(selector).expect("a selector"),
            resource_type: resource_type.to_owned(),
        }
    }

    #[test]
    fn resources_read_and_print_in_their_five_shapes_and_nothing_else() {
        for (text, resource_type) in [
            ("host", "host"),
            ("plane/control", "plane"),
            ("plane/audit/tenant/1048293746102938", "tenant"),
            ("plane/control/tenant/2000000000000099", "tenant"),
            (
                "plane/control/tenant/platform/profile/native/zone/z1",
                "zone",
            ),
            (
                "plane/data/tenant/platform/profile/native/zone/z1/ledger/l1",
                "ledger",
            ),
        ] {
            let resource = Resource::parse(text).expect("a resource");
            assert_eq!(resource.to_string(), text);
            assert_eq!(resource.resource_type(), resource_type);
        }
        for (text, reason) in [
            ("", Reason::Component),
            ("plane", Reason::Shape),
            ("zone/z1", Reason::Shape),
            ("plane/*/zone/z1", Reason::Component),
            ("plane/con trol", Reason::Component),
            ("host/", Reason::Component),
            ("plane/control/zone/z1", Reason::TenantRequired),
            ("plane/data/zone/z1/ledger/l1", Reason::TenantRequired),
            (
                "plane/control/tenant/platform/zone/z1",
                Reason::ProfileRequired,
            ),
            ("plane/control/tenant/Application", Reason::Tenant),
            ("plane/control/tenant/app", Reason::Tenant),
            (
                "plane/control/tenant/platform/profile/iam/zone/z1",
                Reason::ProfileOther,
            ),
            (
                "plane/control/tenant/platform/profile",
                Reason::ProfileOther,
            ),
            (
                "plane/control/tenant/platform/profile/native",
                Reason::ProfileAlone,
            ),
            (
                "plane/audit/tenant/platform/profile/native/zone/z1",
                Reason::ProfileNotHere,
            ),
            (
                "plane/authority/tenant/platform/zone/z1",
                Reason::ProfileNotHere,
            ),
            (
                "plane/control/tenant/platform/profile/native/zone/z1/ledger",
                Reason::Shape,
            ),
            (
                "plane/control/tenant/platform/profile/native/zone/z1/ledger/l1/ref/main",
                Reason::Shape,
            ),
        ] {
            let refused = Resource::parse(text).expect_err(text);
            assert_eq!(refused.reason(), reason, "{text}");
            assert_eq!(refused.code(), codes::common::INVALID_ARGUMENT, "{text}");
        }
    }

    #[test]
    fn a_selector_contains_its_prefix_and_its_descendants_only_when_it_says_so() {
        let exact = Selector::parse("plane/control/tenant/platform/profile/native/zone/z1")
            .expect("a selector");
        let under = Selector::parse("plane/control/tenant/platform/profile/native/zone/z1/*")
            .expect("a selector");
        let zone = zone_of("control", Tenant::Platform, "z1");
        let ledger = ledger_of("control", Tenant::Platform, "z1", "l1");
        let other = zone_of("control", Tenant::Platform, "z10");
        assert!(exact.contains(&zone));
        assert!(!exact.contains(&ledger));
        assert!(under.contains(&zone));
        assert!(under.contains(&ledger));
        assert!(!under.contains(&other), "component-aligned, not textual");
        assert!(!under.contains(&zone_of("data", Tenant::Platform, "z1")));
        assert_eq!(
            under.to_string(),
            "plane/control/tenant/platform/profile/native/zone/z1/*"
        );
        assert!(
            Selector::parse("plane/control/tenant/platform/profile/native/zone/*").is_err(),
            "diagonal"
        );
        assert!(Selector::parse("plane/control/*/*").is_err());
        assert!(
            !Selector::parse("host/*")
                .expect("a selector")
                .contains(&Resource::plane("data")),
            "nothing lies under the Host in the tree"
        );
    }

    fn selector(text: &str) -> Selector {
        Selector::parse(text).expect("a selector")
    }

    /// Every form of a selector reads and prints back, and a refused one is `invalid_selector`.
    #[test]
    fn selectors_read_and_print_in_their_forms() {
        for text in [
            "host",
            "host/*",
            "plane/control",
            "plane/control/*",
            "plane/authority",
            "plane/authority/tenant/platform",
            "plane/authority/tenant/*",
            "plane/data/tenant/*",
            "plane/audit/tenant/platform/*",
            "plane/control/tenant/platform/*",
            "plane/control/tenant/platform/profile/native/*",
            "plane/data/tenant/platform/profile/native/zone/z1/*",
            "plane/data/tenant/platform/profile/native/zone/z1/ledger/l1",
        ] {
            assert_eq!(selector(text).to_string(), text);
        }
        for (text, reason) in [
            ("plane/control/zone/z1/*", Reason::TenantRequired),
            (
                "plane/control/tenant/platform/zone/z1/*",
                Reason::ProfileRequired,
            ),
            (
                "plane/control/tenant/platform/profile/*",
                Reason::ProfileOther,
            ),
            (
                "plane/control/tenant/platform/profile/iam/*",
                Reason::ProfileOther,
            ),
            (
                "plane/control/tenant/platform/profile/native",
                Reason::ProfileAlone,
            ),
            (
                "plane/audit/tenant/platform/profile/native/*",
                Reason::ProfileNotHere,
            ),
            (
                "plane/authority/tenant/platform/*",
                Reason::AuthorityTenantWildcard,
            ),
            ("plane/control/tenant/*/profile/native/*", Reason::Component),
            ("plane/control/*/*", Reason::Component),
            (
                "plane/control/tenant/platform/profile/native/zone/*",
                Reason::Shape,
            ),
        ] {
            let refused = Selector::parse(text).expect_err(text);
            assert_eq!(refused.reason(), reason, "{text}");
            assert_eq!(refused.code(), codes::host::INVALID_SELECTOR, "{text}");
        }
    }

    /// Segment by segment: a selector that names a profile covers only that profile's resources,
    /// an administrative one stops above the profile, and `plane/authority` alone covers its
    /// tenants.
    #[test]
    fn a_selector_covers_segment_by_segment() {
        let tenant = Resource::plane_tenant("control", Tenant::Platform);
        let zone = zone_of("control", Tenant::Platform, "z1");
        let ledger = ledger_of("control", Tenant::Platform, "z1", "l1");
        let account = Tenant::parse("1048293746102938").expect("an Account ID");
        let account_zone = zone_of("control", account, "z1");

        let native = selector("plane/control/tenant/platform/profile/native/*");
        assert!(native.contains(&zone) && native.contains(&ledger));
        assert!(
            !native.contains(&tenant),
            "the tenant itself is above the profile"
        );
        assert!(!native.contains(&account_zone));
        assert!(!native.contains(&zone_of("data", Tenant::Platform, "z1")));

        let administrative = selector("plane/control/tenant/platform/*");
        assert!(administrative.contains(&tenant));
        assert!(administrative.contains(&zone) && administrative.contains(&ledger));
        assert!(administrative.covers(&native));
        assert!(!native.covers(&administrative));

        let every = selector("plane/control/tenant/*");
        assert!(every.contains(&tenant) && every.contains(&zone));
        assert!(
            every.contains(&account_zone),
            "every tenant, `platform` and an Account ID alike (D-009)"
        );
        assert!(!every.contains(&Resource::plane("control")));
        assert!(every.covers(&native) && every.covers(&administrative));
        assert!(every.covers(&selector("plane/control/tenant/1048293746102938/*")));

        let authority = selector("plane/authority");
        assert!(authority.contains(&Resource::plane("authority")));
        assert!(authority.contains(&Resource::plane_tenant("authority", Tenant::Platform)));
        assert!(authority.covers(&selector("plane/authority/tenant/platform")));
        assert!(
            !selector("plane/control").contains(&tenant),
            "an exact selector descends nowhere else"
        );
    }

    /// Two selectors overlap when one resource is covered by both, whichever is asked.
    #[test]
    fn two_selectors_overlap_only_on_a_resource_both_cover() {
        let pairs = [
            (
                "plane/control/tenant/platform/*",
                "plane/control/tenant/platform/profile/native/zone/z1/*",
                true,
            ),
            (
                "plane/control/tenant/platform/profile/native/*",
                "plane/control/tenant/platform",
                false,
            ),
            (
                "plane/control/tenant/platform/profile/native/*",
                "plane/control/tenant/platform/profile/native/zone/z1",
                true,
            ),
            (
                "plane/control/tenant/*",
                "plane/control/tenant/1048293746102938/*",
                true,
            ),
            ("plane/control/tenant/*", "plane/control/*", true),
            (
                "plane/control/tenant/*",
                "plane/control/tenant/platform/profile/native/*",
                true,
            ),
            ("plane/authority", "plane/authority/tenant/platform", true),
            ("plane/data/*", "plane/control/*", false),
            (
                "plane/control/tenant/platform/profile/native/zone/z1/*",
                "plane/control/tenant/platform/profile/native/zone/z2/*",
                false,
            ),
        ];
        for (left, right, overlap) in pairs {
            assert_eq!(
                selector(left).overlaps(&selector(right)),
                overlap,
                "{left} and {right}"
            );
            assert_eq!(
                selector(right).overlaps(&selector(left)),
                overlap,
                "{right} and {left}"
            );
        }
    }

    /// Tenant containment: compared on the typed tenant, a `*` at or before the tenant and a
    /// selector that names no tenant outside every single one.
    #[test]
    fn containment_reads_the_tenant_segment_by_segment() {
        for inside in [
            "plane/control/tenant/platform/*",
            "plane/control/tenant/platform/profile/native/*",
            "plane/data/tenant/platform/profile/native/zone/z1/*",
            "plane/authority/tenant/platform",
            "plane/audit/tenant/platform/*",
        ] {
            assert!(contained(Tenant::Platform, &selector(inside)), "{inside}");
        }
        for outside in [
            "plane/control/*",
            "plane/data/tenant/*",
            "plane/authority",
            "host",
            "plane/control/tenant/1048293746102938/*",
            "plane/control/tenant/2000000000000099/*",
        ] {
            assert!(
                !contained(Tenant::Platform, &selector(outside)),
                "{outside}"
            );
        }
    }

    /// The element of the token: exactly `type`, `selector` and `actions`; another `type`, another
    /// field, a selector that does not read or no action is refused.
    #[test]
    fn an_authorization_detail_is_exactly_type_selector_and_actions() {
        let detail = AuthorizationDetail {
            selector: selector("plane/control/tenant/platform/profile/native/*"),
            actions: ["catalog.read", "catalog.write"].map(str::to_owned).into(),
        };
        let written = serde_norway::to_string(&detail).expect("written");
        assert!(written.contains(SCOPE_TYPE), "{written}");
        assert!(!written.contains("role"), "{written}");
        let read: AuthorizationDetail = serde_norway::from_str(&written).expect("read back");
        assert_eq!(read, detail);
        for refused in [
            "{type: other, selector: plane/control/*, actions: [catalog.read]}".to_owned(),
            format!(
                "{{type: '{SCOPE_TYPE}', selector: plane/control/*, actions: [catalog.read], role: x}}"
            ),
            format!(
                "{{type: '{SCOPE_TYPE}', selector: plane/control/zone/z/*, actions: [catalog.read]}}"
            ),
            format!("{{type: '{SCOPE_TYPE}', selector: plane/control/*, actions: []}}"),
            "{selector: plane/control/*, actions: [catalog.read]}".to_owned(),
        ] {
            assert!(
                serde_norway::from_str::<AuthorizationDetail>(&refused).is_err(),
                "{refused}"
            );
        }
        let zone = zone_of("control", Tenant::Platform, "z1");
        assert!(detail.covers("catalog.write", &zone));
        assert!(!detail.covers("policy.push", &zone));
        assert!(!detail.covers(
            "catalog.read",
            &Resource::plane_tenant("control", Tenant::Platform)
        ));
    }

    /// Every registered operation has a reach, the Partitions and tenants table's.
    #[test]
    fn every_registered_operation_reaches_the_platform_a_zone_or_a_membership() {
        use operations::Reach;
        for operation in operations::ALL {
            assert!(operations::reach(operation).is_some(), "{operation}");
        }
        for (operation, reach) in [
            (operations::ZONES_WRITE, Reach::Platform),
            (operations::TENANTS_FENCE, Reach::Platform),
            (operations::INVENTORY_READ, Reach::Platform),
            (operations::GC_MANAGE, Reach::Platform),
            (operations::AUDIT_READ, Reach::Zone),
            (operations::EVIDENCE_READ, Reach::Zone),
            (operations::MEMBERS_JOIN, Reach::Member),
            (operations::POLICY_MIRROR, Reach::Member),
            (operations::INVENTORY_REPORT, Reach::Member),
        ] {
            assert_eq!(operations::reach(operation), Some(reach), "{operation}");
        }
        for administrative in [
            operations::IDENTITIES_READ,
            operations::IDENTITIES_WRITE,
            operations::IDENTITY_SOURCES_READ,
            operations::IDENTITY_SOURCES_WRITE,
            operations::PERMISSIONS_READ,
            operations::TENANTS_FENCE,
        ] {
            assert_eq!(
                operations::class(administrative),
                Some(operations::Class::Administrative),
                "{administrative}"
            );
        }
        for not_administrative in [
            operations::MEMBERS_GRANT,
            operations::MEMBERS_APPROVE,
            operations::MEMBERS_REVOKE,
            operations::ZONES_WRITE,
        ] {
            assert!(
                !operations::never_public(not_administrative),
                "{not_administrative}"
            );
        }
    }

    #[test]
    fn a_principal_is_typed_and_its_subject_is_exact_and_bounded() {
        assert_eq!(
            principal("billing").to_string(),
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing"
        );
        assert_eq!(principal("billing").issuer(), Some(ISSUER));
        // Every caller has an identifier: any other subject is refused.
        for refused in [
            "urn:billing",
            "",
            "billing",
            "permguard://ACME.com/global/eu-west-1/host/x",
        ] {
            let refused = Principal::of_subject(ISSUER, refused).expect_err("not an identifier");
            assert_eq!(refused.code(), codes::common::INVALID_ARGUMENT);
        }
        assert!(Principal::Anonymous.is_anonymous());
        assert_eq!(Principal::Anonymous.to_string(), "anonymous");
        assert_eq!(Principal::Offline.to_string(), "cli");
        assert_eq!(Principal::Offline.issuer(), None);
        let bootstrap = Principal::bootstrap(&"ab".repeat(32)).expect("a fingerprint");
        assert_eq!(
            bootstrap.to_string(),
            format!("cert:sha256:{}", "ab".repeat(32))
        );
        for refused in ["ab", &"AB".repeat(32), &"zz".repeat(32)] {
            assert!(Principal::bootstrap(refused).is_err(), "{refused}");
        }
    }

    /// A principal is the pair (`iss`, `sub`): the same subject under two Authority Planes names
    /// two principals.
    #[test]
    fn the_same_subject_under_two_issuers_is_two_principals() {
        let lucia = PermguardId::parse(
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia",
        )
        .expect("an identifier");
        let here = Principal::identified(ISSUER, lucia.clone());
        let there = Principal::identified("https://elsewhere:8443", lucia.clone());
        assert_ne!(here, there);
        assert_eq!(here.to_string(), there.to_string(), "one subject");
        assert_eq!(here.issuer(), Some(ISSUER));
    }

    #[test]
    fn authorize_is_deny_by_default_and_matches_principal_operation_selector_and_type() {
        let set = AllowSet::new(
            vec![
                allow(
                    "billing",
                    "catalog.read",
                    "plane/control/tenant/platform/profile/native/zone/billing/*",
                    "*",
                ),
                allow("ops", "catalog.write", "plane/control", "plane"),
            ],
            7,
        );
        let billing = principal("billing");
        let people = zone_of("control", Tenant::Platform, "people");
        let own = ledger_of("control", Tenant::Platform, "billing", "main");
        assert!(set.permits(&billing, "catalog.read", &own));
        assert!(!set.permits(&billing, "catalog.read", &people), "F-22");
        assert!(
            !set.permits(&billing, "catalog.write", &own),
            "another operation"
        );
        assert!(!set.permits(&principal("people"), "catalog.read", &own));
        let ops = principal("ops");
        assert!(set.permits(&ops, "catalog.write", &Resource::plane("control")));
        assert!(
            !set.permits(&ops, "catalog.write", &people),
            "an exact selector does not descend"
        );
        assert!(
            !set.permits(&principal("anonymous"), "catalog.read", &own),
            "nothing granted is nothing allowed"
        );
        assert_eq!(set.revision(), 7);
    }

    #[test]
    fn the_two_stage_rule_reads_anywhere_under_and_whole() {
        let set = AllowSet::new(
            vec![
                allow(
                    "billing",
                    "catalog.read",
                    "plane/control/tenant/platform/profile/native/zone/billing/*",
                    "*",
                ),
                allow("auditor", "catalog.read", "plane/control/*", "*"),
                allow("typed", "catalog.read", "plane/control/*", "zone"),
            ],
            1,
        );
        let plane = Resource::plane("control");
        assert!(set.permits_anywhere_under(&principal("billing"), "catalog.read", &plane));
        assert!(!set.permits_anywhere_under(&principal("billing"), "catalog.write", &plane));
        assert!(!set.permits_anywhere_under(
            &principal("billing"),
            "catalog.read",
            &Resource::plane("data")
        ));
        assert!(!set.permits_whole(&principal("billing"), "catalog.read", &plane));
        assert!(set.permits_whole(&principal("auditor"), "catalog.read", &plane));
        assert!(
            !set.permits_whole(&principal("typed"), "catalog.read", &plane),
            "a typed allow does not cover every type"
        );
        assert!(set.permits_anywhere_under(
            &principal("auditor"),
            "catalog.read",
            &zone_of("control", Tenant::Platform, "anything")
        ));
    }

    /// BUG-0392: the first stage reads an allow's type as `permits` does. An allow of `plane` on
    /// `plane/control/*` reaches the Plane and nothing under a zone; one of `zone` reaches a
    /// zone and nothing under a ledger; one of `ledger` reaches the ledgers under a zone; one on a
    /// single ledger reaches it from its zone only when its type is the ledger's.
    #[test]
    fn the_first_stage_reads_the_type_of_an_allow() {
        let set = AllowSet::new(
            vec![
                allow("planes", "catalog.read", "plane/control/*", "plane"),
                allow("zones", "catalog.read", "plane/control/*", "zone"),
                allow("ledgers", "catalog.read", "plane/control/*", "ledger"),
                allow(
                    "one",
                    "catalog.read",
                    "plane/control/tenant/platform/profile/native/zone/z/ledger/l",
                    "ledger",
                ),
                allow(
                    "wrong",
                    "catalog.read",
                    "plane/control/tenant/platform/profile/native/zone/z/ledger/l",
                    "zone",
                ),
            ],
            1,
        );
        let plane = Resource::plane("control");
        let zone = zone_of("control", Tenant::Platform, "z");
        let ledger = ledger_of("control", Tenant::Platform, "z", "l");
        let reaches = |who: &str, scope: &Resource| {
            set.permits_anywhere_under(&principal(who), "catalog.read", scope)
        };
        assert!(reaches("planes", &plane));
        assert!(!reaches("planes", &zone), "a zone holds no Plane");
        assert!(reaches("zones", &plane));
        assert!(reaches("zones", &zone));
        assert!(!reaches("zones", &ledger), "a ledger holds no zone");
        assert!(reaches("ledgers", &zone));
        assert!(reaches("ledgers", &ledger));
        assert!(reaches("one", &plane));
        assert!(reaches("one", &zone));
        assert!(!reaches("wrong", &zone), "the ledger it selects is no zone");
        assert!(!reaches("wrong", &plane));
    }

    #[test]
    fn an_actor_answers_401_for_nobody_and_403_for_somebody() {
        let somebody = Actor::Authenticated(ActorContext::new(
            Principal::bootstrap(&"ab".repeat(32)).expect("a fingerprint"),
            Authentication::Certificate,
            Some("CN=billing".to_owned()),
        ));
        assert_eq!(somebody.without_grant().http_status(), 403);
        assert_eq!(Actor::Anonymous.without_grant().http_status(), 401);
        let unmapped = Actor::Unmapped {
            reason: "certificate sha256:ab".to_owned(),
        };
        assert_eq!(unmapped.without_grant().http_status(), 401);
        let refused = somebody.without_grant_for("identities.read");
        assert_eq!(refused.http_status(), 403);
        assert_eq!(
            refused.message(),
            format!(
                "`cert:sha256:{}` holds no grant for `identities.read` on the resource asked",
                "ab".repeat(32)
            )
        );
        assert_eq!(
            Actor::Anonymous
                .without_grant_for("identities.read")
                .http_status(),
            401
        );
        assert!(unmapped.principal().is_err(), "never a principal");
        assert_eq!(
            Actor::Anonymous.principal().expect("anonymous"),
            Principal::Anonymous
        );
        assert_eq!(somebody.label(), "CN=billing", "the display is for the log");
    }

    /// CL Core: what the log names of a principal carries its issuer beside its identifier, and
    /// the audit event its own field for it; a principal no token named has no issuer.
    #[test]
    fn a_principal_is_named_with_its_issuer_in_the_log_and_the_audit() {
        let lucia = Principal::of_subject(
            "https://ap.acme.com:8443",
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia",
        )
        .expect("an identifier");
        let actor = Actor::Authenticated(ActorContext::new(
            lucia.clone(),
            Authentication::AccessToken,
            None,
        ));
        assert_eq!(
            actor.label(),
            "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/lucia \
             (issuer https://ap.acme.com:8443)"
        );
        let subject = lucia.to_string();
        let event = crate::AuditEvent::new("zone.created", crate::Subject::Principal(&subject))
            .issued_by(lucia.issuer());
        assert_eq!(event.issuer(), Some("https://ap.acme.com:8443"));
        assert_eq!(
            event.subject().value(),
            Some(subject.as_str()),
            "the identifier stays the subject, the issuer its own field"
        );
        let bootstrap = Principal::bootstrap(&"ab".repeat(32)).expect("a fingerprint");
        assert_eq!(bootstrap.issuer(), None, "no token named it");
        let label = Actor::Authenticated(ActorContext::new(
            bootstrap,
            Authentication::Certificate,
            None,
        ))
        .label();
        assert_eq!(label, format!("cert:sha256:{}", "ab".repeat(32)));
    }

    #[test]
    fn no_rules_is_anonymous_for_nobody_and_closed_to_every_credential() {
        let peer = crate::PeerIdentity::new("CN=x", None, "ab", "01");
        assert_eq!(
            NoRules
                .authenticate(&Presented::new(None, None))
                .expect("answers"),
            Actor::Anonymous
        );
        assert!(matches!(
            NoRules
                .authenticate(&Presented::new(Some(&peer), None))
                .expect("answers"),
            Actor::Unmapped { .. }
        ));
        assert!(
            NoRules
                .authenticate(&Presented::new(None, Some("token")))
                .is_err()
        );
    }

    /// Step 7 of `2-security/8` Verifying a token: a token permits exactly what one of its scopes
    /// names, an operation on a resource its selector contains, and nothing else.
    #[test]
    fn a_token_permits_only_what_its_scopes_name() {
        let scope = |operations: &[&str], selector: &str| AuthorizationDetail {
            actions: operations.iter().map(|op| (*op).to_owned()).collect(),
            selector: Selector::parse(selector).expect("a selector"),
        };
        let grant = TokenGrant {
            tenant: None,
            expires_at: u64::MAX,
            degraded: false,
            audience: "permguard".to_owned(),
            confirmation: Confirmation::Key("jkt".to_owned()),
            details: vec![
                scope(
                    &[operations::DECISION_EVALUATE, operations::EVENT_SUBMIT],
                    "plane/data/tenant/platform/profile/native/zone/z/*",
                ),
                scope(&[operations::KEYS_READ, operations::BACKUP_MANAGE], "host"),
                scope(&[operations::IDENTITIES_READ], "plane/authority"),
            ],
            jti: "j".to_owned(),
            list_uri: "u".to_owned(),
            list_iat: 1,
            list_digest: [0; 32],
            list_index: 0,
        };
        let ledger = ledger_of("data", Tenant::Platform, "z", "l");
        let other = ledger_of("data", Tenant::Platform, "y", "l");
        let data = Resource::plane("data");

        assert!(grant.permits(operations::DECISION_EVALUATE, &ledger));
        assert!(grant.permits(operations::EVENT_SUBMIT, &ledger));
        assert!(
            !grant.permits(operations::DECISION_EVALUATE, &other),
            "another zone"
        );
        assert!(grant.permits_anywhere_under(operations::DECISION_EVALUATE, &data));
        assert!(
            !grant.permits_whole(operations::DECISION_EVALUATE, &data),
            "one zone only"
        );
        assert!(grant.permits(operations::KEYS_READ, &Resource::Host));
        assert!(grant.permits(operations::BACKUP_MANAGE, &Resource::Host));
        assert!(
            !grant.permits(operations::KEYS_READ, &data),
            "the scope is the Host alone"
        );
        assert!(grant.permits(operations::IDENTITIES_READ, &Resource::plane("authority")));
        assert!(!grant.permits(operations::IDENTITIES_WRITE, &Resource::plane("authority")));
        assert!(!grant.permits(operations::CATALOG_READ, &Resource::plane("control")));
        assert_eq!(
            grant.actions().len(),
            5,
            "every operation of every scope, once"
        );
    }

    /// Roles, Tasks are operations: a task's operation is held on its selector only when one
    /// element holds it with a selector covering the task's whole, elements never joined, and
    /// never by a degraded Plane.
    #[test]
    fn a_task_operation_is_held_only_by_one_element_covering_the_task_selector() {
        let zone = "plane/control/tenant/platform/profile/native/zone/z/*";
        let element = |operations: &[&str], selector: &str| AuthorizationDetail {
            actions: operations.iter().map(|op| (*op).to_owned()).collect(),
            selector: Selector::parse(selector).expect("a selector"),
        };
        let grant = |details: Vec<AuthorizationDetail>| TokenGrant {
            tenant: None,
            expires_at: u64::MAX,
            degraded: false,
            audience: "permguard".to_owned(),
            confirmation: Confirmation::Key("jkt".to_owned()),
            details,
            jti: "j".to_owned(),
            list_uri: "u".to_owned(),
            list_iat: 1,
            list_digest: [0; 32],
            list_index: 0,
        };
        let task = Selector::parse(zone).expect("a selector");
        let member = grant(vec![element(
            &[operations::MEMBERS_JOIN, operations::POLICY_MIRROR],
            zone,
        )]);
        assert_eq!(
            member.check_selector(operations::POLICY_MIRROR, &task),
            Ok(())
        );
        assert_eq!(
            member.check_selector(operations::ZONE_SECRETS, &task),
            Err(TokenRefusal::NotGranted),
            "an operation the token does not hold"
        );
        let wider =
            Selector::parse("plane/control/tenant/platform/profile/native/*").expect("a selector");
        assert_eq!(
            member.check_selector(operations::POLICY_MIRROR, &wider),
            Err(TokenRefusal::NotGranted),
            "a task selecting more than the element covers"
        );
        let split = grant(vec![
            element(&[operations::POLICY_MIRROR], "plane/data/*"),
            element(&[operations::MEMBERS_JOIN], zone),
        ]);
        assert_eq!(
            split.check_selector(operations::POLICY_MIRROR, &task),
            Err(TokenRefusal::NotGranted),
            "the operation on one element, the selector on another"
        );
        let degraded = TokenGrant {
            degraded: true,
            ..member.clone()
        };
        assert_eq!(
            degraded.check_selector(operations::POLICY_MIRROR, &task),
            Err(TokenRefusal::Degraded)
        );
    }

    /// D-007: a record that names no tenant, an administrator's without a zone among them, names
    /// `host` or `plane/<plane>` and is filed under `platform`; filed there, it is still read by no
    /// principal of type `application` of `platform`, whose `audit.read` on its tenant reaches the
    /// tenant's records alone.
    #[test]
    fn a_record_without_a_tenant_is_platform_s_and_no_application_type_reads_it() {
        let account = Tenant::parse("1048293746102938").expect("an Account ID");
        for (resource, filed) in [
            (Resource::host(), Tenant::Platform),
            (Resource::plane("audit"), Tenant::Platform),
            (
                Resource::plane_tenant("audit", Tenant::Platform),
                Tenant::Platform,
            ),
            (Resource::plane_tenant("audit", account), account),
            (zone_of("control", account, "z"), account),
        ] {
            assert_eq!(resource.filed_under(), filed, "{resource}");
        }
        let reader = |r#type: TenantType| TokenGrant {
            tenant: Some(TenantClaim {
                id: Tenant::Platform,
                r#type,
            }),
            expires_at: u64::MAX,
            degraded: false,
            audience: "permguard".to_owned(),
            confirmation: Confirmation::Key("jkt".to_owned()),
            details: vec![AuthorizationDetail {
                actions: BTreeSet::from([operations::AUDIT_READ.to_owned()]),
                selector: Selector::parse("plane/audit/*").expect("a selector"),
            }],
            jti: "j".to_owned(),
            list_uri: "u".to_owned(),
            list_iat: 1,
            list_digest: [0; 32],
            list_index: 0,
        };
        let application = reader(TenantType::Application);
        let administration = reader(TenantType::Administration);
        let own = Resource::plane_tenant("audit", Tenant::Platform);
        assert_eq!(application.check(operations::AUDIT_READ, &own), Ok(()));
        assert_eq!(
            application.check(operations::AUDIT_READ, &Resource::plane("audit")),
            Err(TokenRefusal::OutsideTenant),
            "an administrator's record without a zone"
        );
        assert_eq!(
            administration.check(operations::AUDIT_READ, &Resource::plane("audit")),
            Ok(())
        );
    }

    /// `2-security/6` Scope coherence: the Authority Plane's operations fit `plane/authority`
    /// alone, and a per-Host operation reaches the Host's own resources, never an evaluation.
    #[test]
    fn the_authority_operations_fit_the_authority_plane_alone() {
        let authority = Selector::exactly(Resource::plane("authority"));
        for operation in [
            operations::IDENTITIES_READ,
            operations::IDENTITIES_WRITE,
            operations::TOKENS_READ,
            operations::TOKENS_REVOKE,
        ] {
            assert!(operation_fits(operation, &authority), "{operation}");
            assert!(!operation_fits(
                operation,
                &Selector::exactly(Resource::Host)
            ));
            assert!(!operation_fits(
                operation,
                &Selector::parse("plane/data/*").expect("a selector")
            ));
        }
        assert!(per_host_reach(operations::KEYS_READ, &Resource::Host));
        assert!(per_host_reach(
            operations::GC_MANAGE,
            &Resource::plane("data")
        ));
        assert!(!per_host_reach(
            operations::DECISION_EVALUATE,
            &Resource::plane("data")
        ));
        assert!(!per_host_reach(
            operations::IDENTITIES_WRITE,
            &Resource::plane("authority")
        ));
    }
}

/// A selector covers another when everything the other selects it selects too (BUG-0339).
#[test]
fn a_selector_covers_what_it_selects_whole() {
    let selector = |text: &str| Selector::parse(text).unwrap_or_else(|_| unreachable!("{text}"));
    let data = selector("plane/data/*");
    assert!(data.covers(&selector("plane/data/*")));
    assert!(data.covers(&selector(
        "plane/data/tenant/platform/profile/native/zone/z/*"
    )));
    assert!(data.covers(&selector(
        "plane/data/tenant/platform/profile/native/zone/z"
    )));
    assert!(data.covers(&selector("plane/data")));
    assert!(!data.covers(&selector("plane/control/*")));
    let zone = selector("plane/data/tenant/platform/profile/native/zone/z/*");
    assert!(
        !zone.covers(&data),
        "a narrower selector does not cover a wider one"
    );
    assert!(!zone.covers(&selector(
        "plane/data/tenant/platform/profile/native/zone/other/*"
    )));
    let exact = selector("plane/data/tenant/platform/profile/native/zone/z");
    assert!(exact.covers(&selector(
        "plane/data/tenant/platform/profile/native/zone/z"
    )));
    assert!(
        !exact.covers(&zone),
        "an exact selector covers nothing below it"
    );
}

#[cfg(test)]
mod public_grant_tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::assurance::{Assurance, AssuranceProfile, Relaxation};

    fn grants(operations: &[&[&str]]) -> HostAuth {
        HostAuth {
            public: operations
                .iter()
                .map(|names| PublicGrantRule {
                    operations: names.iter().map(|name| (*name).to_owned()).collect(),
                    selector: Selector::parse("plane/control/*").expect("a selector"),
                    resource_types: vec![resource_types::ANY.to_owned()],
                })
                .collect(),
            known: operations::Known::default(),
        }
    }

    /// Every registered operation has a class, so a new one cannot reach a public grant by a
    /// default nobody chose.
    #[test]
    fn test_every_registered_operation_is_classified() {
        for operation in operations::ALL {
            assert!(operations::class(operation).is_some(), "{operation}");
        }
        assert_eq!(operations::class("catalog.delete"), None);
        for administrative in [
            operations::IDENTITY_ADMIN,
            operations::KEYS_ADMIN,
            operations::MEMBERSHIP_ADMIN,
            operations::BACKUP_MANAGE,
            operations::GC_MANAGE,
        ] {
            assert!(operations::never_public(administrative), "{administrative}");
        }
        for writes in [
            operations::CATALOG_WRITE,
            operations::POLICY_PUSH,
            operations::EVENT_SUBMIT,
        ] {
            assert_eq!(operations::class(writes), Some(operations::Class::Write));
        }
    }

    /// A public write is a development relaxation (BUG-0318): refused from `production` upward,
    /// with the entry and the operation named; any public grant is refused under `regulated`.
    #[test]
    fn test_a_public_write_is_refused_from_production_and_any_public_grant_under_regulated() {
        let reads = grants(&[&[operations::CATALOG_READ, operations::DECISION_EVALUATE]]);
        let writes = grants(&[
            &[operations::CATALOG_READ],
            &[operations::CATALOG_READ, operations::POLICY_PUSH],
        ]);
        let development = Assurance::new(AssuranceProfile::Development, []);
        let production = Assurance::new(AssuranceProfile::Production, []);
        let regulated = Assurance::new(AssuranceProfile::Regulated, []);

        writes.check(&development).expect("development permits it");
        let refused = writes
            .check(&production)
            .expect_err("production refuses it");
        assert!(
            refused.contains("host.authz.public[1]")
                && refused.contains("policy.push")
                && refused.contains("authz.public_read_only"),
            "{refused}"
        );
        reads
            .check(&production)
            .expect("production permits a public read");
        let refused = reads.check(&regulated).expect_err("regulated refuses it");
        assert!(
            refused.contains("host.authz.public[0]") && refused.contains("authz.public_none"),
            "{refused}"
        );
        HostAuth::default()
            .check(&regulated)
            .expect("no public grant is no relaxation");
        // A deployment that adds the control above its profile gets its refusal.
        let ratcheted = Assurance::new(
            AssuranceProfile::Development,
            [crate::assurance::Control::AuthzPublicReadOnly],
        );
        assert!(writes.check(&ratcheted).is_err());
    }

    /// What the grants amount to is published: any grant, and a write among them.
    #[test]
    fn test_the_public_grants_name_their_relaxations() {
        assert!(HostAuth::default().relaxations().is_empty());
        assert_eq!(
            grants(&[&[operations::CATALOG_READ]]).relaxations(),
            vec![Relaxation::AuthzPublic]
        );
        assert_eq!(
            grants(&[&[operations::EVENT_SUBMIT]]).relaxations(),
            vec![Relaxation::AuthzPublic, Relaxation::AuthzPublicWrite]
        );
    }

    const EDGE_READ: operations::PlaneOperation =
        operations::PlaneOperation::new("edge.rules.read", operations::Class::Read);
    const EDGE_WRITE: operations::PlaneOperation =
        operations::PlaneOperation::new("edge.rules.write", operations::Class::Write);
    const EDGE_ADMIN: operations::PlaneOperation =
        operations::PlaneOperation::new("edge.keys.admin", operations::Class::Administrative);

    /// HX-6: an operation of a Plane's own is named under a Plane that is neither the Host, a
    /// first-party Plane nor the first segment of a registered operation.
    #[test]
    fn test_an_operation_of_a_plane_s_own_is_named_under_it_and_under_nothing_reserved() {
        assert_eq!(operations::plane_of("edge.rules.write"), Some("edge"));
        assert_eq!(operations::plane_of("reme2.match_fired"), Some("reme2"));
        for refused in [
            operations::CATALOG_READ,
            "catalog.delete",
            "audit.export",
            "host.reboot",
            "authority.mint",
            "control.x",
            "data.x",
            "edge",
            "edge.",
            "edge.rules.",
            ".rules",
            "Edge.rules",
            "2edge.rules",
            "edge.Rules",
            "edge.rules write",
            "edge/rules.write",
        ] {
            assert_eq!(operations::plane_of(refused), None, "{refused}");
        }
        assert_eq!(
            operations::plane_of(&format!("edge.{}", "r".repeat(124))),
            None,
            "past 128 bytes"
        );
    }

    /// HX-6: a Plane's own operation fits under that Plane alone, never the Host, another Plane or
    /// a first-party one.
    #[test]
    fn test_an_operation_of_a_plane_s_own_fits_under_that_plane_alone() {
        let fits = |selector: &str| {
            operation_fits(
                EDGE_WRITE.name,
                &Selector::parse(selector).expect("a selector"),
            )
        };
        assert!(fits("plane/edge"));
        assert!(fits("plane/edge/*"));
        assert!(fits("plane/edge/tenant/platform/*"));
        assert!(!fits("host"));
        assert!(!fits("host/*"));
        assert!(!fits("plane/data/*"));
        assert!(!fits("plane/edgeway/*"));
        assert!(!operation_fits(
            "catalog.delete",
            &Selector::parse("plane/catalog/*").expect("a selector")
        ));
    }

    /// HX-6: the operations a process knows are the registered ones and its Planes' own, each of
    /// its declared class; one not shaped as a Plane's own is left out.
    #[test]
    fn test_a_process_knows_its_planes_operations_by_their_class() {
        let known = operations::Known::new([
            EDGE_WRITE,
            EDGE_ADMIN,
            operations::PlaneOperation::new("catalog.purge", operations::Class::Read),
        ]);
        assert_eq!(
            known.class(operations::CATALOG_WRITE),
            Some(operations::Class::Write)
        );
        assert_eq!(known.class(EDGE_WRITE.name), Some(operations::Class::Write));
        assert!(known.never_public(EDGE_ADMIN.name));
        assert!(!known.contains(EDGE_READ.name), "not declared");
        assert!(!known.contains("catalog.purge"), "not a Plane's own");
        assert_eq!(known.planes(), &[EDGE_ADMIN, EDGE_WRITE]);
    }

    /// HX-6: a Plane's own write granted publicly is a write, refused from `production` upward
    /// as a registered one is; its read is a read.
    #[test]
    fn test_a_public_grant_of_a_plane_s_own_operation_keeps_its_class() {
        let known = operations::Known::new([EDGE_READ, EDGE_WRITE]);
        let grant = |operation: &str| HostAuth {
            known: known.clone(),
            ..grants(&[&[operation]])
        };
        let production = Assurance::new(AssuranceProfile::Production, []);
        let refused = grant(EDGE_WRITE.name)
            .check(&production)
            .expect_err("a public write");
        assert!(refused.contains("edge.rules.write"), "{refused}");
        assert_eq!(
            grant(EDGE_WRITE.name).relaxations(),
            vec![Relaxation::AuthzPublic, Relaxation::AuthzPublicWrite]
        );
        grant(EDGE_READ.name)
            .check(&production)
            .expect("a public read");
    }
}
