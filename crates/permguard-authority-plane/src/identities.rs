// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The identities (`req1-iam-community.md` Identities and permissions, Manage identities and
//! permissions, A tenant's workloads): who. An identity is a resource of its tenant, named there:
//! a Permguard ID, exact or a prefix, the Identity Sources it admits, its state and the permissions
//! attached to it. Permguard keeps no secret of any identity: what proves one is its source's, a
//! certificate or an SVID (SEC-059).
//!
//! | Here                    | What                                                                   |
//! | ----------------------- | ---------------------------------------------------------------------- |
//! | [`Identity`]            | one identity of one tenant, its assignments with it                    |
//! | [`IdentityRef`]         | an identity by its tenant and its name                                 |
//! | [`IdentityState`]       | `active` admits; `suspended` gets no token and stays the longest match |
//! | [`Assignment`]          | a permission given on a selector, toward one destination               |
//! | [`DOMAIN`], [`actions`] | the domain the identities' changes run in, and their audit actions     |
//! | [`Move`]                | a Data Plane's move to another cluster, recorded until its barrier     |
//! | [`effective`]           | what a token for one destination carries of an identity's assignments  |
//! | [`check`]               | the one check every change of the identities passes                    |
//! | [`local`]               | the local backend of [`crate::ports::IdentityDirectory`]               |
//!
//! | Rule             | What it means                                                                      |
//! | ---------------- | ---------------------------------------------------------------------------------- |
//! | Exact or prefix  | one Permguard ID, or a prefix ending with `/`; `*` is refused                      |
//! | Sources admitted | exactly one for an exact identity, one or more for a prefix                        |
//! | Never changed    | its identifier, its subject and an exact identity's source                         |
//! | Longest match    | the identity with the longest matching identifier or prefix applies, alone         |
//! | No credential    | no identity holds a credential, a secret or a key: its source's credential proves it |

use std::collections::BTreeMap;

use permguard_authority_contract::permissions::Permission;
use permguard_core::authz::operations::{self, Reach};
use permguard_core::authz::{self, AuthorizationDetail, Selector};
use permguard_core::identifier::{Identifier, Kind, Principal, Tenant};
use serde::{Deserialize, Serialize};

use crate::identity_sources::SourceRef;
use crate::key::{self, Key};
use crate::state::Item;

pub mod check;
pub mod local;

/// The identities' table among the Authority Plane's state, and its directory on a volume, below
/// each tenant's `spaces/<plane_id>/data/tenants/<tenant>/`, its commits below `data/trust/`.
pub const STORE: &str = crate::layout::IDENTITIES;
/// The moves' table among the Authority Plane's state.
pub const MOVES: &str = "moves";
/// The directory of the moves on a volume, below `spaces/<plane_id>/data/`: the space's own state,
/// beside the plans and the successions.
pub const MOVES_DIRECTORY: &str = "trust/moves";

/// The domain the identities' changes run in, their assignments included: each change one mutation
/// of it, recorded whole as a security mutation.
pub const DOMAIN: &str = "authority.identities";

/// The audit actions of the identities' changes.
pub mod actions {
    pub const CREATED: &str = "authority.identities.created";
    pub const UPDATED: &str = "authority.identities.updated";
    pub const SUSPENDED: &str = "authority.identities.suspended";
    pub const RESUMED: &str = "authority.identities.resumed";
    pub const DELETED: &str = "authority.identities.deleted";
    pub const PERMISSIONS_ATTACHED: &str = "authority.identities.permissions_attached";
    pub const PERMISSIONS_DETACHED: &str = "authority.identities.permissions_detached";
    pub const APPLIED: &str = "authority.identities.applied";
    /// The bootstrap bundle applied offline, recorded at the next start.
    pub const BOOTSTRAPPED: &str = "authority.identities.bootstrapped";
    /// The whole identity after a change, its assignments with it, with its `security_seq`: what
    /// `restore reconcile` replays.
    pub const RECORDED: &str = permguard_host::audit::AUDIT_IDENTITY_RECORDED;
}

/// The longest description, in bytes.
pub const MAX_DESCRIPTION: usize = 1_024;

/// Checks an identity's name: `[a-z0-9-]`, 1 to 63 characters, not starting with `-`, and never
/// `tenants`, which no segment of an identifier is.
pub fn check_name(name: &str) -> Result<(), String> {
    let valid = (1..=63).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        && !name.starts_with('-')
        && name != "tenants";
    if valid {
        Ok(())
    } else {
        Err(format!(
            "`{name}` is not an identity's name: 1 to 63 of a-z, 0-9 and `-`, not starting with \
             `-`"
        ))
    }
}

/// Checks a description: at most [`MAX_DESCRIPTION`] bytes, no control character.
pub fn check_description(description: &str) -> Result<(), String> {
    if description.len() > MAX_DESCRIPTION {
        return Err(format!(
            "a description takes at most {MAX_DESCRIPTION} bytes"
        ));
    }
    if description.chars().any(char::is_control) {
        return Err("a description holds no control character".to_owned());
    }
    Ok(())
}

/// The tenant an identity of `identifier` belongs to, read from it, never given: a tenant's
/// principals' and applications' are that tenant's, any other `administration`'s.
pub fn owner_of(identifier: &Key) -> Tenant {
    identifier.tenant().unwrap_or(Tenant::Administration)
}

/// An identity by its tenant and its name, `[a-z0-9-]`, 1 to 63 characters: the API reaches an
/// identity by its name within its tenant, never by its identifier.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityRef {
    pub tenant: Tenant,
    pub name: String,
}

impl std::fmt::Display for IdentityRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.tenant, self.name)
    }
}

/// Whether an identity admits a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IdentityState {
    /// Admits.
    Active,
    /// Gets no token, its tokens revoked, and stays the longest match for what it covers, so no
    /// shorter identity speaks for it. `resume` makes it `active` again.
    Suspended,
}

impl IdentityState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
        }
    }
}

/// One assignment: a permission of the catalogue, or an operation standing for itself, given on
/// one selector toward one destination, written `<permission>@<selector>`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assignment {
    /// A UUID, given when it is attached and kept until it is detached.
    pub id: String,
    /// The destination: a Plane's or a Host's identifier, or a prefix of them ending with `/`.
    pub resource: Key,
    /// A permission of the catalogue, or an operation standing for itself.
    pub permission: String,
    /// The selector it is given on, in its canonical form.
    pub selector: String,
}

impl Assignment {
    /// How it is written, `<permission>@<selector>`.
    pub fn written(&self) -> String {
        format!("{}@{}", self.permission, self.selector)
    }

    /// It read against `permissions`, the catalogue's: what it gives, on what.
    pub fn read(
        &self,
        permissions: &[Permission],
    ) -> Result<authz::Assignment, authz::AssignmentError> {
        authz::Assignment::parse(&self.written(), permissions)
    }
}

/// The assignments among `assignments` that read against `permissions`: one that does not, which
/// no change writes, or whose permission the catalogue no longer holds, gives nothing.
fn read_all<'a>(
    assignments: impl IntoIterator<Item = &'a Assignment>,
    permissions: &[Permission],
) -> Vec<authz::Assignment> {
    assignments
        .into_iter()
        .filter_map(|assignment| assignment.read(permissions).ok())
        .collect()
}

/// What `assignments` give, every permission of `permissions` resolved, nothing narrowed.
pub fn resolved<'a>(
    assignments: impl IntoIterator<Item = &'a Assignment>,
    permissions: &[Permission],
) -> Vec<AuthorizationDetail> {
    authz::resolve(&read_all(assignments, permissions), |_, _| true)
}

/// One identity, as the state holds it: of one tenant, read from its identifier, never given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub tenant: Tenant,
    pub name: String,
    /// Its Permguard ID, or a prefix of them ending with `/`: the `sub` of every token it is the
    /// longest match for.
    pub identifier: Key,
    /// What its source vouches for, for an exact identity: a SAN URI or a DNS name, or a SPIFFE
    /// ID. None for a prefix, which takes every subject its sources map under it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// The sources it admits, each of its own tenant or of `administration`, resolved when it is
    /// written and kept by tenant and name.
    pub sources: Vec<SourceRef>,
    pub state: IdentityState,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assignments: Vec<Assignment>,
    pub created_at: u64,
    pub updated_at: u64,
}

impl Identity {
    /// Its tenant and its name.
    pub fn reference(&self) -> IdentityRef {
        IdentityRef {
            tenant: self.tenant,
            name: self.name.clone(),
        }
    }

    /// Whether a creation of `asked` names what it was created with: its identifier, subject,
    /// sources, in any order, and description.
    pub fn created_as(&self, asked: &Identity) -> bool {
        let sources = |identity: &Identity| {
            let mut sources = identity.sources.clone();
            sources.sort();
            sources
        };
        self.identifier == asked.identifier
            && self.subject == asked.subject
            && self.description == asked.description
            && sources(self) == sources(asked)
    }

    /// Whether it is a prefix, covering every identifier under it.
    pub fn is_prefix(&self) -> bool {
        matches!(self.identifier, Key::Prefix(_))
    }

    /// Whether it admits `source`.
    pub fn admits(&self, source: &SourceRef) -> bool {
        self.sources.contains(source)
    }

    /// Its destinations, each with the assignments toward it, in the order first attached.
    pub fn destinations(&self) -> Vec<(&Key, Vec<&Assignment>)> {
        let mut destinations: Vec<(&Key, Vec<&Assignment>)> = Vec::new();
        for assignment in &self.assignments {
            match destinations
                .iter_mut()
                .find(|(resource, _)| **resource == assignment.resource)
            {
                Some((_, held)) => held.push(assignment),
                None => destinations.push((&assignment.resource, vec![assignment])),
            }
        }
        destinations
    }

    /// The assignments toward `resource`, exactly that destination.
    pub fn toward(&self, resource: &Key) -> Vec<&Assignment> {
        self.assignments
            .iter()
            .filter(|assignment| assignment.resource == *resource)
            .collect()
    }

    /// The destination that covers `resource`, the longest, alone (Identities and permissions,
    /// Longest destination), with its assignments.
    pub fn destination(&self, resource: &Identifier) -> Option<(&Key, Vec<&Assignment>)> {
        self.destinations()
            .into_iter()
            .filter(|(key, _)| key.covers(resource))
            .max_by_key(|(key, _)| key.depth())
    }

    /// The destination of a token toward what `destination` covers: the longest that covers it.
    pub fn reaching(&self, destination: &Key) -> Option<(&Key, Vec<&Assignment>)> {
        self.destinations()
            .into_iter()
            .filter(|(key, _)| key.covers_key(destination))
            .max_by_key(|(key, _)| key.depth())
    }
}

impl Item for Identity {
    /// `<tenant>/<name>`: a name is unique within its tenant only.
    fn key(&self) -> String {
        self.reference().to_string()
    }

    /// Its tenant: an identity is filed under it and never moves to another.
    fn tenant(&self) -> Option<Tenant> {
        Some(self.tenant)
    }

    /// Its identifier or prefix, which `covering` finds it by.
    fn terms(&self) -> Vec<String> {
        vec![self.identifier.to_string()]
    }
}

/// The identity of `identities` that applies to `identifier`: the longest match, alone, whatever
/// its state, so a suspended identity still speaks for what it covers.
pub fn applying_among<'a>(
    identities: &'a [Identity],
    identifier: &Identifier,
) -> Option<&'a Identity> {
    key::longest(identities, |identity| &identity.identifier, identifier)
}

/// A new assignment id: a UUID, version 7.
pub fn assignment_id(now_millis: u64) -> Result<String, String> {
    use ring::rand::{SecureRandom as _, SystemRandom};
    let mut random = [0u8; 10];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| "the system's random generator failed".to_owned())?;
    Ok(permguard_host::identity::record::uuid_text(
        &permguard_host::identity::record::uuid_v7(now_millis, random),
    ))
}

/// The Plane a token for `destination` is for, as a selector names it: `None` for a Host, whose
/// selector names no Plane, and for a kind no token is for, an unfederated Host's among them
/// (SEC-049).
pub fn plane_of(destination: Kind) -> Option<Option<&'static str>> {
    match destination {
        Kind::AuthorityPlane => Some(Some("authority")),
        Kind::ControlPlane => Some(Some("control")),
        Kind::DataPlane => Some(Some("data")),
        Kind::AuditPlane => Some(Some("audit")),
        Kind::InventoryPlane => Some(Some("inventory")),
        Kind::Host => Some(None),
        Kind::PlatformPlane | Kind::Application | Kind::TenantPlane | Kind::InfrastructureHost => {
            None
        }
    }
}

/// Whether `operation` on `selector` fits a token for `destination` (Identities and permissions,
/// Effective details): the selector names the destination's Plane, or, toward a Control Plane, it
/// is the selector of a membership task the Control Plane coordinates, on the Data Plane's tree: a
/// member's operation; the grant, the approval, the revocation and the reading of the grants and
/// memberships that carry such a task (Grants and delegation); or the frontier of the streams its
/// members ship there, which the drain controller reads, and no record of them (Configure).
pub fn fits(destination: Kind, selector: &Selector, operation: &str) -> bool {
    let Some(plane) = plane_of(destination) else {
        return false;
    };
    let coordinated = matches!(
        operation,
        operations::MEMBERS_GRANT
            | operations::MEMBERS_APPROVE
            | operations::MEMBERS_REVOKE
            | operations::MEMBERSHIP_READ
            | operations::MEMBERSHIP_ADMIN
            | operations::FRONTIER_READ
    );
    selector.plane() == plane
        || (destination == Kind::ControlPlane
            && selector.plane() == Some("data")
            && (operations::reach(operation) == Some(Reach::Member) || coordinated))
}

/// What a token for `destination` carries of `assignments` (Identities and permissions, Effective
/// details): each permission resolved into its operations by `permissions`, kept when it fits the
/// destination and `asked` asks it, one element per selector. A subset of the assignments, never
/// more.
pub fn effective<'a>(
    assignments: impl IntoIterator<Item = &'a Assignment>,
    permissions: &[Permission],
    destination: Kind,
    asked: impl Fn(&Selector, &str) -> bool,
) -> Vec<AuthorizationDetail> {
    authz::resolve(
        &read_all(assignments, permissions),
        |selector, operation| fits(destination, selector, operation) && asked(selector, operation),
    )
}

/// A Data Plane's move to another cluster, recorded when its exact identity loses its Control
/// Plane destination (Moving a Data Plane to another cluster, step 2): the old Control Plane and
/// the commit time T, until `permissions attach` gives it a new one through the barrier (step 4).
/// Kept apart from the identities, so no removal of the identity forgets it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Move {
    #[serde(with = "identifier_text")]
    pub data_plane: Identifier,
    #[serde(with = "identifier_text")]
    pub control_plane: Identifier,
    /// The commit time of the removal, T, in seconds.
    pub at: u64,
}

impl Item for Move {
    fn key(&self) -> String {
        self.data_plane.to_string()
    }

    /// The space's own state: a move is about the partition's Planes, never a tenant's data.
    fn tenant(&self) -> Option<Tenant> {
        None
    }

    fn terms(&self) -> Vec<String> {
        vec![self.key()]
    }
}

/// An identifier kept as its canonical text.
pub(crate) mod identifier_text {
    use permguard_core::identifier::Identifier;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        identifier: &Identifier,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_str(identifier)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Identifier, D::Error> {
        let text = String::deserialize(deserializer)?;
        Identifier::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// The identities, as recovery of the mutation journal sees them: a change a crash left open is
/// committed when the directory holds its operation, failed otherwise.
pub struct Recovering<'a>(pub &'a dyn crate::ports::IdentityDirectory);

impl permguard_host::operations::mutation::Domain for Recovering<'_> {
    fn name(&self) -> &'static str {
        DOMAIN
    }

    fn observe(
        &self,
        operation_id: &permguard_host::operations::journal::OperationId,
        _target: Option<&str>,
    ) -> Result<Option<permguard_host::operations::mutation::Observed>, String> {
        Ok(self
            .0
            .operation(operation_id)
            .map_err(|error| error.to_string())?
            .map(
                |(revision, named)| permguard_host::operations::mutation::Observed {
                    revision,
                    target: Some(named),
                },
            ))
    }
}

/// The identities by their tenant and name.
pub fn by_reference(identities: &[Identity]) -> BTreeMap<IdentityRef, &Identity> {
    identities
        .iter()
        .map(|identity| (identity.reference(), identity))
        .collect()
}

/// Whether `identifier` names a principal of the Authority Plane `own`: a person or a workload of
/// one of its tenants.
pub fn is_principal_of(own: &Identifier, identifier: &Identifier) -> bool {
    identifier.kind() == Kind::AuthorityPlane
        && identifier.principal().is_some()
        && identifier.org() == own.org()
        && identifier.partition() == own.partition()
        && identifier.region() == own.region()
}

/// Whether `identifier` is a person's, `…/tenants/<t>/identity/<name>`.
pub fn is_person(identifier: &Identifier) -> bool {
    identifier.principal() == Some(Principal::Identity)
}
