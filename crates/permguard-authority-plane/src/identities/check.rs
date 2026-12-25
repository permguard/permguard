// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The one check of the identities (`req1-iam-community.md` Manage identities and permissions, One
//! check): what `create`, `update`, `suspend`, `resume`, `delete`, `attach`, `detach`, `apply`,
//! `--prune` and `bootstrap` call, on the identities as committed before the change and as they
//! stand after it, inside the transaction that takes the tokens' revision row. The giver's own
//! identity as it stood before the change alone decides Owner and Ceiling; every invariant is
//! judged on the state after it.
//!
//! | Rule                                                      | Refusal                     |
//! | --------------------------------------------------------- | --------------------------- |
//! | Owner                                                     | `owner_forbidden`           |
//! | Name, namespace, destination, sources, subject, never an `oidc` source for the infrastructure | `invalid_argument` |
//! | One identifier, one identity                              | `conflict`                  |
//! | A tenant's source admitted outside its tenant             | `identity_source_forbidden` |
//! | Tenant branches, Tenant bound, containment, applications  | `tenant_forbidden`          |
//! | Host and Plane identities, management identities          | `permission_forbidden`      |
//! | Above the profile, `tenant/*`, a selector off its destination | `invalid_selector`      |
//! | One partition, one set; the infrastructure's sources, `anchor` the trust root's only | `infrastructure_mismatch` |
//! | Ceiling                                                   | `assignment_ceiling`        |
//! | One cluster                                               | `cluster_conflict`          |
//! | Widening                                                  | `assignment_widening`, `trust_widening` |
//! | Never locked out                                          | `admin_lockout`             |

use std::collections::{BTreeMap, BTreeSet};

use permguard_authority_contract::permissions::Permission;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::operations::{self, Reach};
use permguard_core::authz::{AuthorizationDetail, Resource, Selector, contained};
use permguard_core::codes;
use permguard_core::extension::{PermissionPolicy, TenantDirectory};
use permguard_core::identifier::{Identifier, Kind, Tenant, TenantType};
use permguard_core::platform::PlatformRecord;

use super::{
    Assignment, Identity, IdentityRef, IdentityState, applying_among, check_description,
    check_name, effective, fits, is_person, owner_of, plane_of, resolved,
};
use crate::identity_sources::{self, IdentitySource, SourceRef, SourceState};
use crate::key::Key;

/// Who makes a change: a principal by its identifier, or `authority bootstrap`, offline, every
/// replica stopped, which is the platform's root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Giver {
    Offline,
    Principal(Identifier),
}

/// Why a change is refused: the refusal's class and its stable code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// `400`.
    Invalid(&'static str, String),
    /// `403`.
    Forbidden(&'static str, String),
    /// `409`.
    Conflict(&'static str, String),
    /// The state did not read.
    Unavailable(String),
}

fn invalid(message: impl Into<String>) -> Refused {
    Refused::Invalid(codes::common::INVALID_ARGUMENT, message.into())
}

/// What the check reads beside the identities.
pub struct Rules<'a> {
    /// The Authority Plane: its trust domain and partition are its namespace.
    pub own: &'a Identifier,
    pub directory: &'a dyn TenantDirectory,
    pub policy: &'a dyn PermissionPolicy,
    /// The partition's platform record, when the Authority Plane holds one.
    pub platform: Option<PlatformRecord>,
    pub profile: AssuranceProfile,
    /// The Identity Sources as they stand: what an identity admits, and in which state.
    pub sources: &'a [IdentitySource],
    /// The permissions of the catalogue the Authority Plane serves: what an assignment gives.
    pub permissions: &'a [Permission],
}

/// One destination of one identity a change adds, removes or changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// `added`, `removed` or `changed`.
    pub action: &'static str,
    /// The identity, `<tenant>/<name>`.
    pub identity: String,
    pub identifier: String,
    pub resource: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
    /// The identity that applies in its place, for a removal a shorter one takes over.
    pub replaced_by: String,
}

/// What the check found of a change it passed.
#[derive(Debug, Clone, Default)]
pub struct Checked {
    pub changes: Vec<Change>,
}

/// Whether `identity` is the trust root's (`req1-iam-community.md` The infrastructure's sources,
/// The trust root): the exact identity of the Platform Plane or of the Authority Plane, or an exact
/// one that admits `anchor`, the Host that runs either; each proves itself by a certificate under
/// `platform.anchor`, never by an SVID (SEC-050).
pub fn trust_root(identity: &Identity) -> bool {
    match &identity.identifier {
        Key::Identifier(identifier) => {
            identifier.principal().is_none()
                && (matches!(
                    identifier.kind(),
                    Kind::PlatformPlane | Kind::AuthorityPlane
                ) || identity.sources.iter().any(|source| {
                    source.tenant == Tenant::Administration
                        && source.name == identity_sources::ANCHOR
                }))
        }
        Key::Prefix(_) => false,
    }
}

/// Whether `operation` is one held in `production` through a certificate or an SVID only
/// (Configure): of the `Administrative` class, `members.grant`, `members.approve`,
/// `members.revoke` or `policy.push`.
pub fn privileged(operation: &str) -> bool {
    operations::class(operation) == Some(operations::Class::Administrative)
        || matches!(
            operation,
            operations::MEMBERS_GRANT
                | operations::MEMBERS_APPROVE
                | operations::MEMBERS_REVOKE
                | operations::POLICY_PUSH
        )
}

/// The resource a giver changes the identities of `tenant` on: `administration`'s on
/// `plane/authority`, any other's on `plane/authority/tenant/<t>`.
pub fn identities_resource(tenant: Tenant) -> Resource {
    match tenant {
        Tenant::Administration => Resource::plane(crate::PLANE),
        tenant => Resource::plane_tenant(crate::PLANE, tenant),
    }
}

fn texts(assignments: &[&Assignment]) -> Vec<String> {
    assignments
        .iter()
        .map(|assignment| assignment.written())
        .collect()
}

/// Whether `details` give `operation` on everything `selector` covers.
fn holds(details: &[AuthorizationDetail], operation: &str, selector: &Selector) -> bool {
    details
        .iter()
        .any(|detail| detail.actions.contains(operation) && detail.selector.covers(selector))
}

/// The operations the exact identity of `…/tenant-plane` may hold (Manage identities and
/// permissions, Management identities): the zone permissions', `zone-manager`'s,
/// `membership-manager`'s, `authority-admin`'s and `inventory-reader`'s of `permissions`, and
/// `gc.manage` for `gc tenant`.
fn management_allows(operation: &str, permissions: &[Permission]) -> bool {
    operations::reach(operation) == Some(Reach::Zone)
        || operation == operations::GC_MANAGE
        || [
            "zone-manager",
            "membership-manager",
            "authority-admin",
            "inventory-reader",
        ]
        .into_iter()
        .filter_map(|name| {
            permissions
                .iter()
                .find(|permission| permission.name == name)
        })
        .any(|permission| permission.operations.iter().any(|held| held == operation))
}

/// Whether `selector` names a tenant other than `administration`, or every tenant but it.
fn names_a_managed_tenant(selector: &Selector) -> bool {
    match selector {
        Selector::EveryTenant { .. } => true,
        Selector::Native { tenant, .. } => *tenant != Tenant::Administration,
        Selector::Exactly(resource) | Selector::Under(resource) => resource
            .tenant()
            .is_some_and(|tenant| tenant != Tenant::Administration),
    }
}

fn is_management(key: &Key) -> bool {
    matches!(key, Key::Identifier(identifier) if identifier.kind() == Kind::TenantPlane)
}

impl Rules<'_> {
    fn tenant_type(&self, tenant: Tenant) -> Result<TenantType, Refused> {
        self.directory
            .tenant(tenant)
            .map(|entry| entry.tenant_type)
            .ok_or_else(|| {
                Refused::Invalid(
                    codes::iam::TENANT_UNKNOWN,
                    format!("`{tenant}` is not a tenant of this Authority Plane"),
                )
            })
    }

    fn in_namespace(&self, key: &Key) -> bool {
        key.org() == self.own.org() && key.partition() == self.own.partition()
    }

    fn source(&self, reference: &SourceRef) -> Option<&IdentitySource> {
        self.sources
            .iter()
            .find(|source| source.tenant == reference.tenant && source.name == reference.name)
    }

    /// A destination: a Plane's or a Host's identifier, or a prefix of them, inside the
    /// namespace; one of a shared Plane's kind only the one the platform record names.
    fn destination(&self, resource: &Key) -> Result<(), Refused> {
        let mismatch = |why: &str| {
            Err(Refused::Invalid(
                codes::iam::INFRASTRUCTURE_MISMATCH,
                format!("the destination {resource} {why}"),
            ))
        };
        if let Key::Identifier(identifier) = resource {
            match identifier.kind() {
                Kind::PlatformPlane => {
                    return match &self.platform {
                        Some(record) if record.platform() == identifier => Ok(()),
                        _ => mismatch("is not the Platform Plane the platform record names"),
                    };
                }
                Kind::AuthorityPlane if identifier.principal().is_none() => {
                    let named = self
                        .platform
                        .as_ref()
                        .is_none_or(|record| record.authority().identifier == *identifier);
                    return if identifier == self.own && named {
                        Ok(())
                    } else {
                        mismatch("is not this partition's Authority Plane")
                    };
                }
                Kind::AuditPlane | Kind::InventoryPlane if !self.in_namespace(resource) => {
                    return mismatch("is a shared Plane outside this partition");
                }
                _ => {}
            }
        }
        if !self.in_namespace(resource) {
            return Err(invalid(format!(
                "the destination {resource} is outside this Authority Plane's trust domain and \
                 partition"
            )));
        }
        let plane = match resource {
            Key::Identifier(identifier) => {
                identifier.principal().is_none() && plane_of(identifier.kind()).is_some()
            }
            Key::Prefix(_) => resource.reaches_host_or_plane(),
        };
        if plane {
            Ok(())
        } else {
            Err(invalid(format!(
                "the destination {resource} names no Plane or Host a token is for"
            )))
        }
    }

    /// The sources an identity admits (Identities and permissions, Sources admitted): each held,
    /// of its own tenant or of `administration`, exactly one for an exact identity; a subject for
    /// an exact identity, never for a prefix.
    fn sources_admitted(&self, identity: &Identity) -> Result<(), Refused> {
        let named = &identity.identifier;
        if identity.sources.is_empty() {
            return Err(invalid(format!(
                "the identity `{}` admits no Identity Source: name one with `sources`",
                identity.name
            )));
        }
        let unique: BTreeSet<&SourceRef> = identity.sources.iter().collect();
        if unique.len() != identity.sources.len() {
            return Err(invalid(format!(
                "the identity `{}` names an Identity Source twice",
                identity.name
            )));
        }
        if !identity.is_prefix() && identity.sources.len() != 1 {
            return Err(invalid(format!(
                "the exact identity `{}` admits exactly one Identity Source: an exact identity's \
                 source never changes, a prefix admits one or more",
                identity.name
            )));
        }
        let mut kinds = Vec::new();
        for reference in &identity.sources {
            if reference.tenant != identity.tenant && reference.tenant != Tenant::Administration {
                return Err(Refused::Forbidden(
                    codes::iam::IDENTITY_SOURCE_FORBIDDEN,
                    format!(
                        "the Identity Source {reference} is the tenant `{}`'s: a tenant's source \
                         is admitted only by that tenant's identities",
                        reference.tenant
                    ),
                ));
            }
            let source = self.source(reference).ok_or_else(|| {
                invalid(format!(
                    "{reference} is no Identity Source of this Authority Plane"
                ))
            })?;
            kinds.push(source.kind.as_str());
        }
        // Never the infrastructure: an identity of a Host or a Plane admits the sources of
        // `infrastructure.sources` only, never an issuer of JWTs (SEC-054).
        if kinds.contains(&identity_sources::OIDC) && named.reaches_host_or_plane() {
            return Err(invalid(format!(
                "`{}` covers a Host or a Plane, which a JWT never proves: it admits no `oidc` \
                 source",
                identity.name
            )));
        }
        self.infrastructure_admitted(identity)?;
        match named {
            Key::Prefix(_) if identity.subject.is_some() => Err(invalid(format!(
                "the prefix identity `{}` names no subject: it takes every subject its sources \
                 map under it",
                identity.name
            ))),
            Key::Identifier(_) if identity.subject.is_none() => Err(invalid(format!(
                "the exact identity `{}` names the subject its source vouches for",
                identity.name
            ))),
            // An SVID never proves a person: an identity that names or covers people admits no
            // `spiffe` source, exact or prefix.
            _ if named.reaches_people() && kinds.contains(&identity_sources::SPIFFE) => {
                Err(invalid(format!(
                    "`{}` names or covers people, proved by a certificate or a JWT: an SVID never \
                     proves a person, so it admits no `spiffe` source",
                    identity.name
                )))
            }
            // The trust root proves itself by a certificate under `platform.anchor`, never by an
            // SVID (SEC-050).
            _ if trust_root(identity) && kinds.contains(&identity_sources::SPIFFE) => {
                Err(Refused::Invalid(
                    codes::iam::INFRASTRUCTURE_MISMATCH,
                    format!(
                        "the identity `{}` is the trust root's, proved by a certificate under \
                         `platform.anchor`, never by an SVID: it admits no `spiffe` source",
                        identity.name
                    ),
                ))
            }
            _ => Ok(()),
        }
    }

    /// The infrastructure's sources (`req1-iam-community.md` The infrastructure's sources, Who it
    /// binds; SEC-054): an identity that covers a Host or a Plane admits only the sources the
    /// platform record names, and the trust root's exact identities, `…/platform-plane`,
    /// `…/authority-plane` and `…/host/<host_id>`, the built-in `anchor` besides; `anchor` is
    /// admitted by no other identity. Without a record held, only the second rule is judged.
    fn infrastructure_admitted(&self, identity: &Identity) -> Result<(), Refused> {
        let named = &identity.identifier;
        let trust_root = matches!(
            named,
            Key::Identifier(identifier)
                if identifier.principal().is_none()
                    && matches!(
                        identifier.kind(),
                        Kind::PlatformPlane | Kind::AuthorityPlane | Kind::Host
                    )
        );
        let mismatch = |why: String| {
            Err(Refused::Invalid(
                codes::iam::INFRASTRUCTURE_MISMATCH,
                format!("the identity `{}` {why}", identity.name),
            ))
        };
        for reference in &identity.sources {
            let platform_s = reference.tenant == Tenant::Administration;
            if platform_s && reference.name == identity_sources::ANCHOR {
                if !trust_root {
                    return mismatch(format!(
                        "admits `{}`, the trust root's source, which only the exact identities \
                         of the Platform Plane, the Authority Plane and the Hosts that run them \
                         admit",
                        identity_sources::ANCHOR
                    ));
                }
                continue;
            }
            if !named.reaches_host_or_plane() {
                continue;
            }
            let Some(record) = &self.platform else {
                continue;
            };
            let listed = platform_s
                && record
                    .infrastructure()
                    .iter()
                    .any(|source| source.name == reference.name);
            if !listed {
                let names: Vec<&str> = record
                    .infrastructure()
                    .iter()
                    .map(|source| source.name.as_str())
                    .collect();
                return mismatch(format!(
                    "covers a Host or a Plane and admits {reference}, which is none of the \
                     platform's `infrastructure.sources`, {}: the infrastructure is proved only \
                     by those",
                    names.join(", ")
                ));
            }
        }
        Ok(())
    }

    /// Every rule an identity written by a change holds on its own (Manage identities and
    /// permissions).
    fn identity(&self, identity: &Identity, giver_type: Option<TenantType>) -> Result<(), Refused> {
        let key = &identity.identifier;
        check_name(&identity.name).map_err(invalid)?;
        check_description(&identity.description).map_err(invalid)?;
        if !self.in_namespace(key) {
            return Err(invalid(format!(
                "{key} is outside this Authority Plane's trust domain and partition"
            )));
        }
        if key.above_tenants() {
            return Err(Refused::Forbidden(
                codes::iam::TENANT_FORBIDDEN,
                format!(
                    "{key} covers a tenant's identifiers from above its branch: a tenant's \
                     identifiers take their permissions only from identities under its own branch"
                ),
            ));
        }
        if owner_of(key) != identity.tenant {
            return Err(Refused::Forbidden(
                codes::iam::OWNER_FORBIDDEN,
                format!(
                    "{key} is an identity of the tenant `{}`: it is created only under that \
                     tenant",
                    owner_of(key)
                ),
            ));
        }
        let tenant_type = self.tenant_type(identity.tenant)?;
        let management = is_management(key);
        if management && !matches!(giver_type, None | Some(TenantType::Administration)) {
            return Err(Refused::Forbidden(
                codes::iam::PERMISSION_FORBIDDEN,
                format!("only `administration` changes the management identity {key}"),
            ));
        }
        self.sources_admitted(identity)?;
        let tenant = key.tenant().map(|tenant| (tenant, tenant_type));
        // A principal of `administration`: a person or a workload, or a prefix of them.
        let administration_principal = matches!(tenant, Some((_, TenantType::Administration)))
            && key.kind() == Some(Kind::AuthorityPlane);
        let mut ids = BTreeSet::new();
        for assignment in &identity.assignments {
            if !ids.insert(assignment.id.as_str()) {
                return Err(invalid(format!(
                    "the identity `{}` holds the assignment {} twice",
                    identity.name, assignment.id
                )));
            }
            self.destination(&assignment.resource)?;
            let read = assignment
                .read(self.permissions)
                .map_err(|error| Refused::Invalid(error.code(), error.to_string()))?;
            let selector = read.selector();
            let given = read.operations();
            if let Some(kind) = assignment.resource.kind()
                && !given
                    .iter()
                    .any(|operation| fits(kind, selector, operation))
            {
                return Err(Refused::Invalid(
                    codes::host::INVALID_SELECTOR,
                    format!(
                        "`{read}` does not fit the Plane of the destination {}",
                        assignment.resource
                    ),
                ));
            }
            if matches!(selector, Selector::EveryTenant { .. }) && !management {
                return Err(Refused::Invalid(
                    codes::host::INVALID_SELECTOR,
                    format!(
                        "`{selector}` is accepted only by the management identity of \
                         `…/tenant-plane`"
                    ),
                ));
            }
            for operation in &given {
                self.operation(key, assignment, operation, selector, tenant, management)?;
            }
            let zone = given
                .iter()
                .any(|operation| operations::reach(operation) == Some(Reach::Zone));
            if zone && selector.is_administrative() && !administration_principal && !management {
                return Err(Refused::Invalid(
                    codes::host::INVALID_SELECTOR,
                    format!(
                        "`{read}`: a zone operation on a selector above the profile is given only \
                         to a principal of `administration` and to the management identity; name \
                         `profile/native`"
                    ),
                ));
            }
        }
        Ok(())
    }

    /// The rules one operation an identity is given on `selector` holds.
    fn operation(
        &self,
        key: &Key,
        assignment: &Assignment,
        operation: &str,
        selector: &Selector,
        tenant: Option<(Tenant, TenantType)>,
        management: bool,
    ) -> Result<(), Refused> {
        if management {
            let audit_member = assignment.resource.kind() == Some(Kind::AuditPlane)
                && self
                    .permissions
                    .iter()
                    .find(|permission| permission.name == "audit-member")
                    .is_some_and(|permission| {
                        permission.operations.iter().any(|held| held == operation)
                    })
                && *selector == Selector::under(Resource::plane("audit"));
            if !audit_member
                && !(management_allows(operation, self.permissions)
                    && names_a_managed_tenant(selector))
            {
                return Err(Refused::Forbidden(
                    codes::iam::PERMISSION_FORBIDDEN,
                    format!(
                        "the management identity {key} holds `{operation}` on `{selector}` \
                         outside its bounds: the operations of its allowlist, on tenants other \
                         than `administration`"
                    ),
                ));
            }
            return Ok(());
        }
        if key.reaches_host_or_plane() {
            let member = operations::reach(operation) == Some(Reach::Member);
            let reporter = operation != operations::KEYS_REPORT
                || assignment.resource.kind() == Some(Kind::AuthorityPlane);
            if !member || !reporter {
                return Err(Refused::Forbidden(
                    codes::iam::PERMISSION_FORBIDDEN,
                    format!(
                        "an identity that covers a Plane holds only member permissions: \
                         data-plane-member, audit-member, host-member and, toward its Authority \
                         Plane, key-reporter; {key} is given `{operation}`"
                    ),
                ));
            }
        }
        if key.reaches(Kind::Application) && operations::reach(operation) != Some(Reach::Zone) {
            return Err(Refused::Forbidden(
                codes::iam::TENANT_FORBIDDEN,
                format!(
                    "an application's identity holds zone permissions only; {key} is given \
                     `{operation}`"
                ),
            ));
        }
        if let Some((tenant, tenant_type)) = tenant {
            if !self.policy.admits(tenant, tenant_type, operation, selector) {
                return Err(Refused::Forbidden(
                    codes::iam::TENANT_FORBIDDEN,
                    format!(
                        "`{operation}` on `{selector}` is not a permission the tenant `{tenant}` \
                         may hold: a principal of a tenant of type {} holds only zone \
                         permissions, inside its tenant",
                        tenant_type.as_str()
                    ),
                ));
            }
            if tenant_type != TenantType::Administration && !contained(tenant, selector) {
                return Err(Refused::Forbidden(
                    codes::iam::TENANT_FORBIDDEN,
                    format!("`{selector}` lies outside the tenant `{tenant}`"),
                ));
            }
        }
        // An automated operator is a tenant's workload, `…/workload/<name>`, proved by a
        // certificate or an SVID, which in `production` holds the narrow privileged operations
        // its own exact identity names: a prefix reaching workloads gives none to all of them
        // (Configure).
        if self.profile.at_least(AssuranceProfile::Production)
            && matches!(key, Key::Prefix(_))
            && key.reaches_workloads()
            && privileged(operation)
        {
            return Err(Refused::Forbidden(
                codes::iam::PERMISSION_FORBIDDEN,
                format!(
                    "in `production` `{operation}` is given to an automated operator by its own \
                     exact identity only, proved by its certificate or its SVID: {key} reaches \
                     every workload below it; the first person's permissions come from \
                     `permguard authority bootstrap`"
                ),
            ));
        }
        Ok(())
    }
}

/// The Control Plane destinations of `identity`.
fn control_planes(identity: &Identity) -> Vec<&Key> {
    identity
        .destinations()
        .into_iter()
        .map(|(resource, _)| resource)
        .filter(|resource| resource.reaches(Kind::ControlPlane))
        .collect()
}

/// The Control Plane an exact Data Plane identity names, when it names one.
pub fn control_plane_of(identity: &Identity) -> Option<Identifier> {
    if !matches!(&identity.identifier, Key::Identifier(identifier) if identifier.kind() == Kind::DataPlane)
    {
        return None;
    }
    control_planes(identity)
        .into_iter()
        .find_map(|resource| match resource {
            Key::Identifier(identifier) => Some(identifier.clone()),
            Key::Prefix(_) => None,
        })
}

/// One cluster (Identities and permissions, One cluster): only a Data Plane's exact identity
/// names a Control Plane, one at most, an identifier; a change never swaps one for another.
fn one_cluster(before: Option<&Identity>, after: &Identity) -> Result<(), Refused> {
    let key = &after.identifier;
    if !key.reaches(Kind::DataPlane) {
        return Ok(());
    }
    let named = control_planes(after);
    let conflict = |why: String| Err(Refused::Conflict(codes::iam::CLUSTER_CONFLICT, why));
    match key {
        Key::Prefix(_) if !named.is_empty() => conflict(format!(
            "{key} covers Data Planes: only a Data Plane's exact identity names a Control Plane"
        )),
        Key::Identifier(_)
            if named.len() > 1
                || named
                    .iter()
                    .any(|resource| matches!(resource, Key::Prefix(_))) =>
        {
            conflict(format!(
                "{key} names one Control Plane at most, an identifier: detach the one it holds \
                 first (Moving a Data Plane to another cluster)"
            ))
        }
        _ => match (before.and_then(control_plane_of), control_plane_of(after)) {
            (Some(was), Some(now)) if was != now => conflict(format!(
                "{key} would move from {was} to {now} in one change: detach the destination \
                 first, then attach the new one through the move's barrier"
            )),
            _ => Ok(()),
        },
    }
}

/// How many identities of `administration` keep the Authority Plane administered (Never locked
/// out): a person's exact identity, `…/tenants/administration/identity/…`, `active`, holding
/// `identities.write` on `plane/authority` toward `own`, and admitting an `active` source of
/// `sources` of kind `x509`: a certificate is what holds that operation in `production`, and what
/// `bootstrap` gives.
pub fn administrators(
    own: &Identifier,
    identities: &[Identity],
    sources: &[IdentitySource],
    permissions: &[Permission],
) -> usize {
    let authority = Resource::plane(crate::PLANE);
    let active = |reference: &SourceRef| {
        sources.iter().any(|source| {
            source.tenant == reference.tenant
                && source.name == reference.name
                && source.kind == identity_sources::X509
                && source.state == SourceState::Active
        })
    };
    identities
        .iter()
        .filter(|identity| {
            let Key::Identifier(identifier) = &identity.identifier else {
                return false;
            };
            identity.tenant == Tenant::Administration
                && is_person(identifier)
                && identity.state == IdentityState::Active
                && identity.sources.iter().any(active)
                && identity.destination(own).is_some_and(|(_, assignments)| {
                    effective(assignments, permissions, Kind::AuthorityPlane, |_, _| true)
                        .iter()
                        .any(|detail| detail.covers(operations::IDENTITIES_WRITE, &authority))
                })
        })
        .count()
}

/// What `giver` stands on: its tenant's type when it has one, whether it is the platform's root,
/// and its own identity as committed before the change.
struct Standing<'a> {
    offline: bool,
    tenant: Option<(Tenant, TenantType)>,
    root: bool,
    identity: Option<&'a Identity>,
    /// What its assignments give, the catalogue's permissions.
    permissions: &'a [Permission],
}

impl Standing<'_> {
    /// Whether the giver changes the identities of `tenant`: `administration`'s on
    /// `plane/authority`, a tenant's on `plane/authority/tenant/<t>`.
    fn manages(&self, own: &Identifier, tenant: Tenant) -> bool {
        if self.offline {
            return true;
        }
        let resource = identities_resource(tenant);
        self.identity
            .filter(|identity| identity.state == IdentityState::Active)
            .and_then(|identity| identity.destination(own))
            .is_some_and(|(_, assignments)| {
                effective(
                    assignments,
                    self.permissions,
                    Kind::AuthorityPlane,
                    |_, _| true,
                )
                .iter()
                .any(|detail| detail.covers(operations::IDENTITIES_WRITE, &resource))
            })
    }

    /// Whether the giver may give `operation` on `selector` toward `resource` (Ceiling): its own
    /// identity holds it toward a destination that covers `resource`, compared by operations, and
    /// `PermissionPolicy` admits it for the giver's tenant.
    fn covers(
        &self,
        policy: &dyn PermissionPolicy,
        resource: &Key,
        operation: &str,
        selector: &Selector,
    ) -> bool {
        if self.root {
            return true;
        }
        let held = self.identity.is_some_and(|identity| {
            identity
                .destinations()
                .into_iter()
                .any(|(destination, assignments)| {
                    destination.covers_key(resource)
                        && holds(
                            &resolved(assignments, self.permissions),
                            operation,
                            selector,
                        )
                })
        });
        held && self.tenant.is_none_or(|(tenant, tenant_type)| {
            policy.admits(tenant, tenant_type, operation, selector)
        })
    }
}

/// Judges the change from `before`, the identities as committed, to `after`, as `giver` makes it.
pub fn check(
    rules: &Rules<'_>,
    giver: &Giver,
    before: &[Identity],
    after: &[Identity],
    allow_widen: bool,
) -> Result<Checked, Refused> {
    let standing = match giver {
        Giver::Offline => Standing {
            offline: true,
            tenant: None,
            root: true,
            identity: None,
            permissions: rules.permissions,
        },
        Giver::Principal(identifier) => {
            let tenant = match identifier.tenant() {
                Some(tenant) => Some((tenant, rules.tenant_type(tenant)?)),
                None => None,
            };
            let mut standing = Standing {
                offline: false,
                tenant,
                root: false,
                identity: applying_among(before, identifier),
                permissions: rules.permissions,
            };
            standing.root = matches!(tenant, Some((_, TenantType::Administration)))
                && standing.manages(rules.own, Tenant::Administration);
            standing
        }
    };
    let giver_type = standing.tenant.map(|(_, tenant_type)| tenant_type);
    let was = super::by_reference(before);
    let is = super::by_reference(after);
    let mut identifiers: BTreeMap<String, &IdentityRef> = BTreeMap::new();
    for (reference, identity) in &is {
        if let Some(other) = identifiers.insert(identity.identifier.to_string(), reference) {
            return Err(Refused::Conflict(
                codes::common::CONFLICT,
                format!(
                    "{} is already the identity {other}: one identifier or prefix, one identity",
                    identity.identifier
                ),
            ));
        }
    }
    let references: BTreeSet<&IdentityRef> = was.keys().chain(is.keys()).collect();
    let mut changes = Vec::new();
    for reference in references {
        let (before_identity, after_identity) =
            (was.get(reference).copied(), is.get(reference).copied());
        if before_identity == after_identity {
            continue;
        }
        if !standing.manages(rules.own, reference.tenant) {
            return Err(Refused::Forbidden(
                codes::iam::OWNER_FORBIDDEN,
                format!(
                    "the giver does not manage the identities of `{}`",
                    reference.tenant
                ),
            ));
        }
        if let (Some(before), Some(after)) = (before_identity, after_identity)
            && (before.identifier != after.identifier
                || before.subject != after.subject
                || (!before.is_prefix() && before.sources != after.sources))
        {
            return Err(invalid(format!(
                "the identity {reference} keeps its identifier, its subject and, exact, its \
                 source: another one is another identity, created beside it"
            )));
        }
        if let Some(identity) = after_identity {
            rules.identity(identity, giver_type)?;
            one_cluster(before_identity, identity)?;
            for (resource, assignments) in identity.destinations() {
                let held = before_identity
                    .map(|before| before.toward(resource))
                    .unwrap_or_default();
                if texts(&held) == texts(&assignments) {
                    continue;
                }
                for detail in resolved(assignments.iter().copied(), rules.permissions) {
                    for operation in &detail.actions {
                        let given_before = holds(
                            &resolved(held.iter().copied(), rules.permissions),
                            operation,
                            &detail.selector,
                        );
                        if !given_before
                            && !standing.covers(rules.policy, resource, operation, &detail.selector)
                        {
                            return Err(Refused::Forbidden(
                                codes::iam::ASSIGNMENT_CEILING,
                                format!(
                                    "`{operation}` on `{}` toward {resource} is beyond the \
                                     giver's ceiling",
                                    detail.selector
                                ),
                            ));
                        }
                    }
                }
                changes.push(Change {
                    action: if held.is_empty() { "added" } else { "changed" },
                    identity: reference.to_string(),
                    identifier: identity.identifier.to_string(),
                    resource: resource.to_string(),
                    before: texts(&held),
                    after: texts(&assignments),
                    replaced_by: String::new(),
                });
            }
        }
        if let Some(before) = before_identity {
            let applying = after_identity.or_else(|| shorter(after, &before.identifier));
            let removal = Removal {
                before,
                after: after_identity,
                applying,
                permissions: rules.permissions,
            };
            if after_identity.is_none()
                && let Some(shorter) = applying
                && !allow_widen
                && let Some(widened) = shorter.sources.iter().find(|source| !before.admits(source))
            {
                return Err(Refused::Conflict(
                    codes::iam::TRUST_WIDENING,
                    format!(
                        "{} would apply in place of {} and admits {widened}, which {} does not: \
                         give --allow-widen to apply it",
                        shorter.identifier, before.identifier, before.identifier
                    ),
                ));
            }
            for reach in removal.reaches() {
                reach.judge(rules, &standing, allow_widen)?;
                changes.push(Change {
                    action: "removed",
                    identity: reference.to_string(),
                    identifier: before.identifier.to_string(),
                    resource: reach.destination.to_string(),
                    before: reach.was.map(|(_, held)| texts(&held)).unwrap_or_default(),
                    after: reach.now.map(|(_, held)| texts(&held)).unwrap_or_default(),
                    replaced_by: reach.by.clone(),
                });
            }
        }
    }
    if !standing.offline {
        let administrators =
            |identities| administrators(rules.own, identities, rules.sources, rules.permissions);
        if administrators(before) > 0 && administrators(after) == 0 {
            return Err(Refused::Conflict(
                codes::iam::ADMIN_LOCKOUT,
                "no identity would keep identities.write: the way back is `permguard authority \
                 bootstrap`"
                    .to_owned(),
            ));
        }
    }
    Ok(Checked { changes })
}

/// The identity of `identities` that applies in place of `key` once it is gone: the longest whose
/// identifier covers it, shorter than it.
fn shorter<'a>(identities: &'a [Identity], key: &Key) -> Option<&'a Identity> {
    identities
        .iter()
        .filter(|identity| identity.identifier != *key && identity.identifier.covers_key(key))
        .max_by_key(|identity| identity.identifier.depth())
}

/// Every (operation, selector) `assignments` put in a token toward what `destination` covers:
/// their permissions resolved by `permissions`, those that fit the destination's Plane when its
/// kind is known, every one when it covers several kinds.
fn carried(
    assignments: &[&Assignment],
    destination: &Key,
    permissions: &[Permission],
) -> Vec<(String, Selector)> {
    let details = match destination.kind() {
        Some(kind) if plane_of(kind).is_some() => {
            effective(assignments.iter().copied(), permissions, kind, |_, _| true)
        }
        _ => resolved(assignments.iter().copied(), permissions),
    };
    details
        .into_iter()
        .flat_map(|detail| {
            detail
                .actions
                .iter()
                .map(|operation| (operation.clone(), detail.selector.clone()))
                .collect::<Vec<_>>()
        })
        .collect()
}

type Reaching<'a> = (&'a Key, Vec<&'a Assignment>);

/// An identity a change removes, or takes destinations from (Manage identities and permissions,
/// Widening): what the identifiers it covered reached before, through `before`, and reach after,
/// through `applying`, the identity itself when it stays, the shorter identity that takes its
/// place when it goes.
struct Removal<'a> {
    before: &'a Identity,
    after: Option<&'a Identity>,
    applying: Option<&'a Identity>,
    permissions: &'a [Permission],
}

/// What a token toward `destination` is given before and after a removal.
struct Reached<'a> {
    destination: &'a Key,
    was: Option<Reaching<'a>>,
    now: Option<Reaching<'a>>,
    /// The identifier of the identity that gives `now`.
    by: String,
    /// Every (operation, selector) `now` reaches that `was` did not.
    widened: Vec<(String, Selector)>,
}

impl<'a> Removal<'a> {
    /// Whether the destination `resource` of the identity as it stood is gone after the change.
    fn removed(&self, resource: &Key) -> bool {
        self.after
            .is_none_or(|after| after.toward(resource).is_empty())
    }

    /// For every destination of the identity before or of the one applying after, what a token
    /// toward it carried and carries: the longest destination that covers it deciding, so no
    /// (destination, operation, selector) newly reachable through a shorter identity or
    /// destination goes unseen. An identity that stays is compared only where a destination it
    /// lost decided.
    fn reaches(&self) -> Vec<Reached<'a>> {
        let mut destinations: Vec<&'a Key> = Vec::new();
        for assignment in self.before.assignments.iter().chain(
            self.applying
                .iter()
                .flat_map(|identity| identity.assignments.iter()),
        ) {
            if !destinations.contains(&&assignment.resource) {
                destinations.push(&assignment.resource);
            }
        }
        destinations
            .into_iter()
            .filter_map(|destination| {
                let was = self.before.reaching(destination);
                if self.after.is_some()
                    && !was
                        .as_ref()
                        .is_some_and(|(resource, _)| self.removed(resource))
                {
                    return None;
                }
                let now = self
                    .applying
                    .and_then(|identity| identity.reaching(destination));
                if was.is_none() && now.is_none() {
                    return None;
                }
                let held = was
                    .as_ref()
                    .map(|(_, assignments)| resolved(assignments.iter().copied(), self.permissions))
                    .unwrap_or_default();
                let widened = now
                    .as_ref()
                    .map(|(_, assignments)| carried(assignments, destination, self.permissions))
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(operation, selector)| !holds(&held, operation, selector))
                    .collect();
                Some(Reached {
                    destination,
                    by: match (&now, self.applying) {
                        (Some(_), Some(identity)) => identity.identifier.to_string(),
                        _ => String::new(),
                    },
                    was,
                    now,
                    widened,
                })
            })
            .collect()
    }
}

impl Reached<'_> {
    /// Refuses what the removal makes reachable unless `allow_widen`, and then unless the giver
    /// may delegate each of it, `PermissionPolicy`'s delegation check for the caller and its
    /// ceiling.
    fn judge(
        &self,
        rules: &Rules<'_>,
        standing: &Standing<'_>,
        allow_widen: bool,
    ) -> Result<(), Refused> {
        let Some((resource, assignments)) = self.now.as_ref().filter(|_| !self.widened.is_empty())
        else {
            return Ok(());
        };
        if !allow_widen {
            let written = |reaching: Option<&Reaching<'_>>| {
                reaching
                    .map(|(_, held)| texts(held).join(", "))
                    .unwrap_or_else(|| "nothing".to_owned())
            };
            return Err(Refused::Conflict(
                codes::iam::ASSIGNMENT_WIDENING,
                format!(
                    "{} would apply in its place toward {}\n  before:  {}\n  after:   {}\n  give \
                     --allow-widen to apply it",
                    self.by,
                    self.destination,
                    written(self.was.as_ref()),
                    texts(assignments).join(", ")
                ),
            ));
        }
        for (operation, selector) in &self.widened {
            let delegates = standing.offline
                || (standing.tenant.is_some_and(|(tenant, tenant_type)| {
                    rules
                        .policy
                        .delegates(tenant, tenant_type, operation, selector)
                }) && standing.covers(rules.policy, resource, operation, selector));
            if !delegates {
                return Err(Refused::Conflict(
                    codes::iam::ASSIGNMENT_WIDENING,
                    format!(
                        "--allow-widen: `{operation}` on `{selector}` toward {} through {} is \
                         beyond what the caller may delegate",
                        self.destination, self.by
                    ),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::extension::{FixedTenants, TenantBound};

    use super::*;
    use crate::identity_sources::Settings;

    const AP: &str = "permguard://acme.com/global/eu-west-1/authority-plane";
    const LUCIA: &str =
        "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/identity/lucia";

    fn source(tenant: Tenant, name: &str, kind: &str) -> IdentitySource {
        IdentitySource {
            tenant,
            name: name.to_owned(),
            kind: kind.to_owned(),
            state: SourceState::Active,
            settings: Settings::new(),
            material: None,
        }
    }

    fn reference(tenant: Tenant, name: &str) -> SourceRef {
        SourceRef {
            tenant,
            name: name.to_owned(),
        }
    }

    fn identity(tenant: Tenant, name: &str, identifier: &str, sources: Vec<SourceRef>) -> Identity {
        let key = Key::parse(identifier).expect("a key");
        Identity {
            tenant,
            name: name.to_owned(),
            subject: matches!(key, Key::Identifier(_)).then(|| identifier.to_owned()),
            identifier: key,
            sources,
            state: IdentityState::Active,
            description: String::new(),
            assignments: Vec::new(),
            created_at: 1,
            updated_at: 1,
        }
    }

    fn judge(after: &[Identity]) -> Result<Checked, Refused> {
        judge_on(None, after)
    }

    /// The check, the Authority Plane holding `platform` as its platform record.
    fn judge_on(platform: Option<PlatformRecord>, after: &[Identity]) -> Result<Checked, Refused> {
        let own = Identifier::parse(AP).expect("an identifier");
        let sources = [
            source(Tenant::Administration, "acme-ca", identity_sources::X509),
            source(
                Tenant::Administration,
                "acme-spire",
                identity_sources::SPIFFE,
            ),
            source(Tenant::Administration, "corp-pki", identity_sources::X509),
            source(
                Tenant::Administration,
                identity_sources::ANCHOR,
                identity_sources::X509,
            ),
            source(Tenant::Application, "corporate-ca", identity_sources::X509),
        ];
        let rules = Rules {
            own: &own,
            directory: &FixedTenants,
            policy: &TenantBound,
            platform,
            profile: AssuranceProfile::Development,
            sources: &sources,
            permissions: &permguard_authority_contract::permissions::catalog().permissions,
        };
        check(&rules, &Giver::Offline, &[], after, false)
    }

    fn refused_with(result: Result<Checked, Refused>) -> &'static str {
        match result {
            Err(
                Refused::Invalid(code, _)
                | Refused::Forbidden(code, _)
                | Refused::Conflict(code, _),
            ) => code,
            other => panic!("refused, not {other:?}"),
        }
    }

    /// Sources admitted (Identities and permissions; SEC-053's other side, at write): an identity
    /// admits its own tenant's sources and `administration`'s, a tenant's source only its
    /// tenant's identities; an exact identity exactly one, and names its subject; an SVID never
    /// proves a person, and may prove a tenant's workload; a prefix names no subject; one
    /// identifier, one identity.
    #[test]
    fn an_identity_admits_the_sources_its_kind_and_its_tenant_allow() {
        let lucia = || {
            identity(
                Tenant::Application,
                "lucia",
                LUCIA,
                vec![reference(Tenant::Administration, "acme-ca")],
            )
        };
        judge(&[lucia()]).expect("a tenant's person admits the platform's source");
        let mario = format!("{AP}/tenants/administration/identity/mario");
        let platform = |sources| identity(Tenant::Administration, "mario", &mario, sources);
        assert_eq!(
            refused_with(judge(&[platform(vec![reference(
                Tenant::Application,
                "corporate-ca"
            )])])),
            codes::iam::IDENTITY_SOURCE_FORBIDDEN,
            "a tenant's source is admitted only by that tenant's identities"
        );
        assert_eq!(
            refused_with(judge(&[platform(vec![
                reference(Tenant::Administration, "acme-ca"),
                reference(Tenant::Administration, "acme-spire"),
            ])])),
            codes::common::INVALID_ARGUMENT,
            "an exact identity admits exactly one source"
        );
        assert_eq!(
            refused_with(judge(&[platform(vec![reference(
                Tenant::Administration,
                "acme-spire"
            )])])),
            codes::common::INVALID_ARGUMENT,
            "an SVID never proves a person"
        );
        assert_eq!(
            refused_with(judge(&[platform(vec![reference(
                Tenant::Administration,
                "nowhere"
            )])])),
            codes::common::INVALID_ARGUMENT,
            "a source the Authority Plane does not hold"
        );
        let billing = format!("{AP}/tenants/application/workload/billing");
        let workload = |sources| identity(Tenant::Application, "billing", &billing, sources);
        judge(&[workload(vec![reference(
            Tenant::Application,
            "corporate-ca",
        )])])
        .expect("a tenant's workload proved by its tenant's CA");
        judge(&[workload(vec![reference(
            Tenant::Administration,
            "acme-spire",
        )])])
        .expect("an SVID may prove a workload, never a person");
        let mut unnamed = workload(vec![reference(Tenant::Application, "corporate-ca")]);
        unnamed.subject = None;
        assert_eq!(
            refused_with(judge(&[unnamed])),
            codes::common::INVALID_ARGUMENT,
            "an exact identity names the subject its source vouches for"
        );
        let mut prefix = identity(
            Tenant::Administration,
            "hosts",
            "permguard://acme.com/global/eu-west-1/host/",
            vec![
                reference(Tenant::Administration, "acme-ca"),
                reference(Tenant::Administration, "acme-spire"),
            ],
        );
        judge(std::slice::from_ref(&prefix)).expect("a prefix admits several sources");
        prefix.subject = Some("permguard://acme.com/global/eu-west-1/host/x".to_owned());
        assert_eq!(
            refused_with(judge(&[prefix])),
            codes::common::INVALID_ARGUMENT
        );
        let mut twin = lucia();
        twin.name = "lucia-again".to_owned();
        assert_eq!(
            refused_with(judge(&[lucia(), twin])),
            codes::common::CONFLICT,
            "one identifier, one identity"
        );
        let mut star = lucia();
        star.name = "Lucia".to_owned();
        assert_eq!(
            refused_with(judge(&[star])),
            codes::common::INVALID_ARGUMENT
        );
    }

    /// The partition's record, its Hosts and Planes proved by `sources`.
    fn record(sources: &[(&str, permguard_core::platform::SourceKind)]) -> PlatformRecord {
        let planes = "permguard://acme.com/global/eu-west-1";
        let id = |path: &str| Identifier::parse(&format!("{planes}/{path}")).expect("an id");
        let shared = |path: &str| permguard_core::platform::SharedPlane {
            identifier: id(path),
            peer: "https://peer.acme.internal:5445".to_owned(),
            url: "https://read.acme.com".to_owned(),
            history: Vec::new(),
        };
        permguard_host::platform::document::sealed(
            id("platform-plane"),
            sources
                .iter()
                .map(
                    |(name, kind)| permguard_core::platform::InfrastructureSource {
                        name: (*name).to_owned(),
                        kind: *kind,
                    },
                )
                .collect(),
            permguard_core::platform::AuthorityPlane {
                identifier: id("authority-plane"),
                url: "https://ap.acme.com:8443".to_owned(),
                issuer: "https://ap.acme.com:8443".to_owned(),
            },
            shared("audit-plane"),
            shared("inventory-plane"),
        )
        .expect("a record")
    }

    /// The infrastructure's sources (`req1-iam-community.md` The infrastructure's sources, Who it
    /// binds; SEC-054, D29): an identity that covers a Host or a Plane admits only the sources the
    /// platform record names, refused `infrastructure_mismatch` otherwise; the source `anchor` is
    /// admitted by the trust root's exact identities alone, whatever the record names; an identity
    /// of no Host or Plane admits any source of its tenant's or `administration`'s.
    #[test]
    fn sec_054_the_infrastructure_s_identities_admit_only_the_platform_s_sources() {
        use permguard_core::platform::SourceKind::{Spiffe, X509};
        let spiffe_only = || Some(record(&[("acme-spire", Spiffe)]));
        let both = || Some(record(&[("acme-ca", X509), ("acme-spire", Spiffe)]));
        let planes = "permguard://acme.com/global/eu-west-1";
        let hosts = |sources: &[&str]| {
            identity(
                Tenant::Administration,
                "hosts",
                &format!("{planes}/host/"),
                sources
                    .iter()
                    .map(|name| reference(Tenant::Administration, name))
                    .collect(),
            )
        };
        let exact = |name: &str, path: &str, source: &str| {
            identity(
                Tenant::Administration,
                name,
                &format!("{planes}/{path}"),
                vec![reference(Tenant::Administration, source)],
            )
        };

        judge_on(both(), &[hosts(&["acme-ca", "acme-spire"])]).expect("the platform's sources");
        judge_on(spiffe_only(), &[hosts(&["acme-spire"])]).expect("a SPIFFE-only platform");
        let refused = judge_on(spiffe_only(), &[hosts(&["acme-ca", "acme-spire"])])
            .expect_err("a CA the platform does not name");
        assert!(
            matches!(&refused, Refused::Invalid(code, message)
                if *code == codes::iam::INFRASTRUCTURE_MISMATCH
                    && message.contains("admits administration/acme-ca, which is none of the platform's `infrastructure.sources`, acme-spire")),
            "{refused:?}"
        );
        assert_eq!(
            refused_with(judge_on(
                both(),
                &[exact(
                    "billing-dp-01",
                    "data-plane/billing-dp-01",
                    "corp-pki"
                )]
            )),
            codes::iam::INFRASTRUCTURE_MISMATCH,
            "a Data Plane's exact identity too"
        );
        judge(&[exact(
            "billing-dp-01",
            "data-plane/billing-dp-01",
            "corp-pki",
        )])
        .expect("without a record held, the Authority Plane judges no source of the record");

        // The trust root: `anchor` beside the record's sources, for its exact identities alone.
        for (name, path) in [
            ("platform-plane", "platform-plane"),
            ("authority-plane", "authority-plane"),
            (
                "host-0198f2aa-0000-7000-8000-000000000001",
                "host/0198f2aa-0000-7000-8000-000000000001",
            ),
        ] {
            judge_on(
                spiffe_only(),
                &[exact(name, path, identity_sources::ANCHOR)],
            )
            .unwrap_or_else(|refused| panic!("{path}: {refused:?}"));
        }
        for (name, path) in [
            ("audit-plane", "audit-plane"),
            ("billing-dp-01", "data-plane/billing-dp-01"),
            (
                "mario",
                "authority-plane/tenants/administration/identity/mario",
            ),
        ] {
            let refused = judge_on(
                spiffe_only(),
                &[exact(name, path, identity_sources::ANCHOR)],
            )
            .expect_err("anchor is the trust root's");
            assert!(
                matches!(&refused, Refused::Invalid(code, message)
                    if *code == codes::iam::INFRASTRUCTURE_MISMATCH
                        && message.contains("admits `anchor`, the trust root's source")),
                "{path}: {refused:?}"
            );
        }
        assert_eq!(
            refused_with(judge(&[hosts(&[identity_sources::ANCHOR])])),
            codes::iam::INFRASTRUCTURE_MISMATCH,
            "never a prefix, record held or not"
        );

        // Not the infrastructure: a person or a tenant's workload admits any source it may.
        judge_on(
            spiffe_only(),
            &[exact(
                "mario",
                "authority-plane/tenants/administration/identity/mario",
                "corp-pki",
            )],
        )
        .expect("a person of a source outside the infrastructure's");
    }

    /// WP-16 security, findings 8 and 10: an SVID never proves a person nor the trust root, so an
    /// identity that names or covers people admits no `spiffe` source, a prefix as an exact one,
    /// and the trust root's exact identities, `…/platform-plane`, `…/authority-plane`, admit none
    /// either (SEC-050); a prefix of a tenant's workloads may.
    #[test]
    fn an_identity_of_people_or_of_the_trust_root_admits_no_spiffe_source() {
        let spire = || vec![reference(Tenant::Administration, "acme-spire")];
        for (tenant, prefix) in [
            (
                Tenant::Application,
                format!("{AP}/tenants/application/identity/"),
            ),
            (Tenant::Application, format!("{AP}/tenants/application/")),
            (
                Tenant::Administration,
                format!("{AP}/tenants/administration/identity/"),
            ),
        ] {
            let refused = judge(&[identity(tenant, "people", &prefix, spire())])
                .expect_err("a prefix that covers people");
            assert!(
                matches!(&refused, Refused::Invalid(code, message)
                    if *code == codes::common::INVALID_ARGUMENT
                        && message.contains("an SVID never proves a person")),
                "{prefix}: {refused:?}"
            );
        }
        judge(&[identity(
            Tenant::Application,
            "pipelines",
            &format!("{AP}/tenants/application/workload/"),
            spire(),
        )])
        .expect("a tenant's workloads may be proved by an SVID");
        for path in ["platform-plane", "authority-plane"] {
            let refused = judge(&[identity(
                Tenant::Administration,
                path,
                &format!("permguard://acme.com/global/eu-west-1/{path}"),
                spire(),
            )])
            .expect_err("the trust root");
            assert!(
                matches!(&refused, Refused::Invalid(code, message)
                    if *code == codes::iam::INFRASTRUCTURE_MISMATCH
                        && message.contains("never by an SVID")),
                "{path}: {refused:?}"
            );
        }
    }

    /// Effective details and Configure: toward a Control Plane, a selector of the Data Plane's tree
    /// fits a member's operations, the grant operations and `membership.read`, and `frontier.read`,
    /// the frontier of the streams its members ship there, which the drain controller reads; no
    /// other operation, `streams.read`, which reads their records, neither, and toward no other
    /// Plane. The check refuses at write exactly what `/token`
    /// would leave out of the token.
    #[test]
    fn toward_a_control_plane_the_data_planes_tree_fits_the_drain_controllers_reads() {
        let control = "permguard://acme.com/global/eu-west-1/control-plane/main";
        let audit = "permguard://acme.com/global/eu-west-1/audit-plane";
        let data = "plane/data/tenant/application/profile/native/zone/z1/*";
        let reclaim = |toward: &str, assignments: &[&str]| {
            let mut identity = identity(
                Tenant::Administration,
                "reclaim",
                &format!("{AP}/tenants/administration/workload/reclaim"),
                vec![reference(Tenant::Administration, "acme-ca")],
            );
            identity.assignments = assignments
                .iter()
                .enumerate()
                .map(|(at, written)| {
                    let (permission, selector) = written.split_once('@').expect("written");
                    Assignment {
                        id: format!("0198f2aa-0000-7000-8000-00000000000{at}"),
                        resource: Key::parse(toward).expect("a destination"),
                        permission: permission.to_owned(),
                        selector: selector.to_owned(),
                    }
                })
                .collect();
            identity
        };

        let reads = [
            "membership.read@plane/control/tenant/application/profile/native/zone/z1/*".to_owned(),
            format!("membership.read@{data}"),
            format!("frontier.read@{data}"),
        ];
        let reads: Vec<&str> = reads.iter().map(String::as_str).collect();
        let drain = reclaim(control, &reads);
        judge(std::slice::from_ref(&drain)).expect("the drain controller's reads");
        let token = effective(
            &drain.assignments,
            &permguard_authority_contract::permissions::catalog().permissions,
            Kind::ControlPlane,
            |_, _| true,
        );
        let ledger =
            Resource::parse("plane/data/tenant/application/profile/native/zone/z1/ledger/main")
                .expect("a ledger");
        for operation in [operations::FRONTIER_READ, operations::MEMBERSHIP_READ] {
            assert!(
                token.iter().any(|detail| detail.covers(operation, &ledger)),
                "`/token` carries {operation} on the Data Plane's tree: {token:?}"
            );
        }

        for (toward, written) in [
            (control, format!("audit.read@{data}")),
            (control, format!("gc.manage@{data}")),
            (control, format!("streams.read@{data}")),
            (audit, format!("frontier.read@{data}")),
        ] {
            let refused =
                judge(&[reclaim(toward, &[written.as_str()])]).expect_err("off its destination");
            assert!(
                matches!(&refused, Refused::Invalid(code, message)
                if *code == codes::host::INVALID_SELECTOR
                    && message == &format!(
                        "`{written}` does not fit the Plane of the destination {toward}"
                    )),
                "{written} toward {toward}: {refused:?}"
            );
        }
    }
}
