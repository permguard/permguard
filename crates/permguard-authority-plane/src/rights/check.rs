// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The one check of the rights table (`req1-iam-community.md` Manage the rights, One check): what
//! `set`, `delete`, `apply`, `--prune` and `bootstrap` call, on the table as committed before the
//! change and as it stands after it, inside the transaction that takes the tokens' revision row.
//! The giver's own entry as it stood before the change alone decides Owner and Ceiling; every
//! invariant is judged on the state after it.
//!
//! | Rule                   | Refusal                 |
//! | ---------------------- | ----------------------- |
//! | Owner                  | `owner_forbidden`       |
//! | Namespace, destination | `invalid_argument`      |
//! | Tenant branches        | `tenant_forbidden`      |
//! | Tenant bound, containment, application entries | `tenant_forbidden` |
//! | Host and Plane entries, management entries | `role_forbidden` |
//! | Above the profile, `tenant/*`, a selector off its destination | `invalid_selector` |
//! | One partition, one set | `infrastructure_mismatch` |
//! | Ceiling                | `rights_ceiling`        |
//! | One cluster            | `cluster_conflict`      |
//! | Widening               | `rights_widening`       |
//! | Never locked out       | `rights_lockout`        |

use std::collections::{BTreeMap, BTreeSet};

use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::operations::{self, Reach};
use permguard_core::authz::{AuthorizationDetail, Resource, Role, Selector, contained, resolve};
use permguard_core::codes;
use permguard_core::extension::{RolePolicy, TenantDirectory};
use permguard_core::identifier::{Identifier, Kind, Principal, Tenant, TenantType};
use permguard_core::platform::PlatformRecord;

use super::{Entry, Grant, Written, admin_entry, applying_among, effective, fits, plane_of};
use crate::authorities::{self, State, Trusted};
use crate::key::Key;

/// Who makes a change: a principal by its identifier, or `authority rights bootstrap`, offline,
/// every replica stopped, which is the platform's root.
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

/// What the check reads beside the table.
pub struct Rules<'a> {
    /// The Authority Plane: its trust domain and partition are its namespace.
    pub own: &'a Identifier,
    pub directory: &'a dyn TenantDirectory,
    pub policy: &'a dyn RolePolicy,
    /// The partition's platform record, when the Authority Plane holds one.
    pub platform: Option<&'a PlatformRecord>,
    pub profile: AssuranceProfile,
    /// The authorities in force: who is attested.
    pub authorities: &'a [Trusted],
    /// Whether `tenant` holds a service account `name`.
    pub account: &'a dyn Fn(Tenant, &str) -> Result<bool, String>,
}

/// One key a change adds, removes or changes, toward one destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// `added`, `removed` or `changed`.
    pub action: &'static str,
    pub identifier: String,
    pub resource: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
    /// The entry that applies in its place, for a removal a shorter one takes over.
    pub replaced_by: String,
    /// Whether it makes reachable what was not.
    pub widens: bool,
}

/// What the check found of a change it passed.
#[derive(Debug, Clone, Default)]
pub struct Checked {
    pub changes: Vec<Change>,
}

/// Whether `operation` is one no access key holds in `production` (Configure): of the
/// `Administrative` class, `members.grant`, `members.approve`, `members.revoke` or `policy.push`.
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

/// What a scope list gives, every role resolved, nothing narrowed.
fn resolved(scopes: &[Written]) -> Vec<AuthorizationDetail> {
    resolve(scopes.iter().map(|written| &written.0), |_, _| true)
}

fn texts(scopes: &[Written]) -> Vec<String> {
    scopes.iter().map(|written| written.0.to_string()).collect()
}

/// Whether `details` give `operation` on everything `selector` covers.
fn holds(details: &[AuthorizationDetail], operation: &str, selector: &Selector) -> bool {
    details
        .iter()
        .any(|detail| detail.actions.contains(operation) && detail.selector.covers(selector))
}

/// The operations the exact entry of `…/tenant-plane` may hold (Manage the rights, Management
/// entries): the zone roles', `zone-manager`'s, `membership-manager`'s, `authority-admin`'s and
/// `inventory-reader`'s, and `gc.manage` for `gc tenant`.
fn management_allows(operation: &str) -> bool {
    operations::reach(operation) == Some(Reach::Zone)
        || operation == operations::GC_MANAGE
        || [
            "zone-manager",
            "membership-manager",
            "authority-admin",
            "inventory-reader",
        ]
        .into_iter()
        .filter_map(Role::find)
        .any(|role| role.operations.contains(&operation))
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
                    return match self.platform {
                        Some(record) if record.platform() == identifier => Ok(()),
                        _ => mismatch("is not the Platform Plane the platform record names"),
                    };
                }
                Kind::AuthorityPlane if identifier.principal().is_none() => {
                    let named = self
                        .platform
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
            return Err(Refused::Invalid(
                codes::common::INVALID_ARGUMENT,
                format!(
                    "the destination {resource} is outside this Authority Plane's trust domain and \
                     partition"
                ),
            ));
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
            Err(Refused::Invalid(
                codes::common::INVALID_ARGUMENT,
                format!("the destination {resource} names no Plane or Host a token is for"),
            ))
        }
    }

    /// Every rule an entry written by a change holds on its own (Manage the rights).
    fn entry(&self, entry: &Entry, giver_type: Option<TenantType>) -> Result<(), Refused> {
        let key = &entry.identifier;
        if !self.in_namespace(key) {
            return Err(Refused::Invalid(
                codes::common::INVALID_ARGUMENT,
                format!("{key} is outside this Authority Plane's trust domain and partition"),
            ));
        }
        if key.above_tenants() {
            return Err(Refused::Forbidden(
                codes::iam::TENANT_FORBIDDEN,
                format!(
                    "{key} covers a tenant's identifiers from above its branch: a tenant's \
                     identifiers take their rights only from entries under its own branch"
                ),
            ));
        }
        let owner = match key.tenant() {
            Some(tenant) => Some((tenant, self.tenant_type(tenant)?)),
            None => None,
        };
        let management = is_management(key);
        if management && !matches!(giver_type, None | Some(TenantType::Administration)) {
            return Err(Refused::Forbidden(
                codes::iam::ROLE_FORBIDDEN,
                format!("only `administration` sets the management entry {key}"),
            ));
        }
        // A principal of `administration`: an identity or a service account, or a prefix of them.
        let administration_principal = matches!(owner, Some((_, TenantType::Administration)))
            && key.kind() == Some(Kind::AuthorityPlane);
        if let Key::Identifier(identifier) = key
            && identifier.principal() == Some(Principal::ServiceAccount)
            && let (Some(tenant), Some(name)) = (identifier.tenant(), identifier.name())
        {
            let held = (self.account)(tenant, name.as_str()).map_err(Refused::Unavailable)?;
            if !held {
                return Err(Refused::Invalid(
                    codes::common::INVALID_ARGUMENT,
                    format!("{key} names no service account of the tenant `{tenant}`"),
                ));
            }
        }
        for grant in &entry.grants {
            self.destination(&grant.resource)?;
            let toward = grant.resource.kind();
            for scope in &grant.scopes {
                let selector = scope.0.selector();
                let given = scope.0.operations();
                if let Some(kind) = toward
                    && !given
                        .iter()
                        .any(|operation| fits(kind, selector, operation))
                {
                    return Err(Refused::Invalid(
                        codes::host::INVALID_SELECTOR,
                        format!(
                            "`{}` does not fit the Plane of the destination {}",
                            scope.0, grant.resource
                        ),
                    ));
                }
                if matches!(selector, Selector::EveryTenant { .. }) && !management {
                    return Err(Refused::Invalid(
                        codes::host::INVALID_SELECTOR,
                        format!(
                            "`{selector}` is accepted only in the management entry of \
                             `…/tenant-plane`"
                        ),
                    ));
                }
                for operation in &given {
                    self.operation(entry, grant, operation, selector, owner, management)?;
                }
                let zone = given
                    .iter()
                    .any(|operation| operations::reach(operation) == Some(Reach::Zone));
                if zone && selector.is_administrative() && !administration_principal && !management
                {
                    return Err(Refused::Invalid(
                        codes::host::INVALID_SELECTOR,
                        format!(
                            "`{}`: a zone operation on a selector above the profile is given only \
                             to a principal of `administration` and to the management entry; \
                             name `profile/native`",
                            scope.0
                        ),
                    ));
                }
            }
        }
        Ok(())
    }

    /// The rules one operation an entry gives on `selector` holds.
    fn operation(
        &self,
        entry: &Entry,
        grant: &Grant,
        operation: &str,
        selector: &Selector,
        owner: Option<(Tenant, TenantType)>,
        management: bool,
    ) -> Result<(), Refused> {
        let key = &entry.identifier;
        if management {
            let audit_member = grant.resource.kind() == Some(Kind::AuditPlane)
                && Role::find("audit-member")
                    .is_some_and(|role| role.operations.contains(&operation))
                && *selector == Selector::under(Resource::plane("audit"));
            if !audit_member && !(management_allows(operation) && names_a_managed_tenant(selector))
            {
                return Err(Refused::Forbidden(
                    codes::iam::ROLE_FORBIDDEN,
                    format!(
                        "the management entry {key} holds `{operation}` on `{selector}` outside \
                         its bounds: the operations of its allowlist, on tenants other than \
                         `administration`"
                    ),
                ));
            }
            return Ok(());
        }
        if key.reaches_host_or_plane() {
            let member = operations::reach(operation) == Some(Reach::Member);
            let reporter = operation != operations::KEYS_REPORT
                || grant.resource.kind() == Some(Kind::AuthorityPlane);
            if !member || !reporter {
                return Err(Refused::Forbidden(
                    codes::iam::ROLE_FORBIDDEN,
                    format!(
                        "an entry that covers a Plane holds only member roles: data-plane-member, \
                         audit-member, host-member and, toward its Authority Plane, key-reporter; \
                         {key} is given `{operation}`"
                    ),
                ));
            }
        }
        if key.reaches(Kind::Application) && operations::reach(operation) != Some(Reach::Zone) {
            return Err(Refused::Forbidden(
                codes::iam::TENANT_FORBIDDEN,
                format!(
                    "an application's entry holds zone roles only; {key} is given `{operation}`"
                ),
            ));
        }
        if let Some((tenant, tenant_type)) = owner {
            if !self.policy.admits(tenant, tenant_type, operation, selector) {
                return Err(Refused::Forbidden(
                    codes::iam::TENANT_FORBIDDEN,
                    format!(
                        "`{operation}` on `{selector}` is not a role the tenant `{tenant}` may \
                         hold: a principal of a tenant of type {} holds only zone roles, inside \
                         its tenant",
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
        if self.profile.at_least(AssuranceProfile::Production)
            && key.reaches_service_accounts()
            && privileged(operation)
        {
            return Err(Refused::Forbidden(
                codes::iam::ROLE_FORBIDDEN,
                format!(
                    "in `production` no access key holds `{operation}`: {key} names service \
                     accounts; the first person's rights come from `authority rights bootstrap`"
                ),
            ));
        }
        Ok(())
    }
}

/// The table as a change leaves it, by key.
fn by_key(entries: &[Entry]) -> BTreeMap<String, &Entry> {
    entries
        .iter()
        .map(|entry| (entry.identifier.to_string(), entry))
        .collect()
}

/// The Control Plane destinations of `entry`.
fn control_planes(entry: &Entry) -> Vec<&Grant> {
    entry
        .grants
        .iter()
        .filter(|grant| grant.resource.reaches(Kind::ControlPlane))
        .collect()
}

/// The Control Plane an exact Data Plane entry names, when it names one.
pub fn control_plane_of(entry: &Entry) -> Option<Identifier> {
    if !matches!(&entry.identifier, Key::Identifier(identifier) if identifier.kind() == Kind::DataPlane)
    {
        return None;
    }
    control_planes(entry)
        .into_iter()
        .find_map(|grant| match &grant.resource {
            Key::Identifier(identifier) => Some(identifier.clone()),
            Key::Prefix(_) => None,
        })
}

/// One cluster (Rights, One cluster): only a Data Plane's exact entry names a Control Plane, one
/// at most, an identifier; a change never swaps one for another.
fn one_cluster(before: Option<&Entry>, after: &Entry) -> Result<(), Refused> {
    let key = &after.identifier;
    if !key.reaches(Kind::DataPlane) {
        return Ok(());
    }
    let named = control_planes(after);
    let conflict = |why: String| Err(Refused::Conflict(codes::iam::CLUSTER_CONFLICT, why));
    match key {
        Key::Prefix(_) if !named.is_empty() => conflict(format!(
            "{key} covers Data Planes: only a Data Plane's exact entry names a Control Plane"
        )),
        Key::Identifier(_)
            if named.len() > 1
                || named
                    .iter()
                    .any(|grant| matches!(grant.resource, Key::Prefix(_))) =>
        {
            conflict(format!(
                "{key} names one Control Plane at most, an identifier: delete the one it holds \
                 first (Moving a Data Plane to another cluster)"
            ))
        }
        _ => match (before.and_then(control_plane_of), control_plane_of(after)) {
            (Some(was), Some(now)) if was != now => conflict(format!(
                "{key} would move from {was} to {now} in one change: delete the destination \
                 first, then give the new one through the move's barrier"
            )),
            _ => Ok(()),
        },
    }
}

/// How many identities of `administration` hold `rights.write` on `plane/authority` toward `own`
/// among `entries`, each attested by an `active` authority among `authorities`.
pub fn attested_administrators(
    own: &Identifier,
    entries: &[Entry],
    authorities: &[Trusted],
) -> usize {
    let authority = Resource::plane(crate::PLANE);
    entries
        .iter()
        .filter(|entry| {
            let Key::Identifier(identifier) = &entry.identifier else {
                return false;
            };
            identifier.tenant() == Some(Tenant::Administration)
                && identifier.principal() == Some(Principal::Identity)
                && entry.destination(own).is_some_and(|grant| {
                    effective(&grant.scopes, Kind::AuthorityPlane, |_, _| true)
                        .iter()
                        .any(|detail| detail.covers(operations::RIGHTS_WRITE, &authority))
                })
                && authorities::attesting(authorities, identifier)
                    .is_some_and(|(held, _)| held.state == State::Active)
        })
        .count()
}

/// What `giver` stands on: its tenant's type when it has one, whether it is the platform's root,
/// and its own entry as committed before the change.
struct Standing<'a> {
    offline: bool,
    tenant: Option<(Tenant, TenantType)>,
    root: bool,
    entry: Option<&'a Entry>,
}

impl Standing<'_> {
    /// Whether the giver changes entries `owner` owns: the platform's on `plane/authority`, a
    /// tenant's on `plane/authority/tenant/<t>`.
    fn manages(&self, own: &Identifier, owner: Option<Tenant>) -> bool {
        if self.offline {
            return true;
        }
        let resource = match owner {
            None => Resource::plane(crate::PLANE),
            Some(tenant) => Resource::plane_tenant(crate::PLANE, tenant),
        };
        self.entry
            .and_then(|entry| entry.destination(own))
            .is_some_and(|grant| {
                effective(&grant.scopes, Kind::AuthorityPlane, |_, _| true)
                    .iter()
                    .any(|detail| detail.covers(operations::RIGHTS_WRITE, &resource))
            })
    }

    /// Whether the giver may give `operation` on `selector` toward `resource` (Ceiling): its own
    /// entry holds it toward a destination that covers `resource`, compared by operations, and
    /// `RolePolicy` admits it for the giver's tenant.
    fn covers(
        &self,
        policy: &dyn RolePolicy,
        resource: &Key,
        operation: &str,
        selector: &Selector,
    ) -> bool {
        if self.root {
            return true;
        }
        let held = self.entry.is_some_and(|entry| {
            entry.grants.iter().any(|grant| {
                grant.resource.covers_key(resource)
                    && holds(&resolved(&grant.scopes), operation, selector)
            })
        });
        held && self.tenant.is_none_or(|(tenant, tenant_type)| {
            policy.admits(tenant, tenant_type, operation, selector)
        })
    }
}

/// Judges the change from `before`, the table as committed, to `after`, as `giver` makes it.
pub fn check(
    rules: &Rules<'_>,
    giver: &Giver,
    before: &[Entry],
    after: &[Entry],
    allow_widen: bool,
) -> Result<Checked, Refused> {
    let admin = admin_entry(rules.own);
    let mut committed = before.to_vec();
    committed.push(admin.clone());
    let mut result = after.to_vec();
    result.push(admin.clone());
    let standing = match giver {
        Giver::Offline => Standing {
            offline: true,
            tenant: None,
            root: true,
            entry: None,
        },
        Giver::Principal(identifier) => {
            let tenant = match identifier.tenant() {
                Some(tenant) => Some((tenant, rules.tenant_type(tenant)?)),
                None => None,
            };
            let entry = applying_among(&committed, identifier);
            let mut standing = Standing {
                offline: false,
                tenant,
                root: false,
                entry,
            };
            standing.root = matches!(tenant, Some((_, TenantType::Administration)))
                && standing.manages(rules.own, None);
            standing
        }
    };
    let giver_type = standing.tenant.map(|(_, tenant_type)| tenant_type);
    let was = by_key(before);
    let is = by_key(after);
    if is.contains_key(&admin.identifier.to_string()) {
        return Err(Refused::Invalid(
            codes::common::INVALID_ARGUMENT,
            "the built-in `admin` entry is never changed".to_owned(),
        ));
    }
    let keys: BTreeSet<&String> = was.keys().chain(is.keys()).collect();
    let mut changes = Vec::new();
    for key in keys {
        let (before_entry, after_entry) = (was.get(key).copied(), is.get(key).copied());
        if before_entry == after_entry {
            continue;
        }
        let entry_key = after_entry.or(before_entry).map(|entry| &entry.identifier);
        let Some(entry_key) = entry_key else { continue };
        if !standing.manages(rules.own, entry_key.tenant()) {
            return Err(Refused::Forbidden(
                codes::iam::OWNER_FORBIDDEN,
                format!("the giver does not manage the owner of {entry_key}"),
            ));
        }
        if let Some(entry) = after_entry {
            rules.entry(entry, giver_type)?;
            one_cluster(before_entry, entry)?;
            for grant in &entry.grants {
                let held = before_entry.and_then(|before| {
                    before
                        .grants
                        .iter()
                        .find(|held| held.resource == grant.resource)
                });
                if held.is_some_and(|held| held.scopes == grant.scopes) {
                    continue;
                }
                for detail in resolved(&grant.scopes) {
                    for operation in &detail.actions {
                        if !standing.covers(
                            rules.policy,
                            &grant.resource,
                            operation,
                            &detail.selector,
                        ) {
                            return Err(Refused::Forbidden(
                                codes::iam::RIGHTS_CEILING,
                                format!(
                                    "`{operation}` on `{}` toward {} is beyond the giver's ceiling",
                                    detail.selector, grant.resource
                                ),
                            ));
                        }
                    }
                }
                changes.push(Change {
                    action: if held.is_some() { "changed" } else { "added" },
                    identifier: key.clone(),
                    resource: grant.resource.to_string(),
                    before: held.map(|held| texts(&held.scopes)).unwrap_or_default(),
                    after: texts(&grant.scopes),
                    replaced_by: String::new(),
                    widens: false,
                });
            }
        }
        // What a removal leaves reachable, through a shorter entry or destination.
        let removed: Vec<&Grant> = before_entry
            .map(|before| {
                before
                    .grants
                    .iter()
                    .filter(|grant| {
                        after_entry.is_none_or(|after| {
                            after
                                .grants
                                .iter()
                                .all(|kept| kept.resource != grant.resource)
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        for gone in removed {
            let replacement = match after_entry {
                // A destination taken from an entry: a shorter destination of the same entry.
                Some(entry) => entry
                    .grants
                    .iter()
                    .filter(|grant| grant.resource.covers_key(&gone.resource))
                    .max_by_key(|grant| grant.resource.depth())
                    .map(|grant| (entry.identifier.to_string(), grant)),
                // An entry taken away: the shorter entry that applies in its place.
                None => shorter_entry(&result, entry_key).and_then(|shorter| {
                    shorter
                        .grants
                        .iter()
                        .filter(|grant| {
                            grant.resource.covers_key(&gone.resource)
                                || gone.resource.covers_key(&grant.resource)
                        })
                        .max_by_key(|grant| grant.resource.depth())
                        .map(|grant| (shorter.identifier.to_string(), grant))
                }),
            };
            let removed_details = resolved(&gone.scopes);
            let widened: Vec<(String, Selector)> = replacement
                .iter()
                .flat_map(|(_, grant)| resolved(&grant.scopes))
                .flat_map(|detail| {
                    detail
                        .actions
                        .iter()
                        .map(|operation| (operation.clone(), detail.selector.clone()))
                        .collect::<Vec<_>>()
                })
                .filter(|(operation, selector)| !holds(&removed_details, operation, selector))
                .collect();
            if let Some((by, grant)) = replacement.as_ref().filter(|_| !widened.is_empty()) {
                if !allow_widen {
                    return Err(Refused::Conflict(
                        codes::iam::RIGHTS_WIDENING,
                        format!(
                            "{by} would apply in its place\n  before:  {}\n  after:   {}\n  give \
                             --allow-widen to apply it",
                            texts(&gone.scopes).join(", "),
                            texts(&grant.scopes).join(", ")
                        ),
                    ));
                }
                for (operation, selector) in &widened {
                    let delegates = standing.offline
                        || (standing.tenant.is_some_and(|(tenant, tenant_type)| {
                            rules
                                .policy
                                .delegates(tenant, tenant_type, operation, selector)
                        }) && standing.covers(
                            rules.policy,
                            &grant.resource,
                            operation,
                            selector,
                        ));
                    if !delegates {
                        return Err(Refused::Conflict(
                            codes::iam::RIGHTS_WIDENING,
                            format!(
                                "--allow-widen: `{operation}` on `{selector}` through {by} is \
                                 beyond what the caller may delegate"
                            ),
                        ));
                    }
                }
            }
            changes.push(Change {
                action: "removed",
                identifier: key.clone(),
                resource: gone.resource.to_string(),
                before: texts(&gone.scopes),
                after: replacement
                    .as_ref()
                    .map(|(_, grant)| texts(&grant.scopes))
                    .unwrap_or_default(),
                replaced_by: replacement.map(|(by, _)| by).unwrap_or_default(),
                widens: !widened.is_empty(),
            });
        }
    }
    let before_administrators = attested_administrators(rules.own, &committed, rules.authorities);
    if before_administrators > 0
        && attested_administrators(rules.own, &result, rules.authorities) == 0
    {
        return Err(Refused::Conflict(
            codes::iam::RIGHTS_LOCKOUT,
            "no identity would keep rights.write: the way back is `permguard authority rights \
             bootstrap`"
                .to_owned(),
        ));
    }
    Ok(Checked { changes })
}

/// The entry of `entries` that applies in place of `key` once it is gone: the longest whose key
/// covers it, shorter than it.
fn shorter_entry<'a>(entries: &'a [Entry], key: &Key) -> Option<&'a Entry> {
    entries
        .iter()
        .filter(|entry| entry.identifier != *key && entry.identifier.covers_key(key))
        .max_by_key(|entry| entry.identifier.depth())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::authz::Scope;
    use permguard_core::extension::{FixedTenants, TenantBound};

    use super::*;

    const AP: &str = "permguard://acme.com/global/eu-west-1/authority-plane";

    fn id(text: &str) -> Identifier {
        Identifier::parse(text).expect("an identifier")
    }

    fn entry(key: &str, resource: &str, scope: &str) -> Entry {
        Entry {
            identifier: Key::parse(key).expect("a key"),
            grants: vec![Grant {
                resource: Key::parse(resource).expect("a destination"),
                scopes: vec![Written(Scope::parse(scope).expect("a scope"))],
            }],
        }
    }

    fn record(platform: &str, authority: &str) -> PlatformRecord {
        let shared = |kind: &str| permguard_core::platform::SharedPlane {
            identifier: id(&format!("permguard://acme.com/global/eu-west-1/{kind}")),
            peer: "https://shared.acme.internal:5445".to_owned(),
            url: "https://shared.acme.com".to_owned(),
            history: Vec::new(),
        };
        PlatformRecord::new(
            PlatformRecord::VERSION,
            id(platform),
            permguard_core::platform::AuthorityPlane {
                identifier: id(authority),
                url: "https://ap.acme.com:8443".to_owned(),
                issuer: "https://ap.acme.com:8443".to_owned(),
            },
            shared("audit-plane"),
            shared("inventory-plane"),
            format!("sha256:{}", "0".repeat(64)),
        )
        .expect("a record")
    }

    /// SEC-047 (Platform Plane, One partition, one set): `rights set` and `apply` refuse a
    /// destination of kind `platform-plane` or `authority-plane` other than the one the platform
    /// record names, and of kind `audit-plane` or `inventory-plane` outside its partition.
    #[test]
    fn sec_047_a_destination_of_a_shared_plane_follows_the_platform_record() {
        let own = id(AP);
        let account = |_: Tenant, _: &str| Ok(true);
        let judge = |record: Option<&PlatformRecord>, destination: &str| {
            let rules = Rules {
                own: &own,
                directory: &FixedTenants,
                policy: &TenantBound,
                platform: record,
                profile: AssuranceProfile::Development,
                authorities: &[],
                account: &account,
            };
            let written = entry(
                "permguard://acme.com/global/eu-west-1/control-plane/",
                destination,
                "audit-member@plane/audit/*",
            );
            check(&rules, &Giver::Offline, &[], &[written], false)
        };
        let platform = "permguard://acme.com/global/eu-west-1/platform-plane";
        let mismatch = |result: Result<Checked, Refused>| matches!(result, Err(Refused::Invalid(code, _)) if code == codes::iam::INFRASTRUCTURE_MISMATCH);
        assert!(mismatch(judge(None, platform)), "no record names it");
        let named = record(platform, AP);
        assert!(
            !mismatch(judge(Some(&named), platform)),
            "the Platform Plane the record names"
        );
        let another = record("permguard://acme.com/global/us-east-1/platform-plane", AP);
        assert!(
            mismatch(judge(Some(&another), platform)),
            "another Platform Plane"
        );
        let successor = record(
            platform,
            "permguard://acme.com/global/us-east-1/authority-plane",
        );
        assert!(
            mismatch(judge(
                Some(&successor),
                "permguard://acme.com/global/us-east-1/authority-plane"
            )),
            "a new Authority Plane is another installation"
        );
        assert!(
            mismatch(judge(Some(&successor), AP)),
            "the record names another"
        );
        assert!(
            judge(
                Some(&named),
                "permguard://acme.com/global/eu-west-1/audit-plane/2027"
            )
            .is_ok()
        );
        assert!(mismatch(judge(
            Some(&named),
            "permguard://acme.com/0198f2aa-0000-7000-8000-0000000000aa/eu-west-1/inventory-plane"
        )));
    }
}
