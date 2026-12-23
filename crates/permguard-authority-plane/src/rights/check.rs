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
//! | Host and Plane entries, management entries | `permission_forbidden` |
//! | Above the profile, `tenant/*`, a selector off its destination | `invalid_selector` |
//! | One partition, one set | `infrastructure_mismatch` |
//! | Ceiling                | `assignment_ceiling`        |
//! | One cluster            | `cluster_conflict`      |
//! | Widening               | `assignment_widening`       |
//! | Never locked out       | `admin_lockout`        |

use std::collections::{BTreeMap, BTreeSet};

use permguard_authority_contract::permissions::catalogue;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::operations::{self, Reach};
use permguard_core::authz::{AuthorizationDetail, Resource, Selector, contained, resolve};
use permguard_core::codes;
use permguard_core::extension::{PermissionPolicy, TenantDirectory};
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
    pub policy: &'a dyn PermissionPolicy,
    /// The partition's platform record, when the Authority Plane holds one.
    pub platform: Option<PlatformRecord>,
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
        .filter_map(|name| catalogue().find(name))
        .any(|role| role.operations.iter().any(|held| held == operation))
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
                codes::iam::PERMISSION_FORBIDDEN,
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
                && catalogue()
                    .find("audit-member")
                    .is_some_and(|role| role.operations.iter().any(|held| held == operation))
                && *selector == Selector::under(Resource::plane("audit"));
            if !audit_member && !(management_allows(operation) && names_a_managed_tenant(selector))
            {
                return Err(Refused::Forbidden(
                    codes::iam::PERMISSION_FORBIDDEN,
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
                    codes::iam::PERMISSION_FORBIDDEN,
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
        // An automated operator is a service account proved by a certificate or an SVID, which
        // in `production` holds the narrow privileged operations its own entry names, its access
        // keys none (D-962): a prefix reaching service accounts gives none to all of them.
        if self.profile.at_least(AssuranceProfile::Production)
            && matches!(key, Key::Prefix(_))
            && key.reaches_service_accounts()
            && privileged(operation)
        {
            return Err(Refused::Forbidden(
                codes::iam::PERMISSION_FORBIDDEN,
                format!(
                    "in `production` `{operation}` is given to an automated operator by its own \
                     entry only, a service account proved by its certificate: {key} reaches every \
                     service account below it; the first person's rights come from `authority \
                     rights bootstrap`"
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

/// How many identities of `administration` hold `identities.write` on `plane/authority` toward `own`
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
                        .any(|detail| detail.covers(operations::IDENTITIES_WRITE, &authority))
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
                    .any(|detail| detail.covers(operations::IDENTITIES_WRITE, &resource))
            })
    }

    /// Whether the giver may give `operation` on `selector` toward `resource` (Ceiling): its own
    /// entry holds it toward a destination that covers `resource`, compared by operations, and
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
                                codes::iam::ASSIGNMENT_CEILING,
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
                });
            }
        }
        if let Some(before) = before_entry {
            let removal = Removal {
                before,
                after: after_entry,
                applying: after_entry.or_else(|| shorter_entry(&result, entry_key)),
            };
            for reach in removal.reaches() {
                reach.judge(rules, &standing, allow_widen)?;
                changes.push(Change {
                    action: "removed",
                    identifier: key.clone(),
                    resource: reach.destination.to_string(),
                    before: reach
                        .was
                        .map(|grant| texts(&grant.scopes))
                        .unwrap_or_default(),
                    after: reach
                        .now
                        .map(|grant| texts(&grant.scopes))
                        .unwrap_or_default(),
                    replaced_by: reach.by.clone(),
                });
            }
        }
    }
    let before_administrators = attested_administrators(rules.own, &committed, rules.authorities);
    if before_administrators > 0
        && attested_administrators(rules.own, &result, rules.authorities) == 0
    {
        return Err(Refused::Conflict(
            codes::iam::ADMIN_LOCKOUT,
            "no identity would keep identities.write: the way back is `permguard authority rights \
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

/// The destination of `entry` a token for what `destination` covers is given by: the longest
/// that covers it, alone (Rights, Longest destination).
fn reaching<'a>(entry: &'a Entry, destination: &Key) -> Option<&'a Grant> {
    entry
        .grants
        .iter()
        .filter(|grant| grant.resource.covers_key(destination))
        .max_by_key(|grant| grant.resource.depth())
}

/// Every (operation, selector) `grant` puts in a token toward what `destination` covers: its
/// roles resolved, those that fit the destination's Plane when its kind is known, every one when
/// it covers several kinds.
fn carried(grant: &Grant, destination: &Key) -> Vec<(String, Selector)> {
    let details = match destination.kind() {
        Some(kind) if plane_of(kind).is_some() => effective(&grant.scopes, kind, |_, _| true),
        _ => resolved(&grant.scopes),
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

/// A key a change takes an entry or destinations from (Manage the rights, Widening): what the
/// identifiers it covered reached before, through `before`, and reach after, through `applying`,
/// the entry itself when it stays, the shorter entry that takes its place when it goes.
struct Removal<'a> {
    before: &'a Entry,
    after: Option<&'a Entry>,
    applying: Option<&'a Entry>,
}

/// What a token toward `destination` is given before and after a removal.
struct Reached<'a> {
    destination: &'a Key,
    was: Option<&'a Grant>,
    now: Option<&'a Grant>,
    /// The key of the entry that gives `now`.
    by: String,
    /// Every (operation, selector) `now` reaches that `was` did not.
    widened: Vec<(String, Selector)>,
}

impl<'a> Removal<'a> {
    /// Whether `grant` of the entry as it stood is gone after the change.
    fn removed(&self, grant: &Grant) -> bool {
        self.after.is_none_or(|after| {
            after
                .grants
                .iter()
                .all(|kept| kept.resource != grant.resource)
        })
    }

    /// For every destination of the entry before or of the one applying after, what a token
    /// toward it carried and carries: every region of the destinations is one of them, the longest
    /// destination that covers it deciding, so no (destination, operation, selector) newly
    /// reachable through a shorter entry or destination goes unseen. An entry that stays is
    /// compared only where a destination it lost decided.
    fn reaches(&self) -> Vec<Reached<'a>> {
        let mut destinations: Vec<&'a Key> = Vec::new();
        for grant in self
            .before
            .grants
            .iter()
            .chain(self.applying.iter().flat_map(|entry| entry.grants.iter()))
        {
            if !destinations.contains(&&grant.resource) {
                destinations.push(&grant.resource);
            }
        }
        destinations
            .into_iter()
            .filter_map(|destination| {
                let was = reaching(self.before, destination);
                if self.after.is_some() && !was.is_some_and(|grant| self.removed(grant)) {
                    return None;
                }
                let now = self.applying.and_then(|entry| reaching(entry, destination));
                if was.is_none() && now.is_none() {
                    return None;
                }
                let held = was.map(|grant| resolved(&grant.scopes)).unwrap_or_default();
                let widened = now
                    .map(|grant| carried(grant, destination))
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(operation, selector)| !holds(&held, operation, selector))
                    .collect();
                Some(Reached {
                    destination,
                    was,
                    now,
                    by: match (now, self.applying) {
                        (Some(_), Some(entry)) => entry.identifier.to_string(),
                        _ => String::new(),
                    },
                    widened,
                })
            })
            .collect()
    }
}

impl Reached<'_> {
    /// Refuses what the removal makes reachable unless `allow_widen`, and then unless the giver
    /// may delegate each of it, `PermissionPolicy`'s delegation check for the caller and its ceiling.
    fn judge(
        &self,
        rules: &Rules<'_>,
        standing: &Standing<'_>,
        allow_widen: bool,
    ) -> Result<(), Refused> {
        let Some(now) = self.now.filter(|_| !self.widened.is_empty()) else {
            return Ok(());
        };
        if !allow_widen {
            let scopes = |grant: Option<&Grant>| {
                grant
                    .map(|grant| texts(&grant.scopes).join(", "))
                    .unwrap_or_else(|| "nothing".to_owned())
            };
            return Err(Refused::Conflict(
                codes::iam::ASSIGNMENT_WIDENING,
                format!(
                    "{} would apply in its place toward {}\n  before:  {}\n  after:   {}\n  give \
                     --allow-widen to apply it",
                    self.by,
                    self.destination,
                    scopes(self.was),
                    scopes(Some(now))
                ),
            ));
        }
        for (operation, selector) in &self.widened {
            let delegates = standing.offline
                || (standing.tenant.is_some_and(|(tenant, tenant_type)| {
                    rules
                        .policy
                        .delegates(tenant, tenant_type, operation, selector)
                }) && standing.covers(rules.policy, &now.resource, operation, selector));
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
                platform: record.cloned(),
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
