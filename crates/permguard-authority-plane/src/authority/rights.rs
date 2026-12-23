// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The rights table at runtime (`req1-iam-community.md` Manage the rights): `RightsService` and
//! `/authority/v1/rights`, `RolesService` and `/authority/v1/roles`, and `authority rights
//! bootstrap`. Reads under `identities.read`, changes under `identities.write`, on `plane/authority` for the
//! platform's entries and on `plane/authority/tenant/<t>` for the entries t owns.
//!
//! | Rule                   | Where                                                           |
//! | ---------------------- | --------------------------------------------------------------- |
//! | One check              | [`check::check`], at commit, under the tokens' revision row     |
//! | Revision               | the owner's, against `expected_revision`; the table's rises too |
//! | `apply` and revision   | the document's revision, the one the caller's scope reads       |
//! | Revocation             | every token whose identifier's longest match the change moves   |
//! | Moving a Data Plane    | the move recorded with T, the new Control Plane only through a barrier |
//! | Audit                  | a security mutation, each entry whole before and after in its owner's trail |

use std::collections::BTreeMap;

use permguard_authority_contract::permissions::{Permission, catalogue};
use permguard_core::authz::Principal as Caller;
use permguard_core::authz::{Actor, AuthorizationDetail, Grantable, Scope, operations};
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{Identifier, Kind, Principal, Tenant};
use permguard_core::{AccessDenial, ApiError, ErrorClass, Fact, codes};
use permguard_host::operations::mutation::{Applied, Applying, Failure};
use serde::{Deserialize, Serialize};

use super::plans::{self, Controlled};
use super::{
    Authority, DEFAULT_PAGE, MAX_PAGE, ManagementAnswer, Refusal, RevokedTokens, invalid,
    not_found, resource, tenant_resource, unavailable,
};
use crate::accounts::AccountsError;
use crate::authorities::{self, State, Trusted};
use crate::key::Key;
use crate::rights::check::{self, Giver, Refused, Rules};
use crate::rights::{self, Entry, Grant, Move, Written};
use crate::state::{self, Item};

/// The session lease of a moved Data Plane's memberships when the caller states none: an hour.
pub const DEFAULT_MAX_SESSION: u64 = 3_600;

/// The audit actions of the rights' changes.
pub mod actions {
    pub const SET: &str = "authority.rights.set";
    pub const DELETED: &str = "authority.rights.deleted";
    pub const APPLIED: &str = "authority.rights.applied";
    pub const BOOTSTRAPPED: &str = "authority.rights.bootstrapped";
    pub const RECORDED: &str = permguard_host::audit::AUDIT_RIGHTS_RECORDED;
}

/// One destination of an entry, as the API carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantBody {
    pub resource: String,
    pub scopes: Vec<String>,
}

/// One entry, as the API carries it: its owner follows from its key, never given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntryBody {
    pub identifier: String,
    pub grants: Vec<GrantBody>,
}

impl EntryBody {
    fn of(entry: &Entry) -> Self {
        Self {
            identifier: entry.identifier.to_string(),
            grants: entry
                .grants
                .iter()
                .map(|grant| GrantBody {
                    resource: grant.resource.to_string(),
                    scopes: grant
                        .scopes
                        .iter()
                        .map(|scope| scope.0.to_string())
                        .collect(),
                })
                .collect(),
        }
    }

    /// The entry this body states, every key and scope in its canonical form.
    fn read(&self) -> Result<Entry, Refusal> {
        Ok(Entry {
            identifier: key_of(&self.identifier)?,
            grants: self
                .grants
                .iter()
                .map(|grant| {
                    Ok(Grant {
                        resource: key_of(&grant.resource)?,
                        scopes: scopes_of(&grant.scopes)?,
                    })
                })
                .collect::<Result<_, Refusal>>()?,
        })
    }
}

/// `GET /authority/v1/rights`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsList {
    pub entries: Vec<EntryBody>,
    /// The table's revision for a caller that reads the platform's entries, else the revision of
    /// the owners it reads.
    pub revision: u64,
    pub next_page_token: String,
}

/// `GET /authority/v1/rights/entry`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsGot {
    pub entry: EntryBody,
    /// The revision of the entry's owner.
    pub revision: u64,
}

/// `PUT /authority/v1/rights/entry`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetGrant {
    pub identifier: String,
    pub resource: String,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub expected_revision: Option<u64>,
    /// For a moved Data Plane, toward its new Control Plane: `stopped` or `expired`.
    #[serde(default)]
    pub barrier: Option<String>,
    /// With `expired`: the Data Plane's `dataPlane.mirrors.expire_after`, in seconds.
    #[serde(default)]
    pub expire_after: Option<u64>,
    /// With `expired`: the longest session lease of its memberships at the old Control Plane.
    #[serde(default)]
    pub max_session: Option<u64>,
    /// With `stopped` under `operations.dual_control`: the plan another principal approved for
    /// this change.
    #[serde(default)]
    pub plan: Option<String>,
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// What `set` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetAnswer {
    pub answer: ManagementAnswer,
    pub entry: EntryBody,
}

/// `DELETE /authority/v1/rights/entry`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteGrant {
    pub identifier: String,
    #[serde(default)]
    pub resource: Option<String>,
    #[serde(default)]
    pub expected_revision: Option<u64>,
    #[serde(default)]
    pub allow_widen: bool,
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// One key a change adds, removes or changes toward one destination, before and after.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsChange {
    /// `added`, `removed` or `changed`.
    pub action: String,
    pub identifier: String,
    pub resource: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
    /// The entry that applies in place of a removed one, when a shorter one does.
    pub replaced_by: String,
}

/// What `delete` and `apply` answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RightsAnswer {
    pub answer: ManagementAnswer,
    pub changes: Vec<RightsChange>,
}

/// An operation standing alone, and the built-in roles that give it alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationRoles {
    pub operation: String,
    pub roles: Vec<String>,
}

/// `GET /authority/v1/rights/explain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Explained {
    /// The key of the entry that applies: the longest match.
    pub entry: String,
    /// Its destination that covers the resource: the longest destination; empty when none does,
    /// with no scope and nothing a token would carry.
    pub destination: String,
    pub scopes: Vec<String>,
    /// What a token for the resource would carry, one element per selector.
    pub authorization_details: Vec<AuthorizationDetail>,
    pub alternatives: Vec<OperationRoles>,
}

/// The table as `export` writes it and `apply` reads it: version 1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RightsDocument {
    pub version: u64,
    /// The revision of the owners it was exported for.
    pub revision: u64,
    pub rights: Vec<EntryBody>,
}

/// `POST /authority/v1/rights/apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyRights {
    pub document: RightsDocument,
    #[serde(default)]
    pub prune: bool,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default)]
    pub allow_widen: bool,
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// A built-in role, as the API shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleView {
    pub name: String,
    pub operations: Vec<String>,
    /// `zone`, `member` or `platform`.
    pub class: String,
}

impl RoleView {
    fn of(permission: &Permission) -> Self {
        Self {
            name: permission.name.clone(),
            operations: permission.operations.clone(),
            class: permission.class.as_str().to_owned(),
        }
    }
}

/// `GET /authority/v1/roles`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleList {
    pub roles: Vec<RoleView>,
    pub next_page_token: String,
}

/// What `authority rights bootstrap` gives, offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bootstrapped {
    pub identifier: String,
    pub resource: String,
    pub scopes: Vec<String>,
    /// The authority set with it, `<owner>/<id>`, when one was.
    pub authority: Option<String>,
    /// The rights table's revision after it.
    pub revision: u64,
}

fn key_of(text: &str) -> Result<Key, Refusal> {
    Key::parse(text.trim())
        .map_err(|why| invalid(format!("`{text}` is not an identifier or a prefix: {why}")))
}

fn scopes_of(texts: &[String]) -> Result<Vec<Written>, Refusal> {
    if texts.is_empty() {
        return Err(invalid("a destination takes at least one scope"));
    }
    texts
        .iter()
        .map(|text| {
            Scope::parse(text.trim()).map(Written).map_err(|error| {
                Refusal::Api(ApiError::new(
                    ErrorClass::Validation,
                    error.code(),
                    error.to_string(),
                ))
            })
        })
        .collect()
}

/// A refusal of the one check, answered as the specification's table says.
fn refusal(refused: Refused) -> AccountsError {
    match refused {
        Refused::Invalid(code, message) => {
            AccountsError::Refused(ApiError::new(ErrorClass::Validation, code, message))
        }
        Refused::Conflict(code, message) => {
            AccountsError::Refused(ApiError::new(ErrorClass::Conflict, code, message))
        }
        Refused::Forbidden(code, message) => {
            AccountsError::Denied(AccessDenial::Forbidden { code, message })
        }
        Refused::Unavailable(detail) => AccountsError::Unavailable(detail),
    }
}

fn conflict_code(code: &'static str, message: impl Into<String>) -> AccountsError {
    AccountsError::Refused(ApiError::new(ErrorClass::Conflict, code, message))
}

/// What one change writes, decided under the tokens' revision row.
struct Plan {
    /// The table after it.
    after: Vec<Entry>,
    /// The moves it records, or ends.
    recorded: Vec<Move>,
    ended: Vec<String>,
    /// What a barrier stated, for the record.
    barrier: Option<Barrier>,
}

/// A barrier a `set` passed, as the operator stated it.
#[derive(Debug, Clone)]
struct Barrier {
    kind: String,
    expire_after: Option<u64>,
    max_session: Option<u64>,
}

impl Authority {
    fn giver(actor: &Actor) -> Result<Giver, Refusal> {
        match actor.principal()? {
            Caller::Identifier { identifier, .. } => Ok(Giver::Principal(identifier)),
            other => Err(Refusal::Denied(AccessDenial::Forbidden {
                code: codes::iam::OWNER_FORBIDDEN,
                message: format!("`{other}` holds no entry of the rights table to give from"),
            })),
        }
    }

    fn entries_resource(owner: Option<Tenant>) -> permguard_core::authz::Resource {
        owner.map_or_else(resource, tenant_resource)
    }

    /// Whether `actor` may `operation` the entries `owner` owns.
    fn may(&self, actor: &Actor, operation: &str, owner: Option<Tenant>) -> bool {
        self.authorization
            .authorize(actor, operation, &Self::entries_resource(owner))
            .is_ok()
    }

    /// Whether `actor` asks about its own entry: any principal reads it without `identities.read`.
    fn own_entry(actor: &Actor, identifier: &Key) -> bool {
        matches!(
            (actor.principal(), identifier),
            (Ok(Caller::Identifier { identifier: own, .. }), Key::Identifier(asked)) if own == *asked
        )
    }

    /// The tenants whose entries `actor` may `operation` beside the platform's: its own, and every
    /// tenant its token names on the Authority Plane, as far as it holds the operation there.
    fn tenants_reached(&self, actor: &Actor, operation: &str) -> Vec<Tenant> {
        let mut tenants: Vec<Tenant> = Vec::new();
        if let Ok(Caller::Identifier { identifier, .. }) = actor.principal()
            && let Some(own) = identifier.tenant()
        {
            tenants.push(own);
        }
        if let Actor::Authenticated(context) = actor
            && let Some(token) = context.token()
        {
            for detail in &token.details {
                if let permguard_core::authz::Selector::Exactly(named)
                | permguard_core::authz::Selector::Under(named) = &detail.selector
                    && let Some(tenant) = named.tenant()
                    && !tenants.contains(&tenant)
                {
                    tenants.push(tenant);
                }
            }
        }
        tenants.retain(|tenant| self.may(actor, operation, Some(*tenant)));
        tenants
    }

    /// Admits a listing of the entries: a caller that reads the platform's, or some tenant's, even
    /// one that owns none yet, gets what it reads, an empty list included; any other is refused as
    /// on the Plane. Answers whether it reads the platform's.
    fn admit_reading(&self, actor: &Actor) -> Result<bool, Refusal> {
        if self.may(actor, rights_op::READ, None) {
            return Ok(true);
        }
        if self.tenants_reached(actor, rights_op::READ).is_empty() {
            self.admit_on(actor, rights_op::READ, &resource())?;
        }
        Ok(false)
    }

    fn committed(&self) -> Result<Vec<Entry>, Refusal> {
        self.rights.table().all().map_err(unavailable)
    }

    fn rules<'a>(
        &'a self,
        authorities: &'a [Trusted],
        account: &'a dyn Fn(Tenant, &str) -> Result<bool, String>,
    ) -> Rules<'a> {
        Rules {
            own: &self.own,
            directory: &*self.directory,
            policy: &*self.policy,
            platform: self.platform_record(),
            profile: self.profile,
            authorities,
            account,
        }
    }

    fn account_held(&self, tenant: Tenant, name: &str) -> Result<bool, String> {
        self.accounts
            .get(tenant, name)
            .map(|held| held.is_some())
            .map_err(|error| error.to_string())
    }

    /// `set`, `delete` and `apply` refuse to change the built-in `admin` entry (Configure).
    fn not_admin(&self, key: &Key) -> Result<(), Refusal> {
        if *key == rights::admin_entry(&self.own).identifier {
            return Err(invalid(
                "the built-in `admin` entry is never changed: `list` and `get` show it, nothing \
                 writes it",
            ));
        }
        Ok(())
    }

    // ---- reads -------------------------------------------------------------------------------

    /// `GET /authority/v1/rights[?identifier=…]`: every entry the caller reads, the built-in
    /// `admin` entry among them; `identifier` keeps those that match it, longest first.
    pub fn list_rights(
        &self,
        actor: &Actor,
        identifier: Option<&str>,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<RightsList, Refusal> {
        let size = page_size.unwrap_or(DEFAULT_PAGE);
        if size == 0 || size > MAX_PAGE {
            return Err(invalid(format!("`page_size` is 1 to {MAX_PAGE}")));
        }
        let platform = self.admit_reading(actor)?;
        let mut entries: Vec<Entry> = self
            .rights
            .entries()
            .map_err(unavailable)?
            .into_iter()
            .filter(|entry| {
                platform
                    || entry
                        .owner()
                        .is_some_and(|owner| self.may(actor, rights_op::READ, Some(owner)))
            })
            .collect();
        match identifier.map(str::trim).filter(|text| !text.is_empty()) {
            Some(text) => {
                let asked = key_of(text)?;
                entries.retain(|entry| entry.identifier.covers_key(&asked));
                entries.sort_by(|a, b| {
                    b.identifier
                        .depth()
                        .cmp(&a.identifier.depth())
                        .then_with(|| a.key().cmp(&b.key()))
                });
            }
            None => entries.sort_by_key(Item::key),
        }
        if let Some(after) = page_token.filter(|token| !token.is_empty()) {
            match entries.iter().position(|entry| entry.key() == after) {
                Some(at) => {
                    entries.drain(..=at);
                }
                None => return Err(invalid("`page_token` names no entry of this listing")),
            }
        }
        let next_page_token = if entries.len() > size {
            entries.truncate(size);
            entries.last().map(Item::key).unwrap_or_default()
        } else {
            String::new()
        };
        Ok(RightsList {
            revision: self.revision_read(actor, platform)?,
            entries: entries.iter().map(EntryBody::of).collect(),
            next_page_token,
        })
    }

    /// The revision a caller sees: the table's when it reads the platform's entries, else the
    /// highest of the owners it reads, so it never learns how often another owner changes.
    fn revision_read(&self, actor: &Actor, platform: bool) -> Result<u64, Refusal> {
        let table = self.rights.table();
        if platform {
            return table.revision().map_err(unavailable);
        }
        let mut owners: Vec<Tenant> = self.committed()?.iter().filter_map(Entry::owner).collect();
        owners.extend(self.tenants_reached(actor, rights_op::READ));
        owners.sort_by_key(ToString::to_string);
        owners.dedup();
        let mut revision = 0;
        for owner in owners {
            if self.may(actor, rights_op::READ, Some(owner)) {
                revision = revision.max(
                    table
                        .owner_revision(&rights::owner_name(Some(owner)))
                        .map_err(unavailable)?,
                );
            }
        }
        Ok(revision)
    }

    /// `GET /authority/v1/rights/entry?identifier=…`: the entry whose key is exactly the one
    /// asked; a principal reads its own without `identities.read`.
    pub fn get_rights(&self, actor: &Actor, identifier: &str) -> Result<RightsGot, Refusal> {
        let key = key_of(identifier)?;
        if !Self::own_entry(actor, &key) {
            self.admit_on(
                actor,
                rights_op::READ,
                &Self::entries_resource(key.tenant()),
            )?;
        }
        let entry = self
            .rights
            .entries()
            .map_err(unavailable)?
            .into_iter()
            .find(|entry| entry.identifier == key)
            .ok_or_else(|| not_found(format!("no entry of the rights table is keyed {key}")))?;
        Ok(RightsGot {
            entry: EntryBody::of(&entry),
            revision: self
                .rights
                .table()
                .owner_revision(&rights::owner_name(entry.owner()))
                .map_err(unavailable)?,
        })
    }

    /// `GET /authority/v1/rights/explain?identifier=…&resource=…`: which entry and destination
    /// apply, and what a token would carry; changes nothing. An entry that covers the identifier
    /// but none of whose destinations covers the resource is answered with no destination. A
    /// principal explains itself without `identities.read`, as `whoami` does.
    pub fn explain_right(
        &self,
        actor: &Actor,
        identifier: &str,
        destination: &str,
    ) -> Result<Explained, Refusal> {
        let asked = Identifier::parse(identifier.trim())
            .map_err(|why| invalid(format!("`{identifier}` is not an identifier: {why}")))?;
        let key = Key::Identifier(asked.clone());
        if !Self::own_entry(actor, &key) {
            self.admit_on(
                actor,
                rights_op::READ,
                &Self::entries_resource(key.tenant()),
            )?;
        }
        let toward = Identifier::parse(destination.trim())
            .map_err(|why| invalid(format!("`{destination}` is not an identifier: {why}")))?;
        let entry = self
            .rights
            .applying(&asked)
            .map_err(unavailable)?
            .ok_or_else(|| not_found(format!("no entry of the rights table covers {asked}")))?;
        // An entry none of whose destinations covers the resource still applies: it gives
        // nothing there, and `/token` answers `invalid_target`, or toward the Authority Plane the
        // token that reads only this entry (Rights, Its own entry).
        let Some(grant) = entry.destination(&toward) else {
            return Ok(Explained {
                entry: entry.identifier.to_string(),
                destination: String::new(),
                scopes: Vec::new(),
                authorization_details: Vec::new(),
                alternatives: Vec::new(),
            });
        };
        let alternatives = grant
            .scopes
            .iter()
            .flat_map(|scope| scope.0.grants().iter().copied())
            .filter_map(|grantable| match grantable {
                Grantable::Operation(operation) => Some(OperationRoles {
                    operation: operation.to_owned(),
                    roles: catalogue()
                        .permissions
                        .iter()
                        .filter(|role| role.operations == [operation])
                        .map(|role| role.name.clone())
                        .collect(),
                }),
                Grantable::Role(_) => None,
            })
            .collect();
        Ok(Explained {
            entry: entry.identifier.to_string(),
            destination: grant.resource.to_string(),
            scopes: grant
                .scopes
                .iter()
                .map(|scope| scope.0.to_string())
                .collect(),
            authorization_details: rights::effective(&grant.scopes, toward.kind(), |_, _| true),
            alternatives,
        })
    }

    /// `GET /authority/v1/rights/export`: the entries the caller reads but the built-in `admin`,
    /// with the revision `apply` compares, in the format `apply` reads.
    pub fn export_rights(&self, actor: &Actor) -> Result<RightsDocument, Refusal> {
        let platform = self.admit_reading(actor)?;
        let rights: Vec<EntryBody> = self
            .committed()?
            .iter()
            .filter(|entry| {
                platform
                    || entry
                        .owner()
                        .is_some_and(|owner| self.may(actor, rights_op::READ, Some(owner)))
            })
            .map(EntryBody::of)
            .collect();
        Ok(RightsDocument {
            version: 1,
            revision: self.revision_read(actor, platform)?,
            rights,
        })
    }

    /// `GET /authority/v1/roles`: the built-in roles.
    pub fn list_roles(
        &self,
        actor: &Actor,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<RoleList, Refusal> {
        self.admit_roles(actor)?;
        let size = page_size.unwrap_or(DEFAULT_PAGE);
        if size == 0 || size > MAX_PAGE {
            return Err(invalid(format!("`page_size` is 1 to {MAX_PAGE}")));
        }
        let mut roles: Vec<&Permission> = catalogue().permissions.iter().collect();
        roles.sort_by(|one, other| one.name.cmp(&other.name));
        if let Some(after) = page_token.filter(|token| !token.is_empty()) {
            roles.retain(|role| role.name.as_str() > after);
        }
        let next_page_token = if roles.len() > size {
            roles.truncate(size);
            roles
                .last()
                .map(|role| role.name.clone())
                .unwrap_or_default()
        } else {
            String::new()
        };
        Ok(RoleList {
            roles: roles.into_iter().map(RoleView::of).collect(),
            next_page_token,
        })
    }

    /// `GET /authority/v1/roles/{role}`.
    pub fn get_role(&self, actor: &Actor, name: &str) -> Result<RoleView, Refusal> {
        self.admit_roles(actor)?;
        catalogue().find(name).map(RoleView::of).ok_or_else(|| {
            Refusal::Api(ApiError::new(
                ErrorClass::Validation,
                codes::iam::PERMISSION_UNKNOWN,
                format!("`{name}` is not a built-in role"),
            ))
        })
    }

    /// The catalogue is read under `permissions.read`, on `plane/authority` or the caller's own
    /// tenant.
    fn admit_roles(&self, actor: &Actor) -> Result<(), Refusal> {
        let tenant = match actor.principal() {
            Ok(Caller::Identifier { identifier, .. }) => identifier.tenant(),
            _ => None,
        };
        if tenant.is_some_and(|tenant| self.may(actor, operations::PERMISSIONS_READ, Some(tenant)))
        {
            return Ok(());
        }
        self.admit_on(actor, operations::PERMISSIONS_READ, &resource())
            .map(|_| ())
    }

    // ---- changes -----------------------------------------------------------------------------

    /// `PUT /authority/v1/rights/entry`: replaces the scopes of one destination whole, keeps the
    /// entry's other destinations, creates the entry when there is none.
    pub fn set_grant(&self, actor: &Actor, set: SetGrant) -> Result<SetAnswer, Refusal> {
        let key = key_of(&set.identifier)?;
        self.not_admin(&key)?;
        let destination = key_of(&set.resource)?;
        let scopes = scopes_of(&set.scopes)?;
        let owner = key.tenant();
        let principal = self.admit_on(actor, rights_op::WRITE, &Self::entries_resource(owner))?;
        self.admitted(actor, owner, rights_op::WRITE)?;
        let giver = Self::giver(actor)?;
        let now = self.now();
        let barrier = match set.barrier.as_deref().map(str::trim) {
            None | Some("") => None,
            Some(kind @ ("stopped" | "expired")) => Some(Barrier {
                kind: kind.to_owned(),
                expire_after: set.expire_after,
                max_session: set.max_session,
            }),
            Some(other) => {
                return Err(invalid(format!(
                    "`{other}` is no barrier: `stopped` or `expired`"
                )));
            }
        };
        let target = key.to_string();
        // A stopped barrier is the operator's statement: under dual control, a second principal's.
        let approved = match &barrier {
            Some(barrier) if barrier.kind == "stopped" => self.dual_controlled(
                actor,
                Controlled {
                    action: actions::SET,
                    operation: rights_op::WRITE,
                    resource: Self::entries_resource(owner),
                    target: &target,
                    request: plans::asked(&set)?,
                    plan: set.plan.as_deref(),
                },
                now,
            )?,
            _ => None,
        };
        let approval = approved.as_ref().map(plans::Approval::of);
        let (answer, _) = self.transact(
            &principal,
            rights::DOMAIN,
            actions::SET,
            actions::SET,
            &set.idempotency,
            &set,
            &target,
            || Ok(()),
            |applying| {
                let before = self.rights.table().all().map_err(state_failure)?;
                self.expect(owner, set.expected_revision)
                    .map_err(Failure::Refused)?;
                let mut after = before.clone();
                let grant = Grant {
                    resource: destination.clone(),
                    scopes: scopes.clone(),
                };
                match after.iter_mut().find(|entry| entry.identifier == key) {
                    Some(entry) => match entry
                        .grants
                        .iter_mut()
                        .find(|held| held.resource == destination)
                    {
                        Some(held) => *held = grant,
                        None => entry.grants.push(grant),
                    },
                    None => after.push(Entry {
                        identifier: key.clone(),
                        grants: vec![grant],
                    }),
                }
                self.judge(&giver, &before, &after, false)
                    .map_err(Failure::Refused)?;
                let mut plan = self
                    .plan_moves(&before, after, Some(barrier.clone()), now)
                    .map_err(Failure::Refused)?;
                plan.barrier = barrier.clone();
                if let Some(held) = &approved {
                    self.consume_plan(applying, held, &principal, now)?;
                }
                let revoked =
                    self.write(applying, &principal, &before, &plan, approval.as_ref(), now)?;
                let entry = plan
                    .after
                    .iter()
                    .find(|entry| entry.identifier == key)
                    .map(EntryBody::of)
                    .unwrap_or_else(|| unreachable!("set writes the entry"));
                Ok(Applied {
                    revision: revoked.revision,
                    target: Some(target.clone()),
                    value: SetAnswer {
                        answer: self.rights_answer(applying, owner, &revoked, now)?,
                        entry,
                    },
                })
            },
            |_| {
                Err(super::conflict(
                    "the change was made before a restart: read the entry again",
                ))
            },
        )?;
        Ok(answer)
    }

    /// `DELETE /authority/v1/rights/entry`: one destination, or the entry with its last one;
    /// answers what applies after it.
    pub fn delete_grant(
        &self,
        actor: &Actor,
        delete: DeleteGrant,
    ) -> Result<RightsAnswer, Refusal> {
        let key = key_of(&delete.identifier)?;
        self.not_admin(&key)?;
        let destination = delete
            .resource
            .as_deref()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(key_of)
            .transpose()?;
        let owner = key.tenant();
        let principal = self.admit_on(actor, rights_op::WRITE, &Self::entries_resource(owner))?;
        self.admitted(actor, owner, rights_op::WRITE)?;
        let giver = Self::giver(actor)?;
        let now = self.now();
        let target = key.to_string();
        let (answer, _) = self.transact(
            &principal,
            rights::DOMAIN,
            actions::DELETED,
            actions::DELETED,
            &delete.idempotency,
            &delete,
            &target,
            || Ok(()),
            |applying| {
                let before = self.rights.table().all().map_err(state_failure)?;
                self.expect(owner, delete.expected_revision)
                    .map_err(Failure::Refused)?;
                let mut after = before.clone();
                let at = after
                    .iter()
                    .position(|entry| entry.identifier == key)
                    .ok_or_else(|| {
                        Failure::Refused(AccountsError::NotFound(format!(
                            "no entry of the rights table is keyed {key}"
                        )))
                    })?;
                match &destination {
                    None => {
                        after.remove(at);
                    }
                    Some(resource) => {
                        let entry = &mut after[at];
                        let before_len = entry.grants.len();
                        entry.grants.retain(|grant| grant.resource != *resource);
                        if entry.grants.len() == before_len {
                            return Err(Failure::Refused(AccountsError::NotFound(format!(
                                "{resource} is not a destination of {key}"
                            ))));
                        }
                        if entry.grants.is_empty() {
                            after.remove(at);
                        }
                    }
                }
                let checked = self
                    .judge(&giver, &before, &after, delete.allow_widen)
                    .map_err(Failure::Refused)?;
                let plan = self
                    .plan_moves(&before, after, None, now)
                    .map_err(Failure::Refused)?;
                let revoked = self.write(applying, &principal, &before, &plan, None, now)?;
                Ok(Applied {
                    revision: revoked.revision,
                    target: Some(target.clone()),
                    value: RightsAnswer {
                        answer: self.rights_answer(applying, owner, &revoked, now)?,
                        changes: views(&checked),
                    },
                })
            },
            |_| {
                Err(super::conflict(
                    "the change was made before a restart: read the entry again",
                ))
            },
        )?;
        Ok(answer)
    }

    /// `POST /authority/v1/rights/apply`: the document in one change, all of it or nothing: each
    /// entry it holds replaces the live one whole; with `prune` an entry the caller manages that it
    /// lacks is removed. With `dry_run`, the difference, nothing applied.
    pub fn apply_rights(&self, actor: &Actor, apply: ApplyRights) -> Result<RightsAnswer, Refusal> {
        if apply.document.version != 1 {
            return Err(invalid("the document is version 1"));
        }
        let proposed = apply
            .document
            .rights
            .iter()
            .map(EntryBody::read)
            .collect::<Result<Vec<_>, _>>()?;
        let platform = self.may(actor, rights_op::WRITE, None);
        // A caller that manages tenants' entries only applies a document of their entries: each
        // owner it names is one it manages, and with none named, it manages some tenant's.
        let principal = if platform {
            self.admit_on(actor, rights_op::WRITE, &resource())?
        } else {
            let owners: std::collections::BTreeSet<Option<Tenant>> =
                proposed.iter().map(Entry::owner).collect();
            let owners: Vec<Option<Tenant>> = if owners.is_empty() {
                vec![
                    self.tenants_reached(actor, rights_op::WRITE)
                        .first()
                        .copied(),
                ]
            } else {
                owners.into_iter().collect()
            };
            let mut principal = String::new();
            for owner in owners {
                principal =
                    self.admit_on(actor, rights_op::WRITE, &Self::entries_resource(owner))?;
            }
            principal
        };
        let giver = Self::giver(actor)?;
        let now = self.now();
        let manages = |entry: &Entry| {
            platform
                || entry
                    .owner()
                    .is_some_and(|owner| self.may(actor, rights_op::WRITE, Some(owner)))
        };
        let mut named = std::collections::BTreeSet::new();
        for entry in &proposed {
            if entry.grants.is_empty() {
                return Err(invalid(format!(
                    "{} holds no destination: delete it instead",
                    entry.identifier
                )));
            }
            if !named.insert(entry.key()) {
                return Err(invalid(format!(
                    "the document names {} twice",
                    entry.identifier
                )));
            }
        }
        let plan = |before: &[Entry]| -> Vec<Entry> {
            let mut after: BTreeMap<String, Entry> = before
                .iter()
                .filter(|entry| !(apply.prune && manages(entry) && !named.contains(&entry.key())))
                .map(|entry| (entry.key(), entry.clone()))
                .collect();
            for entry in &proposed {
                after.insert(entry.key(), entry.clone());
            }
            after.into_values().collect()
        };
        let judge_all = |before: &[Entry]| -> Result<(Plan, check::Checked), AccountsError> {
            if platform {
                self.expect_table(Some(apply.document.revision))?;
            } else {
                // The revision export gave the document: the highest of the owners it reads.
                let held = self
                    .revision_read(actor, false)
                    .map_err(|refusal| match refusal {
                        Refusal::Api(error) => AccountsError::Refused(error),
                        Refusal::Denied(denial) => AccountsError::Denied(denial),
                    })?;
                if held != apply.document.revision {
                    return Err(conflict_code(
                        codes::catalog::REVISION_CONFLICT,
                        format!(
                            "the document was exported at revision {}, its owners are at {held}: \
                             export again, merge, apply",
                            apply.document.revision
                        ),
                    ));
                }
            }
            let after = plan(before);
            let checked = self.judge(&giver, before, &after, apply.allow_widen)?;
            let moves = self.plan_moves(before, after, None, now)?;
            Ok((moves, checked))
        };
        if apply.dry_run {
            let before = self.committed()?;
            let (_, checked) = judge_all(&before).map_err(super::refusal_of)?;
            return Ok(RightsAnswer {
                answer: ManagementAnswer {
                    operation_id: String::new(),
                    state: "dry_run".to_owned(),
                    revision: apply.document.revision,
                    tokens_revoked: 0,
                    propagation: "bounded".to_owned(),
                    bounded_at: None,
                    witnessed: false,
                },
                changes: views(&checked),
            });
        }
        self.admitted(actor, None, rights_op::WRITE)?;
        let (answer, _) = self.transact(
            &principal,
            rights::DOMAIN,
            actions::APPLIED,
            actions::APPLIED,
            &apply.idempotency,
            &apply,
            "rights",
            || Ok(()),
            |applying| {
                let before = self.rights.table().all().map_err(state_failure)?;
                let (plan, checked) = judge_all(&before).map_err(Failure::Refused)?;
                let revoked = self.write(applying, &principal, &before, &plan, None, now)?;
                let mut answer = self.rights_answer(applying, None, &revoked, now)?;
                answer.revision = if platform {
                    revoked.revision
                } else {
                    self.revision_read(actor, false).map_err(|refusal| {
                        Failure::Indeterminate(AccountsError::Unavailable(format!("{refusal:?}")))
                    })?
                };
                Ok(Applied {
                    revision: revoked.revision,
                    target: Some("rights".to_owned()),
                    value: RightsAnswer {
                        answer,
                        changes: views(&checked),
                    },
                })
            },
            |_| {
                Err(super::conflict(
                    "the change was made before a restart: export again",
                ))
            },
        )?;
        Ok(answer)
    }

    /// `authority rights bootstrap`, offline, every replica stopped: gives `identifier`, an
    /// identity of `administration`, `authority-admin@plane/authority` toward this Authority
    /// Plane, and with `authority` sets the platform's authority that attests it, `active`.
    pub fn bootstrap(
        &self,
        identifier: &str,
        authority: Option<Trusted>,
    ) -> Result<Bootstrapped, Refusal> {
        let asked = Identifier::parse(identifier.trim())
            .map_err(|why| invalid(format!("`{identifier}` is not an identifier: {why}")))?;
        let under = format!("{}/tenants/{}/identity/", self.own, Tenant::Administration);
        if !asked.to_string().starts_with(&under) || asked.principal() != Some(Principal::Identity)
        {
            return Err(invalid(format!(
                "bootstrap gives the rights of the Authority Plane to an identity of \
                 `administration`, under {under}, never a service account"
            )));
        }
        let key = Key::Identifier(asked.clone());
        let destination = Key::Identifier(self.own.clone());
        let scopes = scopes_of(&["authority-admin@plane/authority".to_owned()])?;
        let now = self.now();
        let by = permguard_host::operations::plan::OFFLINE_PLANNER;
        let target = key.to_string();
        let (answer, _) = self.transact(
            by,
            rights::DOMAIN,
            actions::BOOTSTRAPPED,
            actions::BOOTSTRAPPED,
            &Idempotency::none(),
            &(identifier, authority.as_ref().map(Item::key)),
            &target,
            || Ok(()),
            |applying| {
                let mut trusted = None;
                if let Some(proposed) = &authority {
                    let held = self.authorities.all().map_err(state_failure)?;
                    let set = self
                        .bootstrap_authority(&held, proposed, &asked)
                        .map_err(Failure::Refused)?;
                    let mut after = held.clone();
                    after.retain(|before| before.key() != set.key());
                    after.push(set.clone());
                    let denied = self.crl_denials(&after, now)?;
                    // The rights' record below keeps the number this one takes: one mutation.
                    self.record_authorities(
                        applying,
                        by,
                        &[(held.iter().find(|before| before.key() == set.key()), &set)],
                        None,
                        &denied,
                    )?;
                    self.deny_keys(applying, &denied, by, now)?;
                    self.authorities
                        .change(
                            Some(applying),
                            vec![state::Written::put(set.clone())],
                            by,
                            now,
                        )
                        .map_err(state_failure)?;
                    self.revoke_moved(&after, by, now)?;
                    trusted = Some(set);
                }
                let before = self.rights.table().all().map_err(state_failure)?;
                let mut after = before.clone();
                let grant = Grant {
                    resource: destination.clone(),
                    scopes: scopes.clone(),
                };
                match after.iter_mut().find(|entry| entry.identifier == key) {
                    Some(entry) => match entry
                        .grants
                        .iter_mut()
                        .find(|held| held.resource == destination)
                    {
                        Some(held) => *held = grant,
                        None => entry.grants.push(grant),
                    },
                    None => after.push(Entry {
                        identifier: key.clone(),
                        grants: vec![grant],
                    }),
                }
                let plan = Plan {
                    after,
                    recorded: Vec::new(),
                    ended: Vec::new(),
                    barrier: None,
                };
                self.judge(&Giver::Offline, &before, &plan.after, false)
                    .map_err(Failure::Refused)?;
                let revoked = self.write(applying, by, &before, &plan, None, now)?;
                Ok(Applied {
                    revision: revoked.revision,
                    target: Some(target.clone()),
                    value: Bootstrapped {
                        identifier: target.clone(),
                        resource: destination.to_string(),
                        scopes: scopes.iter().map(|scope| scope.0.to_string()).collect(),
                        authority: trusted.as_ref().map(Item::key),
                        revision: revoked.revision,
                    },
                })
            },
            |_| {
                Err(super::conflict(
                    "the bootstrap was made before a crash: read the entry",
                ))
            },
        )?;
        self.follow_authorities();
        Ok(answer)
    }

    /// The authority bootstrap sets: the platform's, `active`, new or replaced, never a retired
    /// one, judged as `attestations set` judges it but for `admin_lockout`, and attesting
    /// `identifier`.
    fn bootstrap_authority(
        &self,
        held: &[Trusted],
        proposed: &Trusted,
        identifier: &Identifier,
    ) -> Result<Trusted, AccountsError> {
        let set = Trusted {
            owner: crate::state::PLATFORM.to_owned(),
            state: State::Active,
            ..proposed.clone()
        };
        if held
            .iter()
            .any(|before| before.key() == set.key() && before.state == State::Retired)
        {
            return Err(conflict_code(
                codes::common::CONFLICT,
                format!("`{}` is retired: its owner never uses the id again", set.id),
            ));
        }
        self.judge_authorities(
            None,
            crate::state::PLATFORM,
            None,
            false,
            held,
            std::slice::from_ref(&set),
            false,
        )?;
        let mut after: Vec<Trusted> = held
            .iter()
            .filter(|before| before.key() != set.key())
            .cloned()
            .collect();
        after.push(set.clone());
        if !authorities::attesting(&after, identifier).is_some_and(|(by, _)| by.key() == set.key())
        {
            return Err(AccountsError::Invalid(format!(
                "the authority `{}` does not attest {identifier}: its prefixes do not cover it, or a \
                 longer one does",
                set.id
            )));
        }
        Ok(set)
    }

    // ---- the change itself --------------------------------------------------------------------

    /// `expected_revision` against the revision of `owner`'s entries.
    fn expect(&self, owner: Option<Tenant>, expected: Option<u64>) -> Result<(), AccountsError> {
        let Some(expected) = expected else {
            return Ok(());
        };
        let held = self
            .rights
            .table()
            .owner_revision(&rights::owner_name(owner))
            .map_err(|error| AccountsError::Unavailable(error.to_string()))?;
        if held == expected {
            Ok(())
        } else {
            Err(conflict_code(
                codes::catalog::REVISION_CONFLICT,
                format!("the change expected revision {expected}, the owner's is {held}"),
            ))
        }
    }

    /// A whole-table document's revision against the table's.
    fn expect_table(&self, expected: Option<u64>) -> Result<(), AccountsError> {
        let Some(expected) = expected else {
            return Ok(());
        };
        let held = self
            .rights
            .table()
            .revision()
            .map_err(|error| AccountsError::Unavailable(error.to_string()))?;
        if held == expected {
            Ok(())
        } else {
            Err(conflict_code(
                codes::catalog::REVISION_CONFLICT,
                format!(
                    "the document was exported at revision {expected}, the table is at {held}: \
                     export again, merge, apply"
                ),
            ))
        }
    }

    /// The one check, on the state as it stands in this transaction.
    fn judge(
        &self,
        giver: &Giver,
        before: &[Entry],
        after: &[Entry],
        allow_widen: bool,
    ) -> Result<check::Checked, AccountsError> {
        let authorities = self
            .authorities
            .all()
            .map_err(|error| AccountsError::Unavailable(error.to_string()))?;
        let account = |tenant: Tenant, name: &str| self.account_held(tenant, name);
        check::check(
            &self.rules(&authorities, &account),
            giver,
            before,
            after,
            allow_widen,
        )
        .map_err(refusal)
    }

    /// The moves a change records or ends (Moving a Data Plane to another cluster): a Data
    /// Plane's exact entry losing its Control Plane records the old one and T; one given a
    /// Control Plane while a move is recorded passes only `barrier`, which `apply` never has.
    fn plan_moves(
        &self,
        before: &[Entry],
        after: Vec<Entry>,
        barrier: Option<Option<Barrier>>,
        now: u64,
    ) -> Result<Plan, AccountsError> {
        let mut recorded = Vec::new();
        let mut ended = Vec::new();
        let control_of = |entries: &[Entry], dp: &Key| {
            entries
                .iter()
                .find(|entry| entry.identifier == *dp)
                .and_then(check::control_plane_of)
        };
        let keys: std::collections::BTreeSet<Key> = before
            .iter()
            .chain(&after)
            .map(|entry| entry.identifier.clone())
            .filter(|key| matches!(key, Key::Identifier(identifier) if identifier.kind() == Kind::DataPlane))
            .collect();
        for key in keys {
            let Key::Identifier(data_plane) = &key else {
                continue;
            };
            let (was, is) = (control_of(before, &key), control_of(&after, &key));
            if let (Some(old), None) = (&was, &is) {
                recorded.push(Move {
                    data_plane: data_plane.clone(),
                    control_plane: old.clone(),
                    at: now,
                });
                continue;
            }
            let Some(new) = is.filter(|new| was.as_ref() != Some(new)) else {
                continue;
            };
            let Some(held) = self
                .moves
                .get(&data_plane.to_string())
                .map_err(|error| AccountsError::Unavailable(error.to_string()))?
            else {
                continue;
            };
            let unmet = |why: String| conflict_code(codes::iam::BARRIER_UNMET, why);
            let barrier = match &barrier {
                None => {
                    return Err(unmet(format!(
                        "{data_plane} moved from {} at T={}: `apply` never gives it a Control \
                         Plane; `rights set --barrier stopped` or `expired` does",
                        held.control_plane, held.at
                    )));
                }
                Some(None) => {
                    return Err(unmet(format!(
                        "{data_plane} moved from {} at T={}: give {new} with `--barrier stopped`, \
                         every replica stopped, or `--barrier expired --expire-after <duration>`",
                        held.control_plane, held.at
                    )));
                }
                Some(Some(barrier)) => barrier,
            };
            if barrier.kind == "expired" {
                let Some(expire_after) = barrier.expire_after else {
                    return Err(unmet(format!(
                        "{data_plane} without `expire_after` and with a replica not stopped is not \
                         moved: `--barrier expired` takes `--expire-after`"
                    )));
                };
                let deadline = held
                    .at
                    .saturating_add(super::WORKLOAD_LIFETIME)
                    .saturating_add(permguard_host::authz::access_tokens::CLOCK_SKEW)
                    .saturating_add(barrier.max_session.unwrap_or(DEFAULT_MAX_SESSION))
                    .saturating_add(expire_after)
                    .saturating_add(self.max_clock_skew);
                if now < deadline {
                    return Err(unmet(format!(
                        "the barrier `expired` holds from {}: the last mirror round the old \
                         Control Plane can authorize ends by then",
                        super::rfc3339(deadline)
                    )));
                }
            }
            ended.push(data_plane.to_string());
        }
        if let Some(Some(barrier)) = &barrier
            && ended.is_empty()
        {
            return Err(AccountsError::Invalid(format!(
                "no move is recorded for this destination: `--barrier {}` crosses nothing",
                barrier.kind
            )));
        }
        Ok(Plan {
            after,
            recorded,
            ended,
            barrier: None,
        })
    }

    /// Writes `plan` inside `applying`: the record of each entry whole before and after, with
    /// the space's next `security_seq`, in its owner's trail, the moves recorded before the
    /// entries and ended after them, so a crash between leaves a move recorded, never one lost;
    /// then the tokens whose longest match moved are revoked.
    fn write(
        &self,
        applying: &Applying<'_>,
        principal: &str,
        before: &[Entry],
        plan: &Plan,
        approval: Option<&plans::Approval>,
        now: u64,
    ) -> Result<Wrote, Failure<AccountsError>> {
        let was: BTreeMap<String, &Entry> =
            before.iter().map(|entry| (entry.key(), entry)).collect();
        let is: BTreeMap<String, &Entry> = plan
            .after
            .iter()
            .map(|entry| (entry.key(), entry))
            .collect();
        let mut written = Vec::new();
        for (key, entry) in &is {
            if was.get(key) != Some(entry) {
                written.push(state::Written::put((*entry).clone()));
            }
        }
        for (key, entry) in &was {
            if !is.contains_key(key) {
                written.push(state::Written {
                    key: key.clone(),
                    owner: Item::owner(*entry),
                    item: None,
                });
            }
        }
        // A change that changes nothing writes nothing, takes no number and revokes nothing.
        if written.is_empty() && plan.recorded.is_empty() && plan.ended.is_empty() {
            return Ok(Wrote {
                revision: self.rights.table().revision().map_err(state_failure)?,
                revoked: RevokedTokens::default(),
            });
        }
        let taken = self.counter.next(applying).map_err(state_failure)?;
        let parts = written.len().max(1) as u64;
        for (part, change) in written.iter().enumerate() {
            let before_text = was.get(&change.key).map(serde_json::to_string).transpose();
            let after_text = change.item.as_ref().map(serde_json::to_string).transpose();
            let (Ok(before_text), Ok(after_text)) = (before_text, after_text) else {
                return Err(Failure::Refused(AccountsError::Invalid(
                    "an entry did not encode".to_owned(),
                )));
            };
            let moved = plan
                .recorded
                .iter()
                .find(|recorded| recorded.data_plane.to_string() == change.key)
                .map(|recorded| (recorded.control_plane.to_string(), recorded.at));
            let mut facts: Vec<(&str, Fact<'_>)> = vec![
                ("owner", Fact::Text(&change.owner)),
                ("identifier", Fact::Text(&change.key)),
                ("security_epoch", Fact::Uint(taken.epoch())),
                ("security_number", Fact::Uint(taken.number())),
                ("part", Fact::Uint(part as u64 + 1)),
                ("parts", Fact::Uint(parts)),
            ];
            if let Some(text) = &before_text {
                facts.push(("before", Fact::Text(text)));
            }
            if let Some(text) = &after_text {
                facts.push(("after", Fact::Text(text)));
            }
            // The move travels in the mutation itself, its old Control Plane and T, and so does
            // its end: a replay rebuilds the barrier the next `rights set` meets.
            if let Some((from, at)) = &moved {
                facts.push(("moved_from", Fact::Text(from)));
                facts.push(("moved_at", Fact::Uint(*at)));
            }
            if plan.ended.contains(&change.key) {
                facts.push(("move_ended", Fact::Bool(true)));
            }
            if let Some(barrier) = plan
                .barrier
                .as_ref()
                .filter(|_| plan.ended.contains(&change.key))
            {
                facts.push(("barrier", Fact::Text(&barrier.kind)));
                if let Some(expire_after) = barrier.expire_after {
                    facts.push(("expire_after", Fact::Uint(expire_after)));
                }
                facts.push((
                    "max_session",
                    Fact::Uint(barrier.max_session.unwrap_or(DEFAULT_MAX_SESSION)),
                ));
            }
            if let Some(approval) = approval {
                facts.extend(approval.facts());
            }
            let tenant = Key::parse(&change.key)
                .ok()
                .and_then(|key| key.tenant())
                .unwrap_or(Tenant::Administration);
            self.record_security(
                applying,
                actions::RECORDED,
                principal,
                tenant,
                &change.key,
                &facts,
            )?;
        }
        if !plan.recorded.is_empty() {
            self.moves
                .change(
                    Some(applying),
                    plan.recorded
                        .iter()
                        .cloned()
                        .map(state::Written::put)
                        .collect(),
                    principal,
                    now,
                )
                .map_err(state_failure)?;
        }
        let revision = if written.is_empty() {
            self.rights.table().revision().map_err(state_failure)?
        } else {
            self.rights
                .table()
                .change(Some(applying), written, principal, now)
                .map_err(state_failure)?
                .revision
        };
        if !plan.ended.is_empty() {
            self.moves
                .change(
                    Some(applying),
                    plan.ended
                        .iter()
                        .map(|key| state::Written {
                            key: key.clone(),
                            owner: crate::state::PLATFORM.to_owned(),
                            item: None,
                        })
                        .collect(),
                    principal,
                    now,
                )
                .map_err(state_failure)?;
        }
        let revoked = self.revoke_changed(before, &plan.after, principal, now)?;
        Ok(Wrote { revision, revoked })
    }

    /// Revokes the live tokens of every identifier whose longest match the change moves: another
    /// entry applies, or the one that applies changed (Rights, Revocation).
    fn revoke_changed(
        &self,
        before: &[Entry],
        after: &[Entry],
        by: &str,
        now: u64,
    ) -> Result<RevokedTokens, Failure<AccountsError>> {
        let admin = rights::admin_entry(&self.own);
        let with_admin = |entries: &[Entry]| {
            let mut all = entries.to_vec();
            all.push(admin.clone());
            all
        };
        let (was, is) = (with_admin(before), with_admin(after));
        let moved = |token: &crate::tokens::IssuedToken| {
            Identifier::parse(&token.subject).is_ok_and(|subject| {
                rights::applying_among(&was, &subject) != rights::applying_among(&is, &subject)
            })
        };
        self.revoke(None, &moved, crate::tokens::status::INVALID, by, now)
    }

    /// The answer of a rights change, with the revision of `owner`'s entries.
    fn rights_answer(
        &self,
        applying: &Applying<'_>,
        owner: Option<Tenant>,
        written: &Wrote,
        now: u64,
    ) -> Result<ManagementAnswer, Failure<AccountsError>> {
        let revision = self
            .rights
            .table()
            .owner_revision(&rights::owner_name(owner))
            .map_err(state_failure)?;
        Ok(self.answer(
            applying.operation_id().to_string(),
            revision,
            written.revoked,
            now,
            false,
        ))
    }
}

/// What a write left.
struct Wrote {
    revision: u64,
    revoked: RevokedTokens,
}

fn views(checked: &check::Checked) -> Vec<RightsChange> {
    checked
        .changes
        .iter()
        .map(|change| RightsChange {
            action: change.action.to_owned(),
            identifier: change.identifier.clone(),
            resource: change.resource.clone(),
            before: change.before.clone(),
            after: change.after.clone(),
            replaced_by: change.replaced_by.clone(),
        })
        .collect()
}

fn state_failure(error: crate::state::StateError) -> Failure<AccountsError> {
    match error {
        crate::state::StateError::Invalid(detail) => {
            Failure::Refused(AccountsError::Invalid(detail))
        }
        crate::state::StateError::Unavailable(detail) => {
            Failure::Indeterminate(AccountsError::Unavailable(detail))
        }
    }
}

/// The operations of the rights API.
mod rights_op {
    pub const READ: &str = permguard_core::authz::operations::IDENTITIES_READ;
    pub const WRITE: &str = permguard_core::authz::operations::IDENTITIES_WRITE;
}
