// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The service accounts (`req1-iam-community.md` Every caller has an identifier): each of one
//! tenant, named within it, proving itself with its access keys, and the contract their store
//! keeps (`1-architecture/8` Store contracts). What an account may do is the rights table's, never
//! the account's: an account holds no scope.
//!
//! | Here               | What                                                                       |
//! | ------------------ | -------------------------------------------------------------------------- |
//! | [`Account`]        | one service account as it stands, its keys as Argon2id hashes only         |
//! | [`validate`]       | what no store ever writes: a name, a description, more live keys           |
//! | [`AccountStore`]   | the contract: every way the Authority Plane reads and changes its accounts |
//! | [`files`]          | the file backend: a journal for each tenant, under its directory           |
//! | [`postgres`]       | the PostgreSQL backend: a row an account, its keys beside it               |
//! | [`recorded`]       | a change as its security record carries it, whole, for `restore reconcile` |
//! | [`suite`]          | the conformance suite every backend of the contract passes                 |
//!
//! | Rule of the contract                         | Where                                              |
//! | -------------------------------------------- | -------------------------------------------------- |
//! | an account is valid, or it is not written    | [`AccountStore::create`], [`AccountStore::update`] |
//! | an access key names one key of one account   | [`AccountStore::create`], [`AccountStore::update`] |
//! | at most [`MAX_ACCOUNTS`] accounts            | [`AccountStore::create`]                           |
//! | a change reads the account it replaces       | [`AccountStore::update`], [`AccountStore::delete`] |
//! | `admin` is never deleted                     | [`AccountStore::delete`]                           |
//! | an operation changes the accounts once       | every change                                       |
//! | the revision rises by one with every change  | [`AccountStore::revision`]                         |

use permguard_core::identifier::{Identifier, Tenant};
use permguard_host::operations::journal::OperationId;
use permguard_host::operations::mutation::{Applying, Domain, Observed};

pub mod files;
pub mod postgres;
pub mod recorded;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;

/// The domain the accounts' mutations run in.
pub const DOMAIN: &str = "authority.accounts";
/// The administrator every Authority Plane makes at its first start, in the tenant
/// `administration`.
pub const ADMIN: &str = "admin";
/// The most accounts one Authority Plane holds.
pub const MAX_ACCOUNTS: usize = 10_000;
/// The most live access keys of one account: room for a rotation's overlap, no more.
pub const MAX_LIVE_KEYS: usize = 2;
/// The longest description, in bytes.
pub const MAX_DESCRIPTION: usize = 1_024;
/// The key an account is held under: its tenant and its name, `<tenant>/<name>`; a name is
/// unique within its tenant only.
pub fn key_of(tenant: Tenant, name: &str) -> String {
    format!("{tenant}/{name}")
}

/// The identifier of the account `name` of `tenant`, under the Authority Plane `own`:
/// `<own>/tenants/<tenant>/service-account/<name>`, its `sub`.
pub fn identifier_of(own: &Identifier, tenant: Tenant, name: &str) -> Result<Identifier, String> {
    Identifier::parse(&format!("{own}/tenants/{tenant}/service-account/{name}"))
        .map_err(|error| error.to_string())
}

/// Whether an account may obtain tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Active,
    Suspended,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Suspended => "suspended",
        }
    }
}

/// One access key of an account; its secret only as a hash.
#[derive(Clone, PartialEq, Eq)]
pub struct AccessKey {
    pub access_key: String,
    pub secret_hash: String,
    pub created_at: u64,
    pub expires_at: Option<u64>,
}

impl std::fmt::Debug for AccessKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessKey")
            .field("access_key", &self.access_key)
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl AccessKey {
    /// Whether the key may obtain a token at `now`.
    pub fn is_live(&self, now: u64) -> bool {
        self.expires_at.is_none_or(|expires| now < expires)
    }
}

/// One service account, as it stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub tenant: Tenant,
    pub name: String,
    pub description: String,
    pub status: Status,
    pub keys: Vec<AccessKey>,
    pub created_at: u64,
    pub updated_at: u64,
    /// The journal revision of its last change.
    pub revision: u64,
}

impl Account {
    /// A new active account of `tenant` with no key.
    pub fn new(tenant: Tenant, name: &str, description: &str, now: u64) -> Self {
        Self {
            tenant,
            name: name.to_owned(),
            description: description.to_owned(),
            status: Status::Active,
            keys: Vec::new(),
            created_at: now,
            updated_at: now,
            revision: 0,
        }
    }

    /// The key it is held under, [`key_of`].
    pub fn held_as(&self) -> String {
        key_of(self.tenant, &self.name)
    }

    /// Whether it is the administrator, `administration`'s `admin`: never deleted or suspended.
    pub fn is_admin(&self) -> bool {
        self.tenant == Tenant::Administration && self.name == ADMIN
    }

    /// Its keys live at `now`.
    pub fn live_keys(&self, now: u64) -> impl Iterator<Item = &AccessKey> {
        self.keys.iter().filter(move |key| key.is_live(now))
    }

    /// The key `access_key` names.
    pub fn key(&self, access_key: &str) -> Option<&AccessKey> {
        self.keys.iter().find(|key| key.access_key == access_key)
    }

    /// Whether, without the key `access_key`, it still holds a live key that never expires: what
    /// `admin` always keeps. A key that expires does not count, or once it did `admin` would be
    /// locked out until an offline `admin-key` (BUG-0362).
    pub fn keeps_a_lasting_key_without(&self, access_key: &str, now: u64) -> bool {
        self.live_keys(now)
            .any(|key| key.access_key != access_key && key.expires_at.is_none())
    }
}

/// Checks an account name: a segment of an identifier, 1 to 63 of a-z, 0-9 and `-`, not
/// starting with `-`, and never `tenants`, since it is the last segment of the account's
/// identifier.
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
            "`{name}` is not an account name: 1 to 63 of a-z, 0-9 and `-`, not starting with \
             `-`, the last segment of the account's identifier"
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

/// What a store refuses, and what it could not do.
#[derive(Debug)]
pub enum AccountsError {
    /// A request the store would never write.
    Invalid(String),
    /// What the change needs is not there.
    NotFound(String),
    /// What the change would make collides with what is there.
    Conflict(String),
    /// The store did not answer, or what it holds does not read: nothing is known of the change.
    Unavailable(String),
    /// A rule of the facade refused the change, with its stable code: what a change judged again
    /// on the state it applies to answers.
    Refused(permguard_core::ApiError),
    /// A rule of the facade denied the change: what a change judged on the state answers `403`.
    Denied(permguard_core::AccessDenial),
}

impl std::fmt::Display for AccountsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(detail)
            | Self::NotFound(detail)
            | Self::Conflict(detail)
            | Self::Unavailable(detail) => f.write_str(detail),
            Self::Refused(error) => f.write_str(error.message()),
            Self::Denied(denial) => f.write_str(denial.message()),
        }
    }
}

impl std::error::Error for AccountsError {}

/// Refuses what no store writes, in the order the refusals are answered: the name, the
/// description, then more than [`MAX_LIVE_KEYS`] keys live at `now`. Every backend calls it on
/// what it is about to write.
pub fn validate(account: &Account, now: u64) -> Result<(), AccountsError> {
    check_name(&account.name).map_err(AccountsError::Invalid)?;
    check_description(&account.description).map_err(AccountsError::Invalid)?;
    if account.live_keys(now).count() > MAX_LIVE_KEYS {
        return Err(AccountsError::Conflict(format!(
            "an account holds at most {MAX_LIVE_KEYS} live access keys: delete one first"
        )));
    }
    Ok(())
}

/// Everything an [`AccountStore`] holds, as an import carries it to another backend at rest
/// (iteration 03, WP-27.6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Exported {
    /// The number of changes applied.
    pub revision: u64,
    /// Every account, with who made its last change.
    pub accounts: Vec<(Account, String)>,
    /// The revision each operation produced and the account it changed.
    pub operations: Vec<(OperationId, u64, String)>,
}

/// Whether `tenant`'s accounts may be removed: never a fixed tenant's, `administration`'s holding
/// `admin` above all.
pub fn removable(tenant: Tenant) -> Result<(), AccountsError> {
    if matches!(tenant, Tenant::Administration | Tenant::Application) {
        return Err(AccountsError::Invalid(format!(
            "`{tenant}` is a fixed tenant: its accounts are never removed whole"
        )));
    }
    Ok(())
}

/// The accounts of one Authority Plane: the only way its code reads and changes them.
///
/// A call holds one complete rule: what it checks and what it writes are never two calls a
/// caller could interleave. A read answers accounts whose change was committed.
pub trait AccountStore: Send + Sync + std::fmt::Debug {
    /// The number of changes applied: it rises by one with every change that succeeds, and
    /// never otherwise.
    fn revision(&self) -> Result<u64, AccountsError>;

    /// The account `name` of `tenant`, while held.
    fn get(&self, tenant: Tenant, name: &str) -> Result<Option<Account>, AccountsError>;

    /// The tenants holding an account: what a listing walks, one tenant at a time.
    fn tenants(&self) -> Result<Vec<Tenant>, AccountsError>;

    /// Every account of `tenant`, by name: one tenant's listing never reads another's.
    fn list(&self, tenant: Tenant) -> Result<Vec<Account>, AccountsError>;

    /// How many accounts are held, of every tenant.
    fn count(&self) -> Result<usize, AccountsError>;

    /// The account holding `access_key`, and the key: an access key names no tenant, so it is
    /// looked up among every tenant's.
    fn by_access_key(
        &self,
        access_key: &str,
    ) -> Result<Option<(Account, AccessKey)>, AccountsError>;

    /// The revision `operation_id` produced and the key of the account it named, when the store
    /// holds it:
    /// what recovery of the mutation journal reads.
    fn operation(&self, operation_id: &OperationId)
    -> Result<Option<(u64, String)>, AccountsError>;

    /// Writes the new account `account` at `now`, inside the operation `applying` names when
    /// one does; the offline commands and the first start write with none. No account of its
    /// tenant and name is held, or it is a [`AccountsError::Conflict`]. Answers the account as
    /// written.
    fn create(
        &self,
        applying: Option<&Applying<'_>>,
        account: Account,
        by: &str,
        now: u64,
    ) -> Result<Account, AccountsError>;

    /// Changes the account `name` of `tenant` at `now`: `change` is given the account as it
    /// stands and answers it as it shall be, or why not. The account `change` reads is the one
    /// its answer replaces: nothing changes the account between the two, so a change never undoes
    /// one it did not see, and what `change` refuses is refused of the account as it is. The
    /// tenant, the name and the time it was made are the account's and are kept. Answers the
    /// account as written.
    ///
    /// `change` runs inside the store, while it holds the account: it decides from the account
    /// it is given and never calls the store, which would wait on itself.
    fn update(
        &self,
        applying: Option<&Applying<'_>>,
        tenant: Tenant,
        name: &str,
        change: &dyn Fn(&Account) -> Result<Account, AccountsError>,
        by: &str,
        now: u64,
    ) -> Result<Account, AccountsError>;

    /// Removes every account of `tenant`, their keys with them, and on a volume the tenant's
    /// `accounts/` directory whole: the last step of deleting a tenant, once its accounts' deletions
    /// are recorded (`req1-iam-community.md` Tenants on the volume; D-885). Answers how many
    /// accounts it held. The revision is not raised: nothing of the tenant is left to number.
    fn remove_tenant(&self, tenant: Tenant) -> Result<usize, AccountsError>;

    /// Deletes the account `name` of `tenant`, its keys with it, once `allow` has seen it as it
    /// stands and let it go; `admin` is never deleted. `allow` runs inside the store, as the change of
    /// [`AccountStore::update`] does, and never calls it.
    fn delete(
        &self,
        applying: Option<&Applying<'_>>,
        tenant: Tenant,
        name: &str,
        allow: &dyn Fn(&Account) -> Result<(), AccountsError>,
        by: &str,
        now: u64,
    ) -> Result<(), AccountsError>;
}

/// The accounts, as recovery of the mutation journal sees them.
pub struct Recovering<'a>(pub &'a dyn AccountStore);

impl Domain for Recovering<'_> {
    fn name(&self) -> &'static str {
        DOMAIN
    }

    fn observe(
        &self,
        operation_id: &OperationId,
        _target: Option<&str>,
    ) -> Result<Option<Observed>, String> {
        // A store that cannot be asked stops the recovery: the engine never records as failed an
        // operation its domain may have applied (decision E17).
        Ok(self
            .0
            .operation(operation_id)
            .map_err(|error| error.to_string())?
            .map(|(revision, name)| Observed {
                revision,
                target: Some(name),
            }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn an_account_is_named_within_its_tenant_and_identified_under_its_authority_plane() {
        let own = Identifier::parse("permguard://acme.com/global/eu-west-1/authority-plane")
            .expect("an identifier");
        assert_eq!(
            identifier_of(&own, Tenant::Application, "billing")
                .expect("an identifier")
                .to_string(),
            "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/billing"
        );
        for refused in ["Billing", "-billing", "billing.svc", "tenants", ""] {
            assert!(check_name(refused).is_err(), "{refused}");
        }
        assert_ne!(
            key_of(Tenant::Application, "billing"),
            key_of(Tenant::Administration, "billing"),
            "a name is unique within its tenant only"
        );
        assert!(Account::new(Tenant::Administration, ADMIN, "", 1).is_admin());
        assert!(!Account::new(Tenant::Application, ADMIN, "", 1).is_admin());
    }

    #[test]
    fn a_key_that_expires_is_not_a_lasting_key() {
        let key = |access_key: &str, expires_at: Option<u64>| AccessKey {
            access_key: access_key.to_owned(),
            secret_hash: String::new(),
            created_at: 1,
            expires_at,
        };
        let mut admin = Account::new(Tenant::Administration, ADMIN, "", 1);
        admin.keys = vec![key("lasting", None), key("expiring", Some(100))];
        assert!(admin.keeps_a_lasting_key_without("expiring", 10));
        assert!(
            !admin.keeps_a_lasting_key_without("lasting", 10),
            "only a key that expires would be left"
        );
        admin.keys.push(key("second", None));
        assert!(
            admin.keeps_a_lasting_key_without("lasting", 10),
            "another lasts"
        );
        admin.keys = vec![key("lasting", None), key("expired", Some(5))];
        assert!(
            !admin.keeps_a_lasting_key_without("lasting", 10),
            "an expired key is not live"
        );
    }
}
