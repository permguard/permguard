// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The PostgreSQL backend of [`AccountStore`]: a row an account, keyed by its tenant and its
//! name, its access keys in a table beside it.
//!
//! | Rule of the contract                        | Kept by                                               |
//! | ------------------------------------------- | ----------------------------------------------------- |
//! | an access key names one key of one account  | the key's primary key                                 |
//! | a change reads the account it replaces      | the read and the write in one serializable transaction |
//! | an operation changes the accounts once      | the operation's primary key                           |
//! | the revision rises by one with every change | one row, raised in the transaction of the change      |
//! | a deleted account's keys name nothing       | the keys' foreign key                                 |
//!
//! Every change of an account raises the same row, so two changes that meet are applied one
//! after the other: it is what the contract's revision asks, a count of every change.
//!
//! Nothing is kept in memory. Inside an operation of the mutation engine every call is made in
//! the operation's transaction; outside one, a change is a transaction of its own.

use permguard_core::identifier::Tenant;
use permguard_host::operations::journal::OperationId;
use permguard_host::operations::mutation::Applying;
use permguard_postgres::{Database, DbError, Failure, SqlError, Unit};

use super::{AccessKey, Account, AccountStore, AccountsError, MAX_ACCOUNTS, Status, validate};

/// The accounts of one database.
#[derive(Debug, Clone)]
pub struct PostgresAccounts {
    database: Database,
}

impl From<DbError> for AccountsError {
    fn from(error: DbError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

fn held_wrong(what: &str) -> Failure<AccountsError> {
    Failure::Refused(AccountsError::Unavailable(format!(
        "the accounts hold {what} that does not read"
    )))
}

fn seconds(value: i64, what: &str) -> Result<u64, Failure<AccountsError>> {
    u64::try_from(value).map_err(|_| held_wrong(what))
}

fn kept(value: u64) -> Result<i64, Failure<AccountsError>> {
    i64::try_from(value).map_err(|_| {
        Failure::Refused(AccountsError::Invalid(
            "a time or a revision past what the store keeps".to_owned(),
        ))
    })
}

/// The tenant and the name `key`, [`super::key_of`], holds.
fn split(key: &str) -> Result<(Tenant, &str), Failure<AccountsError>> {
    key.split_once('/')
        .and_then(|(tenant, name)| Tenant::parse(tenant).map(|tenant| (tenant, name)))
        .ok_or_else(|| {
            Failure::Refused(AccountsError::NotFound(format!(
                "no service account `{key}`"
            )))
        })
}

/// The account `key` names as the unit sees it, its keys in their order.
fn read(unit: &Unit, key: &str) -> Result<Option<Account>, Failure<AccountsError>> {
    let (tenant, name) = split(key)?;
    let tenant_text = tenant.to_string();
    let Some(row) = unit.query_opt(
        "SELECT description, status, created_at, updated_at, revision
         FROM permguard_authority_accounts WHERE tenant = $1 AND name = $2",
        &[&tenant_text, &name],
    )?
    else {
        return Ok(None);
    };
    let status = match row.get::<_, String>(1).as_str() {
        "active" => Status::Active,
        "suspended" => Status::Suspended,
        _ => return Err(held_wrong("a status")),
    };
    let mut keys = Vec::new();
    for key in unit.query(
        "SELECT access_key, secret_hash, created_at, expires_at
         FROM permguard_authority_access_keys WHERE tenant = $1 AND account = $2
         ORDER BY position",
        &[&tenant_text, &name],
    )? {
        keys.push(AccessKey {
            access_key: key.get(0),
            secret_hash: key.get(1),
            created_at: seconds(key.get(2), "a key's time")?,
            expires_at: key
                .get::<_, Option<i64>>(3)
                .map(|at| seconds(at, "a key's expiry"))
                .transpose()?,
        });
    }
    Ok(Some(Account {
        tenant,
        name: name.to_owned(),
        description: row.get(0),
        status,
        keys,
        created_at: seconds(row.get(2), "a time")?,
        updated_at: seconds(row.get(3), "a time")?,
        revision: seconds(row.get(4), "a revision")?,
    }))
}

/// Writes the account's row and its keys, replacing what it held.
fn insert(
    unit: &Unit,
    account: &Account,
    revision: i64,
    by: &str,
) -> Result<(), Failure<AccountsError>> {
    let tenant = account.tenant.to_string();
    unit.execute(
        "INSERT INTO permguard_authority_accounts AS held
             (tenant, name, description, status, created_at, updated_at, revision, updated_by)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
         ON CONFLICT (tenant, name) DO UPDATE SET
             description = EXCLUDED.description, status = EXCLUDED.status,
             updated_at = EXCLUDED.updated_at, revision = EXCLUDED.revision,
             updated_by = EXCLUDED.updated_by",
        &[
            &tenant,
            &account.name,
            &account.description,
            &account.status.as_str(),
            &kept(account.created_at)?,
            &kept(account.updated_at)?,
            &revision,
            &by,
        ],
    )?;
    unit.execute(
        "DELETE FROM permguard_authority_access_keys WHERE tenant = $1 AND account = $2",
        &[&tenant, &account.name],
    )?;
    for (position, key) in account.keys.iter().enumerate() {
        unit.execute(
            "INSERT INTO permguard_authority_access_keys
                 (access_key, tenant, account, position, secret_hash, created_at, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
            &[
                &key.access_key,
                &tenant,
                &account.name,
                &(position as i32),
                &key.secret_hash,
                &kept(key.created_at)?,
                &key.expires_at.map(kept).transpose()?,
            ],
        )?;
    }
    Ok(())
}

/// Refuses `account` an access key another account holds.
fn key_of_another(unit: &Unit, account: &Account) -> Result<(), Failure<AccountsError>> {
    for key in &account.keys {
        if unit
            .query_opt(
                "SELECT 1 FROM permguard_authority_access_keys
                 WHERE access_key = $1 AND (tenant <> $2 OR account <> $3)",
                &[&key.access_key, &account.tenant.to_string(), &account.name],
            )?
            .is_some()
        {
            return Err(Failure::Refused(AccountsError::Conflict(format!(
                "the access key {} belongs to another account",
                key.access_key
            ))));
        }
    }
    Ok(())
}

/// Writes one change: the account `key` names as `account`, or its deletion, at the next
/// revision.
fn write(
    unit: &Unit,
    applying: Option<&Applying<'_>>,
    key: &str,
    account: Option<Account>,
    by: &str,
    now: u64,
) -> Result<Option<Account>, Failure<AccountsError>> {
    let operation = applying.map(|applying| applying.operation_id());
    if let Some(operation) = &operation
        && unit
            .query_opt(
                "SELECT 1 FROM permguard_authority_account_operations WHERE operation_id = $1",
                &[&operation.as_bytes().as_slice()],
            )?
            .is_some()
    {
        return Err(Failure::Refused(AccountsError::Conflict(
            "this operation already changed an account".to_owned(),
        )));
    }
    let revision: i64 = unit
        .query_one(
            "UPDATE permguard_authority_revisions SET revision = revision + 1
             WHERE store = 'accounts' RETURNING revision",
            &[],
        )?
        .get(0);
    let account = account.map(|account| Account {
        updated_at: now,
        revision: revision.unsigned_abs(),
        ..account
    });
    match &account {
        Some(account) => insert(unit, account, revision, by)?,
        None => {
            let (tenant, name) = split(key)?;
            unit.execute(
                "DELETE FROM permguard_authority_accounts WHERE tenant = $1 AND name = $2",
                &[&tenant.to_string(), &name],
            )?;
        }
    }
    if let Some(operation) = &operation {
        unit.execute(
            "INSERT INTO permguard_authority_account_operations (operation_id, revision, account)
             VALUES ($1, $2, $3)",
            &[&operation.as_bytes().as_slice(), &revision, &key],
        )?;
    }
    Ok(account)
}

impl PostgresAccounts {
    /// The accounts of `database`, whose schema is this build's.
    pub fn new(database: Database) -> Self {
        Self { database }
    }

    /// Runs `work` in the operation's transaction when this thread is inside one, and in a
    /// transaction of its own otherwise.
    fn within<T>(
        &self,
        work: impl Fn(&Unit) -> Result<T, Failure<AccountsError>>,
    ) -> Result<T, AccountsError> {
        self.database.transaction(work)?
    }

    fn asked<T>(&self, ask: impl Fn(&Unit) -> Result<T, SqlError>) -> Result<T, AccountsError> {
        Ok(self.database.write(ask)?)
    }
}

impl PostgresAccounts {
    /// Writes `exported`, as another backend held it, in one transaction: the import of a volume
    /// (iteration 03, WP-27.6), into a database no server is using. Every account keeps its
    /// revision and its times, and the store its revision; an account already held refuses.
    pub fn import(&self, exported: &super::Exported) -> Result<(), AccountsError> {
        self.within(|unit| {
            for (account, by) in &exported.accounts {
                insert(unit, account, kept(account.revision)?, by)?;
            }
            for (operation, revision, name) in &exported.operations {
                unit.execute(
                    "INSERT INTO permguard_authority_account_operations
                         (operation_id, revision, account)
                     VALUES ($1, $2, $3)",
                    &[&operation.as_bytes().as_slice(), &kept(*revision)?, name],
                )?;
            }
            // The revision row is the migration's: an import raises it from nothing only.
            let raised = unit.execute(
                "UPDATE permguard_authority_revisions SET revision = $1
                 WHERE store = 'accounts' AND revision = 0",
                &[&kept(exported.revision)?],
            )?;
            if raised != 1 {
                return Err(Failure::Refused(AccountsError::Conflict(
                    "the accounts were changed here before the import".to_owned(),
                )));
            }
            Ok(())
        })
    }
}

impl AccountStore for PostgresAccounts {
    fn revision(&self) -> Result<u64, AccountsError> {
        let revision: i64 = self.asked(|unit| {
            Ok(unit
                .query_one(
                    "SELECT revision FROM permguard_authority_revisions WHERE store = 'accounts'",
                    &[],
                )?
                .get(0))
        })?;
        Ok(revision.unsigned_abs())
    }

    fn get(&self, tenant: Tenant, name: &str) -> Result<Option<Account>, AccountsError> {
        self.within(|unit| read(unit, &super::key_of(tenant, name)))
    }

    fn tenants(&self) -> Result<Vec<Tenant>, AccountsError> {
        self.within(|unit| {
            let mut tenants = Vec::new();
            for row in unit.query(
                "SELECT DISTINCT tenant FROM permguard_authority_accounts ORDER BY tenant",
                &[],
            )? {
                let tenant: String = row.get(0);
                tenants.push(Tenant::parse(&tenant).ok_or_else(|| {
                    Failure::Refused(AccountsError::Unavailable(format!(
                        "`{tenant}` is not a tenant"
                    )))
                })?);
            }
            tenants.sort();
            Ok(tenants)
        })
    }

    fn list(&self, tenant: Tenant) -> Result<Vec<Account>, AccountsError> {
        self.within(|unit| {
            let mut accounts = Vec::new();
            for row in unit.query(
                "SELECT tenant, name FROM permguard_authority_accounts WHERE tenant = $1
                 ORDER BY name",
                &[&tenant.to_string()],
            )? {
                let key = format!("{}/{}", row.get::<_, String>(0), row.get::<_, String>(1));
                accounts.extend(read(unit, &key)?);
            }
            Ok(accounts)
        })
    }

    fn count(&self) -> Result<usize, AccountsError> {
        let count: i64 = self.asked(|unit| {
            Ok(unit
                .query_one("SELECT count(*) FROM permguard_authority_accounts", &[])?
                .get(0))
        })?;
        Ok(usize::try_from(count).unwrap_or(usize::MAX))
    }

    fn by_access_key(
        &self,
        access_key: &str,
    ) -> Result<Option<(Account, AccessKey)>, AccountsError> {
        self.within(|unit| {
            let Some(row) = unit.query_opt(
                "SELECT tenant, account FROM permguard_authority_access_keys WHERE access_key = $1",
                &[&access_key],
            )?
            else {
                return Ok(None);
            };
            let key = format!("{}/{}", row.get::<_, String>(0), row.get::<_, String>(1));
            Ok(read(unit, &key)?.and_then(|account| {
                let key = account.key(access_key).cloned()?;
                Some((account, key))
            }))
        })
    }

    fn operation(
        &self,
        operation_id: &OperationId,
    ) -> Result<Option<(u64, String)>, AccountsError> {
        let held = self.asked(|unit| {
            unit.query_opt(
                "SELECT revision, account FROM permguard_authority_account_operations
                 WHERE operation_id = $1",
                &[&operation_id.as_bytes().as_slice()],
            )
        })?;
        Ok(held.map(|row| (row.get::<_, i64>(0).unsigned_abs(), row.get(1))))
    }

    fn create(
        &self,
        applying: Option<&Applying<'_>>,
        account: Account,
        by: &str,
        now: u64,
    ) -> Result<Account, AccountsError> {
        validate(&account, now)?;
        self.within(|unit| {
            if read(unit, &account.held_as())?.is_some() {
                return Err(Failure::Refused(AccountsError::Conflict(format!(
                    "the service account `{}` of the tenant `{}` exists",
                    account.name, account.tenant
                ))));
            }
            let held: i64 = unit
                .query_one("SELECT count(*) FROM permguard_authority_accounts", &[])?
                .get(0);
            if usize::try_from(held).unwrap_or(usize::MAX) >= MAX_ACCOUNTS {
                return Err(Failure::Refused(AccountsError::Conflict(format!(
                    "the Authority Plane holds at most {MAX_ACCOUNTS} service accounts"
                ))));
            }
            key_of_another(unit, &account)?;
            write(
                unit,
                applying,
                &account.held_as(),
                Some(account.clone()),
                by,
                now,
            )?
            .ok_or_else(|| Failure::Refused(AccountsError::NotFound(account.held_as())))
        })
    }

    fn update(
        &self,
        applying: Option<&Applying<'_>>,
        tenant: Tenant,
        name: &str,
        change: &dyn Fn(&Account) -> Result<Account, AccountsError>,
        by: &str,
        now: u64,
    ) -> Result<Account, AccountsError> {
        let key = &super::key_of(tenant, name);
        // The account `change` is given and the one its answer replaces are read and written in
        // one serializable transaction: nothing changes the account between the two.
        self.within(|unit| {
            let held = read(unit, key)?.ok_or_else(|| {
                Failure::Refused(AccountsError::NotFound(format!(
                    "no service account `{key}`"
                )))
            })?;
            let changed = Account {
                tenant: held.tenant,
                name: held.name.clone(),
                created_at: held.created_at,
                ..change(&held).map_err(Failure::Refused)?
            };
            validate(&changed, now).map_err(Failure::Refused)?;
            key_of_another(unit, &changed)?;
            write(unit, applying, key, Some(changed), by, now)?
                .ok_or_else(|| Failure::Refused(AccountsError::NotFound(key.to_owned())))
        })
    }

    fn delete(
        &self,
        applying: Option<&Applying<'_>>,
        tenant: Tenant,
        name: &str,
        allow: &dyn Fn(&Account) -> Result<(), AccountsError>,
        by: &str,
        now: u64,
    ) -> Result<(), AccountsError> {
        let key = &super::key_of(tenant, name);
        self.within(|unit| {
            let account = read(unit, key)?.ok_or_else(|| {
                Failure::Refused(AccountsError::NotFound(format!(
                    "no service account `{key}`"
                )))
            })?;
            if account.is_admin() {
                return Err(Failure::Refused(AccountsError::Conflict(
                    "`admin` is never deleted: there is always one account that can repair the \
                     others"
                        .to_owned(),
                )));
            }
            allow(&account).map_err(Failure::Refused)?;
            write(unit, applying, key, None, by, now).map(|_| ())
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use permguard_postgres::testing::{Cases, server};

    use super::*;

    /// The PostgreSQL backend passes the contract's suite, the one the file backend passes: each
    /// case on a schema of its own, every change of an operation inside a transaction of the
    /// mutation engine of that database.
    #[test]
    fn the_accounts_keep_their_contract_on_postgresql() {
        let Some(server) = server("the_accounts_keep_their_contract_on_postgresql") else {
            return;
        };
        let cases = Cases::new(server);
        crate::accounts::suite::run(&|| Arc::new(PostgresAccounts::new(cases.next())), &|work| {
            cases.operate(crate::accounts::DOMAIN, work)
        });
    }

    /// The accounts a volume held, read back on PostgreSQL as they were: every account, its
    /// tenant and keys, the revision and the operations; the next change follows the last carried.
    #[test]
    fn the_accounts_of_a_volume_are_imported_as_they_were() {
        let Some(server) = server("the_accounts_of_a_volume_are_imported_as_they_were") else {
            return;
        };
        let root = std::env::temp_dir().join(format!(
            "pg-authority-accounts-import-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = permguard_host::storage::dir::Dir::open(&root).expect("a directory");
        let (files, _) = crate::accounts::files::FileAccounts::open(
            &dir,
            permguard_host::storage::journal::Options::default(),
        )
        .expect("opens");
        let operating = crate::bench::Operating::new("accounts-import");
        for name in ["billing", "payroll", "gone"] {
            operating.run(crate::accounts::DOMAIN, &mut |applying| {
                files
                    .create(
                        Some(applying),
                        Account::new(Tenant::Application, name, "a service", 10),
                        "admin",
                        10,
                    )
                    .expect("created");
            });
        }
        files
            .update(
                None,
                Tenant::Application,
                "billing",
                &|held| {
                    Ok(Account {
                        status: Status::Suspended,
                        keys: vec![AccessKey {
                            access_key: "pgak_AAAAAAAAAAAAAAAAAAAA".to_owned(),
                            secret_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_owned(),
                            created_at: 20,
                            expires_at: Some(9_000),
                        }],
                        ..held.clone()
                    })
                },
                "operator",
                20,
            )
            .expect("updated");
        files
            .delete(
                None,
                Tenant::Application,
                "gone",
                &|_| Ok(()),
                "operator",
                30,
            )
            .expect("deleted");

        let cases = Cases::new(server);
        let target = PostgresAccounts::new(cases.next());
        target
            .import(&files.export().expect("exported"))
            .expect("imported");
        assert_eq!(
            target.revision().expect("read"),
            files.revision().expect("read")
        );
        assert_eq!(target.revision().expect("read"), 5);
        assert_eq!(
            target.tenants().expect("listed"),
            files.tenants().expect("listed")
        );
        assert_eq!(
            target.list(Tenant::Application).expect("listed"),
            files.list(Tenant::Application).expect("listed")
        );
        assert_eq!(
            target
                .by_access_key("pgak_AAAAAAAAAAAAAAAAAAAA")
                .expect("read")
                .map(|(account, _)| account.name),
            Some("billing".to_owned())
        );
        let exported = files.export().expect("exported");
        assert_eq!(exported.operations.len(), 3);
        for (operation, revision, name) in &exported.operations {
            assert_eq!(
                target.operation(operation).expect("read"),
                Some((*revision, name.clone()))
            );
        }
        let updated_by: String = cases
            .current()
            .write(|unit| {
                Ok(unit
                    .query_one(
                        "SELECT updated_by FROM permguard_authority_accounts WHERE name = 'billing'",
                        &[],
                    )?
                    .get(0))
            })
            .expect("read");
        assert_eq!(updated_by, "operator");
        // The next change follows the last one carried; an import over it is refused.
        target
            .create(
                None,
                Account::new(Tenant::Application, "after", "a service", 40),
                "admin",
                40,
            )
            .expect("created");
        assert_eq!(target.revision().expect("read"), 6);
        assert!(
            target
                .import(&crate::accounts::Exported::default())
                .is_err()
        );
        let _ = std::fs::remove_dir_all(root);
    }
}
