// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The accounts on the file backend: a journal for each tenant, below the tenant's directory
//! (`req1-iam-community.md` Files on the volume, Tenants on the volume).
//!
//! ```text
//! spaces/<plane_id>/data/tenants/<tenant>/accounts/journal/     one frame per change of one of the tenant's accounts
//! ```
//!
//! A frame is a closed CBOR map with integer labels (`contracts/cbor/authority.json`):
//!
//! | Label | Member         | Type                         |
//! | ----- | -------------- | ---------------------------- |
//! | 1     | `name`         | text: unique within its tenant |
//! | 2     | `revision`     | uint                         |
//! | 3     | `at`           | uint, seconds                |
//! | 4     | `by`           | text                         |
//! | 5     | `operation_id` | bytes, 16, optional          |
//! | 6     | `status`       | `active`, `suspended`, `deleted` |
//! | 7     | `description`  | text, optional               |
//! | 8     | `tenant`       | text: the account's tenant, the directory's |
//! | 9     | `keys`         | array of `{1 access_key, 2 secret_hash, 3 created_at, 4? expires_at}` |
//! | 10    | `created_at`   | uint, seconds, optional      |
//!
//! The journals are the truth and are replayed whole at open, in the order of their revisions,
//! which one counter of the Plane numbers across every tenant: the last frame of a tenant and name
//! is the account. A frame whose tenant is not its directory's, or that does not follow the one
//! before, is corruption. A tenant's directory removed whole takes its accounts and nothing else.
//! A secret key is kept as its Argon2id hash and nothing else. The state replayed is this
//! backend's own: every rule of [`AccountStore`] is judged and written under the journals' lock,
//! so the state in memory never holds what the journals do not. An access key names no tenant, so
//! which account holds one is read from that state, of every tenant.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use permguard_core::identifier::Tenant;
use permguard_host::operations::journal::OperationId;
use permguard_host::operations::mutation::Applying;
use permguard_host::storage::StorageError;
use permguard_host::storage::dir::Dir;
use permguard_host::storage::journal::{Options, Recovery};
use permguard_objects::cbor::Value;

use super::{AccessKey, Account, AccountStore, AccountsError, MAX_ACCOUNTS, Status, validate};
use crate::cbor::{self, RecordError};
use crate::tenants::TenantJournals;

/// The directory below `spaces/<plane_id>/data/tenants/<tenant>/`.
pub const DIRECTORY: &str = "accounts";
const FRAME_ACCOUNT: u16 = 1;

impl From<StorageError> for AccountsError {
    fn from(error: StorageError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

impl From<RecordError> for AccountsError {
    fn from(error: RecordError) -> Self {
        Self::Unavailable(error.to_string())
    }
}

/// One journaled frame: the account after a change, or its deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRecord {
    pub tenant: Tenant,
    pub name: String,
    pub revision: u64,
    pub at: u64,
    pub by: String,
    pub operation_id: Option<OperationId>,
    /// `None` for a deletion.
    pub account: Option<Account>,
}

fn key_value(key: &AccessKey) -> Result<Value, RecordError> {
    Ok(cbor::map(vec![
        (1, Some(Value::Text(key.access_key.clone()))),
        (2, Some(Value::Text(key.secret_hash.clone()))),
        (3, Some(cbor::uint(key.created_at)?)),
        (4, key.expires_at.map(cbor::uint).transpose()?),
    ]))
}

fn key_of(value: Value) -> Result<AccessKey, RecordError> {
    let mut read = cbor::Labelled::new(value, 4)?;
    let key = AccessKey {
        access_key: read.text(1)?,
        secret_hash: read.text(2)?,
        created_at: read.uint(3)?,
        expires_at: read.optional_uint(4)?,
    };
    read.finish()?;
    Ok(key)
}

impl AccountRecord {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let account = self.account.as_ref();
        let status = account.map_or("deleted", |account| account.status.as_str());
        let value = cbor::map(vec![
            (1, Some(Value::Text(self.name.clone()))),
            (2, Some(cbor::uint(self.revision)?)),
            (3, Some(cbor::uint(self.at)?)),
            (4, Some(Value::Text(self.by.clone()))),
            (
                5,
                self.operation_id
                    .map(|id| Value::Bytes(id.as_bytes().to_vec())),
            ),
            (6, Some(Value::Text(status.to_owned()))),
            (
                7,
                account.map(|account| Value::Text(account.description.clone())),
            ),
            (8, Some(Value::Text(self.tenant.to_string()))),
            (
                9,
                account
                    .map(|account| {
                        account
                            .keys
                            .iter()
                            .map(key_value)
                            .collect::<Result<Vec<_>, _>>()
                            .map(Value::Array)
                    })
                    .transpose()?,
            ),
            (
                10,
                account
                    .map(|account| cbor::uint(account.created_at))
                    .transpose()?,
            ),
        ]);
        cbor::encode(&value)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut read = cbor::decode(bytes, 10)?;
        let name = read.text(1)?;
        let revision = read.uint(2)?;
        let at = read.uint(3)?;
        let by = read.text(4)?;
        let operation_id = read.optional_operation_id(5)?;
        let status = read.text(6)?;
        let description = read.optional_text(7)?;
        let tenant = read.text(8)?;
        let tenant = Tenant::parse(&tenant)
            .ok_or_else(|| RecordError::Malformed(format!("`{tenant}` is not a tenant")))?;
        let keys = read.array(9, key_of)?;
        let created_at = read.optional_uint(10)?;
        read.finish()?;
        let account = match status.as_str() {
            "deleted" => None,
            "active" | "suspended" => Some(Account {
                tenant,
                name: name.clone(),
                description: description.unwrap_or_default(),
                status: if status == "active" {
                    Status::Active
                } else {
                    Status::Suspended
                },
                keys,
                created_at: created_at.unwrap_or(at),
                updated_at: at,
                revision,
            }),
            other => {
                return Err(RecordError::Malformed(format!(
                    "`{other}` is not an account status"
                )));
            }
        };
        Ok(Self {
            tenant,
            name,
            revision,
            at,
            by,
            operation_id,
            account,
        })
    }
}

#[derive(Default)]
struct State {
    /// Every tenant's accounts, by tenant and name.
    accounts: BTreeMap<(Tenant, String), Account>,
    revision: u64,
    operations: BTreeMap<OperationId, (u64, String)>,
}

fn apply(state: &mut State, frame: AccountRecord) -> Result<(), AccountsError> {
    if frame.revision <= state.revision {
        return Err(RecordError::Malformed(format!(
            "the accounts journals at revision {} follow revision {}",
            frame.revision, state.revision
        ))
        .into());
    }
    state.revision = frame.revision;
    let key = (frame.tenant, frame.name.clone());
    if let Some(id) = frame.operation_id {
        state.operations.insert(
            id,
            (frame.revision, super::key_of(frame.tenant, &frame.name)),
        );
    }
    match frame.account {
        Some(account) => {
            state.accounts.insert(key, account);
        }
        None => {
            state.accounts.remove(&key);
        }
    }
    Ok(())
}

/// The accounts of one Authority Plane, on its volume.
pub struct FileAccounts {
    journals: Mutex<TenantJournals>,
    state: RwLock<State>,
}

impl std::fmt::Debug for FileAccounts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileAccounts")
            .field("revision", &self.read().revision)
            .finish_non_exhaustive()
    }
}

impl FileAccounts {
    /// Opens the accounts under `dir`, the plane's directory, replaying every tenant's journal.
    pub fn open(dir: &Dir, options: Options) -> Result<(Arc<Self>, Recovery), AccountsError> {
        let (journals, recovery) = TenantJournals::open(dir, DIRECTORY, options)?;
        let mut state = State::default();
        for record in records(&journals)? {
            apply(&mut state, record)?;
        }
        Ok((
            Arc::new(Self {
                journals: Mutex::new(journals),
                state: RwLock::new(state),
            }),
            recovery,
        ))
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, State> {
        self.state.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends one frame to the journal of its tenant and applies it; the caller holds both
    /// locks, so what it judged is what the frame follows.
    fn write(
        journals: &mut TenantJournals,
        state: &mut State,
        applying: Option<&Applying<'_>>,
        (tenant, name): (Tenant, &str),
        account: Option<Account>,
        by: &str,
        now: u64,
    ) -> Result<Option<Account>, AccountsError> {
        if let Some(id) = applying.map(Applying::operation_id)
            && state.operations.contains_key(&id)
        {
            return Err(AccountsError::Conflict(
                "this operation already changed an account".to_owned(),
            ));
        }
        let revision = state.revision + 1;
        let account = account.map(|account| Account {
            updated_at: now,
            revision,
            ..account
        });
        let frame = AccountRecord {
            tenant,
            name: name.to_owned(),
            revision,
            at: now,
            by: by.to_owned(),
            operation_id: applying.map(Applying::operation_id),
            account: account.clone(),
        };
        let bytes = frame.encode()?;
        journals.append(tenant, FRAME_ACCOUNT, &bytes)?;
        apply(state, frame)?;
        Ok(account)
    }
}

impl FileAccounts {
    /// Everything held, as the journal leaves it: what an import carries to another backend
    /// (iteration 03, WP-27.6). Who made each account's last change is read from its frame.
    pub fn export(&self) -> Result<super::Exported, AccountsError> {
        let journals = self.journals.lock().unwrap_or_else(PoisonError::into_inner);
        let state = self.read();
        let mut by = BTreeMap::new();
        for record in records(&journals)? {
            by.insert(super::key_of(record.tenant, &record.name), record.by);
        }
        Ok(super::Exported {
            revision: state.revision,
            accounts: state
                .accounts
                .values()
                .map(|account| {
                    (
                        account.clone(),
                        by.get(&account.held_as()).cloned().unwrap_or_default(),
                    )
                })
                .collect(),
            operations: state
                .operations
                .iter()
                .map(|(id, (revision, name))| (*id, *revision, name.clone()))
                .collect(),
        })
    }
}

impl AccountStore for FileAccounts {
    fn revision(&self) -> Result<u64, AccountsError> {
        Ok(self.read().revision)
    }

    fn remove_tenant(&self, tenant: Tenant) -> Result<usize, AccountsError> {
        super::removable(tenant)?;
        let mut journals = self.journals.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let before = state.accounts.len();
        state.accounts.retain(|(held, _), _| *held != tenant);
        let removed = before - state.accounts.len();
        journals.remove(tenant)?;
        Ok(removed)
    }

    fn get(&self, tenant: Tenant, name: &str) -> Result<Option<Account>, AccountsError> {
        Ok(self
            .read()
            .accounts
            .get(&(tenant, name.to_owned()))
            .cloned())
    }

    fn tenants(&self) -> Result<Vec<Tenant>, AccountsError> {
        let mut tenants: Vec<Tenant> = self
            .read()
            .accounts
            .keys()
            .map(|(tenant, _)| *tenant)
            .collect();
        tenants.dedup();
        Ok(tenants)
    }

    fn list(&self, tenant: Tenant) -> Result<Vec<Account>, AccountsError> {
        Ok(self
            .read()
            .accounts
            .range((tenant, String::new())..)
            .take_while(|((held, _), _)| *held == tenant)
            .map(|(_, account)| account.clone())
            .collect())
    }

    fn count(&self) -> Result<usize, AccountsError> {
        Ok(self.read().accounts.len())
    }

    fn by_access_key(
        &self,
        access_key: &str,
    ) -> Result<Option<(Account, AccessKey)>, AccountsError> {
        Ok(self.read().accounts.values().find_map(|account| {
            account
                .key(access_key)
                .map(|key| (account.clone(), key.clone()))
        }))
    }

    fn operation(
        &self,
        operation_id: &OperationId,
    ) -> Result<Option<(u64, String)>, AccountsError> {
        Ok(self.read().operations.get(operation_id).cloned())
    }

    fn create(
        &self,
        applying: Option<&Applying<'_>>,
        account: Account,
        by: &str,
        now: u64,
    ) -> Result<Account, AccountsError> {
        validate(&account, now)?;
        let mut journals = self.journals.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        if state
            .accounts
            .contains_key(&(account.tenant, account.name.clone()))
        {
            return Err(AccountsError::Conflict(format!(
                "the service account `{}` of the tenant `{}` exists",
                account.name, account.tenant
            )));
        }
        if state.accounts.len() >= MAX_ACCOUNTS {
            return Err(AccountsError::Conflict(format!(
                "the Authority Plane holds at most {MAX_ACCOUNTS} service accounts"
            )));
        }
        key_of_another(&state, &account)?;
        let (tenant, name) = (account.tenant, account.name.clone());
        let written = Self::write(
            &mut journals,
            &mut state,
            applying,
            (tenant, &name),
            Some(account),
            by,
            now,
        )?;
        written.ok_or(AccountsError::NotFound(name))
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
        // Both locks are held from the read to the write: the account `change` is given is the
        // one its answer replaces.
        let mut journals = self.journals.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let held = state
            .accounts
            .get(&(tenant, name.to_owned()))
            .ok_or_else(|| not_found(tenant, name))?;
        let name = held.name.clone();
        let changed = Account {
            tenant,
            name: name.clone(),
            created_at: held.created_at,
            ..change(held)?
        };
        validate(&changed, now)?;
        key_of_another(&state, &changed)?;
        let written = Self::write(
            &mut journals,
            &mut state,
            applying,
            (tenant, &name),
            Some(changed),
            by,
            now,
        )?;
        written.ok_or_else(|| not_found(tenant, &name))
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
        let mut journals = self.journals.lock().unwrap_or_else(PoisonError::into_inner);
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let account = state
            .accounts
            .get(&(tenant, name.to_owned()))
            .ok_or_else(|| not_found(tenant, name))?;
        if account.is_admin() {
            return Err(AccountsError::Conflict(
                "`admin` is never deleted: there is always one account that can repair the \
                 others"
                    .to_owned(),
            ));
        }
        allow(account)?;
        let name = account.name.clone();
        Self::write(
            &mut journals,
            &mut state,
            applying,
            (tenant, &name),
            None,
            by,
            now,
        )
        .map(|_| ())
    }
}

fn not_found(tenant: Tenant, name: &str) -> AccountsError {
    AccountsError::NotFound(format!(
        "no service account `{name}` in the tenant `{tenant}`"
    ))
}

/// Every account record of every tenant's journal, in the order of their revisions: a frame of
/// another kind, or naming another tenant than its directory's, is corruption.
fn records(journals: &TenantJournals) -> Result<Vec<AccountRecord>, AccountsError> {
    let mut records = Vec::new();
    for (tenant, frame) in journals.frames()? {
        if frame.kind != FRAME_ACCOUNT {
            return Err(RecordError::Malformed(format!(
                "the accounts journal of `{tenant}` holds a frame of kind {}",
                frame.kind
            ))
            .into());
        }
        let record = AccountRecord::decode(&frame.payload)?;
        if record.tenant != tenant {
            return Err(RecordError::Malformed(format!(
                "the accounts journal of `{tenant}` holds an account of `{}`",
                record.tenant
            ))
            .into());
        }
        records.push(record);
    }
    records.sort_by_key(|record| record.revision);
    Ok(records)
}

/// Refuses an access key of `account` that another account holds: a key names one key of one
/// account.
fn key_of_another(state: &State, account: &Account) -> Result<(), AccountsError> {
    for key in &account.keys {
        if state.accounts.values().any(|other| {
            other.held_as() != account.held_as() && other.key(&key.access_key).is_some()
        }) {
            return Err(AccountsError::Conflict(format!(
                "the access key {} belongs to another account",
                key.access_key
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::super::ADMIN;
    use super::*;

    fn scratch(tag: &str) -> Dir {
        let root = std::env::temp_dir().join(format!(
            "pg-authority-accounts-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        Dir::open(&root).expect("a directory")
    }

    fn key(id: &str) -> AccessKey {
        AccessKey {
            access_key: id.to_owned(),
            secret_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_owned(),
            created_at: 10,
            expires_at: None,
        }
    }

    #[test]
    fn accounts_survive_a_reopen_and_the_last_frame_of_a_name_is_the_account() {
        let dir = scratch("reopen");
        let (accounts, _) = FileAccounts::open(&dir, Options::default()).expect("opens");
        let billing = Account::new(Tenant::Application, "billing", "the billing service", 10);
        let written = accounts.create(None, billing, "test", 10).expect("written");
        assert_eq!(written.revision, 1);
        accounts
            .update(
                None,
                Tenant::Application,
                "billing",
                &|held| {
                    let mut changed = held.clone();
                    changed.status = Status::Suspended;
                    changed.keys.push(key("pgak_AAAAAAAAAAAAAAAAAAAA"));
                    Ok(changed)
                },
                "test",
                20,
            )
            .expect("changed");
        accounts
            .create(
                None,
                Account::new(Tenant::Application, "gone", "", 30),
                "test",
                30,
            )
            .expect("written");
        accounts
            .delete(None, Tenant::Application, "gone", &|_| Ok(()), "test", 40)
            .expect("deleted");
        drop(accounts);
        let (reopened, _) = FileAccounts::open(&dir, Options::default()).expect("reopens");
        assert_eq!(reopened.revision().expect("read"), 4);
        let held = reopened
            .get(Tenant::Application, "billing")
            .expect("read")
            .expect("held");
        assert_eq!(held.status, Status::Suspended);
        assert_eq!(held.created_at, 10);
        assert_eq!(held.updated_at, 20);
        assert_eq!(held.tenant, Tenant::Application);
        assert!(
            reopened
                .get(Tenant::Application, "gone")
                .expect("read")
                .is_none()
        );
        assert_eq!(
            reopened
                .by_access_key("pgak_AAAAAAAAAAAAAAAAAAAA")
                .expect("read")
                .expect("found")
                .0
                .name,
            "billing"
        );
    }

    /// Files on the volume, Tenants on the volume: each tenant's accounts are a journal below
    /// its own directory, `tenants/<tenant>/accounts/`, and removing that directory takes its
    /// accounts and nothing of another tenant's.
    #[test]
    fn sec_023_each_tenants_accounts_are_kept_apart_under_its_own_directory() {
        let dir = scratch("by-tenant");
        let (accounts, _) = FileAccounts::open(&dir, Options::default()).expect("opens");
        let tenant = Tenant::parse("0198f2aa-0000-7000-8000-000000000077").expect("a tenant");
        accounts
            .create(
                None,
                Account::new(Tenant::Application, "billing", "", 1),
                "t",
                1,
            )
            .expect("written");
        let mut keyed = Account::new(tenant, "billing", "", 2);
        keyed.keys = vec![key("pgak_AAAAAAAAAAAAAAAAAAAA")];
        accounts.create(None, keyed, "t", 2).expect("written");
        assert_eq!(
            accounts.tenants().expect("read"),
            vec![Tenant::Application, tenant]
        );
        assert_eq!(accounts.list(tenant).expect("read").len(), 1);
        assert_eq!(
            accounts.list(Tenant::Application).expect("read")[0].tenant,
            Tenant::Application
        );
        for held in [Tenant::Application, tenant] {
            assert!(
                dir.path()
                    .join(format!("tenants/{held}/accounts/journal"))
                    .is_dir(),
                "{held}"
            );
        }
        assert!(!dir.path().join(DIRECTORY).exists(), "nothing at the root");
        drop(accounts);

        // The tenant's directory removed whole: its accounts and its access key go with it,
        // every other tenant's stay, and the revision goes on past what is left.
        std::fs::remove_dir_all(dir.path().join(format!("tenants/{tenant}"))).expect("removed");
        let (reopened, _) = FileAccounts::open(&dir, Options::default()).expect("reopens");
        assert!(reopened.get(tenant, "billing").expect("read").is_none());
        assert!(
            reopened
                .by_access_key("pgak_AAAAAAAAAAAAAAAAAAAA")
                .expect("read")
                .is_none()
        );
        assert!(
            reopened
                .get(Tenant::Application, "billing")
                .expect("read")
                .is_some()
        );
        let next = reopened
            .create(
                None,
                Account::new(Tenant::Application, "next", "", 3),
                "t",
                3,
            )
            .expect("written");
        assert_eq!(next.revision, 2);

        // A frame filed under another tenant's directory is never read as that tenant's.
        let misfiled = dir.path().join(format!("tenants/{tenant}/accounts"));
        std::fs::create_dir_all(&misfiled).expect("made");
        drop(reopened);
        let copy = |from: &std::path::Path, to: &std::path::Path| {
            std::fs::create_dir_all(to).expect("made");
            for entry in std::fs::read_dir(from).expect("read") {
                let entry = entry.expect("an entry");
                std::fs::copy(entry.path(), to.join(entry.file_name())).expect("copied");
            }
        };
        copy(
            &dir.path().join("tenants/application/accounts/journal"),
            &misfiled.join("journal"),
        );
        assert!(FileAccounts::open(&dir, Options::default()).is_err());
    }

    #[test]
    fn what_the_store_would_never_hold_is_refused() {
        let dir = scratch("refused");
        let (accounts, _) = FileAccounts::open(&dir, Options::default()).expect("opens");
        for bad in ["", "Upper", "-dash", &"a".repeat(64), "sp ace"] {
            assert!(
                accounts
                    .create(None, Account::new(Tenant::Application, bad, "", 1), "t", 1)
                    .is_err(),
                "{bad:?}"
            );
        }
        let mut three = Account::new(Tenant::Application, "three", "", 1);
        three.keys = vec![
            key("pgak_AAAAAAAAAAAAAAAAAAAA"),
            key("pgak_BBBBBBBBBBBBBBBBBBBB"),
            key("pgak_CCCCCCCCCCCCCCCCCCCC"),
        ];
        assert!(matches!(
            accounts.create(None, three, "t", 1),
            Err(AccountsError::Conflict(_))
        ));
        let mut one = Account::new(Tenant::Application, "one", "", 1);
        one.keys = vec![key("pgak_AAAAAAAAAAAAAAAAAAAA")];
        accounts.create(None, one, "t", 1).expect("written");
        let mut other = Account::new(Tenant::Application, "other", "", 1);
        other.keys = vec![key("pgak_AAAAAAAAAAAAAAAAAAAA")];
        assert!(matches!(
            accounts.create(None, other, "t", 1),
            Err(AccountsError::Conflict(_))
        ));
        accounts
            .create(
                None,
                Account::new(Tenant::Administration, ADMIN, "", 1),
                "t",
                1,
            )
            .expect("the administrator");
        assert!(matches!(
            accounts.delete(None, Tenant::Administration, "admin", &|_| Ok(()), "t", 2),
            Err(AccountsError::Conflict(_))
        ));
    }

    /// The file backend passes the contract's suite, each case on accounts of its own.
    #[test]
    fn the_file_backend_keeps_the_contract() {
        let made = std::sync::atomic::AtomicUsize::new(0);
        let operating = crate::bench::Operating::new("accounts");
        super::super::suite::run(
            &|| {
                let case = made.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let dir = scratch(&format!("suite-{case}"));
                let (accounts, _) = FileAccounts::open(&dir, Options::default()).expect("opens");
                accounts
            },
            &|work| operating.run(super::super::DOMAIN, work),
        );
    }

    /// Two changes decided from one read of the account are both in the journal, in order.
    #[test]
    fn two_changes_of_one_account_are_both_kept_across_a_reopen() {
        let dir = scratch("both");
        let (accounts, _) = FileAccounts::open(&dir, Options::default()).expect("opens");
        accounts
            .create(
                None,
                Account::new(Tenant::Application, "billing", "", 1),
                "t",
                1,
            )
            .expect("written");
        accounts
            .update(
                None,
                Tenant::Application,
                "billing",
                &|held| {
                    let mut changed = held.clone();
                    changed.keys.push(key("pgak_AAAAAAAAAAAAAAAAAAAA"));
                    Ok(changed)
                },
                "t",
                2,
            )
            .expect("a key added");
        accounts
            .update(
                None,
                Tenant::Application,
                "billing",
                &|held| {
                    let mut changed = held.clone();
                    changed.description = "described".to_owned();
                    Ok(changed)
                },
                "t",
                3,
            )
            .expect("described");
        // A change that is refused appends no frame.
        assert!(
            accounts
                .update(
                    None,
                    Tenant::Application,
                    "billing",
                    &|_| Err(AccountsError::Conflict("refused".to_owned())),
                    "t",
                    4
                )
                .is_err()
        );
        drop(accounts);
        let (reopened, _) = FileAccounts::open(&dir, Options::default()).expect("reopens");
        assert_eq!(reopened.revision().expect("read"), 3);
        let held = reopened
            .get(Tenant::Application, "billing")
            .expect("read")
            .expect("held");
        assert_eq!(held.keys.len(), 1);
        assert_eq!(held.description, "described");
    }
}
