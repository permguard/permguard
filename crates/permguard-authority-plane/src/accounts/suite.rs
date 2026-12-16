// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The conformance suite of [`AccountStore`]: what every backend of the contract does the same
//! way (`1-architecture/8` Store contracts).
//!
//! [`run`] takes how a backend makes one empty store and runs every case on a store of its own.
//! A case panics with what it expected, as a test does. A backend proves what only it can, that
//! its accounts survive its own restart, in its own tests.
//!
//! | Case                         | Rule of the contract                                          |
//! | ---------------------------- | ------------------------------------------------------------- |
//! | `an_empty_store`             | nothing held, revision 0                                      |
//! | `what_is_written_is_read`    | every read answers what the last change wrote                 |
//! | `the_revision_counts_changes`| it rises by one with every change, and never otherwise        |
//! | `the_invalid_is_refused`     | [`validate`](super::validate) first, and nothing written      |
//! | `a_key_names_one_account`    | an access key of one account is refused to another            |
//! | `a_change_reads_its_account` | a change is given the account as it stands, and replaces that |
//! | `changes_together_all_hold`  | changes of one account from several threads are all applied   |
//! | `the_administrator_stays`    | `admin` is never deleted; what is not held is not found       |
//! | `a_deletion_asks_first`      | a deletion its guard refuses deletes nothing                  |
//! | `a_deletion_takes_the_keys`  | a deleted account's keys name nothing                         |
//! | `an_operation_changes_once`  | a change made in an operation is found by it, and is its only one |
//! | `a_deleted_tenant_is_removed`| a tenant's accounts and keys go whole, another's stay; never a fixed tenant's |

#![allow(clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use permguard_core::identifier::Tenant;
use permguard_host::operations::journal::OperationId;
use permguard_host::operations::mutation::Applying;

use super::{ADMIN, AccessKey, Account, AccountStore, AccountsError, MAX_LIVE_KEYS, Status};

fn key(id: &str) -> AccessKey {
    AccessKey {
        access_key: id.to_owned(),
        secret_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_owned(),
        created_at: 10,
        expires_at: None,
    }
}

fn revision<S: AccountStore + ?Sized>(store: &S) -> u64 {
    store.revision().expect("the revision reads")
}

/// A guard that lets every deletion go.
fn allowed(_: &Account) -> Result<(), AccountsError> {
    Ok(())
}

/// The account `name` of the tenant `application`, or `administration`'s `admin`.
fn held<S: AccountStore + ?Sized>(store: &S, name: &str) -> Option<Account> {
    let tenant = if name == ADMIN {
        Tenant::Administration
    } else {
        Tenant::Application
    };
    store.get(tenant, name).expect("the account reads")
}

/// How a suite runs something inside one operation of the mutation engine: the token it is
/// given is one the engine built, a new operation at every call.
pub type Operate<'a> = &'a dyn Fn(&mut dyn FnMut(&Applying<'_>));

/// Runs every case, each on a store `make` has just made empty; `operate` runs what it is given
/// inside one operation of the accounts' domain.
pub fn run<S: AccountStore + ?Sized>(make: &dyn Fn() -> Arc<S>, operate: Operate<'_>) {
    an_operation_changes_once(&*make(), operate);
    an_empty_store(&*make());
    what_is_written_is_read(&*make());
    the_revision_counts_changes(&*make());
    the_invalid_is_refused(&*make());
    a_key_names_one_account(&*make());
    a_change_reads_its_account(&*make());
    changes_together_all_hold(&*make());
    the_administrator_stays(&*make());
    a_deletion_asks_first(&*make());
    a_deletion_takes_the_keys(&*make());
    a_deleted_tenant_is_removed(&*make());
}

/// Tenants on the volume, deleting a tenant (D-885): every account of a deleted tenant goes, its
/// keys with it, and no other tenant's; a fixed tenant's accounts are never removed whole.
fn a_deleted_tenant_is_removed<S: AccountStore + ?Sized>(store: &S) {
    let gone = Tenant::parse("0198f2aa-0000-7000-8000-0000000000d1").expect("a tenant");
    let mut theirs = Account::new(gone, "payroll", "", 10);
    theirs.keys.push(key("pgak_AAAAAAAAAAAAAAAAAAAA"));
    store.create(None, theirs, "test", 10).expect("written");
    store
        .create(None, Account::new(gone, "ledger", "", 10), "test", 10)
        .expect("written");
    let kept = store
        .create(
            None,
            Account::new(Tenant::Application, "billing", "", 10),
            "test",
            10,
        )
        .expect("written");
    for fixed in [Tenant::Administration, Tenant::Application] {
        assert!(matches!(
            store.remove_tenant(fixed),
            Err(AccountsError::Invalid(_))
        ));
    }
    assert_eq!(store.remove_tenant(gone).expect("removed"), 2);
    assert!(store.list(gone).expect("the list reads").is_empty());
    assert!(!store.tenants().expect("the tenants read").contains(&gone));
    assert!(
        store
            .by_access_key("pgak_AAAAAAAAAAAAAAAAAAAA")
            .expect("the key reads")
            .is_none(),
        "a removed account's key names nothing"
    );
    assert_eq!(held(store, "billing").as_ref(), Some(&kept));
    assert_eq!(store.remove_tenant(gone).expect("nothing more"), 0);
}

fn an_empty_store<S: AccountStore + ?Sized>(store: &S) {
    assert_eq!(revision(store), 0);
    assert_eq!(store.count().expect("the count reads"), 0);
    assert!(store.tenants().expect("the tenants read").is_empty());
    assert!(
        store
            .list(Tenant::Application)
            .expect("the list reads")
            .is_empty()
    );
    assert!(held(store, "billing").is_none());
    assert!(
        store
            .by_access_key("pgak_AAAAAAAAAAAAAAAAAAAA")
            .expect("the key reads")
            .is_none()
    );
    assert!(
        store
            .operation(&OperationId::from_bytes([7; 16]))
            .expect("the operation reads")
            .is_none()
    );
}

fn what_is_written_is_read<S: AccountStore + ?Sized>(store: &S) {
    let billing = Account::new(Tenant::Application, "billing", "the billing service", 10);
    let written = store.create(None, billing, "test", 10).expect("written");
    assert_eq!(written.revision, 1);
    assert_eq!(written.created_at, 10);
    assert_eq!(written.updated_at, 10);
    assert_eq!(held(store, "billing").as_ref(), Some(&written));

    let changed = store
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
    assert_eq!(changed.revision, 2);
    assert_eq!(changed.created_at, 10, "a change keeps when it was made");
    assert_eq!(changed.updated_at, 20);
    assert_eq!(changed.status, Status::Suspended);

    let read = held(store, "billing").expect("held");
    assert_eq!(read, changed);
    assert_eq!(store.count().expect("the count reads"), 1);
    assert_eq!(
        store.list(Tenant::Application).expect("the list reads"),
        vec![changed.clone()]
    );
    assert_eq!(store.tenants().expect("read"), vec![Tenant::Application]);
    assert!(
        store
            .list(Tenant::Administration)
            .expect("the list reads")
            .is_empty(),
        "one tenant's listing never reads another's"
    );
    let (account, found) = store
        .by_access_key("pgak_AAAAAAAAAAAAAAAAAAAA")
        .expect("the key reads")
        .expect("the key is held");
    assert_eq!(account, changed);
    assert_eq!(found.access_key, "pgak_AAAAAAAAAAAAAAAAAAAA");
}

fn the_revision_counts_changes<S: AccountStore + ?Sized>(store: &S) {
    for (at, name) in ["one", "two", "three"].into_iter().enumerate() {
        let written = store
            .create(
                None,
                Account::new(Tenant::Application, name, "", 1),
                "test",
                1,
            )
            .expect("written");
        assert_eq!(written.revision, at as u64 + 1);
        assert_eq!(revision(store), at as u64 + 1);
    }
    store
        .delete(None, Tenant::Application, "two", &allowed, "test", 2)
        .expect("deleted");
    assert_eq!(revision(store), 4);
    // A refusal changes nothing, the revision included.
    assert!(
        store
            .delete(None, Tenant::Application, "two", &allowed, "test", 3)
            .is_err()
    );
    assert!(
        store
            .create(
                None,
                Account::new(Tenant::Application, "Upper", "", 3),
                "test",
                3
            )
            .is_err()
    );
    assert_eq!(revision(store), 4);
    let names: Vec<String> = store
        .list(Tenant::Application)
        .expect("the list reads")
        .into_iter()
        .map(|account| account.name)
        .collect();
    assert_eq!(names, vec!["one", "three"], "the list is by key");
}

fn the_invalid_is_refused<S: AccountStore + ?Sized>(store: &S) {
    let long = "a".repeat(64);
    for bad in ["", "Upper", "-dash", long.as_str(), "sp ace"] {
        assert!(
            matches!(
                store.create(None, Account::new(Tenant::Application, bad, "", 1), "t", 1),
                Err(AccountsError::Invalid(_))
            ),
            "the name {bad:?}"
        );
    }
    assert!(matches!(
        store.create(
            None,
            Account::new(Tenant::Application, "a", &"d".repeat(1_025), 1),
            "t",
            1
        ),
        Err(AccountsError::Invalid(_))
    ));
    // A name unique within its tenant only.
    store
        .create(
            None,
            Account::new(Tenant::Application, "same", "", 1),
            "t",
            1,
        )
        .expect("one tenant's");
    store
        .create(
            None,
            Account::new(Tenant::Administration, "same", "", 1),
            "t",
            1,
        )
        .expect("another tenant's, the same name");
    assert!(matches!(
        store.create(
            None,
            Account::new(Tenant::Application, "same", "", 1),
            "t",
            1
        ),
        Err(AccountsError::Conflict(_))
    ));
    let mut crowded = Account::new(Tenant::Application, "crowded", "", 1);
    crowded.keys = (0..=MAX_LIVE_KEYS)
        .map(|at| key(&format!("pgak_{}", ["A", "B", "C", "D"][at % 4].repeat(20))))
        .collect();
    assert!(matches!(
        store.create(None, crowded, "t", 1),
        Err(AccountsError::Conflict(_))
    ));
    assert_eq!(revision(store), 2, "a refusal writes nothing");
    assert_eq!(store.count().expect("the count reads"), 2);
}

fn a_key_names_one_account<S: AccountStore + ?Sized>(store: &S) {
    let mut one = Account::new(Tenant::Application, "one", "", 1);
    one.keys = vec![key("pgak_AAAAAAAAAAAAAAAAAAAA")];
    store.create(None, one, "t", 1).expect("written");
    let mut other = Account::new(Tenant::Application, "other", "", 1);
    other.keys = vec![key("pgak_AAAAAAAAAAAAAAAAAAAA")];
    assert!(matches!(
        store.create(None, other, "t", 1),
        Err(AccountsError::Conflict(_))
    ));
    assert!(held(store, "other").is_none());
    // Nor by a change of an account that is held.
    store
        .create(
            None,
            Account::new(Tenant::Application, "other", "", 2),
            "t",
            2,
        )
        .expect("written");
    assert!(matches!(
        store.update(
            None,
            Tenant::Application,
            "other",
            &|held| {
                let mut changed = held.clone();
                changed.keys.push(key("pgak_AAAAAAAAAAAAAAAAAAAA"));
                Ok(changed)
            },
            "t",
            3
        ),
        Err(AccountsError::Conflict(_))
    ));
    assert!(
        held(store, "other").expect("held").keys.is_empty(),
        "a refused change writes nothing"
    );
    // The account that holds the key keeps it through its own changes.
    store
        .update(
            None,
            Tenant::Application,
            "one",
            &|held| {
                let mut changed = held.clone();
                changed.description = "still its key".to_owned();
                Ok(changed)
            },
            "t",
            4,
        )
        .expect("its own key is no conflict");
}

fn a_change_reads_its_account<S: AccountStore + ?Sized>(store: &S) {
    let first = store
        .create(
            None,
            Account::new(Tenant::Application, "billing", "", 1),
            "t",
            1,
        )
        .expect("written");
    // Two changes decided from one read of the account: each is given the account as it
    // stands when it is applied, so the second does not undo the first.
    let add_key = |held: &Account| {
        let mut changed = held.clone();
        changed.keys.push(key("pgak_AAAAAAAAAAAAAAAAAAAA"));
        Ok(changed)
    };
    let describe = |held: &Account| {
        let mut changed = held.clone();
        changed.description = "described".to_owned();
        Ok(changed)
    };
    let keyed = store
        .update(None, Tenant::Application, "billing", &add_key, "t", 2)
        .expect("a key added");
    assert_eq!(keyed.revision, first.revision + 1);
    let described = store
        .update(None, Tenant::Application, "billing", &describe, "t", 3)
        .expect("described");
    assert_eq!(described.keys.len(), 1, "the key added before is kept");
    assert_eq!(described.description, "described");
    assert_eq!(described.revision, first.revision + 2);
    assert_eq!(described.updated_at, 3);
    assert_eq!(held(store, "billing"), Some(described.clone()));

    // What a change refuses is refused of the account as it is, and nothing is written.
    let seen = std::cell::Cell::new(0);
    let refused = store.update(
        None,
        Tenant::Application,
        "billing",
        &|held| {
            seen.set(held.revision);
            Err(AccountsError::Conflict("not this time".to_owned()))
        },
        "t",
        4,
    );
    assert!(matches!(refused, Err(AccountsError::Conflict(detail)) if detail == "not this time"));
    assert_eq!(seen.get(), described.revision, "the account as it stands");
    assert_eq!(revision(store), described.revision);

    // An account keeps its name and when it was made, whatever a change answers.
    let renamed = store
        .update(
            None,
            Tenant::Application,
            "billing",
            &|held| {
                let mut changed = held.clone();
                changed.name = "payroll".to_owned();
                changed.created_at = 99;
                Ok(changed)
            },
            "t",
            5,
        )
        .expect("changed");
    assert_eq!(renamed.name, "billing");
    assert_eq!(renamed.created_at, 1);
    assert!(held(store, "payroll").is_none());

    // What a change answers is valid, or it is not written.
    assert!(matches!(
        store.update(
            None,
            Tenant::Application,
            "billing",
            &|held| {
                let mut changed = held.clone();
                changed.description = "d".repeat(1_025);
                Ok(changed)
            },
            "t",
            6
        ),
        Err(AccountsError::Invalid(_))
    ));
    assert_eq!(held(store, "billing"), Some(renamed.clone()));

    // An account that is not held is not changed, and one that is held is not made again.
    assert!(matches!(
        store.update(None, Tenant::Application, "nobody", &describe, "t", 7),
        Err(AccountsError::NotFound(_))
    ));
    assert!(matches!(
        store.create(
            None,
            Account::new(Tenant::Application, "billing", "", 7),
            "t",
            7
        ),
        Err(AccountsError::Conflict(_))
    ));
    assert_eq!(revision(store), renamed.revision);
}

/// Several threads change one account at once, each change counting one up from what it is
/// given. A store that gave a change a copy read before another change landed would lose
/// counts; one that reads and writes the account as one step loses none.
fn changes_together_all_hold<S: AccountStore + ?Sized>(store: &S) {
    const THREADS: u64 = 8;
    const EACH: u64 = 25;
    let made = store
        .create(
            None,
            Account::new(Tenant::Application, "counter", "0", 1),
            "t",
            1,
        )
        .expect("written");
    let count_up = |held: &Account| {
        let count: u64 = held
            .description
            .parse()
            .map_err(|_| AccountsError::Invalid("the count does not read".to_owned()))?;
        let mut changed = held.clone();
        changed.description = (count + 1).to_string();
        Ok(changed)
    };
    std::thread::scope(|scope| {
        for _ in 0..THREADS {
            scope.spawn(|| {
                for _ in 0..EACH {
                    store
                        .update(None, Tenant::Application, "counter", &count_up, "t", 2)
                        .expect("a change that arrives with others is applied");
                }
            });
        }
    });
    let counted = held(store, "counter").expect("held");
    assert_eq!(
        counted.description,
        (THREADS * EACH).to_string(),
        "every change is applied to the account the one before it left"
    );
    assert_eq!(counted.revision, made.revision + THREADS * EACH);
    assert_eq!(revision(store), made.revision + THREADS * EACH);
}

fn the_administrator_stays<S: AccountStore + ?Sized>(store: &S) {
    store
        .create(
            None,
            Account::new(Tenant::Administration, ADMIN, "", 1),
            "t",
            1,
        )
        .expect("the administrator");
    assert!(matches!(
        store.delete(None, Tenant::Administration, "admin", &allowed, "t", 2),
        Err(AccountsError::Conflict(_))
    ));
    assert!(held(store, ADMIN).is_some());
    assert!(matches!(
        store.delete(None, Tenant::Application, "nobody", &allowed, "t", 2),
        Err(AccountsError::NotFound(_))
    ));
    assert_eq!(revision(store), 1);
}

fn a_deletion_asks_first<S: AccountStore + ?Sized>(store: &S) {
    let written = store
        .create(
            None,
            Account::new(Tenant::Application, "billing", "", 1),
            "t",
            1,
        )
        .expect("written");
    let seen = std::cell::Cell::new(0);
    let refused = store.delete(
        None,
        Tenant::Application,
        "billing",
        &|held| {
            seen.set(held.revision);
            Err(AccountsError::Conflict("not this one".to_owned()))
        },
        "t",
        2,
    );
    assert!(matches!(refused, Err(AccountsError::Conflict(detail)) if detail == "not this one"));
    assert_eq!(seen.get(), written.revision, "the account as it stands");
    assert_eq!(held(store, "billing"), Some(written));
    assert_eq!(revision(store), 1);
}

fn a_deletion_takes_the_keys<S: AccountStore + ?Sized>(store: &S) {
    let mut one = Account::new(Tenant::Application, "one", "", 1);
    one.keys = vec![key("pgak_AAAAAAAAAAAAAAAAAAAA")];
    store.create(None, one, "t", 1).expect("written");
    store
        .delete(None, Tenant::Application, "one", &allowed, "t", 2)
        .expect("deleted");
    assert!(held(store, "one").is_none());
    assert!(
        store
            .by_access_key("pgak_AAAAAAAAAAAAAAAAAAAA")
            .expect("the key reads")
            .is_none()
    );
    // The name is free again, and the account made under it is a new one.
    let again = store
        .create(
            None,
            Account::new(Tenant::Application, "one", "", 3),
            "t",
            3,
        )
        .expect("written again");
    assert_eq!(again.revision, 3);
    assert_eq!(again.created_at, 3);
}

fn an_operation_changes_once<S: AccountStore + ?Sized>(store: &S, operate: Operate<'_>) {
    // Outside an operation, nothing is recorded of one.
    store
        .create(
            None,
            Account::new(Tenant::Application, "plain", "", 1),
            "t",
            1,
        )
        .expect("written");
    let describe = |held: &Account| {
        let mut changed = held.clone();
        changed.description = "changed".to_owned();
        Ok(changed)
    };
    let mut seen = None;
    operate(&mut |applying| {
        let written = store
            .create(
                Some(applying),
                Account::new(Tenant::Application, "made", "", 2),
                "t",
                2,
            )
            .expect("written in the operation");
        // The operation is found, with the revision it produced and the account it named.
        assert_eq!(
            store
                .operation(&applying.operation_id())
                .expect("the operation reads"),
            Some((written.revision, "application/made".to_owned()))
        );
        // An operation changes the accounts once: a second change in it is refused, whatever
        // it is, and writes nothing.
        let before = revision(store);
        assert!(matches!(
            store.update(
                Some(applying),
                Tenant::Application,
                "made",
                &describe,
                "t",
                3
            ),
            Err(AccountsError::Conflict(_))
        ));
        assert!(matches!(
            store.update(
                Some(applying),
                Tenant::Application,
                "plain",
                &describe,
                "t",
                3
            ),
            Err(AccountsError::Conflict(_))
        ));
        assert!(matches!(
            store.delete(
                Some(applying),
                Tenant::Application,
                "plain",
                &allowed,
                "t",
                3
            ),
            Err(AccountsError::Conflict(_))
        ));
        assert!(matches!(
            store.create(
                Some(applying),
                Account::new(Tenant::Application, "other", "", 3),
                "t",
                3
            ),
            Err(AccountsError::Conflict(_))
        ));
        assert_eq!(revision(store), before);
        seen = Some((applying.operation_id(), written.revision));
    });
    let (operation, made_at) = seen.expect("the operation ran");
    // It is still found once the operation has ended: what recovery reads.
    assert_eq!(
        store.operation(&operation).expect("the operation reads"),
        Some((made_at, "application/made".to_owned()))
    );
    assert_eq!(held(store, "plain").expect("held").description, "");
    assert!(held(store, "other").is_none());

    // Another operation is another change, and a deletion is found as the name it removed.
    let mut deleted = None;
    operate(&mut |applying| {
        store
            .delete(
                Some(applying),
                Tenant::Application,
                "made",
                &allowed,
                "t",
                4,
            )
            .expect("deleted in its own operation");
        deleted = Some(applying.operation_id());
    });
    let deleted = deleted.expect("the operation ran");
    assert_ne!(deleted, operation);
    assert_eq!(
        store.operation(&deleted).expect("the operation reads"),
        Some((revision(store), "application/made".to_owned()))
    );
    assert!(held(store, "made").is_none());
}
