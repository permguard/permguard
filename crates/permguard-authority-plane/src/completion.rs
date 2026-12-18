// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a start completes of the tokens (`2-security/8` Stores).
//!
//! A change of an account that also changes its tokens writes the account first and the tokens
//! second, in two stores. A crash between the two leaves the account changed and its tokens as
//! they were, and recovery of the mutation journal finds the change applied. What the tokens
//! must be follows from the accounts alone, so a start reads the accounts and completes it,
//! before the Authority Plane serves:
//!
//! | The accounts say, of a token an access key obtained      | It is       |
//! | -------------------------------------------------------- | ----------- |
//! | no account holds the access key it was obtained with     | `INVALID`   |
//! | its account is suspended, and the token is `VALID`       | `SUSPENDED` |
//! | its account is active, and the token is `SUSPENDED`      | `INVALID`   |
//!
//! A token an attestation obtained rests on no account: the authorities' changes and the
//! revocations end it in their own change, and a start completes what a crash between the change
//! and its tokens left, from the state alone ([`complete_revocations`]): every token whose Host is
//! revoked, whose key is denied, whose certificate its authority's CRL revokes, or whose authority
//! no longer attests it as it did, `INVALID` (`req1-iam-community.md` When the Authority Plane is
//! unreachable).
//!
//! Each row is what the change itself writes, so on tokens that are as their accounts say the
//! pass changes nothing, and running it twice is running it once.
//!
//! One change reaches its tokens only here: `authority admin-key`, run with the server stopped,
//! removes `admin`'s oldest key to make room and opens the accounts alone, so the tokens that
//! key obtained end at the next start (decision E18 of iteration 03).
//!
//! The pass reads the accounts, then writes the tokens: it is right while nothing else changes
//! either, which is so at a start, before the plane serves. It is not run while the plane
//! serves, where an account made or a key added after its read would look gone to it.

use std::collections::BTreeMap;

use crate::accounts::{Account, AccountStore, Status};
use crate::authorities::Trusted;
use crate::revocations::{Revoked, Standing};
use crate::state::Table;
use crate::tokens::{IssuedToken, TokenStore, status};

/// Who the transitions a start writes are made by.
pub const BY: &str = "authority";

/// What a start changed.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Completed {
    /// The tokens made `INVALID`.
    pub invalidated: usize,
    /// The tokens made `SUSPENDED`.
    pub suspended: usize,
}

impl Completed {
    /// Whether anything was left to complete.
    pub fn is_empty(&self) -> bool {
        self.invalidated == 0 && self.suspended == 0
    }
}

/// Completes the tokens from the accounts at `now`. A store that does not answer completes
/// nothing, and the caller does not serve.
pub fn complete_tokens(
    accounts: &dyn AccountStore,
    tokens: &dyn TokenStore,
    now: u64,
) -> Result<Completed, String> {
    // Every access key, with the account that holds it, tenant by tenant.
    let mut every = Vec::new();
    for tenant in accounts.tenants().map_err(|error| error.to_string())? {
        every.extend(accounts.list(tenant).map_err(|error| error.to_string())?);
    }
    let held: BTreeMap<String, Account> = every
        .into_iter()
        .flat_map(|account| {
            account
                .keys
                .iter()
                .map(|key| (key.access_key.clone(), account.clone()))
                .collect::<Vec<_>>()
        })
        .collect();
    let revoked = |token: &IssuedToken| {
        !token.access_key.is_empty()
            && match held.get(&token.access_key) {
                None => true,
                Some(account) => {
                    account.status == Status::Active && token.status == status::SUSPENDED
                }
            }
    };
    let invalidated = tokens
        .set_status(None, &revoked, status::INVALID, BY, now)
        .map_err(|error| error.to_string())?;
    let suspended = |token: &IssuedToken| {
        token.status == status::VALID
            && !token.access_key.is_empty()
            && held
                .get(&token.access_key)
                .is_some_and(|account| account.status == Status::Suspended)
    };
    let suspended = tokens
        .set_status(None, &suspended, status::SUSPENDED, BY, now)
        .map_err(|error| error.to_string())?;
    Ok(Completed {
        invalidated,
        suspended,
    })
}

/// Completes the tokens from the authorities and the revocations at `now`: every token the state
/// revokes `INVALID`. Answers how many changed; running it twice is running it once.
pub fn complete_revocations(
    tokens: &dyn TokenStore,
    authorities: &dyn Table<Trusted>,
    revocations: &dyn Table<Revoked>,
    now: u64,
) -> Result<usize, String> {
    let standing = Standing::of(
        &authorities.all().map_err(|error| error.to_string())?,
        &revocations.all().map_err(|error| error.to_string())?,
    );
    tokens
        .set_status(
            None,
            &|token: &IssuedToken| standing.revokes(token),
            status::INVALID,
            BY,
            now,
        )
        .map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use permguard_core::authz::{AuthorizationDetail, Selector};
    use permguard_core::identifier::Tenant;
    use permguard_host::storage::Dir;
    use permguard_host::storage::journal::Options;

    use super::*;
    use crate::accounts::AccessKey;
    use crate::accounts::files::FileAccounts;
    use crate::tokens::TokenDraft;
    use crate::tokens::files::FileTokens;

    const NOW: u64 = 1_800_000_000;
    const FIRST: &str = "pgak_AAAAAAAAAAAAAAAAAAAA";
    const SECOND: &str = "pgak_BBBBBBBBBBBBBBBBBBBB";

    fn stores(tag: &str) -> (Arc<FileAccounts>, Arc<FileTokens>) {
        let root = std::env::temp_dir().join(format!(
            "pg-authority-completion-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = Dir::open(&root).expect("a directory");
        let (accounts, _) = FileAccounts::open(&dir, Options::default()).expect("opens");
        let (tokens, _) = FileTokens::open(&dir, Options::default()).expect("opens");
        (accounts, tokens)
    }

    fn scope(operation: &str, selector: &str) -> AuthorizationDetail {
        AuthorizationDetail {
            actions: std::iter::once(operation.to_owned()).collect(),
            selector: Selector::parse(selector).expect("a selector"),
        }
    }

    fn key(id: &str) -> AccessKey {
        AccessKey {
            access_key: id.to_owned(),
            secret_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_owned(),
            created_at: NOW,
            expires_at: None,
        }
    }

    const BILLING: &str = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/billing";

    /// A token `access_key` obtained.
    fn issue(tokens: &FileTokens, subject: &str, access_key: &str) -> IssuedToken {
        tokens
            .issue(
                TokenDraft {
                    subject: subject.to_owned(),
                    access_key: access_key.to_owned(),
                    audience: "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01"
                        .to_owned(),
                    details: vec![scope("decision.evaluate", "plane/data/*")],
                    expires_at: NOW + 3_600,
                    ..TokenDraft::default()
                },
                NOW,
            )
            .expect("issued")
    }

    /// An account with two keys, and one token of each key.
    fn billing(accounts: &FileAccounts, tokens: &FileTokens) -> (IssuedToken, IssuedToken) {
        let mut account = Account::new(Tenant::Application, "billing", "", NOW);
        account.keys = vec![key(FIRST), key(SECOND)];
        accounts.create(None, account, "t", NOW).expect("written");
        (
            issue(tokens, BILLING, FIRST),
            issue(tokens, BILLING, SECOND),
        )
    }

    fn status_of(tokens: &FileTokens, token: &IssuedToken) -> u8 {
        tokens
            .token(&token.jti)
            .expect("read")
            .expect("held")
            .status
    }

    fn change(accounts: &FileAccounts, change: &dyn Fn(&mut Account)) {
        accounts
            .update(
                None,
                Tenant::Application,
                "billing",
                &|held| {
                    let mut changed = held.clone();
                    change(&mut changed);
                    Ok(changed)
                },
                "t",
                NOW + 1,
            )
            .expect("changed");
    }

    #[test]
    fn tokens_that_are_as_their_accounts_say_are_left() {
        let (accounts, tokens) = stores("clean");
        let (first, second) = billing(&accounts, &tokens);
        let before = tokens.revision().expect("read");
        let completed = complete_tokens(&*accounts, &*tokens, NOW + 2).expect("completed");
        assert!(completed.is_empty(), "{completed:?}");
        assert_eq!(tokens.revision().expect("read"), before);
        assert_eq!(status_of(&tokens, &first), status::VALID);
        assert_eq!(status_of(&tokens, &second), status::VALID);
    }

    /// The account was deleted and the process died before its tokens were revoked.
    #[test]
    fn a_deleted_accounts_tokens_are_invalid() {
        let (accounts, tokens) = stores("deleted");
        let (first, second) = billing(&accounts, &tokens);
        accounts
            .delete(
                None,
                Tenant::Application,
                "billing",
                &|_| Ok(()),
                "t",
                NOW + 1,
            )
            .expect("deleted");
        let completed = complete_tokens(&*accounts, &*tokens, NOW + 2).expect("completed");
        assert_eq!(
            completed,
            Completed {
                invalidated: 2,
                suspended: 0
            }
        );
        assert_eq!(status_of(&tokens, &first), status::INVALID);
        assert_eq!(status_of(&tokens, &second), status::INVALID);
        // Once is enough.
        assert!(
            complete_tokens(&*accounts, &*tokens, NOW + 3)
                .expect("completed")
                .is_empty()
        );
    }

    /// The account was suspended, then resumed, each time without its tokens following.
    #[test]
    fn a_suspension_and_a_resumption_reach_the_tokens() {
        let (accounts, tokens) = stores("suspended");
        let (first, second) = billing(&accounts, &tokens);
        change(&accounts, &|account| account.status = Status::Suspended);
        let completed = complete_tokens(&*accounts, &*tokens, NOW + 2).expect("completed");
        assert_eq!(
            completed,
            Completed {
                invalidated: 0,
                suspended: 2
            }
        );
        assert_eq!(status_of(&tokens, &first), status::SUSPENDED);
        assert_eq!(status_of(&tokens, &second), status::SUSPENDED);

        // A resumed account obtains new tokens; those it held when suspended end for good.
        change(&accounts, &|account| account.status = Status::Active);
        let completed = complete_tokens(&*accounts, &*tokens, NOW + 3).expect("completed");
        assert_eq!(
            completed,
            Completed {
                invalidated: 2,
                suspended: 0
            }
        );
        assert_eq!(status_of(&tokens, &first), status::INVALID);
        assert_eq!(status_of(&tokens, &second), status::INVALID);
    }

    /// A key was deleted: the tokens it obtained end, the other key's stay.
    #[test]
    fn a_deleted_keys_tokens_are_invalid_and_no_others() {
        let (accounts, tokens) = stores("key");
        let (first, second) = billing(&accounts, &tokens);
        change(&accounts, &|account| {
            account.keys.retain(|key| key.access_key != FIRST);
        });
        let completed = complete_tokens(&*accounts, &*tokens, NOW + 2).expect("completed");
        assert_eq!(
            completed,
            Completed {
                invalidated: 1,
                suspended: 0
            }
        );
        assert_eq!(status_of(&tokens, &first), status::INVALID);
        assert_eq!(status_of(&tokens, &second), status::VALID);
    }

    /// A token an attestation obtained rests on no account: a start leaves it.
    #[test]
    fn an_attested_token_rests_on_no_account() {
        let (accounts, tokens) = stores("attested");
        let attested = issue(
            &tokens,
            "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
            "",
        );
        assert!(
            complete_tokens(&*accounts, &*tokens, NOW + 2)
                .expect("completed")
                .is_empty()
        );
        assert_eq!(status_of(&tokens, &attested), status::VALID);
    }

    /// `authority admin-key` removed `admin`'s oldest key offline, the tokens untouched: the
    /// next start ends the tokens that key obtained (decision E18).
    #[test]
    fn a_key_removed_offline_ends_its_tokens_at_the_next_start() {
        let (accounts, tokens) = stores("offline");
        let mut admin = Account::new(Tenant::Administration, crate::accounts::ADMIN, "", NOW);
        admin.keys = vec![key(FIRST), key(SECOND)];
        accounts.create(None, admin, "t", NOW).expect("written");
        let subject = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/administration/service-account/admin";
        let (oldest, kept) = (
            issue(&tokens, subject, FIRST),
            issue(&tokens, subject, SECOND),
        );
        let root = std::env::temp_dir().join(format!(
            "pg-authority-completion-offline-out-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        crate::admin::offline_key(&*accounts, &root, &root.join("new.key"), NOW + 1)
            .expect("a key made offline");
        let held = accounts
            .get(Tenant::Administration, crate::accounts::ADMIN)
            .expect("read")
            .expect("held");
        assert!(held.key(FIRST).is_none(), "the oldest key went");
        assert_eq!(
            status_of(&tokens, &oldest),
            status::VALID,
            "untouched offline"
        );

        let completed = complete_tokens(&*accounts, &*tokens, NOW + 2).expect("completed");
        assert_eq!(
            completed,
            Completed {
                invalidated: 1,
                suspended: 0
            }
        );
        assert_eq!(status_of(&tokens, &oldest), status::INVALID);
        assert_eq!(status_of(&tokens, &kept), status::VALID);
    }
}
