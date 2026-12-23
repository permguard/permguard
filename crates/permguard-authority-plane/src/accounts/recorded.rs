// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A change under `identities.write` as its security record carries it (`req1-iam-community.md`
//! Restore and clone): the whole mutation in its canonical form, so `restore reconcile` replays
//! it, never a description of it.
//!
//! | Change        | What the record carries                                                    |
//! | ------------- | -------------------------------------------------------------------------- |
//! | `created`     | the tenant, the name, the description, when it was made                    |
//! | `updated`     | the tenant, the name, the description it now holds                         |
//! | `suspended`   | the tenant and the name                                                    |
//! | `resumed`     | the tenant and the name                                                    |
//! | `deleted`     | the tenant and the name: its keys with it                                  |
//! | `key_created` | the account, the access key, its verifier, when it was made and its expiry |
//! | `key_deleted` | the account and the access key                                             |
//!
//! A key's record carries what the Authority Plane itself keeps to verify it, the Argon2id hash
//! of its secret, never the secret: the secret is answered once, to the caller that made it.

use permguard_core::identifier::Tenant;
use serde::{Deserialize, Serialize};

use crate::access_keys;

/// A key's verifier, the Argon2id hash of its secret: kept, recorded, never printed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Verifier(pub String);

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Verifier(..)")
    }
}

/// One change under `identities.write`, whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountMutation {
    Created {
        tenant: String,
        account: String,
        description: String,
        created_at: u64,
    },
    Updated {
        tenant: String,
        account: String,
        description: String,
    },
    Suspended {
        tenant: String,
        account: String,
    },
    Resumed {
        tenant: String,
        account: String,
    },
    Deleted {
        tenant: String,
        account: String,
    },
    KeyCreated {
        tenant: String,
        account: String,
        access_key: String,
        verifier: Verifier,
        created_at: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires_at: Option<u64>,
    },
    KeyDeleted {
        tenant: String,
        account: String,
        access_key: String,
    },
}

impl AccountMutation {
    /// What it records under: the record's `change` fact.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Created { .. } => "created",
            Self::Updated { .. } => "updated",
            Self::Suspended { .. } => "suspended",
            Self::Resumed { .. } => "resumed",
            Self::Deleted { .. } => "deleted",
            Self::KeyCreated { .. } => "key_created",
            Self::KeyDeleted { .. } => "key_deleted",
        }
    }

    /// The tenant and the account it changes.
    pub fn account(&self) -> (&str, &str) {
        match self {
            Self::Created {
                tenant, account, ..
            }
            | Self::Updated {
                tenant, account, ..
            }
            | Self::Suspended { tenant, account }
            | Self::Resumed { tenant, account }
            | Self::Deleted { tenant, account }
            | Self::KeyCreated {
                tenant, account, ..
            }
            | Self::KeyDeleted {
                tenant, account, ..
            } => (tenant, account),
        }
    }

    /// A record read back, refused unless every member is one the Authority Plane writes: a
    /// tenant, an account's name, a description it admits, an access key and an Argon2id verifier.
    pub fn decode(record: &[u8]) -> Result<Self, String> {
        let read: Self = serde_json::from_slice(record).map_err(|error| error.to_string())?;
        let (tenant, account) = read.account();
        Tenant::parse(tenant).ok_or_else(|| format!("`{tenant}` is not a tenant"))?;
        super::check_name(account)?;
        match &read {
            Self::Created { description, .. } | Self::Updated { description, .. } => {
                super::check_description(description)?;
            }
            Self::KeyCreated {
                access_key,
                verifier,
                created_at,
                expires_at,
                ..
            } => {
                if !access_keys::is_access_key(access_key) {
                    return Err("`access_key` is not an access key".to_owned());
                }
                if !verifier.0.starts_with("$argon2id$") {
                    return Err("`verifier` is not an Argon2id hash".to_owned());
                }
                if expires_at.is_some_and(|expires| expires <= *created_at) {
                    return Err("`expires_at` is not after `created_at`".to_owned());
                }
            }
            Self::KeyDeleted { access_key, .. } if !access_keys::is_access_key(access_key) => {
                return Err("`access_key` is not an access key".to_owned());
            }
            _ => {}
        }
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn key_created(verifier: &str) -> AccountMutation {
        AccountMutation::KeyCreated {
            tenant: "application".to_owned(),
            account: "billing".to_owned(),
            access_key: access_keys::draw_access_key().expect("an access key"),
            verifier: Verifier(verifier.to_owned()),
            created_at: 10,
            expires_at: None,
        }
    }

    #[test]
    fn a_record_reads_back_as_the_mutation_it_carries() {
        let secret = access_keys::draw_secret_key().expect("a secret");
        let made = key_created(&access_keys::hash(&secret).expect("hashed"));
        let bytes = serde_json::to_vec(&made).expect("encoded");
        let text = String::from_utf8(bytes.clone()).expect("text");
        assert!(text.contains("\"change\":\"key_created\""));
        assert!(!text.contains(secret.as_str()), "never the secret");
        assert!(!format!("{made:?}").contains("$argon2id$"), "never printed");
        assert_eq!(AccountMutation::decode(&bytes).expect("decoded"), made);
    }

    #[test]
    fn a_record_the_authority_plane_never_writes_is_refused() {
        let refused = |value: serde_json::Value| {
            AccountMutation::decode(&serde_json::to_vec(&value).expect("encoded")).is_err()
        };
        assert!(refused(
            serde_json::json!({ "change": "renamed", "tenant": "application", "account": "billing" })
        ));
        assert!(refused(
            serde_json::json!({ "change": "deleted", "tenant": "nobody's", "account": "billing" })
        ));
        assert!(refused(
            serde_json::json!({ "change": "deleted", "tenant": "application", "account": "billing", "extra": 1 })
        ));
        let plain = serde_json::to_value(key_created("not-a-hash")).expect("encoded");
        assert!(refused(plain));
    }
}
