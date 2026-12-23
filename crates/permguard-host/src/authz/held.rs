// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host keeps of the Authority Plane it verifies tokens of, so that a start decides at
//! once: the contract of the store (`1-architecture/2` Stores).
//!
//! The key sets, the published Identity Sources and the status lists are kept signed as they arrived.
//! What verifies a token is held in memory by
//! [`AuthorityTrust`](super::authority::AuthorityTrust), verified again from this store at start:
//! nothing read here is trusted before it verifies. Beside the key sets the store keeps the
//! Authority Plane's Host identity this Host trusts and what the sets were verified to be, each
//! set's epoch and digest and the published Identity Sources' revision, so no keep puts back what
//! one before it moved past, nor another identity than the one trusted, whichever instance keeps.
//!
//! | Backend            | Keeps them in     |
//! | ------------------ | ----------------- |
//! | [`files`], default | `host/authority/` |

pub mod files;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;

use serde::{Deserialize, Serialize};

pub use files::DIRECTORY;

/// What a Host trusts of the Authority Plane, as it is kept: the Host identity it trusts, the
/// issuer the key sets were last taken for, and the key sets bound to that identity, once held.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptKeys {
    pub issuer: String,
    /// The first fingerprint of the Authority Plane's Host identity this Host trusts: the first
    /// one seen, or the one an operator confirmed (`permguard host authority trust`).
    pub identity: String,
    /// The key sets bound to it, none until they are fetched.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sets: Option<KeptSets>,
}

/// The key sets kept: what they were verified to be, the document that publishes them, and the
/// published Identity Sources held under them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptSets {
    pub tokens: KeptSet,
    pub trust: KeptSet,
    /// The key sets' document, as the Authority Plane published it.
    pub keys: serde_json::Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_sources: Option<KeptIdentitySources>,
}

/// One key set's place, as it verified: its epoch and the digest of its set, hex.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptSet {
    pub epoch: u64,
    pub digest: String,
}

/// The published Identity Sources held: their place, as they verified, and the signed document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptIdentitySources {
    pub revision: u64,
    pub issued_at: u64,
    pub digest: String,
    pub token: String,
}

impl KeptKeys {
    /// Whether these may be kept in place of `held`: under the same Host identity, whatever the
    /// issuer, since a new URL keeps the installation it reaches when its Host identity is the
    /// same; and never going back, a set below the epoch held or with another digest at it, or
    /// Identity Sources before the ones held by (`revision`, `issued_at`) or with another digest at
    /// their revision. Another identity is kept only by [`HeldStore::trust_identity`].
    pub fn replaces(&self, held: &KeptKeys) -> bool {
        if self.identity != held.identity {
            return false;
        }
        let (Some(offered), Some(kept)) = (&self.sets, &held.sets) else {
            return true;
        };
        let set_back = |offered: &KeptSet, kept: &KeptSet| {
            offered.epoch < kept.epoch
                || (offered.epoch == kept.epoch && offered.digest != kept.digest)
        };
        let identity_sources_back = match (&offered.identity_sources, &kept.identity_sources) {
            (Some(offered), Some(kept)) => {
                (offered.revision, offered.issued_at) < (kept.revision, kept.issued_at)
                    || (offered.revision == kept.revision && offered.digest != kept.digest)
            }
            _ => false,
        };
        !(set_back(&offered.tokens, &kept.tokens)
            || set_back(&offered.trust, &kept.trust)
            || identity_sources_back)
    }
}

/// What a kept list is known by, once its token verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    pub issuer: String,
    pub uri: String,
    pub iat: u64,
}

/// Why the store did not read or keep.
#[derive(Debug)]
pub struct HeldError(pub Box<dyn std::error::Error + Send + Sync>);

impl std::fmt::Display for HeldError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for HeldError {}

/// The store of what a Host holds of the Authority Plane: the only way the Host reads and keeps
/// it (`1-architecture/8` Store contracts).
pub trait HeldStore: Send + Sync {
    /// The key sets kept; `None` when none were, or when what is there does not read as them:
    /// they are fetched again, and until then no token verifies.
    fn keys(&self) -> Result<Option<KeptKeys>, HeldError>;

    /// Keeps `keys` in place of the key sets kept, in one step with reading them: answers whether
    /// it was kept, never when it does not replace what is kept ([`KeptKeys::replaces`]): bound
    /// to another Host identity than the one kept, or going back, whoever kept that, so a fetch
    /// that arrives late never puts back what one before it moved past.
    fn keep_keys(&self, keys: &KeptKeys) -> Result<bool, HeldError>;

    /// Trusts the Authority Plane's Host identity `identity`, its first fingerprint, as an
    /// operator confirmed it (`permguard host authority trust`), in one step with reading what is
    /// kept: the key sets of another identity are dropped, and the next ones bound to `identity`
    /// are kept from any epoch. Answers whether it changed what was trusted.
    fn trust_identity(&self, identity: &str, issuer: &str) -> Result<bool, HeldError>;

    /// Every list token kept that `verify` names as the list it is kept as, once: what `verify`
    /// does not name, or names as another list than the one it is kept as, is dropped from the
    /// store. What a start holds.
    fn restore(&self, verify: &dyn Fn(&str) -> Option<Named>) -> Result<Vec<String>, HeldError>;

    /// Keeps `token` as the list `named`, in place of an older one of its issuer and `uri`.
    /// Answers whether it was kept: a list not newer than the one kept changes nothing, whoever
    /// kept that one, so a list fetched late never puts an older one back.
    fn keep_list(&self, named: &Named, token: &str) -> Result<bool, HeldError>;

    /// Drops the list of `issuer` and `uri`, when one is kept.
    fn drop_list(&self, issuer: &str, uri: &str) -> Result<(), HeldError>;
}
