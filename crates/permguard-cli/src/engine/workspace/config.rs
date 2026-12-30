// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `.permguard/config` — TOML: the remotes, the tracked ledger, the format
//! version. Never edited by hand; every field additive from here on.

use std::collections::BTreeMap;

use permguard_core::identifier::{LedgerId, ZoneId};
use serde::{Deserialize, Serialize};

use permguard_client::Store;

pub const CONFIG_PATH: &str = ".permguard/config";
pub const HEAD_PATH: &str = ".permguard/HEAD";

/// The `.permguard` layout this build reads and writes. Bumped only when the
/// layout itself changes shape (v2: objects at rest are zlib-compressed; v3: remotes and the
/// tracked ledger on Permguard IDs, the Control Plane's tenant in its identifier and the zone's
/// tenant `platform` or an Account ID); additive fields never bump it. A workspace of an earlier
/// layout is refused, never converted: it is cloned again by its reference in the new form
/// (`req1-iam-community.md` Iteration 3: Permguard IDs).
pub const FORMAT_VERSION: u32 = 3;

/// The form a workspace of an earlier layout is cloned again by, as its refusal names it.
const REFERENCE_FORM: &str = "permguard://<org>/<partition>/<region>/<tenant>/control-plane/<name>/tenants/<tenant>/profile/native/zones/<zone>/ledgers/<ledger>";

/// One named remote (`req1-iam-community.md` Workspace remotes): the Control Plane's identifier,
/// the address it is reached at when one was given, and the Host identity it is pinned to.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RemoteConfig {
    /// The Control Plane's identifier: who must answer, whatever address is reached.
    pub identifier: String,
    /// The remote's own address, `remote add --url`: the first resolution applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "tls-ca-file"
    )]
    pub tls_ca_file: Option<String>,
    /// The fingerprint of the Host identity's epoch-1 key the remote is pinned to (iteration 06,
    /// D8): every key ring is verified under it before a head statement is trusted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
}

/// The ledger this workspace tracks.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct LedgerConfig {
    pub remote: String,
    /// The tenant the zone belongs to: `platform` unless the zone was created under an Account ID.
    pub tenant: String,
    /// As given: name or GUID.
    pub zone: String,
    pub ledger: String,
    /// The resolved GUIDs, recorded at checkout — what signed head
    /// statements are verified against. An empty text in the file is a binding whose ids were
    /// never resolved.
    #[serde(default, rename = "zone-id", with = "resolved")]
    pub zone_id: Option<ZoneId>,
    #[serde(default, rename = "ledger-id", with = "resolved")]
    pub ledger_id: Option<LedgerId>,
}

impl LedgerConfig {
    /// The ids of the zone and of the ledger, when the checkout recorded both.
    pub fn ids(&self) -> Option<(ZoneId, LedgerId)> {
        self.zone_id.zip(self.ledger_id)
    }

    /// [`Self::ids`], refused when they were never recorded: what a ref signs is checked against
    /// them, and no statement verifies against nothing.
    pub fn recorded_ids(&self) -> Result<(ZoneId, LedgerId), String> {
        self.ids().ok_or_else(|| {
            format!(
                "the workspace records no ids for the ledger `{}/{}` it tracks: check it out again",
                self.zone, self.ledger
            )
        })
    }
}

/// An id as the workspace's file writes it: its text, or an empty one while it is not resolved.
mod resolved {
    use permguard_core::catalog::CatalogId;
    use permguard_core::identifier::Uuid;
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub fn serialize<I: std::fmt::Display, S: Serializer>(
        id: &Option<I>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match id {
            Some(id) => serializer.collect_str(id),
            None => serializer.serialize_str(""),
        }
    }

    pub fn deserialize<'de, I: CatalogId, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<I>, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.is_empty() {
            return Ok(None);
        }
        Uuid::parse(&text)
            .map(|id| Some(I::from_uuid(id)))
            .ok_or_else(|| serde::de::Error::custom(format!("`{text}` is not an id")))
    }
}

/// The whole file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct WorkspaceConfig {
    pub version: u32,
    #[serde(default)]
    pub remotes: BTreeMap<String, RemoteConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ledger: Option<LedgerConfig>,
}

impl WorkspaceConfig {
    pub fn new() -> Self {
        Self {
            version: FORMAT_VERSION,
            remotes: BTreeMap::new(),
            ledger: None,
        }
    }

    pub fn load(store: &dyn Store) -> Result<Option<Self>, String> {
        match store.read(CONFIG_PATH)? {
            None => Ok(None),
            Some(bytes) => {
                let text = String::from_utf8(bytes)
                    .map_err(|_| "the workspace config is not UTF-8".to_owned())?;
                let config: Self = toml::from_str(&text)
                    .map_err(|error| format!("the workspace config does not parse: {error}"))?;
                if config.version < FORMAT_VERSION {
                    return Err(format!(
                        "this .permguard was written as layout v{}, before Permguard IDs; this \
                         CLI speaks v{}. Clone the ledger again into a fresh directory, by its \
                         reference {REFERENCE_FORM}",
                        config.version, FORMAT_VERSION
                    ));
                }
                if config.version != FORMAT_VERSION {
                    return Err(format!(
                        "this .permguard was written as layout v{}; this CLI speaks v{}. \
                         Use a matching CLI, or re-clone the ledger into a fresh directory",
                        config.version, FORMAT_VERSION
                    ));
                }
                Ok(Some(config))
            }
        }
    }

    pub fn save(&self, store: &dyn Store) -> Result<(), String> {
        let text = toml::to_string_pretty(self)
            .map_err(|error| format!("describing the workspace config: {error}"))?;
        store.write(CONFIG_PATH, text.as_bytes())
    }
}

/// The current ref, e.g. `main`.
pub fn read_head(store: &dyn Store) -> Result<Option<String>, String> {
    Ok(store
        .read(HEAD_PATH)?
        .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_owned()))
}

pub fn write_head(store: &dyn Store, r#ref: &str) -> Result<(), String> {
    store.write(HEAD_PATH, format!("{ref}\n", ref = r#ref).as_bytes())
}

/// The persisted `(head, counter)` checkpoint of one ref — the client half
/// of the rollback/equivocation protection. The type is the NOTP client's;
/// the workspace only decides where it lives.
pub use permguard_client::checkpoint::Checkpoint;

/// Where the commit an apply of `ref` sent, and has not seen answered yet, is kept: what a retry
/// sends again, so it is the same request whenever it comes (BUG-0136).
pub fn pending_path(r#ref: &str) -> String {
    format!(".permguard/pending/{ref}", ref = r#ref)
}

/// Where one ref's checkpoint lives inside `.permguard`.
pub fn checkpoint_path(r#ref: &str) -> String {
    ref_path(r#ref)
}

fn ref_path(r#ref: &str) -> String {
    format!(".permguard/refs/{ref}", ref = r#ref)
}

pub fn read_checkpoint(store: &dyn Store, r#ref: &str) -> Result<Option<Checkpoint>, String> {
    permguard_client::checkpoint::read(store, &ref_path(r#ref))
}

pub fn write_checkpoint(
    store: &dyn Store,
    r#ref: &str,
    checkpoint: &Checkpoint,
) -> Result<(), String> {
    permguard_client::checkpoint::write(store, &ref_path(r#ref), checkpoint)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    const RESOLVED: &str = "remote = \"origin\"\ntenant = \"platform\"\nzone = \"acme\"\n\
        ledger = \"main\"\nzone-id = \"01a318dd-b820-7000-8000-000000000001\"\n\
        ledger-id = \"01a318dd-b820-7000-8000-000000000002\"\n";

    /// The ids of a binding are read as ids and written as the text they were read from.
    #[test]
    fn a_binding_keeps_its_ids_as_the_file_wrote_them() {
        let binding: LedgerConfig = toml::from_str(RESOLVED).expect("parses");
        assert!(binding.ids().is_some());
        assert_eq!(binding.recorded_ids().ok(), binding.ids());
        assert_eq!(toml::to_string(&binding).expect("written"), RESOLVED);
    }

    /// A binding whose ids were never resolved keeps its empty texts, and is no ground to check a
    /// signature on.
    #[test]
    fn a_binding_never_resolved_stays_so() {
        let text = RESOLVED
            .replace("01a318dd-b820-7000-8000-000000000001", "")
            .replace("01a318dd-b820-7000-8000-000000000002", "");
        let binding: LedgerConfig = toml::from_str(&text).expect("parses");
        assert_eq!(binding.ids(), None);
        let refused = binding.recorded_ids().expect_err("nothing recorded");
        assert!(refused.contains("`acme/main`"), "{refused}");
        assert_eq!(toml::to_string(&binding).expect("written"), text);
    }

    /// An id edited into something else does not parse: it names no zone to check against.
    #[test]
    fn a_binding_whose_id_is_no_id_does_not_parse() {
        let text = RESOLVED.replace("01a318dd-b820-7000-8000-000000000001", "acme");
        let refused = toml::from_str::<LedgerConfig>(&text).expect_err("no id");
        assert!(
            refused.to_string().contains("`acme` is not an id"),
            "{refused}"
        );
    }
}
