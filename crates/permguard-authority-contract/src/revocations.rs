// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's revocations, `GET /authority/v1/revocations` (`req1-iam-community.md`
//! Revocation): the Hosts revoked and the keys denied, paginated, as a coordinating Plane, the
//! Audit Plane and the Inventory Plane read them.

use serde::{Deserialize, Serialize};

/// A Host revoked: its tokens marked revoked, and no token for it again.
pub const HOST: &str = "host";
/// A key denied: by its Identity Source's CRL, or reported by a coordinator for a Host revoked.
pub const KEY: &str = "key";

/// A Host revoked or a key denied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationView {
    /// [`HOST`] or [`KEY`].
    pub revoked: String,
    /// The Host's identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identifier: Option<String>,
    /// The key's RFC 7638 thumbprint.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
    /// The Identity Source, `<tenant>/<name>`, whose CRL revoked a certificate of the key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_source: Option<String>,
    /// That certificate's serial number, hex.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// RFC 3339.
    pub revoked_at: String,
}

/// One page of the Hosts revoked and the keys denied, by key, with the table's revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationList {
    pub revision: u64,
    pub revocations: Vec<RevocationView>,
    /// Where the next page starts; empty on the last.
    pub next_page_token: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn a_page_round_trips_with_a_host_and_a_key() {
        let page = RevocationList {
            revision: 9,
            revocations: vec![
                RevocationView {
                    revoked: HOST.to_owned(),
                    identifier: Some(
                        "permguard://acme.com/global/eu-west-1/platform/host/h1".to_owned(),
                    ),
                    thumbprint: None,
                    identity_source: None,
                    serial: None,
                    revoked_at: "2026-12-23T10:00:00Z".to_owned(),
                },
                RevocationView {
                    revoked: KEY.to_owned(),
                    identifier: None,
                    thumbprint: Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs".to_owned()),
                    identity_source: Some("platform/acme-ca".to_owned()),
                    serial: Some("0a1b".to_owned()),
                    revoked_at: "2026-12-23T10:01:00Z".to_owned(),
                },
            ],
            next_page_token: String::new(),
        };
        let written = serde_json::to_value(&page).expect("written");
        assert!(written["revocations"][0].get("thumbprint").is_none());
        assert_eq!(
            serde_json::from_value::<RevocationList>(written).expect("read"),
            page
        );
    }
}
