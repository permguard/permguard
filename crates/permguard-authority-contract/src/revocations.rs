// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's revocations, `GET /authority/v1/revocations` (`req1-iam-community.md`
//! Revocation): the Hosts revoked and the keys denied, paginated, as a coordinating Plane, the
//! Audit Plane and the Inventory Plane read them.

use serde::{Deserialize, Serialize};

use crate::management::ManagementAnswer;

/// A Host revoked: its tokens marked revoked, and no token for it again.
pub const HOST: &str = "host";
/// A key denied: by its Identity Source's CRL, or reported by a coordinator for a Host revoked.
pub const KEY: &str = "key";

/// The longest `revoked` is: [`HOST`] or [`KEY`].
pub const REVOKED_LONGEST: usize = if HOST.len() > KEY.len() {
    HOST.len()
} else {
    KEY.len()
};
/// The longest `identifier` is: a Permguard ID, at most `permguard_id::MAX_BYTES`, every byte of
/// it one JSON writes as itself.
pub const IDENTIFIER_LONGEST: usize = 2048;
/// The longest `thumbprint` is: an RFC 7638 thumbprint, SHA-256 in base64url without padding.
pub const THUMBPRINT_LONGEST: usize = 43;
/// The longest `identity_source` is: `<tenant>/<name>`, a tenant of `platform` or 16 digits and a
/// name of at most 63 bytes.
pub const IDENTITY_SOURCE_LONGEST: usize = 16 + 1 + 63;
/// The longest `serial` is, hex: the 20 octets RFC 5280 (4.1.2.2) allows a serial number and the
/// sign octet DER may put before them. The Authority Plane issues no token on a certificate whose
/// serial is longer, so no key it denies names one.
pub const SERIAL_LONGEST: usize = 2 * 21;
/// The longest `revoked_at` is: RFC 3339 of the latest second the Authority Plane writes, the
/// year of `i64::MAX` seconds written in full.
pub const REVOKED_AT_LONGEST: usize = "292277026596-12-04T15:30:07Z".len();

/// The longest one [`RevocationView`] is as JSON, every member present and as long as it may be:
/// more than any revocation holds, since none carries every member.
pub const VIEW_LONGEST: usize = r#"{"revoked":"","identifier":"","thumbprint":"","identity_source":"","serial":"","revoked_at":""}"#
    .len()
    + REVOKED_LONGEST
    + IDENTIFIER_LONGEST
    + THUMBPRINT_LONGEST
    + IDENTITY_SOURCE_LONGEST
    + SERIAL_LONGEST
    + REVOKED_AT_LONGEST;

/// The longest a [`RevocationList`] of `page_size` revocations is as JSON: its revision as long as
/// a `u64` is, its next page token the longest key of a revocation, `host/<identifier>`.
pub const fn page_longest(page_size: usize) -> usize {
    r#"{"revision":,"revocations":[],"next_page_token":""}"#.len()
        + "18446744073709551615".len()
        + "host/".len()
        + IDENTIFIER_LONGEST
        + page_size * (VIEW_LONGEST + ",".len())
}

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

/// What revoking a Host answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostRevoked {
    pub answer: ManagementAnswer,
    pub revocation: RevocationView,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// The longest page is the longest of its envelope and its revocations, as JSON writes them.
    #[test]
    fn the_longest_page_is_what_json_writes_of_the_longest_members() {
        let view = RevocationView {
            revoked: HOST.to_owned(),
            identifier: Some("i".repeat(IDENTIFIER_LONGEST)),
            thumbprint: Some("t".repeat(THUMBPRINT_LONGEST)),
            identity_source: Some("s".repeat(IDENTITY_SOURCE_LONGEST)),
            serial: Some("0".repeat(SERIAL_LONGEST)),
            revoked_at: "r".repeat(REVOKED_AT_LONGEST),
        };
        let written = serde_json::to_string(&view).expect("written");
        assert_eq!(written.len(), VIEW_LONGEST);
        let page = RevocationList {
            revision: u64::MAX,
            revocations: vec![view; 3],
            next_page_token: format!("host/{}", "i".repeat(IDENTIFIER_LONGEST)),
        };
        let written = serde_json::to_string(&page).expect("written");
        // The last revocation is followed by no comma.
        assert_eq!(written.len() + 1, page_longest(3));
    }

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
