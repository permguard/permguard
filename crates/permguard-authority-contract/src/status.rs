// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Status lists (`req1-iam-community.md` Revocation; the IETF Token Status List): where a token's
//! standing is read, and what the Authority Plane signs for each list.
//!
//! | Document                      | Where                                                         |
//! | ----------------------------- | ------------------------------------------------------------- |
//! | a token's `status`            | [`StatusClaim`]: its index in one list, and that list's `uri` |
//! | the lists a live token names  | [`StatusListIds`], `GET /authority/v1/status-lists`           |
//! | one list, `statuslist+jwt`    | [`StatusListClaims`], `GET /authority/v1/status-lists/{id}`   |

use serde::{Deserialize, Serialize};

/// The bits each token takes in a list.
pub const BITS: u8 = 2;

/// A token's `status` claim: `{ "status_list": { "idx": …, "uri": … } }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusClaim {
    pub status_list: StatusListReference,
}

/// Where a token's standing is: its index in the list at `uri`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusListReference {
    pub idx: u64,
    pub uri: String,
}

impl StatusClaim {
    /// The token at `idx` of the list at `uri`.
    pub fn new(idx: u64, uri: impl Into<String>) -> Self {
        Self {
            status_list: StatusListReference {
                idx,
                uri: uri.into(),
            },
        }
    }
}

/// The ids of every list a live token may name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusListIds {
    pub lists: Vec<String>,
}

/// The claims of a status list token, what the Authority Plane signs with its `tokens` key set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusListClaims {
    pub iss: String,
    /// The list's own `uri`, the one tokens name.
    pub sub: String,
    pub iat: u64,
    pub exp: u64,
    /// Seconds a verifier may hold it before it reads the list again.
    pub ttl: u64,
    pub status_list: StatusList,
}

/// The list itself: [`BITS`] per token, compressed and base64url encoded.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusList {
    pub bits: u8,
    pub lst: String,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn a_status_claim_and_a_list_token_round_trip_as_written() {
        let claim = StatusClaim::new(7, "https://ap.acme.com/authority/v1/status-lists/x");
        let written = serde_json::to_value(&claim).expect("written");
        assert_eq!(
            written,
            serde_json::json!({ "status_list": { "idx": 7, "uri": "https://ap.acme.com/authority/v1/status-lists/x" } })
        );
        assert_eq!(
            serde_json::from_value::<StatusClaim>(written).expect("read"),
            claim
        );
        let list = StatusListClaims {
            iss: "https://ap.acme.com".to_owned(),
            sub: "https://ap.acme.com/authority/v1/status-lists/x".to_owned(),
            iat: 10,
            exp: 20,
            ttl: 5,
            status_list: StatusList {
                bits: BITS,
                lst: "eNrbuRgAAhcBXQ".to_owned(),
            },
        };
        let text = serde_json::to_string(&list).expect("written");
        assert_eq!(
            serde_json::from_str::<StatusListClaims>(&text).expect("read"),
            list
        );
    }
}
