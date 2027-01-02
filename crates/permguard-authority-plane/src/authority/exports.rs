// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What an `export` refuses: a document that its own `apply` would not take back
//! (`req1-iam-community.md` Register the CA as an Identity Source, Bounds). No change is refused
//! for what a tenant holds together; its export is, and says what would take it.
//!
//! | The document is past                         | Judged by      | What takes it                   |
//! | -------------------------------------------- | -------------- | ------------------------------- |
//! | what the store writes in one change          | the domain     | no setting: more than one file  |
//! | what a client reads in one answer            | each transport | no setting: more than one file  |
//! | `limits.body_bytes`, in that transport's form | each transport | the value of it the refusal says |

use permguard_core::identifier::Tenant;
use permguard_core::{ErrorClass, codes};

use super::Refusal;
use crate::ports::Heavy;
use permguard_authority_contract::management::MAX_ANSWER_BYTES;

/// What one `export` gives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exported {
    IdentitySources,
    Identities,
}

impl std::fmt::Display for Exported {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::IdentitySources => "Identity Sources",
            Self::Identities => "identities",
        })
    }
}

fn too_large(exported: Exported, tenant: &str, bytes: usize, past: &str) -> Refusal {
    Refusal::new(
        ErrorClass::Conflict,
        codes::iam::EXPORT_TOO_LARGE,
        format!("the {exported} of `{tenant}` take {bytes} bytes to apply, past {past}"),
    )
}

/// What no setting raises, and what to do instead.
fn for_good(exported: Exported, most: u64, whose: &str) -> String {
    format!(
        "the {most} bytes {whose}, which no setting raises: read the {exported} by page or one by \
         one, and apply them in more than one file"
    )
}

/// Refuses an export the store would not write back in one change.
pub(super) fn fits_store(
    exported: Exported,
    tenant: Tenant,
    heavy: Option<Heavy>,
) -> Result<(), Refusal> {
    heavy.map_or(Ok(()), |heavy| {
        Err(too_large(
            exported,
            &tenant.to_string(),
            heavy.bytes,
            &for_good(exported, heavy.most as u64, "the store takes at once"),
        ))
    })
}

/// Refuses an export whose `apply` would weigh `bytes` on the transport that answers it, past
/// what a client reads or past `body_bytes`, the `limits.body_bytes` of the surface.
pub fn fits_apply(
    exported: Exported,
    tenant: &str,
    bytes: usize,
    body_bytes: usize,
) -> Result<(), Refusal> {
    if bytes as u64 > MAX_ANSWER_BYTES {
        return Err(too_large(
            exported,
            tenant,
            bytes,
            &for_good(exported, MAX_ANSWER_BYTES, "a client reads in one answer"),
        ));
    }
    if bytes > body_bytes {
        return Err(too_large(
            exported,
            tenant,
            bytes,
            &format!(
                "the {body_bytes} bytes that `limits.body_bytes` lets the Authority Plane read: \
                 set it there to {bytes} or more, and `limits.inflight_body_bytes` no lower, then \
                 export again"
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn said(bytes: usize, body_bytes: usize) -> String {
        match fits_apply(Exported::IdentitySources, "platform", bytes, body_bytes) {
            Ok(()) => String::new(),
            Err(refusal) => {
                assert_eq!(refusal.code(), codes::iam::EXPORT_TOO_LARGE);
                refusal.message().to_owned()
            }
        }
    }

    /// An export as large as the bound is given; one byte more is refused with the value that
    /// takes it, and with that value it is given.
    #[test]
    fn the_refusal_says_the_value_that_takes_the_document() {
        assert_eq!(said(1_048_576, 1_048_576), "");
        assert_eq!(
            said(1_229_283, 1_048_576),
            "the Identity Sources of `platform` take 1229283 bytes to apply, past the 1048576 \
             bytes that `limits.body_bytes` lets the Authority Plane read: set it there to \
             1229283 or more, and `limits.inflight_body_bytes` no lower, then export again"
        );
        assert_eq!(said(1_229_283, 1_229_283), "");
    }

    /// Past what a client reads no value of `limits.body_bytes` is offered: none would do.
    #[test]
    fn no_value_is_offered_that_would_not_take_the_document() {
        let past = MAX_ANSWER_BYTES as usize + 1;
        let said = said(past, 1_048_576);
        assert!(
            said.contains("no setting raises") && !said.contains("limits.body_bytes"),
            "{said}"
        );
    }
}
