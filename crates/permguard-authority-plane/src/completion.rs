// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a start completes of the tokens (`2-security/8` Stores).
//!
//! A change of an identity that also changes its tokens writes the identity first and the tokens
//! second, in two stores. A crash between the two leaves the identity changed and its tokens as
//! they were, and recovery of the mutation journal finds the change applied. What the tokens
//! must be follows from the identities alone, so a start reads the identities and completes it,
//! before the Authority Plane serves: a token stands only while the identity of the longest
//! match for its `sub` is `active`, admits the source that proved it, holds the credential it was
//! obtained with, and gives toward its `aud` every element it carries (Identities and
//! permissions, Revocation); any other is made `INVALID`.
//!
//! The Identity Sources' changes and the revocations end their tokens in their own change, and a
//! start completes what a crash between the change and its tokens left, from the state alone
//! ([`complete_revocations`]): every token whose Host is revoked, whose key is denied, whose
//! certificate a CRL of its source revokes, or whose source no longer proves it as it did,
//! `INVALID` (`req1-iam-community.md` When the Authority Plane is unreachable).
//!
//! Each row is what the change itself writes, so on tokens that are as their identities say the
//! pass changes nothing, and running it twice is running it once.
//!
//! One change reaches its tokens only here: `authority recover`, run with the server stopped,
//! removes `admin`'s oldest credential to make room and opens the identities alone, so the tokens
//! that credential obtained end at the next start (decision E18 of iteration 03).
//!
//! The pass reads the identities, then writes the tokens: it is right while nothing else changes
//! either, which is so at a start, before the plane serves.

use permguard_core::authz::{AuthorizationDetail, reads_only_its_own_identity};
use permguard_core::identifier::Identifier;

use crate::identities::{self, Identity, IdentityState};
use crate::ports::{IdentityDirectory, IdentitySourceRegistry};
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
}

impl Completed {
    /// Whether anything was left to complete.
    pub fn is_empty(&self) -> bool {
        self.invalidated == 0
    }
}

/// Whether `token` stands on `identities`: the identity of the longest match for its `sub` is
/// `active`, admits the source that proved it, holds the credential it was obtained with, and
/// gives toward its `aud` every element it carries, but the one that reads the caller's own
/// identity.
fn stands(identities: &[Identity], token: &IssuedToken) -> bool {
    let Ok(subject) = Identifier::parse(&token.subject) else {
        return false;
    };
    let Some(identity) = identities::applying_among(identities, &subject) else {
        return false;
    };
    if identity.state != IdentityState::Active
        || (!token.access_key.is_empty() && identity.credential(&token.access_key).is_none())
        || token.identity_source.as_ref().is_some_and(|source| {
            !identity
                .sources
                .iter()
                .any(|held| held.to_string() == *source)
        })
    {
        return false;
    }
    if reads_only_its_own_identity(&token.details) {
        return true;
    }
    let Ok(audience) = Identifier::parse(&token.audience) else {
        return false;
    };
    let Some((_, assignments)) = identity.destination(&audience) else {
        return false;
    };
    let given = identities::effective(assignments, audience.kind(), |_, _| true);
    let covered = |detail: &AuthorizationDetail| {
        detail.actions.iter().all(|operation| {
            given.iter().any(|held| {
                held.actions.contains(operation) && held.selector.covers(&detail.selector)
            })
        })
    };
    token.details.iter().all(covered)
}

/// Completes the tokens from the identities at `now`. A store that does not answer completes
/// nothing, and the caller does not serve.
pub fn complete_tokens(
    identities: &dyn IdentityDirectory,
    tokens: &dyn TokenStore,
    now: u64,
) -> Result<Completed, String> {
    let held = identities.all().map_err(|error| error.to_string())?;
    let invalidated = tokens
        .set_status(
            None,
            &|token: &IssuedToken| token.status != status::INVALID && !stands(&held, token),
            status::INVALID,
            BY,
            now,
        )
        .map_err(|error| error.to_string())?;
    Ok(Completed { invalidated })
}

/// Completes the tokens from the Identity Sources and the revocations at `now`: every token the
/// state revokes `INVALID`. Answers how many changed; running it twice is running it once.
pub fn complete_revocations(
    tokens: &dyn TokenStore,
    sources: &dyn IdentitySourceRegistry,
    revocations: &dyn Table<Revoked>,
    now: u64,
) -> Result<usize, String> {
    let standing = Standing::of(
        &sources.all().map_err(|error| error.to_string())?,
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

    use permguard_core::authz::Selector;
    use permguard_core::identifier::Tenant;
    use permguard_host::storage::Dir;
    use permguard_host::storage::journal::Options;

    use super::*;
    use crate::identities::local::LocalDirectory;
    use crate::identities::{Assignment, Credential};
    use crate::identity_sources::SourceRef;
    use crate::key::Key;
    use crate::ports::IdentitiesChange;
    use crate::tokens::TokenDraft;
    use crate::tokens::files::FileTokens;

    const NOW: u64 = 1_800_000_000;
    const FIRST: &str = "pgak_AAAAAAAAAAAAAAAAAAAA";
    const SECOND: &str = "pgak_BBBBBBBBBBBBBBBBBBBB";
    const BILLING: &str = "permguard://acme.com/global/eu-west-1/authority-plane/tenants/application/service-account/billing";
    const DP: &str = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01";
    const ZONE: &str =
        "plane/data/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";

    fn stores(tag: &str) -> (LocalDirectory, Arc<FileTokens>) {
        let root = std::env::temp_dir().join(format!(
            "pg-authority-completion-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = Dir::open(&root).expect("a directory");
        let (table, _) = crate::state::files::FileTable::of_tenants(
            &dir,
            crate::identities::DIRECTORY,
            Options::default(),
        )
        .expect("opens");
        let (tokens, _) = FileTokens::open(&dir, Options::default()).expect("opens");
        (LocalDirectory::new(table), tokens)
    }

    fn credential(id: &str) -> Credential {
        Credential {
            access_key: id.to_owned(),
            secret_hash: "$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA".to_owned(),
            created_at: NOW,
            expires_at: None,
        }
    }

    fn billing() -> Identity {
        Identity {
            tenant: Tenant::Application,
            name: "billing".to_owned(),
            identifier: Key::parse(BILLING).expect("a key"),
            subject: None,
            sources: vec![SourceRef {
                tenant: Tenant::Application,
                name: crate::identity_sources::BUILT_IN.to_owned(),
            }],
            state: IdentityState::Active,
            description: String::new(),
            credentials: vec![credential(FIRST), credential(SECOND)],
            assignments: vec![Assignment {
                id: "0198f2b1-0000-7000-8000-000000000021".to_owned(),
                resource: Key::parse("permguard://acme.com/global/eu-west-1/data-plane/")
                    .expect("a destination"),
                permission: "evaluator".to_owned(),
                selector: ZONE.to_owned(),
            }],
            created_at: NOW,
            updated_at: NOW,
        }
    }

    fn write(directory: &LocalDirectory, identity: Identity) {
        directory
            .change(
                None,
                IdentitiesChange {
                    written: vec![identity],
                    removed: Vec::new(),
                },
                "t",
                NOW,
            )
            .expect("written");
    }

    /// A token `access_key` obtained for the service account `billing`, toward a Data Plane.
    fn issue(tokens: &FileTokens, access_key: &str) -> IssuedToken {
        tokens
            .issue(
                TokenDraft {
                    subject: BILLING.to_owned(),
                    access_key: access_key.to_owned(),
                    audience: DP.to_owned(),
                    details: vec![AuthorizationDetail {
                        actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                        selector: Selector::parse(ZONE).expect("a selector"),
                    }],
                    identity_source: Some("application/permguard".to_owned()),
                    expires_at: NOW + 3_600,
                    ..TokenDraft::default()
                },
                NOW,
            )
            .expect("issued")
    }

    fn status_of(tokens: &FileTokens, token: &IssuedToken) -> u8 {
        tokens
            .token(&token.jti)
            .expect("read")
            .expect("held")
            .status
    }

    #[test]
    fn tokens_that_are_as_their_identities_say_are_left() {
        let (directory, tokens) = stores("clean");
        write(&directory, billing());
        let (first, second) = (issue(&tokens, FIRST), issue(&tokens, SECOND));
        let completed = complete_tokens(&directory, &*tokens, NOW + 2).expect("completed");
        assert!(completed.is_empty());
        assert_eq!(status_of(&tokens, &first), status::VALID);
        assert_eq!(status_of(&tokens, &second), status::VALID);
    }

    /// What a crash between an identity's change and its tokens left: a credential removed, an
    /// identity suspended, an assignment detached, a source taken away, an identity deleted; each
    /// ends the tokens it reaches, and no other, once.
    #[test]
    fn a_change_an_identity_made_reaches_its_tokens_at_the_next_start() {
        let (directory, tokens) = stores("changes");
        write(&directory, billing());
        let (first, second) = (issue(&tokens, FIRST), issue(&tokens, SECOND));
        let mut changed = billing();
        changed.credentials.retain(|held| held.access_key != FIRST);
        write(&directory, changed.clone());
        assert_eq!(
            complete_tokens(&directory, &*tokens, NOW + 2).expect("completed"),
            Completed { invalidated: 1 }
        );
        assert_eq!(status_of(&tokens, &first), status::INVALID);
        assert_eq!(status_of(&tokens, &second), status::VALID);
        assert!(
            complete_tokens(&directory, &*tokens, NOW + 3)
                .expect("completed")
                .is_empty(),
            "running it twice is running it once"
        );
        for change in [
            &(|identity: &mut Identity| identity.state = IdentityState::Suspended)
                as &dyn Fn(&mut Identity),
            &|identity: &mut Identity| identity.assignments.clear(),
            &|identity: &mut Identity| {
                identity.sources = vec![SourceRef {
                    tenant: Tenant::Administration,
                    name: "acme-ca".to_owned(),
                }];
            },
        ] {
            write(&directory, changed.clone());
            let token = issue(&tokens, SECOND);
            let mut after = changed.clone();
            change(&mut after);
            write(&directory, after);
            complete_tokens(&directory, &*tokens, NOW + 4).expect("completed");
            assert_eq!(status_of(&tokens, &token), status::INVALID);
        }
        write(&directory, changed.clone());
        let token = issue(&tokens, SECOND);
        directory
            .change(
                None,
                IdentitiesChange {
                    written: Vec::new(),
                    removed: vec![changed.reference()],
                },
                "t",
                NOW + 5,
            )
            .expect("removed");
        complete_tokens(&directory, &*tokens, NOW + 6).expect("completed");
        assert_eq!(status_of(&tokens, &token), status::INVALID);
    }

    /// `authority recover` removed `admin`'s oldest credential offline, the tokens untouched: the
    /// next start ends the tokens that credential obtained (decision E18).
    #[test]
    fn a_credential_removed_offline_ends_its_tokens_at_the_next_start() {
        let (directory, tokens) = stores("offline");
        let own = Identifier::parse("permguard://acme.com/global/eu-west-1/authority-plane")
            .expect("an identifier");
        let mut admin = identities::admin(&own, NOW).expect("admin");
        admin.credentials = vec![credential(FIRST), credential(SECOND)];
        write(&directory, admin.clone());
        let subject = identities::admin_identifier(&own).to_string();
        let draft = |access_key: &str| TokenDraft {
            subject: subject.clone(),
            access_key: access_key.to_owned(),
            audience: own.to_string(),
            details: vec![AuthorizationDetail {
                actions: std::iter::once("identities.read".to_owned()).collect(),
                selector: Selector::parse("plane/authority").expect("a selector"),
            }],
            identity_source: Some("administration/permguard".to_owned()),
            expires_at: NOW + 3_600,
            ..TokenDraft::default()
        };
        let oldest = tokens.issue(draft(FIRST), NOW).expect("issued");
        let kept = tokens.issue(draft(SECOND), NOW).expect("issued");
        let root = std::env::temp_dir().join(format!(
            "pg-authority-completion-offline-out-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        crate::identities::admin::recover(&directory, &root, &root.join("new.key"), NOW + 1)
            .expect("a credential made offline");
        assert_eq!(
            status_of(&tokens, &oldest),
            status::VALID,
            "untouched offline"
        );
        let completed = complete_tokens(&directory, &*tokens, NOW + 2).expect("completed");
        assert_eq!(completed, Completed { invalidated: 1 });
        assert_eq!(status_of(&tokens, &oldest), status::INVALID);
        assert_eq!(status_of(&tokens, &kept), status::VALID);
    }
}
