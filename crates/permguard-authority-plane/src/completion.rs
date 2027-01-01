// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a start completes of the tokens (`2-security/8` Stores).
//!
//! A change of an identity that also changes its tokens writes the identity first and the tokens
//! second, in two stores. A crash between the two leaves the identity changed and its tokens as
//! they were, and recovery of the mutation journal finds the change applied. What the tokens
//! must be follows from the identities alone, so a start reads the identities and completes it,
//! before the Authority Plane serves: a token stands only while the identity of the longest
//! match for its `sub` is `active`, admits the source that proved it, and gives toward its `aud`
//! every element it carries (Identities and permissions, Revocation); any other is made
//! `INVALID`.
//!
//! The Identity Sources' changes and the revocations end their tokens in their own change, and a
//! start completes what a crash between the change and its tokens left, from the state alone
//! ([`complete_revocations`]): every token whose Host is revoked, whose key is denied, whose
//! certificate a CRL revokes, or whose source no longer proves it as it did,
//! `INVALID` (`req1-iam-community.md` When the Authority Plane is unreachable).
//!
//! Each row is what the change itself writes, so on tokens that are as their identities say the
//! pass changes nothing, and running it twice is running it once.
//!
//! The pass reads the identities, then writes the tokens: it is right while nothing else changes
//! either, which is so at a start, before the plane serves.

use std::sync::Arc;

use permguard_authority_contract::permissions::Permission;
use permguard_core::authz::{AuthorizationDetail, reads_only_its_own_identity};

use crate::identities::{self, Identity, IdentityState};
use crate::identity_sources::IdentitySourceKind;
use crate::ports::{IdentityDirectory, IdentitySourceRegistry, PermissionCatalog};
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

/// Runs `complete`, what a start completes, in one transaction in the turn of a change when the
/// state is on `database`: the other replicas give tokens meanwhile ([`crate::issuing`]). On a
/// volume, which one process holds, it runs as it is.
pub fn in_its_turn(
    database: Option<&permguard_postgres::Database>,
    complete: impl Fn() -> Result<Completed, String>,
) -> Result<Completed, String> {
    let Some(database) = database else {
        return complete();
    };
    database
        // A statement the database failed, one it could not serialize among them, is the unit's
        // failure, so the unit is run again; only the completion's own refusal is one.
        .transaction_in_turn(crate::issuing::CHANGE, |unit| {
            complete().map_err(|refusal| match unit.failure() {
                Some(failed) => permguard_postgres::Failure::Db(failed),
                None => permguard_postgres::Failure::Refused(refusal),
            })
        })
        .map_err(|error| error.to_string())
        .and_then(|completed| completed)
}

/// Whether `token` stands on `identities`: the identity of the longest match for its `sub` is
/// `active`, admits the source that proved it, and gives toward its `aud`, by the catalogue's
/// `permissions`, every element it carries, but the one that reads the caller's own identity.
fn stands(identities: &[Identity], permissions: &[Permission], token: &IssuedToken) -> bool {
    let subject = &token.subject;
    let admits = |identity: &Identity| {
        token.identity_source.as_ref().is_none_or(|source| {
            identity
                .sources
                .iter()
                .any(|held| held.to_string() == *source)
        })
    };
    let Some(identity) = identities::applying_for(identities, subject, admits) else {
        return false;
    };
    if identity.state != IdentityState::Active || !admits(identity) {
        return false;
    }
    if reads_only_its_own_identity(&token.details) {
        return true;
    }
    let Some((_, assignments)) = identity.destination(&token.audience) else {
        return false;
    };
    let given = identities::effective(assignments, permissions, token.audience.kind(), |_, _| true);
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
    catalog: &dyn PermissionCatalog,
    tokens: &dyn TokenStore,
    now: u64,
) -> Result<Completed, String> {
    let held = identities.all().map_err(|error| error.to_string())?;
    let permissions = catalog.permissions().map_err(|error| error.to_string())?;
    let invalidated = tokens
        .invalidate(
            None,
            &|token: &IssuedToken| {
                token.status != status::INVALID && !stands(&held, &permissions, token)
            },
            BY,
            now,
        )
        .map_err(|error| error.to_string())?;
    Ok(Completed { invalidated })
}

/// Completes the tokens from the Identity Sources and the revocations at `now`, each source's roots
/// as its kind among `kinds`, the kinds served, answers them: every token the state revokes
/// `INVALID`. Answers how many changed; running it twice is running it once.
pub fn complete_revocations(
    tokens: &dyn TokenStore,
    sources: &dyn IdentitySourceRegistry,
    revocations: &dyn Table<Revoked>,
    kinds: &[Arc<dyn IdentitySourceKind>],
    now: u64,
) -> Result<usize, String> {
    let standing = Standing::read(
        &sources.all().map_err(|error| error.to_string())?,
        &revocations.all().map_err(|error| error.to_string())?,
        kinds,
        tokens,
        now,
    )
    .map_err(|error| error.to_string())?;
    tokens
        .invalidate(
            None,
            &|token: &IssuedToken| standing.revokes(token),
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
    use permguard_host_core::storage::Dir;
    use permguard_host_core::storage::journal::Options;

    use super::*;
    use crate::identities::Assignment;
    use crate::identities::local::LocalDirectory;
    use crate::identity_sources::SourceRef;
    use crate::permissions::LocalCatalog;
    use crate::ports::IdentitiesChange;
    use crate::subject::Subject;
    use crate::tokens::TokenDraft;
    use crate::tokens::files::FileTokens;

    const NOW: u64 = 1_800_000_000;
    const FIRST: &str = "corporate-ca";
    const SECOND: &str = "corporate-spire";
    const WORKLOADS: &str =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/";
    const BILLING: &str =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/billing";
    const DP: &str = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
    const ZONE: &str =
        "plane/data/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";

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
            crate::identities::STORE,
            Options::default(),
        )
        .expect("opens");
        let (tokens, _) = FileTokens::open(&dir, Options::default()).expect("opens");
        (LocalDirectory::new(table), tokens)
    }

    /// The tenant's workloads, one prefix identity admitting two of its sources.
    fn billing() -> Identity {
        Identity {
            tenant: Tenant::Platform,
            name: "workloads".to_owned(),
            r#type: Some(permguard_core::identifier::TenantType::Application),
            identifier: Subject::parse(WORKLOADS).expect("a key"),
            subject: None,
            sources: [FIRST, SECOND]
                .map(|name| SourceRef {
                    tenant: Tenant::Platform,
                    name: name.to_owned(),
                })
                .into(),
            state: IdentityState::Active,
            description: String::new(),
            assignments: vec![Assignment {
                id: "0198f2b1-0000-7000-8000-000000000021".to_owned(),
                resource: Subject::parse(
                    "permguard://acme.com/global/eu-west-1/platform/data-plane/",
                )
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

    /// A token the tenant's source `source` proved for the workload `billing`, toward a Data
    /// Plane.
    fn issue(tokens: &FileTokens, source: &str) -> IssuedToken {
        tokens
            .issue(
                TokenDraft {
                    subject: crate::tokens::test_id(BILLING),
                    audience: crate::tokens::test_id(DP),
                    details: vec![AuthorizationDetail {
                        actions: std::iter::once("decision.evaluate".to_owned()).collect(),
                        selector: Selector::parse(ZONE).expect("a selector"),
                    }],
                    identity_source: Some(format!("platform/{source}")),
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
        let completed =
            complete_tokens(&directory, &LocalCatalog, &*tokens, NOW + 2).expect("completed");
        assert!(completed.is_empty());
        assert_eq!(status_of(&tokens, &first), status::VALID);
        assert_eq!(status_of(&tokens, &second), status::VALID);
    }

    /// What a crash between an identity's change and its tokens left: a source taken away, an
    /// identity suspended, an assignment detached, an identity deleted; each ends the tokens it
    /// reaches, and no other, once.
    #[test]
    fn a_change_an_identity_made_reaches_its_tokens_at_the_next_start() {
        let (directory, tokens) = stores("changes");
        write(&directory, billing());
        let (first, second) = (issue(&tokens, FIRST), issue(&tokens, SECOND));
        let mut changed = billing();
        changed.sources.retain(|held| held.name != FIRST);
        write(&directory, changed.clone());
        assert_eq!(
            complete_tokens(&directory, &LocalCatalog, &*tokens, NOW + 2).expect("completed"),
            Completed { invalidated: 1 }
        );
        assert_eq!(status_of(&tokens, &first), status::INVALID);
        assert_eq!(status_of(&tokens, &second), status::VALID);
        assert!(
            complete_tokens(&directory, &LocalCatalog, &*tokens, NOW + 3)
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
                    tenant: Tenant::Platform,
                    name: "acme-ca".to_owned(),
                }];
            },
        ] {
            write(&directory, changed.clone());
            let token = issue(&tokens, SECOND);
            let mut after = changed.clone();
            change(&mut after);
            write(&directory, after);
            complete_tokens(&directory, &LocalCatalog, &*tokens, NOW + 4).expect("completed");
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
        complete_tokens(&directory, &LocalCatalog, &*tokens, NOW + 6).expect("completed");
        assert_eq!(status_of(&tokens, &token), status::INVALID);
    }
}
