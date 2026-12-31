// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `restore reconcile` at the Authority Plane (`req1-iam-community.md` Restore and clone): each
//! security mutation past the snapshot, as its record carries it whole, written back into the
//! stopped Authority Plane's state.
//!
//! | Mutation                     | Written back                                                       |
//! | ---------------------------- | ------------------------------------------------------------------ |
//! | an identity                  | the identity as the change left it, its assignments with it, or removed; its Data Plane's move recorded or ended |
//! | an Identity Source           | the source as the change left it, its certificates whole, each CRL taken back by its digest from the restored state; a given one it lacks leaves the source `disabled` without it |
//! | a revocation                 | a Host or a key revoked or reported; a token by `jti` needs nothing: a `dr` retired every key that signed one |
//! | a succession, a document read | the row, with its T                                              |
//!
//! Each write states the result, never a step from the state before: a replay a crash interrupted
//! runs again from the snapshot's watermark and leaves the same state, so every record is applied
//! once. No replayed change takes a number of `security_seq` or writes a record of its own: the
//! numbers are the records', and reconcile raises the counter to their watermark.
//!
//! Past the last number proved [`take`] applies only what a mutation takes away, to what the state
//! holds, and never what would let something else take its place (SEC-029, SEC-033):
//!
//! | Mutation                                 | What is taken                                        |
//! | ---------------------------------------- | ---------------------------------------------------- |
//! | an identity suspended or removed         | the identity `suspended`: it stays the longest match, so no shorter one speaks for what it covers |
//! | a permission detached, a source taken from it | that permission, that source; the identity `suspended` when a shorter destination of its own would take the place of the one it lost, or no source is left |
//! | a source `disabled` or `retired`         | its state                                            |
//! | a source whose settings changed          | the source `disabled`: a CA or a rule may have been taken out of them, and which is not said |
//! | a source whose material was read again   | the material held: it proves nothing until it is read again, never older than it was |
//! | an identity made and suspended           | the one of its type that holds its key `suspended`; else itself, with nothing it was given, under a free name when its own is held |
//! | an identity made and removed             | the one of its type that holds its key `suspended`   |
//! | a revocation                             | the same as when it is proved                        |
//! | a succession, a document read, a move    | nothing: each gives a Plane its place                |

use std::sync::Arc;

use permguard_core::identifier::{Tenant, TenantType};
use permguard_core::security::Taken;

use crate::identities::check::side_by_side;
use crate::identities::{Identity, IdentityRef, IdentityState, MAX_NAME, Move};
use crate::identity_sources::{IdentitySource, SourceState};
use crate::ports::{
    IdentitiesChange, IdentityDirectory, IdentitySourceRegistry, IdentitySourcesChange,
};
use crate::revocations::{Revocation, Revoked};
use crate::security::Mutation;
use crate::state::{Table, Written};
use crate::subject::Subject;
use crate::successions::Held;

/// Who the replayed changes are recorded by in each table's journal.
pub const BY: &str = "restore reconcile";

/// The stopped Authority Plane's state a replay writes.
pub struct State {
    pub identities: Arc<dyn IdentityDirectory>,
    pub moves: Arc<dyn Table<Move>>,
    pub identity_sources: Arc<dyn IdentitySourceRegistry>,
    pub revocations: Arc<dyn Table<Revoked>>,
    pub successions: Arc<dyn Table<Held>>,
}

/// Writes `mutation` back into `state` at `now`. The change names no operation: one of them settles
/// the space whole, every mutation of it, and a table takes one change from each it is named.
pub fn apply(state: &State, mutation: Mutation, now: u64) -> Result<(), String> {
    let failed = |what: &str, error: &dyn std::fmt::Display| format!("replaying {what}: {error}");
    match mutation {
        Mutation::Identity {
            identity,
            identifier,
            after,
            moved,
            move_ended,
            ..
        } => {
            let key = identifier.to_string();
            let change = match after {
                Some(after) => Some(IdentitiesChange {
                    written: vec![*after],
                    removed: Vec::new(),
                }),
                // Removed: written only while the state still holds it.
                None => state
                    .identities
                    .get(&identity)
                    .map_err(|error| failed("an identity", &error))?
                    .map(|_| IdentitiesChange {
                        written: Vec::new(),
                        removed: vec![identity],
                    }),
            };
            if let Some(change) = change {
                state
                    .identities
                    .change(None, change, BY, now)
                    .map_err(|error| failed("an identity", &error))?;
            }
            if let Some(moved) = moved {
                state
                    .moves
                    .change(None, vec![Written::put(*moved)], BY, now)
                    .map_err(|error| failed("a move", &error))?;
            } else if move_ended
                && let Some(held) = state
                    .moves
                    .get(&key)
                    .map_err(|error| failed("a move", &error))?
            {
                state
                    .moves
                    .change(
                        None,
                        vec![Written::removed(key, crate::state::Item::tenant(&held))],
                        BY,
                        now,
                    )
                    .map_err(|error| failed("the end of a move", &error))?;
            }
        }
        Mutation::IdentitySource(source) => {
            let held = state
                .identity_sources
                .get(&source.reference())
                .map_err(|error| failed("an Identity Source", &error))?;
            let (source, lost) = crate::identity_sources::rebuilt(source, held.as_ref())
                .map_err(|error| failed("an Identity Source", &error))?;
            if lost > 0 {
                tracing::warn!(
                    event.name = "authority.restore_crl_lost",
                    component = crate::COMPONENT,
                    identity_source = %source.reference(),
                    lost,
                    "a CRL given to the source after the snapshot is not in the restored state: \
                     the source is written disabled without it; give the CRL again and enable it"
                );
            }
            state
                .identity_sources
                .change(
                    None,
                    IdentitySourcesChange {
                        written: vec![source],
                        removed: Vec::new(),
                    },
                    BY,
                    now,
                )
                .map_err(|error| failed("an Identity Source", &error))?;
        }
        Mutation::Revocation(revocation) => {
            let revoked = match revocation {
                Revocation::Host { identifier, at } => Revoked::Host { identifier, at },
                Revocation::Key {
                    thumbprint,
                    identity_source,
                    serial,
                    at,
                } => Revoked::Key {
                    thumbprint,
                    identity_source,
                    serial,
                    at,
                },
                Revocation::Reported {
                    thumbprint,
                    host,
                    at,
                } => Revoked::Reported {
                    thumbprint,
                    host,
                    at,
                },
                // A `dr` retired the `tokens` key set and every status list: a token issued
                // before the restore verifies nowhere, so its revocation has nothing left to do.
                Revocation::Token { .. } => return Ok(()),
            };
            state
                .revocations
                .change(None, vec![Written::put(revoked)], BY, now)
                .map_err(|error| failed("a revocation", &error))?;
        }
        Mutation::Succession(held) => {
            state
                .successions
                .change(None, vec![Written::put(held)], BY, now)
                .map_err(|error| failed("a succession", &error))?;
        }
    }
    Ok(())
}

/// Applies to `state` what `mutation`, past the last number proved, takes away, at `now`.
pub fn take(state: &State, mutation: Mutation, now: u64) -> Result<Taken, String> {
    let failed = |what: &str, error: &dyn std::fmt::Display| format!("replaying {what}: {error}");
    match mutation {
        Mutation::Identity {
            identity,
            identifier,
            r#type,
            after,
            moved,
            move_ended,
        } => {
            let refused = (identity.tenant, r#type);
            let held = state
                .identities
                .get(&identity)
                .map_err(|error| failed("an identity", &error))?
                .filter(|held| held.identifier == identifier)
                .filter(|held| !side_by_side((held.tenant, held.r#type), refused));
            let Some(held) = held else {
                return match after {
                    None => never_held_and_removed(
                        state,
                        &identity,
                        &identifier,
                        r#type,
                        move_ended,
                        now,
                    ),
                    Some(after) => never_held(state, *after, moved.is_some(), now),
                };
            };
            let (mut left, mut note) = narrowed(&held, after.as_deref());
            if left != held {
                note.get_or_insert_with(|| {
                    format!("the identity {identity}: only what the change took from it is applied")
                });
                left.updated_at = now;
                let change = IdentitiesChange {
                    written: vec![left.clone()],
                    removed: Vec::new(),
                };
                state
                    .identities
                    .change(None, change, BY, now)
                    .map_err(|error| failed("an identity", &error))?;
            }
            // Whole when what is left is all the change left.
            let whole = moved.is_none()
                && !move_ended
                && after.as_ref().is_none_or(|after| {
                    Identity {
                        updated_at: after.updated_at,
                        ..left.clone()
                    } == **after
                });
            Ok(if whole {
                // A deletion is applied as a suspension, and said; a change applied whole is not.
                Taken::Applied(note.filter(|_| after.is_none()))
            } else {
                Taken::Left(note)
            })
        }
        Mutation::IdentitySource(recorded) => {
            let held = state
                .identity_sources
                .get(&recorded.reference())
                .map_err(|error| failed("an Identity Source", &error))?;
            let Some(held) = held else {
                return Ok(match recorded.state {
                    SourceState::Active => Taken::Left(None),
                    SourceState::Disabled | SourceState::Retired => Taken::Applied(None),
                });
            };
            let (left, whole, note) = stricter(&held, &recorded);
            if left != held {
                let change = IdentitySourcesChange {
                    written: vec![left],
                    removed: Vec::new(),
                };
                state
                    .identity_sources
                    .change(None, change, BY, now)
                    .map_err(|error| failed("an Identity Source", &error))?;
            }
            Ok(if whole {
                Taken::Applied(note)
            } else {
                Taken::Left(note)
            })
        }
        revocation @ Mutation::Revocation(_) => {
            apply(state, revocation, now).map(|()| Taken::Applied(None))
        }
        Mutation::Succession(_) => Ok(Taken::Left(None)),
    }
}

/// The identities of `all` that hold `key` where one of `tenant` and `type` is refused: those that
/// could not stand beside it (D-015). One whose type is not known is refused whichever holds its key.
fn holders<'a>(
    all: &'a [Identity],
    key: &Subject,
    (tenant, r#type): (Tenant, Option<TenantType>),
) -> Vec<&'a Identity> {
    all.iter()
        .filter(|held| held.identifier == *key)
        .filter(|held| !side_by_side((held.tenant, held.r#type), (tenant, r#type)))
        .collect()
}

/// What is taken of `after`, an identity made past the last number proved, which `state` does not
/// hold. Suspended, its key is what was refused: another identity of its type that holds that key is
/// suspended; else it is written so with nothing it was given, for no shorter identity to speak for
/// what it covers, and never in the place of one that holds its name: it takes another then
/// ([`free_name`]). Left active it is not made, and which one speaks for it is said.
fn never_held(state: &State, after: Identity, moved: bool, now: u64) -> Result<Taken, String> {
    let (name, key) = (after.reference(), after.identifier.clone());
    let all = state.identities.all().map_err(unwritten)?;
    let holders = holders(&all, &key, (after.tenant, after.r#type));
    if after.state != IdentityState::Suspended {
        let shorter = all
            .iter()
            .filter(|held| held.identifier != key && held.identifier.covers_key(&key))
            .max_by_key(|held| held.identifier.depth());
        let speaks = holders.first().copied().or(shorter);
        let speaks = speaks.filter(|held| held.state != IdentityState::Suspended);
        return Ok(Taken::Left(speaks.map(|speaks| {
            format!(
                "the identity {name} is not made: `{key}` is served as {} until it is",
                speaks.reference()
            )
        })));
    }
    let whole = !moved && after.assignments.is_empty();
    let note = if !holders.is_empty() {
        suspend(state, &holders, now)?;
        refused(&holders, &name, &key, "suspended")
    } else {
        let written = Identity {
            name: free_name(&all, &name),
            assignments: Vec::new(),
            updated_at: now,
            ..after
        };
        let renamed = (written.name != name.name).then(|| {
            format!(
                " as {}, for another identity holds its name: `{key}` is refused under that one",
                written.reference()
            )
        });
        write(state, vec![written], now)?;
        format!(
            "the identity {name} is written suspended{}, without what it was given: it was \
             made past the last number proved",
            renamed.unwrap_or_default()
        )
    };
    Ok(match whole {
        true => Taken::Applied(Some(note)),
        false => Taken::Left(Some(note)),
    })
}

/// What is taken of the removal, past the last number proved, of the identity `name` of `type`, which
/// `state` does not hold: its key was refused, so each that holds it in its place is suspended, every
/// one of them when the record does not say the type. Nothing is left to do when none holds it.
fn never_held_and_removed(
    state: &State,
    name: &IdentityRef,
    key: &Subject,
    r#type: Option<TenantType>,
    move_ended: bool,
    now: u64,
) -> Result<Taken, String> {
    let all = state.identities.all().map_err(unwritten)?;
    let holders = holders(&all, key, (name.tenant, r#type));
    if holders.is_empty() {
        return Ok(Taken::Applied(None));
    }
    suspend(state, &holders, now)?;
    let mut note = refused(&holders, name, key, "removed");
    if r#type.is_none() {
        note.push_str(
            "; its record names no type, so this reaches every identity that holds the key",
        );
    }
    Ok(match move_ended {
        false => Taken::Applied(Some(note)),
        true => Taken::Left(Some(note)),
    })
}

/// The name an identity recorded as `name` is written under: its own, or, while one of `all` holds
/// that, the first free of `<name>-suspended`, `<name>-suspended-2` and so on, cut to fit a name.
fn free_name(all: &[Identity], name: &IdentityRef) -> String {
    let taken = |asked: &str| {
        all.iter()
            .any(|held| held.tenant == name.tenant && held.name == asked)
    };
    let mut asked = name.name.clone();
    let mut next = 1_usize;
    while taken(&asked) {
        let suffix = match next {
            1 => "-suspended".to_owned(),
            count => format!("-suspended-{count}"),
        };
        let room = MAX_NAME.saturating_sub(suffix.len());
        let kept: String = name.name.chars().take(room).collect();
        asked = format!("{kept}{suffix}");
        next += 1;
    }
    asked
}

/// Suspends each of `holders` that is not.
fn suspend(state: &State, holders: &[&Identity], now: u64) -> Result<(), String> {
    let active = holders
        .iter()
        .filter(|held| held.state != IdentityState::Suspended);
    let written: Vec<Identity> = active
        .map(|held| Identity {
            state: IdentityState::Suspended,
            updated_at: now,
            ..(*held).clone()
        })
        .collect();
    match written.is_empty() {
        true => Ok(()),
        false => write(state, written, now),
    }
}

/// In words, that `holders` are suspended for they hold the key of `name`, `what` past what is proved.
fn refused(holders: &[&Identity], name: &IdentityRef, key: &Subject, what: &str) -> String {
    let each: Vec<String> = holders
        .iter()
        .map(|held| {
            format!(
                "the identity {} is suspended: it holds the key of {name}, `{key}`, {what} past the \
                 last number proved",
                held.reference()
            )
        })
        .collect();
    each.join("; ")
}

fn write(state: &State, written: Vec<Identity>, now: u64) -> Result<(), String> {
    let change = IdentitiesChange {
        written,
        removed: Vec::new(),
    };
    state
        .identities
        .change(None, change, BY, now)
        .map(|_| ())
        .map_err(unwritten)
}

fn unwritten(error: crate::ports::BackendError) -> String {
    format!("replaying an identity: {error}")
}

/// `held` without what `after`, the identity a change left, no longer had: never removed, and never
/// with anything `after` had and it has not. In words, what was done in the place of what the
/// change did.
fn narrowed(held: &Identity, after: Option<&Identity>) -> (Identity, Option<String>) {
    let mut left = held.clone();
    let suspended = |mut left: Identity, why: &str| {
        left.state = IdentityState::Suspended;
        let note = format!("the identity {} is suspended: {why}", held.reference());
        (left, Some(note))
    };
    let Some(after) = after else {
        return suspended(left, "it was deleted, to be deleted again");
    };
    left.sources.retain(|source| after.admits(source));
    left.assignments.retain(|assignment| {
        after.assignments.iter().any(|kept| {
            kept.resource == assignment.resource
                && kept.permission == assignment.permission
                && kept.selector == assignment.selector
        })
    });
    if after.state == IdentityState::Suspended {
        left.state = IdentityState::Suspended;
    }
    if left.sources.is_empty() && !held.sources.is_empty() {
        left.sources.clone_from(&held.sources);
        return suspended(left, "every source it admitted was taken from it");
    }
    let shadowed = held.destinations().into_iter().any(|(destination, _)| {
        left.toward(destination).is_empty() && left.reaching(destination).is_some()
    });
    if shadowed {
        left.assignments.clone_from(&held.assignments);
        return suspended(
            left,
            "what it held toward a destination was detached, and a shorter one would take its \
             place",
        );
    }
    // A longer destination takes the place of a shorter one: not added, the shorter still gives.
    let narrowing: Vec<String> = after
        .destinations()
        .into_iter()
        .filter(|(added, _)| held.toward(added).is_empty())
        .filter_map(|(added, _)| {
            let (shorter, _) = left.reaching(added)?;
            Some(format!("`{added}`, for which `{shorter}` answers"))
        })
        .collect();
    let note = (left.state != IdentityState::Suspended && !narrowing.is_empty()).then(|| {
        format!(
            "the identity {} is not given the longer destinations added to it, {}: what they \
             narrowed is as it was",
            held.reference(),
            narrowing.join("; ")
        )
    });
    (left, note)
}

/// `held` as strict as `recorded`, the source a change left, with nothing of its settings, and of
/// its material only how far it had gone (SEC-013): whether that is all the change did, and in words
/// what was done in its place.
fn stricter(
    held: &IdentitySource,
    recorded: &IdentitySource,
) -> (IdentitySource, bool, Option<String>) {
    // `held` as a record names it, each CRL by its digest, for the two to compare; one that does
    // not read is another.
    let named = crate::identity_sources::recorded(held)
        .and_then(|text| crate::identity_sources::from_recorded(text.as_bytes()))
        .ok();
    let same = |of: &dyn Fn(&IdentitySource) -> bool| named.as_ref().is_some_and(of);
    let settled = same(&|named| named.settings == recorded.settings);
    let read = same(&|named| named.material == recorded.material);
    let mut left = held.clone();
    let mut note = None;
    match (held.state, recorded.state) {
        (SourceState::Retired, _) | (_, SourceState::Retired) => left.state = SourceState::Retired,
        (_, SourceState::Disabled) => left.state = SourceState::Disabled,
        (SourceState::Active, SourceState::Active) if !settled => {
            left.state = SourceState::Disabled;
            note = Some(format!(
                "the Identity Source {} is disabled: its settings changed, and what was taken out \
                 of them is not proved; set them again and enable it",
                held.reference()
            ));
        }
        _ => {}
    }
    let reached = crate::identity_sources::reached([held, recorded]);
    if !read && left.material != reached {
        left.material = reached;
        note.get_or_insert_with(|| {
            format!(
                "the Identity Source {} proves nothing until its CRL, bundle or JWKS is read again, \
                 or its first bundle given again where the endpoint shows an SVID",
                held.reference()
            )
        });
    }
    let whole = settled && left.state == recorded.state && recorded.state != SourceState::Active;
    (left, whole, note)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::identifier::PermguardId;
    use permguard_host_core::storage::journal::Options;

    use super::*;
    use crate::identities::{self, Assignment};
    use crate::identity_sources::{OIDC, Settings, SourceRef};

    const POOL: &str = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default";
    const CONTROL: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/default";

    /// The Authority Plane's state on a volume of its own.
    fn state(tag: &str) -> State {
        let root = std::env::temp_dir().join(format!("pg-replay-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch");
        let dir = permguard_host_core::storage::Dir::open(&root).expect("a directory");
        let stores = crate::plane::open_on_volume(&dir, Options::default()).expect("opens");
        State {
            identities: Arc::new(crate::identities::local::LocalDirectory::new(
                stores.identities,
            )),
            moves: stores.moves,
            identity_sources: Arc::new(crate::identity_sources::local::LocalSources::new(
                stores.identity_sources,
            )),
            revocations: stores.revocations,
            successions: stores.successions,
        }
    }

    fn assignment(resource: &str, permission: &str) -> Assignment {
        Assignment {
            id: "0198f2b1-0000-7000-8000-000000000021".to_owned(),
            resource: Subject::parse(resource).expect("a destination"),
            permission: permission.to_owned(),
            selector: "plane/control/*".to_owned(),
        }
    }

    fn source_ref(name: &str) -> SourceRef {
        SourceRef {
            tenant: Tenant::Platform,
            name: name.to_owned(),
        }
    }

    /// `mario`, of two sources, with `assignments`.
    fn mario(assignments: Vec<Assignment>) -> Identity {
        let identifier = Subject::parse(&format!("{POOL}/identity/mario")).expect("a key");
        Identity {
            tenant: Tenant::Platform,
            name: "mario".to_owned(),
            r#type: crate::identities::test_type(&identifier),
            identifier,
            subject: None,
            sources: vec![source_ref("acme-ca"), source_ref("acme-idp")],
            state: IdentityState::Active,
            description: String::new(),
            assignments,
            created_at: 1,
            updated_at: 1,
        }
    }

    fn changed(after: Option<Identity>) -> Mutation {
        let mario = mario(Vec::new());
        Mutation::Identity {
            identity: mario.reference(),
            identifier: mario.identifier,
            r#type: mario.r#type,
            after: after.map(Box::new),
            moved: None,
            move_ended: false,
        }
    }

    /// `held` written, then what `mutation` takes of it: what is left, and what became of it.
    fn taken(state: &State, held: &Identity, mutation: Mutation) -> (Identity, Taken) {
        apply(state, changed(Some(held.clone())), 2).expect("held by the snapshot");
        let taken = take(state, mutation, 9).expect("taken");
        let left = state.identities.get(&held.reference()).expect("read");
        (left.expect("never removed"), taken)
    }

    /// SEC-010, SEC-029: past the last number proved an identity only loses: suspended, or without
    /// the permission or the source a change took from it; never what the change gave it. One
    /// removed is suspended, so it stays the longest match and no shorter identity speaks for what
    /// it covers; one never held is not made.
    #[test]
    fn sec_010_past_what_is_proved_an_identity_only_loses() {
        let state = state("identity");
        let held = mario(vec![
            assignment(CONTROL, "control-admin"),
            assignment(CONTROL, "policy-reader"),
        ]);

        let mut suspended = held.clone();
        suspended.state = IdentityState::Suspended;
        let (left, whole) = taken(&state, &held, changed(Some(suspended)));
        assert_eq!(left.state, IdentityState::Suspended);
        assert_eq!(left.assignments, held.assignments);
        assert_eq!(whole, Taken::Applied(None));

        // One permission detached, one source taken, and one of each given.
        let mut after = held.clone();
        after.assignments.remove(0);
        after.assignments.push(assignment(CONTROL, "zone-admin"));
        after.sources = vec![source_ref("acme-idp"), source_ref("another-idp")];
        let (left, part) = taken(&state, &held, changed(Some(after)));
        assert_eq!(left.state, IdentityState::Active);
        assert_eq!(left.sources, [source_ref("acme-idp")]);
        assert_eq!(left.assignments, held.assignments[1..]);
        assert!(matches!(&part, Taken::Left(Some(note)) if note.contains("mario")));

        // Resumed: nothing is given back.
        let mut stopped = held.clone();
        stopped.state = IdentityState::Suspended;
        let (left, resumed) = taken(&state, &stopped, changed(Some(held.clone())));
        assert_eq!(left.state, IdentityState::Suspended);
        assert_eq!(resumed, Taken::Left(None));

        let (left, removed) = taken(&state, &held, changed(None));
        assert_eq!(left.state, IdentityState::Suspended);
        assert_eq!(left.identifier, held.identifier);
        assert!(matches!(&removed, Taken::Applied(Some(note)) if note.contains("suspended")));

        let never = Mutation::Identity {
            identity: IdentityRef {
                tenant: Tenant::Platform,
                name: "lucia".to_owned(),
            },
            identifier: Subject::parse(&format!("{POOL}/identity/lucia")).expect("a key"),
            r#type: held.r#type,
            after: Some(Box::new(Identity {
                name: "lucia".to_owned(),
                ..held.clone()
            })),
            moved: None,
            move_ended: false,
        };
        assert_eq!(take(&state, never, 9), Ok(Taken::Left(None)));
        assert_eq!(state.identities.all().expect("read").len(), 1);
    }

    /// SEC-029, SEC-033: a destination detached is not taken alone when a shorter one of the same
    /// identity would answer in its place, with more; nor is the last source. The identity is
    /// suspended instead, whole.
    #[test]
    fn sec_029_what_is_taken_past_what_is_proved_never_widens() {
        let state = state("widens");
        let shorter = "permguard://acme.com/global/eu-west-1/platform/control-plane/";
        let held = mario(vec![
            assignment(shorter, "control-admin"),
            assignment(CONTROL, "policy-reader"),
        ]);
        let mut detached = held.clone();
        detached.assignments.pop();
        let (left, taken_so) = taken(&state, &held, changed(Some(detached)));
        assert_eq!(left.state, IdentityState::Suspended);
        assert_eq!(left.assignments, held.assignments);
        assert!(matches!(&taken_so, Taken::Left(Some(note)) if note.contains("shorter")));

        // The shorter one detached widens nothing.
        let mut detached = held.clone();
        detached.assignments.remove(0);
        let (left, whole) = taken(&state, &held, changed(Some(detached)));
        assert_eq!(left.state, IdentityState::Active);
        assert_eq!(left.assignments, held.assignments[1..]);
        assert_eq!(whole, Taken::Applied(None));

        let mut replaced = held.clone();
        replaced.sources = vec![source_ref("another-idp")];
        let (left, _) = taken(&state, &held, changed(Some(replaced)));
        assert_eq!(left.state, IdentityState::Suspended);
        assert_eq!(left.sources, held.sources);
    }

    /// SEC-029: an identity made and suspended past the last number proved is written suspended,
    /// with nothing it was given, so no shorter one speaks for it; never in the place of another
    /// that holds its name, and never when it was left active. What a shorter identity
    /// or destination goes on giving where a longer one was made is said.
    #[test]
    fn sec_029_an_identity_suspended_and_never_held_is_the_longest_match_again() {
        let state = state("unheld");
        let lucia = |identifier: &str, state: IdentityState| Identity {
            name: "lucia".to_owned(),
            identifier: Subject::parse(identifier).expect("a key"),
            state,
            ..mario(vec![assignment(CONTROL, "control-admin")])
        };
        let recorded = |after: Identity| Mutation::Identity {
            identity: after.reference(),
            identifier: after.identifier.clone(),
            r#type: after.r#type,
            after: Some(Box::new(after)),
            moved: None,
            move_ended: false,
        };
        let everyone = Identity {
            name: "everyone".to_owned(),
            identifier: Subject::parse(&format!("{POOL}/")).expect("a prefix"),
            subject: None,
            ..mario(vec![assignment(CONTROL, "policy-reader")])
        };
        apply(&state, recorded(everyone.clone()), 2).expect("held by the snapshot");
        let key = format!("{POOL}/identity/lucia");
        let held = || state.identities.all().expect("read");

        // Left active: not made, and who speaks for it meanwhile is said.
        let made = take(&state, recorded(lucia(&key, IdentityState::Active)), 9);
        assert!(
            matches!(&made, Ok(Taken::Left(Some(note)))
                if note.contains("lucia") && note.contains("everyone")),
            "{made:?}"
        );
        assert_eq!(held().len(), 1);

        let suspended = recorded(lucia(&key, IdentityState::Suspended));
        let taken = take(&state, suspended.clone(), 9);
        assert!(
            matches!(&taken, Ok(Taken::Left(Some(note)))
                if note.contains("lucia") && note.contains("suspended")),
            "{taken:?}"
        );
        let left = state
            .identities
            .get(&lucia(&key, IdentityState::Suspended).reference())
            .expect("read")
            .expect("written");
        assert_eq!(
            (left.state, left.assignments.len(), &left.identifier),
            (
                IdentityState::Suspended,
                0,
                &Subject::parse(&key).expect("a key")
            )
        );
        // Run again, and resumed after: the same.
        let written = held();
        take(&state, suspended, 9).expect("taken");
        take(&state, recorded(lucia(&key, IdentityState::Active)), 9).expect("taken");
        assert_eq!(held(), written);

        // Its name is another key's, as when it was deleted and made again: nothing held is
        // replaced, and the key is refused under a free name, never served as `everyone`.
        for (key, name) in [
            ("another", "lucia-suspended"),
            ("third", "lucia-suspended-2"),
        ] {
            let key = format!("{POOL}/identity/{key}");
            let other = lucia(&key, IdentityState::Suspended);
            for run in ["first", "again"] {
                let taken = take(&state, recorded(other.clone()), 9);
                assert!(
                    matches!(&taken, Ok(Taken::Left(Some(note)))
                        if note.contains(name) && note.contains("suspended")),
                    "{run}: {taken:?}"
                );
            }
            let all = held();
            let asked = PermguardId::parse(&key).expect("an identifier");
            let speaks: Vec<_> = identities::longest_among(&all, &asked)
                .into_iter()
                .map(|held| (held.name.as_str(), held.state, held.assignments.len()))
                .collect();
            assert_eq!(speaks, [(name, IdentityState::Suspended, 0)]);
        }
        assert_eq!(held().len(), written.len() + 2);
        assert!(written.iter().all(|identity| held().contains(identity)));

        // A longer destination added narrowed what the shorter one gives toward it.
        let shorter = "permguard://acme.com/global/eu-west-1/platform/control-plane/";
        let mut wide = everyone;
        wide.assignments = vec![assignment(shorter, "control-admin")];
        apply(&state, recorded(wide.clone()), 9).expect("written");
        let mut added = wide.clone();
        added.assignments.push(assignment(CONTROL, "policy-reader"));
        let taken = take(&state, recorded(added), 9);
        assert!(
            matches!(&taken, Ok(Taken::Left(Some(note)))
                if note.contains(CONTROL) && note.contains(shorter)),
            "{taken:?}"
        );
        assert!(held().contains(&wide));
    }

    /// SEC-029 and Restore and clone: the key is what a suspension refuses. One recorded past the
    /// last number proved, of an identity the snapshot does not hold, suspends the one that holds
    /// that key under another name, and nothing it was given goes with it.
    #[test]
    fn sec_029_a_suspended_key_is_refused_whoever_holds_it() {
        let state = state("same-key");
        let held = mario(vec![assignment(CONTROL, "control-admin")]);
        apply(&state, changed(Some(held.clone())), 2).expect("held by the snapshot");
        let suspended = |assignments, identities| {
            let after = Identity {
                name: "another".to_owned(),
                state: IdentityState::Suspended,
                assignments,
                ..held.clone()
            };
            let mutation = Mutation::Identity {
                identity: after.reference(),
                identifier: after.identifier.clone(),
                r#type: after.r#type,
                after: Some(Box::new(after)),
                moved: None,
                move_ended: false,
            };
            let taken = take(&state, mutation, 9).expect("taken");
            let mut all = state.identities.all().expect("read");
            assert_eq!(all.len(), identities, "no other is made");
            all.retain(|identity| identity.identifier == held.identifier);
            (all.remove(0), taken)
        };
        let left = Identity {
            state: IdentityState::Suspended,
            updated_at: 9,
            ..held.clone()
        };
        let named = |note: &Option<String>| {
            let note = note.as_deref().unwrap_or_default();
            note.contains("mario is suspended") && note.contains("another")
        };
        let (taken, whole) = suspended(Vec::new(), 1);
        assert_eq!(taken, left);
        assert!(
            matches!(&whole, Taken::Applied(note) if named(note)),
            "{whole:?}"
        );
        // Run again, or with what it was given: the same, and the number is left where some was.
        let (taken, part) = suspended(vec![assignment(CONTROL, "policy-reader")], 1);
        assert_eq!(taken, left);
        assert!(
            matches!(&part, Taken::Left(note) if named(note)),
            "{part:?}"
        );

        // Its name held by another key hides no holder of its own, and stays as it is.
        apply(&state, changed(Some(held.clone())), 10).expect("active again");
        let namesake = Identity {
            name: "another".to_owned(),
            identifier: Subject::parse(&format!("{POOL}/identity/another")).expect("a key"),
            ..held.clone()
        };
        let added = Mutation::Identity {
            identity: namesake.reference(),
            identifier: namesake.identifier.clone(),
            r#type: namesake.r#type,
            after: Some(Box::new(namesake.clone())),
            moved: None,
            move_ended: false,
        };
        apply(&state, added, 10).expect("held by the snapshot");
        let (taken, whole) = suspended(Vec::new(), 2);
        assert_eq!(taken, left);
        assert!(
            matches!(&whole, Taken::Applied(note) if named(note)),
            "{whole:?}"
        );
        let all = state.identities.all().expect("read");
        assert!(all.contains(&namesake), "{all:?}");
    }

    /// The change of an identity from `before` to `after`, as `restore reconcile` decodes its record.
    fn recorded(before: Option<&Identity>, after: Option<&Identity>) -> Mutation {
        let named = after.or(before).expect("an identity");
        let mut facts = serde_json::json!({
            "tenant": named.tenant.to_string(), "name": named.name,
            "identifier": named.identifier.to_string(),
        });
        for (fact, identity) in [("before", before), ("after", after)] {
            if let Some(identity) = identity {
                facts[fact] = serde_json::to_string(identity).expect("text").into();
            }
        }
        decoded(&facts)
    }

    fn decoded(facts: &serde_json::Value) -> Mutation {
        let mut registry = permguard_core::security::MutationRegistry::default();
        crate::security::register(&mut registry).expect("registered");
        let identities = crate::security::IDENTITIES;
        let decoded = registry.decode(identities, 1, facts.to_string().as_bytes());
        decoded.expect("decoded")
    }

    /// `name`, of `type`, with the key of `mario`.
    fn sharing(name: &str, r#type: TenantType, state: IdentityState) -> Identity {
        Identity {
            name: name.to_owned(),
            r#type: Some(r#type),
            state,
            ..mario(vec![assignment(CONTROL, "policy-reader")])
        }
    }

    /// The identities `state` holds, by name, each with its state.
    fn standing(state: &State) -> Vec<(String, IdentityState)> {
        let mut all: Vec<_> = state
            .identities
            .all()
            .expect("read")
            .into_iter()
            .map(|identity| (identity.name, identity.state))
            .collect();
        all.sort_by(|a, b| a.0.cmp(&b.0));
        all
    }

    /// D-015, SEC-029 and Restore and clone: two identities of `platform` may share a key, one per
    /// type. A suspension of one never held suspends the holder of its type alone; where none is, it is
    /// written suspended itself, never in the place of the one of the other type.
    #[test]
    fn sec_029_a_suspension_reaches_the_identity_of_its_type_alone() {
        use IdentityState::{Active, Suspended};
        use TenantType::{Administration, Application};

        let refused = sharing("admin2", Administration, Suspended);
        let created = sharing("admin2", Administration, Active);
        let of = |name: &str, state| (name.to_owned(), state);
        let application = sharing("app-ci", Application, Active);

        let state = state("suspended-alone");
        apply(&state, recorded(None, Some(&application)), 2).expect("held");
        assert_eq!(
            take(&state, recorded(None, Some(&created)), 9),
            Ok(Taken::Left(None))
        );
        let taken = take(&state, recorded(Some(&created), Some(&refused)), 9);
        assert!(
            matches!(&taken, Ok(Taken::Left(Some(note))) if note.contains("admin2 is written")),
            "{taken:?}"
        );
        let held = [of("admin2", Suspended), of("app-ci", Active)];
        assert_eq!(standing(&state), held);

        // The one of its type is held under another name.
        let state = self::state("suspended-its-type");
        for held in [&application, &sharing("zed-admin", Administration, Active)] {
            apply(&state, recorded(None, Some(held)), 2).expect("held");
        }
        let taken = take(&state, recorded(None, Some(&created)), 9);
        assert!(
            matches!(&taken, Ok(Taken::Left(Some(note))) if note.contains("served as platform/zed-admin")),
            "{taken:?}"
        );
        let taken = take(&state, recorded(Some(&created), Some(&refused)), 9);
        assert!(
            matches!(&taken, Ok(Taken::Left(Some(note))) if note.contains("zed-admin is suspended")),
            "{taken:?}"
        );
        let held = [of("app-ci", Active), of("zed-admin", Suspended)];
        assert_eq!(standing(&state), held);
        // Refused already, the holder serves nothing: nothing is said of it.
        assert_eq!(
            take(&state, recorded(None, Some(&created)), 9),
            Ok(Taken::Left(None))
        );
    }

    /// The same where the name is held by the identity of the other type: it is another identity,
    /// neither suspended nor replaced, and the refused one stands beside it under a free name.
    #[test]
    fn sec_029_a_suspension_never_takes_the_place_of_a_namesake_of_the_other_type() {
        let state = state("namesake");
        let held = sharing("ci", TenantType::Application, IdentityState::Active);
        apply(&state, recorded(None, Some(&held)), 2).expect("held");
        let refused = sharing("ci", TenantType::Administration, IdentityState::Suspended);
        let removed = take(&state, recorded(Some(&refused), None), 9);
        assert_eq!(removed, Ok(Taken::Applied(None)));
        assert_eq!(
            state.identities.all().expect("read"),
            std::slice::from_ref(&held)
        );
        let taken = take(&state, recorded(None, Some(&refused)), 9);
        assert!(
            matches!(&taken, Ok(Taken::Left(Some(note))) if note.contains("platform/ci-suspended")),
            "{taken:?}"
        );
        let left = [
            ("ci".to_owned(), IdentityState::Active),
            ("ci-suspended".to_owned(), IdentityState::Suspended),
        ];
        assert_eq!(standing(&state), left);
        assert!(state.identities.all().expect("read").contains(&held));
    }

    /// A free name is a name: cut to its longest, and of the identity's tenant alone.
    #[test]
    fn a_suspended_identity_takes_a_name_that_is_free_and_valid() {
        let named = |name: &str| sharing(name, TenantType::Application, IdentityState::Active);
        let asked = |name: &str| named(name).reference();
        let long = "a".repeat(MAX_NAME);
        assert_eq!(free_name(&[], &asked("ci")), "ci");
        let mut all = vec![named(&long)];
        for _ in 0..12 {
            let free = free_name(&all, &asked(&long));
            identities::check_name(&free).expect("a valid name");
            assert_eq!(free.len(), MAX_NAME, "{free}");
            assert!(all.iter().all(|held| held.name != free), "{free}");
            all.push(named(&free));
        }
        let elsewhere = Identity {
            tenant: Tenant::parse("1048293746102938").expect("a tenant"),
            ..named("ci")
        };
        assert_eq!(free_name(&[elsewhere], &asked("ci")), "ci");
    }

    /// SEC-029 and Restore and clone: a removal refuses the key too. One recorded past the last number
    /// proved, of an identity the snapshot does not hold, suspends the holder of its type, and names
    /// it; every holder where its record does not say the type. Where none holds the key, nothing is
    /// left to do.
    #[test]
    fn sec_029_a_removed_key_is_refused_whoever_holds_it() {
        use IdentityState::{Active, Suspended};
        use TenantType::{Administration, Application};

        let held = |name: &str, holders: &[&Identity]| {
            let state = state(name);
            for holder in holders {
                apply(&state, recorded(None, Some(holder)), 2).expect("held");
            }
            state
        };
        let of = |name: &str, state| (name.to_owned(), state);
        let names = |taken: &Result<Taken, String>, holders: &[&str]| {
            let Ok(Taken::Applied(Some(note))) = taken else {
                return false;
            };
            note.contains("platform/b")
                && note.matches("is suspended").count() == holders.len()
                && holders
                    .iter()
                    .all(|name| note.contains(&format!("platform/{name} is suspended")))
        };
        let a = sharing("a", Administration, Active);
        let b = sharing("b", Administration, Active);
        let application = sharing("app-ci", Application, Active);
        let removed = recorded(Some(&b), None);

        let state = held("removed", &[&a]);
        let taken = take(&state, removed.clone(), 9);
        assert!(names(&taken, &["a"]), "{taken:?}");
        assert_eq!(standing(&state), [of("a", Suspended)]);
        assert_eq!(take(&state, removed.clone(), 9), taken, "run again");
        // The end of the move the removal carried with it is not applied.
        let mut ended = removed.clone();
        if let Mutation::Identity { move_ended, .. } = &mut ended {
            *move_ended = true;
        }
        let taken = take(&state, ended, 9);
        assert!(matches!(&taken, Ok(Taken::Left(Some(_)))), "{taken:?}");

        let state = held("removed-its-type", &[&a, &application]);
        let taken = take(&state, removed.clone(), 9);
        assert!(names(&taken, &["a"]), "{taken:?}");
        let left = [of("a", Suspended), of("app-ci", Active)];
        assert_eq!(standing(&state), left);

        let state = held("removed-the-other-type", &[&application]);
        assert_eq!(take(&state, removed, 9), Ok(Taken::Applied(None)));
        assert_eq!(standing(&state), [of("app-ci", Active)]);

        for before in [None, Some("{}"), Some("not JSON")] {
            let mut facts = serde_json::json!({
                "tenant": "platform", "name": "b", "identifier": b.identifier.to_string(),
            });
            if let Some(before) = before {
                facts["before"] = before.into();
            }
            let state = held("removed-untyped", &[&a, &application]);
            let taken = take(&state, decoded(&facts), 9);
            assert!(names(&taken, &["a", "app-ci"]), "{before:?}: {taken:?}");
            assert!(matches!(&taken, Ok(Taken::Applied(Some(note))) if note.contains("no type")));
            let left = [of("a", Suspended), of("app-ci", Suspended)];
            assert_eq!(standing(&state), left, "{before:?}");
            // Proved, it is written as it was: the identity it names, held no more, and no other.
            let state = held("removed-untyped", &[&a, &application, &b]);
            apply(&state, decoded(&facts), 9).expect("applied");
            let left = [of("a", Active), of("app-ci", Active)];
            assert_eq!(standing(&state), left, "{before:?}");
        }
    }

    /// SEC-013: material dropped, for what was read past the last number proved is not applied, or
    /// for a CRL's bytes no record carries, keeps the version it had reached: an older bundle or
    /// CRL is refused, and the current one taken.
    #[test]
    fn sec_013_material_dropped_keeps_the_version_nothing_older_is_taken_under() {
        use crate::authority::merged;
        use crate::fetcher::Read;
        use crate::identity_sources::settings::Material;
        use crate::identity_sources::{SPIFFE, X509, from_recorded, recorded};
        use permguard_host_core::x509::testing::Ca;

        const CRL: &str = "https://pki.acme.com/acme.crl";
        const BUNDLE: &str = "https://spire.acme.com/bundle";
        let ca = Ca::new("acme CA", None);
        let source = |kind: &str, settings: serde_json::Value, material: Material| {
            let serde_json::Value::Object(settings) = settings else {
                unreachable!("an object")
            };
            IdentitySource {
                tenant: Tenant::Platform,
                name: format!("acme-{kind}"),
                r#type: crate::identity_sources::test_type(Tenant::Platform),
                kind: kind.to_owned(),
                state: SourceState::Active,
                settings,
                material: material.kept().expect("material"),
            }
        };
        let as_recorded = |source: &IdentitySource| {
            let text = recorded(source).expect("recorded");
            Mutation::IdentitySource(from_recorded(text.as_bytes()).expect("read"))
        };
        // Each issued once: a signature is never the same twice.
        let issued = [2022, 2024, 2026].map(|year| (year, ca.crl_pem_between(&[], year, 2040)));
        let crl = |year: i32| {
            let mut issued = issued.iter();
            let found = issued.find(|(at, _)| *at == year);
            found.expect("issued").1.clone()
        };
        let der = |pem: &str| permguard_host_core::x509::pem_crl(pem).expect("a CRL");
        let x509 = |year: i32| {
            source(
                X509,
                serde_json::json!({
                    "anchor": { "pem": ca.pem() }, "crl": [{ "url": CRL }], "map": [],
                }),
                Material {
                    crls: [(CRL.to_owned(), crl(year))].into(),
                    ..Material::default()
                },
            )
        };
        let spiffe = |sequence: u64| {
            source(
                SPIFFE,
                serde_json::json!({
                    "trust_domain": "acme.com", "bundle": { "url": BUNDLE }, "map": [],
                }),
                Material {
                    bundle_at: Some(5),
                    roots: vec![ca.pem()],
                    sequence: Some(sequence),
                    ..Material::default()
                },
            )
        };
        let bundle = |sequence: u64| {
            let text =
                permguard_host_core::spiffe::testing::bundle_json(&[ca.der()], sequence, 300);
            Read::Bundle(
                permguard_host_core::spiffe::Bundle::parse(text.as_bytes()).expect("a bundle"),
            )
        };
        let left = |state: &State, source: &IdentitySource| {
            let left = state.identity_sources.get(&source.reference());
            left.expect("read").expect("held")
        };

        // Either may hold the newer: the snapshot, or what was read past it.
        for (tag, held, past) in [("newer", 2022, 2024), ("older", 2024, 2022)] {
            let state = state(&format!("floor-{tag}"));
            apply(&state, Mutation::IdentitySource(x509(held)), 2).expect("held");
            for _ in 0..2 {
                take(&state, as_recorded(&x509(past)), 9).expect("taken");
            }
            let source = left(&state, &x509(held));
            assert!(Material::of(&source).expect("reads").crls.is_empty());
            let read = |year: i32| merged(&source, CRL, &Read::Crl(der(&crl(year))), 10);
            let older = read(2022).expect_err("older");
            assert!(older.contains("never goes back"), "{older}");
            for year in [2024, 2026] {
                let material = read(year).expect("taken").expect("changed");
                assert_eq!(material.crls.get(CRL), Some(&crl(year)));
                assert!(material.crl_floors.is_empty(), "the CRL held says it");
            }

            apply(&state, Mutation::IdentitySource(spiffe(held as u64)), 2).expect("held");
            for _ in 0..2 {
                take(&state, as_recorded(&spiffe(past as u64)), 9).expect("taken");
            }
            let source = left(&state, &spiffe(held as u64));
            assert!(Material::of(&source).expect("reads").roots.is_empty());
            let read = |sequence: u64| merged(&source, BUNDLE, &bundle(sequence), 10);
            let older = read(2023).expect_err("older");
            assert!(older.contains("never goes back"), "{older}");
            for sequence in [2024, 2025] {
                let material = read(sequence).expect("taken").expect("changed");
                assert_eq!(material.sequence, Some(sequence));
                assert_eq!(material.roots, vec![ca.pem()]);
            }
        }

        // Proved, a CRL read past the snapshot has no bytes to take back.
        let state = state("floor-proved");
        apply(&state, Mutation::IdentitySource(x509(2022)), 2).expect("held");
        apply(&state, as_recorded(&x509(2024)), 9).expect("applied");
        let source = left(&state, &x509(2022));
        let read = |year: i32| merged(&source, CRL, &Read::Crl(der(&crl(year))), 10);
        assert!(read(2022).is_err());
        assert!(read(2024).expect("taken").is_some());
    }

    /// SEC-010: past the last number proved an Identity Source is only disabled or retired; one
    /// whose settings changed is disabled, since what was taken out of them is not said, and one
    /// whose material changed proves nothing until it is read again. A source enabled or made is
    /// not. A revocation is applied whole, a succession never.
    #[test]
    fn sec_010_past_what_is_proved_a_source_only_vouches_for_less() {
        let state = state("source");
        let source = |state: SourceState| IdentitySource {
            tenant: Tenant::Platform,
            name: "acme-idp".to_owned(),
            r#type: crate::identity_sources::test_type(Tenant::Platform),
            kind: OIDC.to_owned(),
            state,
            settings: Settings::new(),
            material: Some(serde_json::json!({ "keys": ["one", "two"] })),
        };
        let taken = |held: &IdentitySource, after: IdentitySource| {
            let written = Mutation::IdentitySource(held.clone());
            apply(&state, written, 2).expect("held by the snapshot");
            let taken = take(&state, Mutation::IdentitySource(after), 9).expect("taken");
            let left = state.identity_sources.get(&held.reference());
            (left.expect("read").expect("never removed"), taken)
        };
        let active = source(SourceState::Active);
        for ended in [SourceState::Disabled, SourceState::Retired] {
            let (left, whole) = taken(&active, source(ended));
            assert_eq!((left.state, whole), (ended, Taken::Applied(None)));
        }
        let (left, enabled) = taken(&source(SourceState::Disabled), active.clone());
        assert_eq!(
            (left.state, enabled),
            (SourceState::Disabled, Taken::Left(None))
        );

        let mut set = active.clone();
        set.settings
            .insert("audience".to_owned(), "another".to_owned().into());
        let (left, so) = taken(&active, set);
        assert_eq!(left.state, SourceState::Disabled);
        assert_eq!(left.settings, active.settings, "nothing of the new ones");
        assert!(matches!(&so, Taken::Left(Some(note)) if note.contains("disabled")));

        let mut read = active.clone();
        read.material = Some(serde_json::json!({ "keys": ["two", "three"] }));
        let (left, so) = taken(&active, read);
        assert_eq!(
            (left.state, left.material.is_none()),
            (SourceState::Active, true)
        );
        assert!(matches!(&so, Taken::Left(Some(note)) if note.contains("read again")));

        let mut never = active.clone();
        never.name = "another-idp".to_owned();
        let never = Mutation::IdentitySource(never);
        assert_eq!(take(&state, never, 9), Ok(Taken::Left(None)));
        assert_eq!(state.identity_sources.all().expect("read").len(), 1);

        let revoked = Mutation::Revocation(Revocation::Host {
            identifier: permguard_core::identifier::PermguardId::parse(
                "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf",
            )
            .expect("a Host"),
            at: 7,
        });
        assert_eq!(take(&state, revoked, 9), Ok(Taken::Applied(None)));
        assert_eq!(state.revocations.all().expect("read").len(), 1);
    }
}
