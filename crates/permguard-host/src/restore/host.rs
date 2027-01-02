// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's own space at `restore reconcile` (`req1-iam-community.md` Restore and clone, Who the
//! server is, Keys): the security mutations it numbers, as their records carry them, and what
//! of them a replay writes back into a restored Host.
//!
//! | Mutation                                   | Record                             | Replayed                                    |
//! | ------------------------------------------ | ---------------------------------- | ------------------------------------------- |
//! | `host authority trust` (`identity.admin`)  | `host.authority.recorded`          | the fingerprint trusted, with its issuer    |
//! | a key revoked (`keys.admin`)               | `host.keys.revocation.recorded`    | the key revoked in its ring, as recorded    |
//! | `host spaces remove`, offline              | `host.spaces.removal.recorded`     | the space removed again, registry and data, and what it had published held |
//! | a ring rotated, the identity rotated or reset | their numbered outcome records  | never: no trail holds a private half; named unreplayable, the operator rotates again |
//!
//! The Host's own space starts ready after a `dr`: only an Authority or a Control Plane waits on
//! reconcile. Its records are still replayed whenever reconcile runs, from the number a `dr`
//! marker records of it.

use std::sync::Arc;

use permguard_core::audit::Fact;
use permguard_core::security::{SecuritySeq, Taken};
use serde::{Deserialize, Serialize};

use crate::audit::record::FactValue;
use crate::audit::trail::{self, TrailStore};
use crate::authz::held::HeldStore;
use crate::keys::ring::Ring;
use crate::operations::mutation::Applying;
use crate::spaces::Floors;
use permguard_host_core::ids::PlaneId;

/// An Authority Plane's Host identity an operator confirmed (`host authority trust`), whole.
pub const TRUSTED: &str = "host.authority.recorded";
/// A key of a ring revoked under `keys.admin`, whole.
pub const REVOKED: &str = "host.keys.revocation.recorded";
/// A space removed from the Host's registry, with its files or rows, whole.
pub const SPACE_REMOVED: &str = "host.spaces.removal.recorded";
/// The numbered mutations of the Host's space no trail can replay: each makes a private half the
/// Host alone ever held.
pub const UNREPLAYABLE: [&str; 3] = [
    crate::keys::ring::AUDIT_ROTATED,
    crate::identity::AUDIT_ROTATED,
    crate::identity::reset::AUDIT_RESET,
];

/// A security mutation of the Host's own space, as its record replays it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum Mutation {
    /// The Authority Plane's Host identity trusted from then on, under `issuer`.
    Trusted { identity: String, issuer: String },
    /// `kid` of `ring` revoked, why and since when its compromise is known.
    Revoked {
        ring: String,
        kid: String,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        compromised_at: Option<u64>,
    },
    /// The space `plane_id`, running `identifier`, removed from the Host's registry with its
    /// files or rows (`permguard host spaces remove`), and the highest numbers it had `published`,
    /// as [`Floors::to_json`] writes them: none when it had published nothing, and in a record of
    /// 0.4.4.
    SpaceRemoved {
        plane_id: String,
        identifier: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        published: Option<String>,
    },
}

impl Mutation {
    fn action(&self) -> &'static str {
        match self {
            Self::Trusted { .. } => TRUSTED,
            Self::Revoked { .. } => REVOKED,
            Self::SpaceRemoved { .. } => SPACE_REMOVED,
        }
    }

    /// Its record's facts, with the place `seq` of the Host's space.
    pub fn event<'a>(
        &'a self,
        subject: permguard_core::Subject<'a>,
        space: &'a str,
        seq: SecuritySeq,
    ) -> (permguard_core::AuditEvent<'a>, Vec<(&'a str, Fact<'a>)>) {
        let mut facts = vec![
            ("plane_id", Fact::Text(space)),
            ("security_epoch", Fact::Uint(seq.epoch())),
            ("security_number", Fact::Uint(seq.number())),
        ];
        match self {
            Self::Trusted { identity, issuer } => {
                facts.push(("identity", Fact::Text(identity)));
                facts.push(("issuer", Fact::Text(issuer)));
            }
            Self::Revoked {
                ring,
                kid,
                reason,
                compromised_at,
            } => {
                facts.push(("ring", Fact::Text(ring)));
                facts.push(("kid", Fact::Text(kid)));
                facts.push(("reason", Fact::Text(reason)));
                if let Some(at) = compromised_at {
                    facts.push(("compromised_at", Fact::Uint(*at)));
                }
            }
            Self::SpaceRemoved {
                plane_id,
                identifier,
                published,
            } => {
                facts.push(("removed", Fact::Text(plane_id)));
                facts.push(("identifier", Fact::Text(identifier)));
                if let Some(published) = published {
                    facts.push(("published", Fact::Text(published)));
                }
            }
        }
        (
            permguard_core::AuditEvent::new(self.action(), subject)
                .with_outcome(permguard_core::AuditOutcome::Ok),
            facts,
        )
    }
}

/// Records `mutation` with the number `seq` of the Host's space, from inside the operation that
/// makes it, through `engine`, as `subject` made it.
pub fn record(
    engine: &dyn crate::operations::mutation::Engine,
    applying: &Applying<'_>,
    subject: permguard_core::Subject<'_>,
    seq: SecuritySeq,
    mutation: &Mutation,
) -> Result<(), String> {
    let space = PlaneId::HOST.to_string();
    let (event, facts) = mutation.event(subject, &space, seq);
    engine.project(
        &event
            .in_operation(
                applying.operation_id().as_bytes(),
                permguard_core::AuditPhase::Intent,
            )
            .with_facts(&facts),
    )
}

/// The space whose removal the operation `operation_id` recorded in `trail`, the Host's `security`
/// trail, by its plane id; `None` when it recorded none.
pub fn space_removed_by(
    trail: &dyn TrailStore,
    operation_id: &permguard_host_core::ids::OperationId,
) -> Result<Option<PlaneId>, String> {
    // The newest day first: an operation left open is the last one the Host began.
    for day in trail::days(trail)
        .map_err(|error| error.to_string())?
        .iter()
        .rev()
    {
        for record in trail::read_written(trail, day).map_err(|error| error.to_string())? {
            if record.action == SPACE_REMOVED
                && record.operation_id.as_ref() == Some(operation_id.as_bytes())
                && let Some(FactValue::Text(removed)) = record.facts.get("removed")
            {
                return PlaneId::parse(removed).map(Some).ok_or_else(|| {
                    format!("the record of a space removed names no plane id: `{removed}`")
                });
            }
        }
    }
    Ok(None)
}

fn decode_trusted(record: &[u8]) -> Result<Mutation, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Facts {
        identity: String,
        issuer: String,
    }
    let read: Facts = serde_json::from_slice(record)
        .map_err(|error| format!("a trust record's facts: {error}"))?;
    crate::authz::authority::check_fingerprint(&read.identity)?;
    if read.issuer.is_empty() {
        return Err("a trust record names no issuer".to_owned());
    }
    Ok(Mutation::Trusted {
        identity: read.identity,
        issuer: read.issuer,
    })
}

fn decode_revoked(record: &[u8]) -> Result<Mutation, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Facts {
        ring: String,
        kid: String,
        reason: String,
        #[serde(default)]
        compromised_at: Option<u64>,
    }
    let read: Facts = serde_json::from_slice(record)
        .map_err(|error| format!("a revocation record's facts: {error}"))?;
    let named = permguard_objects::crypto::thumbprint::split_kid(&read.kid)
        .ok_or_else(|| format!("`{}` is not a kid", read.kid))?;
    if named.0 != read.ring {
        return Err(format!("`{}` is not a key of `{}`", read.kid, read.ring));
    }
    if read.reason.is_empty() {
        return Err("a revocation names no reason".to_owned());
    }
    Ok(Mutation::Revoked {
        ring: read.ring,
        kid: read.kid,
        reason: read.reason,
        compromised_at: read.compromised_at,
    })
}

fn decode_space_removed(record: &[u8]) -> Result<Mutation, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Facts {
        removed: String,
        identifier: String,
        #[serde(default)]
        published: Option<String>,
    }
    let read: Facts = serde_json::from_slice(record)
        .map_err(|error| format!("a space removal's facts: {error}"))?;
    let plane_id = PlaneId::parse(&read.removed)
        .filter(|plane_id| *plane_id != PlaneId::HOST)
        .ok_or_else(|| format!("`{}` is not a space's plane id", read.removed))?;
    permguard_core::identifier::PermguardId::parse(&read.identifier)
        .map_err(|error| format!("a space removal names `{}`: {error}", read.identifier))?;
    if let Some(published) = &read.published {
        Floors::from_json(published)
            .map_err(|error| format!("what a space removed had published: {error}"))?;
    }
    Ok(Mutation::SpaceRemoved {
        plane_id: plane_id.to_string(),
        identifier: read.identifier,
        published: read.published,
    })
}

/// Registers the Host's replayable security mutation types in `registry`.
pub fn register(
    registry: &mut permguard_core::security::MutationRegistry<Mutation>,
) -> Result<(), permguard_core::security::RegistryError> {
    use permguard_core::security::MutationType;
    registry.register(MutationType {
        name: TRUSTED,
        version: 1,
        decode: decode_trusted,
    })?;
    registry.register(MutationType {
        name: REVOKED,
        version: 1,
        decode: decode_revoked,
    })?;
    registry.register(MutationType {
        name: SPACE_REMOVED,
        version: 1,
        decode: decode_space_removed,
    })
}

/// Removes a space of a restored Host, registry, files and rows, and holds from then on what the
/// record of its removal says it had published; answers whether the Host held the space.
pub type RemoveSpace = dyn Fn(PlaneId, &Floors) -> Result<bool, String> + Send + Sync;

/// The restored Host a replay writes: what it holds of the Authority Plane, its rings, and what
/// removes one of its spaces.
pub struct State {
    pub held: Arc<dyn HeldStore>,
    pub rings: Vec<Arc<Ring>>,
    pub remove_space: Arc<RemoveSpace>,
}

/// Writes `mutation` back into `state`, inside the operation `applying` names. Each write states
/// the result: a fingerprint already trusted, a key already revoked, write nothing. A key the
/// restored ring never held, made by a rotation after the snapshot whose private half is lost
/// with the Host, has nothing left to revoke: answered so, as a note.
pub fn apply(
    state: &State,
    applying: &Applying<'_>,
    mutation: &Mutation,
) -> Result<Option<String>, String> {
    match mutation {
        Mutation::SpaceRemoved {
            plane_id,
            identifier,
            published,
        } => {
            let removed = PlaneId::parse(plane_id)
                .ok_or_else(|| format!("`{plane_id}` is not a space's plane id"))?;
            let published = published
                .as_deref()
                .map(Floors::from_json)
                .transpose()?
                .unwrap_or_default();
            if (state.remove_space)(removed, &published)? {
                Ok(None)
            } else {
                Ok(Some(format!(
                    "the space {plane_id} ({identifier}): the restored Host holds it no longer, \
                     nothing to remove"
                )))
            }
        }
        Mutation::Trusted { identity, issuer } => {
            state
                .held
                .trust_identity(identity, issuer)
                .map_err(|error| format!("replaying a trusted identity: {error}"))?;
            Ok(None)
        }
        Mutation::Revoked {
            ring,
            kid,
            reason,
            compromised_at,
        } => {
            let Some(held) = state.rings.iter().find(|held| held.id() == ring) else {
                return Ok(Some(format!(
                    "`{kid}` of `{ring}`: the restored Host holds no such ring, nothing to revoke"
                )));
            };
            match held.check_revocable(kid) {
                Err(crate::keys::ring::RingError::Revoked(_)) => Ok(None),
                Err(crate::keys::ring::RingError::UnknownKey(_)) => Ok(Some(format!(
                    "`{kid}` of `{ring}`: made after the snapshot, the restored ring never held \
                     it, nothing to revoke"
                ))),
                Err(error) => Err(format!("replaying the revocation of `{kid}`: {error}")),
                Ok(epoch) => held
                    .revoke(applying, kid, reason, *compromised_at, epoch)
                    .map(|_| None)
                    .map_err(|error| format!("replaying the revocation of `{kid}`: {error}")),
            }
        }
    }
}

/// Applies to `state` what `mutation`, past the last number proved, takes away: a key revoked,
/// which nothing brings back. An Authority Plane's identity trusted gives, and a space removed
/// deletes what the restored Host holds: neither is applied.
pub fn take(state: &State, applying: &Applying<'_>, mutation: &Mutation) -> Result<Taken, String> {
    match mutation {
        Mutation::Revoked { .. } => apply(state, applying, mutation).map(Taken::Applied),
        Mutation::Trusted { .. } | Mutation::SpaceRemoved { .. } => Ok(Taken::Left(None)),
    }
}

#[cfg(test)]
mod tests;
