// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The audit engine (WP-3.5): every audit record the process writes, in a trail per
//! `(class, resource)` in the space that acted: the Host's own under `host/audit/trails/`, each
//! Plane's under `spaces/<plane_id>/audit/trails/`, every record naming its space's plane id.
//!
//! ```text
//! caller capability ─▶ registered action schema ─▶ Host attribution and resource
//!   ─▶ bounded facts ─▶ trail(class, resource): seq, previous, digest ─▶ the day file, flushed
//! ```
//!
//! | Class        | Append failure                                                          |
//! | ------------ | ----------------------------------------------------------------------- |
//! | `security`   | the caller is answered the failure: a mutation does not report success |
//! | `operations` | counted, logged and readiness degraded (`audit`); the operation goes on  |
//! | `access`     | a bounded queue; a full queue drops, counts, and a record marks the gap |
//!
//! The action's registration fixes its class, its component, its facts, its size limit and
//! whether it requires a phase: a caller names none of these, so none can be downgraded. An
//! unregistered action, an undeclared fact, a fact of the wrong type or shaped like a token or a
//! key, and a resource outside the action's root are refused before anything is appended.
//!
//! The engine sits behind the core [`AuditSink`], so every recorder and handle of the process
//! writes through it; it forwards each record to the sink `audit.destination` chose as well, the
//! log stream by default (owner decision of 2026-10-07).
//!
//! With a [`CheckpointSigner`] registered, every ended day of every trail is sealed by a signed
//! checkpoint (WP-3.7, owner decisions of 2026-10-11): when a record starts a new day, at each
//! [`Engine::sweep`] and on demand ([`Engine::checkpoint`]). The sweep runs at start and every
//! `audit.checkpoint_interval`, and checkpoints every trail each time, a trail with nothing new
//! with a silent checkpoint, so no trail is ever silent (`req1-iam-community.md` Audit Plane). A
//! checkpoint that cannot be signed leaves the record standing, is logged, degrades
//! `audit_checkpoint`, and is sealed at the next sweep. A registered [`CheckpointWitness`] is
//! asked to co-sign each checkpoint at the sweep and on demand, outside every trail's lock; an
//! unanswered witness degrades `audit_witness` and never holds a checkpoint back. Retention
//! deletes sealed days only, so without a signer nothing is deleted.

mod backlog;
pub mod checkpoint;
pub mod index;
pub mod lag;
pub mod order;
pub mod pseudonym;
pub mod query;
pub mod record;
pub mod ship;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod suite;
pub mod trail;
pub mod verify;
pub mod witness;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use permguard_core::Pseudonymizer;
use permguard_core::identifier::HostId;
use permguard_core::server::Health;
use permguard_core::{AuditError, AuditEvent, AuditSink, BoxFuture, Fact, Subject};
use permguard_objects::digest::Digest;

use crate::time::TimeGuard;
#[cfg(test)]
use permguard_host_core::storage::Dir;
#[cfg(test)]
use permguard_host_core::storage::volume::Volume;

use checkpoint::{CheckpointSigner, CheckpointWitness};
use pseudonym::ResourcePseudonyms;
use query::{CheckpointList, CursorKey, Page, Query, QueryError};
use record::{AuditRecord, FactValue};
#[cfg(test)]
use store::FileTrails;
use store::{Listed, Trails};
use trail::{Trail, Unsealed};

/// The directory below `host/`, and below each `spaces/<plane_id>/`, the trails live in.
pub const DIRECTORY: &str = permguard_host_core::areas::AUDIT;
/// The directory below [`DIRECTORY`] holding one directory per class.
pub const TRAILS: &str = "trails";
/// The capability the Host reports degraded when an `operations` record was lost.
pub const CAPABILITY: &str = "audit";
/// The capability the Host reports degraded while a checkpoint could not be sealed.
pub const CHECKPOINT_CAPABILITY: &str = "audit_checkpoint";
/// The capability the Host reports degraded while the registered witness does not answer.
pub const WITNESS_CAPABILITY: &str = "audit_witness";
/// How many `access` records may wait for the writer before new ones are dropped.
pub const ACCESS_QUEUE: usize = 4096;
/// The name the cursors of the audit queries are issued under on a backend other instances
/// share: of the root that backend keeps for them, and of the key derived from it (WP-28.6).
pub const QUERY_CURSORS: &str = "audit";

/// The resource roots the Host assigns: its own actions, and each Plane's.
pub const HOST: &str = "host";
pub const CONTROL: &str = "plane/control";
pub const DATA: &str = "plane/data";
pub const AUTHORITY: &str = "plane/authority";
/// The root of the space that acts, for an action the Host records for whichever of its spaces
/// does it, such as a coordinating space's registrations: a record of it names its space
/// (`in_space`) and is kept under that space's own Plane, `plane/<plane>`, in that space's trails,
/// never in another space's nor in the Host's own (`req1-iam-community.md` Audit Plane: "Kept apart
/// from each space's trail").
pub const SPACE: &str = "plane";

/// The action of a trail's handover record (`req1-iam-community.md` Changing the Audit Plane).
pub const HANDOVER: &str = "audit.handover";
/// The fact of a handover record naming the Audit Plane the trail was shipped to before.
pub const HANDOVER_AUDIT_PLANE: &str = "audit_plane";
/// The fact of a handover record naming the digest of the last checkpoint that Audit Plane
/// acknowledged.
pub const HANDOVER_CHECKPOINT: &str = "checkpoint";

/// An audit class and its failure policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Class {
    Security,
    Operations,
    Access,
}

impl Class {
    /// The name a trail and a record carry.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Operations => "operations",
            Self::Access => "access",
        }
    }

    /// The class named `name`.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "security" => Some(Self::Security),
            "operations" => Some(Self::Operations),
            "access" => Some(Self::Access),
            _ => None,
        }
    }
}

/// The type of one declared fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactType {
    /// Text of at most this many bytes.
    Text(usize),
    Uint,
    Bool,
}

/// One registered action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionSchema {
    /// `<domain>.<verb>`, more dots allowed.
    pub action: &'static str,
    pub class: Class,
    /// The resource root the Host assigns; a caller may only narrow below it.
    pub root: &'static str,
    /// Every fact a record of the action may carry.
    pub facts: &'static [(&'static str, FactType)],
    /// The largest encoded record.
    pub max_bytes: usize,
    /// Whether every record of the action names its operation and phase.
    pub phases: bool,
}

const fn action(action: &'static str, class: Class, root: &'static str) -> ActionSchema {
    ActionSchema {
        action,
        class,
        root,
        facts: &[],
        max_bytes: 8 * 1024,
        phases: false,
    }
}

/// A `security` action recorded at each phase of a mutation transaction (WP-3.6).
const fn mutation(action: &'static str, root: &'static str) -> ActionSchema {
    ActionSchema {
        phases: true,
        ..self::action(action, Class::Security, root)
    }
}

/// A security mutation a space numbers (`req1-iam-community.md` Restore and clone): its outcome
/// record carries the space and the number its `security_seq` gave it, the engine's to write.
const fn numbered(action: &'static str, root: &'static str) -> ActionSchema {
    ActionSchema {
        facts: &[
            ("plane_id", FactType::Text(36)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
        ],
        ..mutation(action, root)
    }
}

/// A mutation an operator may give a reason for, at most 256 bytes (BUG-0153).
const fn mutation_with_reason(action: &'static str, root: &'static str) -> ActionSchema {
    ActionSchema {
        facts: &[("reason", FactType::Text(256))],
        ..mutation(action, root)
    }
}

/// A token the Authority Plane issued (`2-security/8` Audit).
pub const AUDIT_TOKEN_ISSUED: &str = "authority.token.issued";
/// A token request the Authority Plane refused.
pub const AUDIT_TOKEN_REFUSED: &str = "authority.token.refused";
/// The tokens a start made what their identities say (`2-security/8` Stores): what a change of an
/// identity had left to do of its tokens when the process stopped.
pub const AUDIT_TOKENS_COMPLETED: &str = "authority.tokens.completed";
/// The bootstrap principal acting on a joined member (WP-12.4).
pub const AUDIT_AUTHZ_BOOTSTRAP: &str = "host.authz.bootstrap";
/// The Authority Plane's Host identity a Host trusts at first contact (`req1-iam-community.md`
/// Who the server is).
pub const AUDIT_AUTHORITY_FIRST_CONTACT: &str = "host.authority.first_contact";
/// An operator's plan to trust another Host identity of the Authority Plane, and its run
/// (`permguard host authority trust`).
pub const AUDIT_AUTHORITY_TRUST_PLANNED: &str = "host.authority.trust_planned";
pub const AUDIT_AUTHORITY_TRUSTED: &str = "host.authority.trusted";
/// A Platform Plane's document the Host follows, its digests before and after
/// (`req1-iam-community.md` Platform Plane, Refresh).
pub const AUDIT_PLATFORM_FOLLOWED: &str = "host.platform.followed";
/// A Platform Plane's document the Host does not follow, `platform_changed`, and why.
pub const AUDIT_PLATFORM_CHANGED: &str = "host.platform.changed";
/// A trail its Audit Plane keeps less of than it acknowledged to this Host, `audit_rollback`
/// (`req1-iam-community.md` Restore and clone): an Audit Plane restored from an older backup.
pub const AUDIT_ROLLBACK: &str = "host.audit.rollback";
/// A Host stopping gracefully ended the `audit.ship` sessions of its boot at its Audit Plane, so
/// the next boot registers at once (`req1-iam-community.md` Key registration).
pub const AUDIT_SHIP_CLOSED: &str = "host.audit.ship_closed";

/// never the token.
pub const AUTHZ_TOKEN: &str = "host.authz.token";
/// An Identity Source of the Authority Plane, whole, as a change left it.
pub const AUDIT_IDENTITY_SOURCE_RECORDED: &str = "authority.identity_sources.recorded";
/// An identity of the Authority Plane, whole before and after a change, its credentials by access
/// key and hash, never a secret, with the move it records.
pub const AUDIT_IDENTITY_RECORDED: &str = "authority.identities.recorded";
/// A revocation of the Authority Plane, whole: a Host, a key or a token, each a security mutation.
pub const AUDIT_REVOCATION_RECORDED: &str = "authority.revocation.recorded";
/// A succession of the partition's Audit or Inventory Plane the Authority Plane recorded, whole,
/// with its T, or a document read after a restore: each a security mutation
/// (`req1-iam-community.md` Changing the Audit Plane, step 4).
pub const AUDIT_SUCCESSION_RECORDED: &str = "authority.succession.recorded";

/// A trail the volume's index names, found gone when the Host started (BUG-0156).
pub const AUDIT_TRAIL_LOST: &str = "host.audit.trail_lost";

/// Every action the process records, with its class (owner decisions of 2026-10-07).
pub const REGISTRY: &[ActionSchema] = &[
    // The Host's lifecycle and services.
    action("server.start", Class::Operations, HOST),
    action("server.stop", Class::Operations, HOST),
    action("service.start", Class::Operations, HOST),
    action("service.stop", Class::Operations, HOST),
    // The Host's time guard (WP-2.12).
    action("host.clock_anomaly", Class::Security, HOST),
    action("host.clock_restored", Class::Security, HOST),
    // A space's credential near its end, then past it (`req1-iam-community.md` Run a Plane with
    // its credential).
    action(
        crate::credential::AUDIT_CREDENTIAL_EXPIRING,
        Class::Security,
        HOST,
    ),
    action(
        crate::credential::AUDIT_CREDENTIAL_EXPIRED,
        Class::Security,
        HOST,
    ),
    // The recovery principal's commitment, offline (`2-security/8` Authorization).
    mutation("host.bootstrap.committed", HOST),
    // The Authority Plane's identities, their credentials and their assignments, changed at
    // runtime or by `authority bootstrap`; a secret or a token is never a fact (`req1-iam-
    // community.md` Manage identities and permissions, Audit).
    mutation("authority.identities.created", AUTHORITY),
    mutation("authority.identities.updated", AUTHORITY),
    mutation("authority.identities.suspended", AUTHORITY),
    mutation("authority.identities.resumed", AUTHORITY),
    mutation("authority.identities.deleted", AUTHORITY),
    mutation("authority.identities.credential_created", AUTHORITY),
    mutation("authority.identities.credential_revoked", AUTHORITY),
    mutation("authority.identities.permissions_attached", AUTHORITY),
    mutation("authority.identities.permissions_detached", AUTHORITY),
    mutation("authority.identities.applied", AUTHORITY),
    mutation("authority.identities.bootstrapped", AUTHORITY),
    // An access token an administrator revoked.
    mutation("authority.token.revoked", AUTHORITY),
    // A Host revoked at the Authority Plane: its tokens end, and it gets none again.
    mutation("authority.host.revoked", AUTHORITY),
    // A revoked Host's credential keys a coordinator reported, denied (`keys.report`).
    mutation("authority.keys.reported", AUTHORITY),
    mutation("authority.platform.followed", AUTHORITY),
    // Every revocation of the Authority Plane, whole, with the space's `security_seq`, in the
    // trail of the tenant it is about, so `restore reconcile` replays it (`req1-iam-community.md`
    // Revocation, Restore and clone).
    ActionSchema {
        action: AUDIT_REVOCATION_RECORDED,
        class: Class::Security,
        root: AUTHORITY,
        facts: &[
            ("revocation", FactType::Text(16)),
            ("after", FactType::Text(4 * 1024)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
            ("part", FactType::Uint),
            ("parts", FactType::Uint),
        ],
        max_bytes: 16 * 1024,
        phases: true,
    },
    ActionSchema {
        action: AUDIT_SUCCESSION_RECORDED,
        class: Class::Security,
        root: AUTHORITY,
        facts: &[
            ("succession", FactType::Text(16)),
            ("after", FactType::Text(8 * 1024)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
            ("part", FactType::Uint),
            ("parts", FactType::Uint),
        ],
        max_bytes: 16 * 1024,
        phases: true,
    },
    // The Identity Sources, changed at runtime: each a security mutation, and the whole source
    // before and after it beside it, its certificates whole, so a replay rebuilds it
    // (`req1-iam-community.md` Register the CA as an Identity Source, Audit).
    mutation("authority.identity_sources.created", AUTHORITY),
    mutation("authority.identity_sources.updated", AUTHORITY),
    mutation("authority.identity_sources.disabled", AUTHORITY),
    mutation("authority.identity_sources.enabled", AUTHORITY),
    mutation("authority.identity_sources.retired", AUTHORITY),
    mutation("authority.identity_sources.deleted", AUTHORITY),
    mutation("authority.identity_sources.applied", AUTHORITY),
    // What the trust fetcher read for a source, a bundle or a CRL, stored as a change of the
    // sources (`req1-iam-community.md` The bundle: an endpoint or a fixed root, Lock).
    mutation("authority.identity_sources.fetched", AUTHORITY),
    // A change under `operations.dual_control` planned, and a second principal's approval of it
    // (`req1-iam-community.md` Trust the CA at the Authority Plane, Who).
    mutation("authority.plan.created", AUTHORITY),
    mutation("authority.plan.approved", AUTHORITY),
    ActionSchema {
        action: AUDIT_IDENTITY_SOURCE_RECORDED,
        class: Class::Security,
        root: AUTHORITY,
        facts: &[
            ("tenant", FactType::Text(64)),
            ("name", FactType::Text(64)),
            ("before", FactType::Text(30 * 1024)),
            ("after", FactType::Text(30 * 1024)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
            ("part", FactType::Uint),
            ("parts", FactType::Uint),
            ("plan_id", FactType::Text(64)),
            ("planned_by", FactType::Text(2048)),
            ("approved_by", FactType::Text(4096)),
            ("approved_at", FactType::Uint),
        ],
        max_bytes: 64 * 1024,
        phases: true,
    },
    // Each identity a change writes or removes, whole before and after, its credentials by access
    // key and hash, beside the change in the trail of the identity's tenant, with the move or the
    // barrier it records and the plan it ran under, so `restore reconcile` rebuilds it
    // (`req1-iam-community.md` Manage identities and permissions, Audit; Moving a Data Plane to
    // another cluster).
    ActionSchema {
        action: AUDIT_IDENTITY_RECORDED,
        class: Class::Security,
        root: AUTHORITY,
        facts: &[
            ("tenant", FactType::Text(64)),
            ("name", FactType::Text(64)),
            ("identifier", FactType::Text(2048)),
            ("before", FactType::Text(28 * 1024)),
            ("after", FactType::Text(28 * 1024)),
            ("moved_from", FactType::Text(2048)),
            ("moved_at", FactType::Uint),
            ("move_ended", FactType::Bool),
            ("barrier", FactType::Text(16)),
            ("expire_after", FactType::Uint),
            ("max_session", FactType::Uint),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
            ("part", FactType::Uint),
            ("parts", FactType::Uint),
            ("plan_id", FactType::Text(64)),
            ("planned_by", FactType::Text(2048)),
            ("approved_by", FactType::Text(4096)),
            ("approved_at", FactType::Uint),
        ],
        max_bytes: 64 * 1024,
        phases: true,
    },
    // The token endpoint: every token issued and every request refused. Never a token or a
    // secret: who, for what, and why not.
    ActionSchema {
        action: AUDIT_TOKEN_ISSUED,
        class: Class::Security,
        root: AUTHORITY,
        facts: &[
            ("client_id", FactType::Text(2048)),
            ("scope", FactType::Text(4096)),
            ("jti", FactType::Text(64)),
            ("expires_at", FactType::Uint),
        ],
        max_bytes: 16 * 1024,
        phases: false,
    },
    ActionSchema {
        action: AUDIT_TOKEN_REFUSED,
        class: Class::Security,
        root: AUTHORITY,
        facts: &[
            ("client_id", FactType::Text(2048)),
            ("reason", FactType::Text(64)),
        ],
        max_bytes: 4 * 1024,
        phases: false,
    },
    ActionSchema {
        action: AUDIT_TOKENS_COMPLETED,
        class: Class::Security,
        root: AUTHORITY,
        facts: &[
            ("invalidated", FactType::Uint),
            ("suspended", FactType::Uint),
        ],
        max_bytes: 4 * 1024,
        phases: false,
    },
    // The bootstrap principal acting on a joined member (WP-12.4): every use, a break-glass.
    ActionSchema {
        action: AUDIT_AUTHZ_BOOTSTRAP,
        class: Class::Security,
        root: HOST,
        facts: &[("memberships", FactType::Uint)],
        max_bytes: 4 * 1024,
        phases: false,
    },
    // The Authority Plane's Host identity this Host trusts (`req1-iam-community.md` Who the
    // server is): the first one seen, with how it was seen, and each an operator confirmed,
    // planned then run, the fingerprint the plan's target.
    ActionSchema {
        action: AUDIT_AUTHORITY_FIRST_CONTACT,
        class: Class::Security,
        root: HOST,
        facts: &[
            ("identity", FactType::Text(80)),
            ("issuer", FactType::Text(2048)),
            ("contact", FactType::Text(16)),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    mutation_with_reason(AUDIT_AUTHORITY_TRUST_PLANNED, HOST),
    mutation(AUDIT_AUTHORITY_TRUSTED, HOST),
    // The fingerprint `host authority trust` confirmed, whole, with the Host's own space's
    // `security_seq`, which `restore reconcile` replays (Restore and clone).
    ActionSchema {
        action: crate::restore::host::TRUSTED,
        class: Class::Security,
        root: HOST,
        facts: &[
            ("plane_id", FactType::Text(36)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
            ("identity", FactType::Text(80)),
            ("issuer", FactType::Text(2048)),
        ],
        max_bytes: 8 * 1024,
        phases: true,
    },
    // A space removed offline (`req1-iam-community.md` Configuration and runtime state: `permguard
    // host spaces remove`), and the removal whole, with the Host's own space's `security_seq`,
    // which `restore reconcile` replays (Restore and clone).
    mutation(crate::spaces::AUDIT_REMOVED, HOST),
    ActionSchema {
        action: crate::restore::host::SPACE_REMOVED,
        class: Class::Security,
        root: HOST,
        facts: &[
            ("plane_id", FactType::Text(36)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
            ("removed", FactType::Text(36)),
            ("identifier", FactType::Text(2048)),
        ],
        max_bytes: 8 * 1024,
        phases: true,
    },
    // Key registration at a coordinating space (`req1-iam-community.md` Key registration): each
    // enrollment, registration, Host revoked, key revoked and report acknowledged, recorded at each
    // phase, and the change whole with the coordinator space's `security_seq`, in that space's own
    // trail, which `restore reconcile` replays.
    mutation(
        crate::membership::registration::registrar::AUDIT_ENROLLED,
        SPACE,
    ),
    mutation(
        crate::membership::registration::registrar::AUDIT_REGISTERED,
        SPACE,
    ),
    mutation(
        crate::membership::registration::registrar::AUDIT_HOST_REVOKED,
        SPACE,
    ),
    mutation(
        crate::membership::registration::registrar::AUDIT_KEY_REVOKED,
        SPACE,
    ),
    mutation(
        crate::membership::registration::registrar::AUDIT_REPORTED,
        SPACE,
    ),
    ActionSchema {
        action: crate::membership::registration::registrar::AUDIT_RECORDED,
        class: Class::Security,
        root: SPACE,
        facts: &[
            ("change", FactType::Text(16)),
            ("after", FactType::Text(48 * 1024)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
        ],
        max_bytes: 64 * 1024,
        phases: true,
    },
    // A restored Authority Plane's export read at the Audit Plane by the recovery principal's
    // certificate, with no token (D-892): recorded in the Audit Plane's own trail.
    ActionSchema {
        action: "audit.recovery.read",
        class: Class::Security,
        root: "plane/audit",
        facts: &[
            ("host_id", FactType::Text(36)),
            ("plane_id", FactType::Text(36)),
            ("trails", FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    // The platform record (`req1-iam-community.md` Platform Plane): each document the Host
    // follows, with the digests before and after, and each it refuses to follow.
    ActionSchema {
        action: AUDIT_PLATFORM_FOLLOWED,
        class: Class::Security,
        root: HOST,
        facts: &[
            ("before", FactType::Text(80)),
            ("after", FactType::Text(80)),
            ("change", FactType::Text(16)),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    ActionSchema {
        action: AUDIT_PLATFORM_CHANGED,
        class: Class::Security,
        root: HOST,
        facts: &[
            ("held", FactType::Text(80)),
            ("offered", FactType::Text(80)),
            ("reason", FactType::Text(1024)),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    // A Host stopping gracefully ends its boot's `audit.ship` sessions at its Audit Plane.
    ActionSchema {
        action: AUDIT_SHIP_CLOSED,
        class: Class::Security,
        root: HOST,
        facts: &[("audit_plane", FactType::Text(512))],
        max_bytes: 4 * 1024,
        phases: false,
    },
    // An Audit Plane that keeps less of a trail than it acknowledged to this Host: what it
    // acknowledged and what it keeps now, the loss reported, never rebuilt.
    ActionSchema {
        action: AUDIT_ROLLBACK,
        class: Class::Security,
        root: HOST,
        facts: &[
            ("audit_plane", FactType::Text(512)),
            ("trail", FactType::Text(2048)),
            ("plane_id", FactType::Text(36)),
            ("acknowledged", FactType::Uint),
            ("kept", FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    // An Operations API call an access token allowed: its `jti` and operation.
    ActionSchema {
        action: AUTHZ_TOKEN,
        class: Class::Access,
        root: HOST,
        facts: &[
            ("jti", FactType::Text(64)),
            ("operation", FactType::Text(64)),
        ],
        max_bytes: 4 * 1024,
        phases: false,
    },
    // An application-consistent snapshot (WP-7.8): its prepare, and how it ended.
    mutation("host.backup.prepared", HOST),
    mutation("host.backup.finalized", HOST),
    mutation("host.backup.aborted", HOST),
    // A hold (WP-7.3c): its add records, inside its operation, what it was added with (BUG-0365):
    // its deadline and the digest of the hold as written, never its free text.
    ActionSchema {
        action: "host.hold.added",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("expires_at", FactType::Uint),
            ("review_at", FactType::Uint),
            ("digest", FactType::Text(80)),
        ],
        max_bytes: 8 * 1024,
        phases: true,
    },
    mutation("host.hold.released", HOST),
    // An approval of a plan (WP-3.9): a mutation of the plan's domain.
    mutation("host.plan.approved", HOST),
    // A plan consumed ahead of its change (WP-3.9): the offline reset's.
    mutation("host.plan.consumed", HOST),
    // The Host identity (WP-2.2): its provisioning, and each rotation a mutation.
    action("host.identity.provisioned", Class::Security, HOST),
    // A trail deleted whole, found at start (BUG-0156): its target names the trail.
    action(AUDIT_TRAIL_LOST, Class::Security, HOST),
    numbered("host.identity.rotated", HOST),
    // Its reset (WP-4.1): planned, then run.
    mutation("host.identity.reset_planned", HOST),
    numbered("host.identity.reset", HOST),
    // A restore (WP-7.9): planned, then run.
    mutation("host.restore.planned", HOST),
    mutation("host.restore.completed", HOST),
    // A `clone` run (D-1166): its receipt spent, each step it reached, and a run of the same
    // receipt that resumed one a crash stopped.
    mutation(crate::restore::AUDIT_SPENT, HOST),
    mutation(crate::restore::AUDIT_PROGRESSED, HOST),
    mutation(crate::restore::AUDIT_RESUMED, HOST),
    mutation(crate::restore::AUDIT_RECONCILED, HOST),
    // Under `regulated`, a plan to accept a space's risk, which another operator approves: it
    // records, inside its operation, what reconcile found and the last number proved.
    ActionSchema {
        action: crate::restore::AUDIT_RISK_PLANNED,
        class: Class::Security,
        root: HOST,
        facts: &[
            ("plan_id", FactType::Text(36)),
            ("plane_id", FactType::Text(36)),
            ("proved_epoch", FactType::Uint),
            ("proved_number", FactType::Uint),
            ("finding", FactType::Text(64)),
            (
                "found",
                FactType::Text(crate::restore::reconcile::MAX_WORDS),
            ),
            ("reason", FactType::Text(crate::restore::MAX_REASON)),
        ],
        max_bytes: 8 * 1024,
        phases: true,
    },
    // A space's risk accepted: the first record of the epoch it opens, in that space's own trail,
    // where the next `restore reconcile` crosses to it.
    ActionSchema {
        action: crate::restore::AUDIT_RISK_ACCEPTED,
        class: Class::Security,
        root: SPACE,
        facts: &[
            ("plane_id", FactType::Text(36)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
            (crate::restore::reconcile::CROSSED_EPOCH, FactType::Uint),
            (crate::restore::reconcile::CROSSED_NUMBER, FactType::Uint),
            ("finding", FactType::Text(64)),
            (
                "found",
                FactType::Text(crate::restore::reconcile::MAX_WORDS),
            ),
            // Every number held past the last proved and not applied, in ranges.
            (
                "not_applied",
                FactType::Text(crate::restore::reconcile::MAX_NOT_APPLIED),
            ),
            (
                "reason",
                FactType::Text(crate::restore::MAX_ACCEPTED_REASON),
            ),
        ],
        max_bytes: 64 * 1024,
        phases: false,
    },
    // An epoch opened by a settlement that proved everything, past one a stopped settlement opened.
    ActionSchema {
        action: crate::restore::AUDIT_EPOCH_OPENED,
        class: Class::Security,
        root: SPACE,
        facts: &[
            ("plane_id", FactType::Text(36)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
            (crate::restore::reconcile::CROSSED_EPOCH, FactType::Uint),
            (crate::restore::reconcile::CROSSED_NUMBER, FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    // An operator's garbage collection (WP-7.11b): planned, then run, even when it removes
    // nothing.
    mutation("host.gc.planned", HOST),
    mutation("host.gc.ran", HOST),
    // The key rings (WP-3.1): every journal entry an `operations` record, an operator's
    // rotation and revocation each a mutation. A space's set is named `<plane_id>.<kind>`.
    ActionSchema {
        action: "host.keys.transition",
        class: Class::Operations,
        root: HOST,
        facts: &[
            ("ring", FactType::Text(128)),
            ("kind", FactType::Text(16)),
            ("epoch", FactType::Uint),
            ("reason", FactType::Text(256)),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    numbered("host.keys.rotated", HOST),
    mutation("host.keys.revoke_planned", HOST),
    mutation("host.keys.revoked", HOST),
    // A key revoked, whole, with the Host's own space's `security_seq`, which `restore reconcile`
    // replays (Restore and clone).
    ActionSchema {
        action: crate::restore::host::REVOKED,
        class: Class::Security,
        root: HOST,
        facts: &[
            ("plane_id", FactType::Text(36)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
            ("ring", FactType::Text(128)),
            ("kid", FactType::Text(256)),
            ("reason", FactType::Text(256)),
            ("compromised_at", FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: true,
    },
    // The memberships (WP-4.1): every change of a grant or a membership a mutation, on either
    // side; no token, proof or key is ever a fact.
    mutation("host.membership.granted", HOST),
    mutation("host.membership.grant_suspended", HOST),
    mutation("host.membership.grant_resumed", HOST),
    mutation("host.membership.grant_revoked", HOST),
    mutation("host.membership.enrolled", HOST),
    mutation("host.membership.approved", HOST),
    mutation_with_reason("host.membership.rejected", HOST),
    mutation_with_reason("host.membership.suspended", HOST),
    // Dormancy (WP-4.6): a membership silent past its `dormant_after`, suspended by the system.
    mutation("host.membership.dormant", HOST),
    // A Host the Authority Plane revoked, recorded by its coordinator (Revocation, Host
    // compromised).
    mutation("host.membership.host_revoked", HOST),
    mutation_with_reason("host.membership.resumed", HOST),
    mutation_with_reason("host.membership.fenced", HOST),
    // A member renamed or regrouped (iteration 02, WP-10.3).
    mutation("host.membership.member_record", HOST),
    mutation_with_reason("host.membership.revoke_planned", HOST),
    mutation_with_reason("host.membership.revoked", HOST),
    mutation("host.membership.joined", HOST),
    mutation("host.membership.synced", HOST),
    // A restored coordinator's re-anchoring manifest adopted (BUG-0199).
    mutation("host.membership.reanchored", HOST),
    // An operator's acceptance of a gap in imported history (BUG-0128).
    mutation_with_reason("host.imports.gap_accepted", HOST),
    mutation("host.membership.verified", HOST),
    mutation("host.membership.orphaned", HOST),
    // Every operation of a coordinating side, its journal entries whole, with the space's
    // `security_seq`, in that space's own trail, never the Host's, so `restore reconcile` replays
    // it with the space's other records (`req1-iam-community.md` Restore and clone; Audit Plane,
    // "kept apart from each space's trail").
    ActionSchema {
        action: crate::membership::security::AUDIT_RECORDED,
        class: Class::Security,
        root: SPACE,
        facts: &[
            ("change", FactType::Text(16)),
            ("after", FactType::Text(48 * 1024)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
        ],
        max_bytes: 64 * 1024,
        phases: true,
    },
    // Task sessions (WP-4.3): every lease issued, every epoch refused, every clone alarm, each
    // a security record of the coordinator; a hold for review a mutation.
    ActionSchema {
        action: "host.membership.lease_issued",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("task", FactType::Text(128)),
            ("epoch", FactType::Uint),
            ("resource", FactType::Text(512)),
            ("member_boot_id", FactType::Text(32)),
            ("coordinator_boot_id", FactType::Text(32)),
            ("expires_at", FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    ActionSchema {
        action: "host.membership.epoch_stale",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("task", FactType::Text(128)),
            ("presented", FactType::Uint),
            ("current", FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    ActionSchema {
        action: "host.membership.epoch_unknown",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("task", FactType::Text(128)),
            ("presented", FactType::Uint),
            ("current", FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    ActionSchema {
        action: "host.membership.clone_alarm",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("task", FactType::Text(128)),
            ("open_boot_id", FactType::Text(32)),
            ("new_boot_id", FactType::Text(32)),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    // Retention (WP-5.6b, owner decision of 2026-10-17): every pass of the garbage collection
    // over a stream, written after the run's anchor and before anything is deleted, also when
    // nothing is.
    ActionSchema {
        action: "host.stream.pruned",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("stream", FactType::Text(256)),
            ("role", FactType::Text(16)),
            ("run", FactType::Text(32)),
            ("through", FactType::Uint),
            ("batches", FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    // A run its coordinator refused `ledger_not_held`, dropped and never sent again (Tenants on
    // the volume, Refused, dropped).
    ActionSchema {
        action: "host.stream.dropped",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("task", FactType::Text(128)),
            ("stream", FactType::Text(256)),
            ("run", FactType::Text(32)),
            ("through", FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    ActionSchema {
        action: "host.stream.forked",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("task", FactType::Text(128)),
            ("stream", FactType::Text(256)),
            ("at_seq", FactType::Uint),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    mutation("host.membership.held", HOST),
    // Assurance appraisal (WP-4.2): an appraisal a mutation; each operator approval it takes a
    // record of its own inside that operation, with its principal, scope, reason and expiry; no
    // evidence is ever a fact.
    mutation("host.membership.appraised", HOST),
    ActionSchema {
        action: "host.membership.assurance_revoked",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("controls", FactType::Text(1200)),
            ("reason", FactType::Text(512)),
        ],
        max_bytes: 8 * 1024,
        phases: true,
    },
    ActionSchema {
        action: "host.membership.assurance_approved",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("control", FactType::Text(64)),
            ("tasks", FactType::Text(4200)),
            ("reason", FactType::Text(512)),
            ("expires_at", FactType::Uint),
            ("record", FactType::Text(80)),
        ],
        max_bytes: 8 * 1024,
        phases: true,
    },
    // Peer Host sessions (WP-2.3): each one established or refused.
    ActionSchema {
        action: "host.session.established",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("role", FactType::Text(16)),
            ("epoch", FactType::Uint),
            ("operation", FactType::Text(16)),
            ("declared_assurance", FactType::Text(16)),
            // The member's registration the session resolved (Key registration): its Host and
            // its space.
            ("host_id", FactType::Text(36)),
            ("plane_id", FactType::Text(36)),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    ActionSchema {
        action: "host.session.refused",
        class: Class::Security,
        root: HOST,
        facts: &[
            ("role", FactType::Text(16)),
            ("code", FactType::Text(64)),
            ("reason", FactType::Text(512)),
            ("epoch", FactType::Uint),
            ("operation", FactType::Text(16)),
        ],
        max_bytes: 8 * 1024,
        phases: false,
    },
    // The Control Plane: catalog, NOTP and its sweep.
    action("zone.created", Class::Security, CONTROL),
    action("zone.renamed", Class::Security, CONTROL),
    action("zone.deleted", Class::Security, CONTROL),
    action("zone.create.refused", Class::Security, CONTROL),
    action("zone.rename.refused", Class::Security, CONTROL),
    action("zone.delete.refused", Class::Security, CONTROL),
    action("ledger.created", Class::Security, CONTROL),
    action("ledger.renamed", Class::Security, CONTROL),
    action("ledger.deleted", Class::Security, CONTROL),
    action("ledger.create.refused", Class::Security, CONTROL),
    action("ledger.rename.refused", Class::Security, CONTROL),
    action("ledger.delete.refused", Class::Security, CONTROL),
    // An export: what left the plane, signed under `host.operations` (WP-7.10).
    action("ledger.exported", Class::Security, CONTROL),
    action("zone.exported", Class::Security, CONTROL),
    // An archive kept as foreign evidence (WP-7.10); a re-home is a `ledger.created`.
    action("zone.archive_imported", Class::Security, CONTROL),
    action("ledger.archive.refused", Class::Security, CONTROL),
    action("ledger.restore.refused", Class::Security, CONTROL),
    // A catalog mutation (WP-7.3a, owner decision of 2026-10-20): the phases of one mutation
    // transaction (WP-3.6). The plain actions above stay registered for the trails they wrote.
    mutation("catalog.zone.created", CONTROL),
    mutation("catalog.zone.renamed", CONTROL),
    mutation("catalog.zone.deleted", CONTROL),
    mutation("catalog.ledger.created", CONTROL),
    mutation("catalog.ledger.renamed", CONTROL),
    mutation("catalog.ledger.deleted", CONTROL),
    mutation("catalog.ledger.archived", CONTROL),
    mutation("catalog.ledger.restored", CONTROL),
    // A tenant's fence set, a replica excluded from a deletion (`req1-iam-community.md`, Tenants),
    // and a participant replica listed past `tenants.fence.ack_timeout`.
    mutation("tenants.fence.set", CONTROL),
    // A tenant's deletion on a Control Plane (`gc tenant run`), its tombstone left in the catalog
    // (Tenants on the volume, step 6).
    mutation("catalog.tenant.deleted", CONTROL),
    mutation("tenants.fence.excluded", CONTROL),
    // Each of the mutations above whole, with the space's `security_seq`, in the trail of its
    // tenant, so `restore reconcile` replays it (`req1-iam-community.md` Restore and clone): a
    // zone created or renamed, or the tombstone of one deleted; a fence as a change left it; a
    // deleted tenant's tombstone.
    ActionSchema {
        action: "catalog.zone.recorded",
        class: Class::Security,
        root: CONTROL,
        facts: &[
            ("change", FactType::Text(16)),
            ("after", FactType::Text(4 * 1024)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
        ],
        max_bytes: 16 * 1024,
        phases: true,
    },
    ActionSchema {
        action: "tenants.fence.recorded",
        class: Class::Security,
        root: CONTROL,
        facts: &[
            ("change", FactType::Text(16)),
            ("after", FactType::Text(48 * 1024)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
        ],
        max_bytes: 64 * 1024,
        phases: true,
    },
    ActionSchema {
        action: "catalog.tenant.recorded",
        class: Class::Security,
        root: CONTROL,
        facts: &[
            ("change", FactType::Text(16)),
            ("after", FactType::Text(48 * 1024)),
            ("security_epoch", FactType::Uint),
            ("security_number", FactType::Uint),
        ],
        max_bytes: 64 * 1024,
        phases: true,
    },
    // A `stopped` exclusion planned under `operations.dual_control`, and a second principal's
    // approval of it.
    mutation("tenants.fence.planned", CONTROL),
    mutation("tenants.fence.plan_approved", CONTROL),
    action("fence.unacknowledged", Class::Security, CONTROL),
    // A ref update (WP-7.12): a phase of one mutation transaction (WP-3.6).
    mutation("ledger.pushed", CONTROL),
    action("notp.push.negotiate.refused", Class::Security, CONTROL),
    action("notp.upload.refused", Class::Security, CONTROL),
    action("notp.push.commit.refused", Class::Security, CONTROL),
    action("store.swept", Class::Operations, CONTROL),
    // The Data Plane: decisions and mirrors.
    action("authz.decision", Class::Access, DATA),
    // A profile taken out of service, and served again (BUG-0256).
    action("authz.quarantine_opened", Class::Operations, DATA),
    action("authz.quarantine_closed", Class::Operations, DATA),
    action("ledger.synchronized", Class::Operations, DATA),
    // A mirror's reap candidacy (WP-7.2d): its task no longer lists it, lists it again, or it went.
    action("mirror.tombstoned", Class::Operations, DATA),
    action("mirror.restored", Class::Operations, DATA),
    action("mirror.reaped", Class::Operations, DATA),
    // The engine itself: the mark a gap in an access trail leaves, in that trail.
    ActionSchema {
        action: "audit.access_dropped",
        class: Class::Access,
        root: DATA,
        facts: &[("dropped", FactType::Uint)],
        max_bytes: 8 * 1024,
        phases: false,
    },
];

/// Fact names a schema may never declare: what a fact must never carry.
const FORBIDDEN_FACTS: &[&str] = &[
    "payload",
    "body",
    "token",
    "tokens",
    "credential",
    "proof",
    "policy",
    "key",
    "private_key",
    "apikey",
    "api_key",
    "secret",
    "secret_ref",
    "password",
    "passphrase",
    "bearer",
    "jwt",
    "signature",
    "cookie",
];

/// The process's registry with `actions`, the audit actions the Planes it composes register
/// themselves (HX-5): the registry an engine is opened with. Checked when the engine opens.
pub fn registry_with(actions: impl IntoIterator<Item = ActionSchema>) -> Arc<[ActionSchema]> {
    REGISTRY.iter().copied().chain(actions).collect()
}

/// Refuses a registry with an action named twice, an action that is not `<domain>.<verb>`, a
/// fact named as a forbidden one or a root outside those the Host assigns.
pub fn check_registry(registry: &[ActionSchema]) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for schema in registry {
        if !seen.insert(schema.action) {
            return Err(format!("`{}` is registered twice", schema.action));
        }
        let well_formed = schema.action.split('.').count() >= 2
            && schema.action.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
            });
        if !well_formed {
            return Err(format!("`{}` is not `<domain>.<verb>`", schema.action));
        }
        if schema.max_bytes > record::MAX_RECORD_BYTES {
            return Err(format!(
                "`{}` allows {} bytes, more than any record takes",
                schema.action, schema.max_bytes
            ));
        }
        // A Plane of another repository records under `plane/<its id>`, the domain its actions
        // are named in (HX-5); the Host checks the id is the Plane's when it registers it.
        let own_root = schema
            .root
            .strip_prefix("plane/")
            .zip(schema.action.split('.').next())
            .is_some_and(|(root, domain)| root == domain);
        if ![HOST, CONTROL, DATA, AUTHORITY, SPACE].contains(&schema.root) && !own_root {
            return Err(format!(
                "`{}` names the root `{}`, which the Host does not assign",
                schema.action, schema.root
            ));
        }
        // The Host ships a space's numbered records in the order of their numbers, across its
        // `security` trails: it looks for a number in no other.
        if schema.class != Class::Security
            && schema
                .facts
                .iter()
                .any(|(name, _)| *name == "security_number")
        {
            return Err(format!(
                "`{}` carries a `security_number` and is not `security`",
                schema.action
            ));
        }
        for (name, _) in schema.facts {
            let lower = name.to_ascii_lowercase();
            if FORBIDDEN_FACTS
                .iter()
                .any(|forbidden| lower == *forbidden || lower.ends_with(&format!("_{forbidden}")))
            {
                return Err(format!(
                    "`{}` declares the fact `{name}`, which a record never carries",
                    schema.action
                ));
            }
        }
    }
    Ok(())
}

/// Why the engine did not append.
#[derive(Debug)]
pub enum Refused {
    /// The action is not registered.
    Unregistered(String),
    /// A fact the schema does not declare, of another type, too long or shaped like a secret.
    Fact(String),
    /// A resource outside the action's root.
    Resource(String),
    /// A phase missing where the schema requires one, or present where it does not.
    Phase(String),
    /// The record is larger than the schema allows.
    TooLarge(usize),
    /// The trail could not be written.
    Storage(String),
}

impl From<Unsealed> for Refused {
    fn from(error: Unsealed) -> Self {
        Self::Storage(error.to_string())
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unregistered(action) => {
                write!(
                    f,
                    "`{action}` is not a registered audit action; nothing was appended"
                )
            }
            Self::Fact(detail) | Self::Resource(detail) | Self::Phase(detail) => {
                write!(f, "{detail}; nothing was appended")
            }
            Self::TooLarge(bytes) => write!(
                f,
                "the record takes {bytes} bytes, more than its schema allows; nothing was appended"
            ),
            Self::Storage(detail) => write!(f, "the audit trail could not be written: {detail}"),
        }
    }
}

impl std::error::Error for Refused {}

/// The digest of the effective configuration a record names as `config_revision`: SHA-256 over
/// every setting in key order, each as its length-prefixed key, then `1` and its length-prefixed
/// value or `0` when it is unset. The settings carry no secret material (WP-2.9), only
/// references to it.
pub fn config_revision<'a>(
    settings: impl IntoIterator<Item = (&'a str, Option<&'a str>)>,
) -> Digest {
    let mut sorted: Vec<(&str, Option<&str>)> = settings.into_iter().collect();
    sorted.sort();
    // Each part length-prefixed, so no key or value can be read as another.
    let mut bytes = Vec::new();
    for (key, value) in sorted {
        bytes.extend_from_slice(&(key.len() as u64).to_be_bytes());
        bytes.extend_from_slice(key.as_bytes());
        match value {
            Some(value) => {
                bytes.push(1);
                bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
                bytes.extend_from_slice(value.as_bytes());
            }
            None => bytes.push(0),
        }
    }
    Digest::compute(&bytes)
}

/// What the engine stamps on every record.
#[derive(Debug, Clone)]
pub struct Stamp {
    /// The installation: the volume's identity.
    pub host_id: HostId,
    /// The incarnation: drawn at each start.
    pub boot_id: [u8; 16],
    /// The executable's version.
    pub build: String,
    /// The digest of the effective configuration.
    pub config_revision: Digest,
}

struct Inner {
    /// The trails of the Host, on whatever backend keeps them.
    trails: Arc<dyn Trails>,
    /// The trails of each space whose Plane runs beside others of its kind, by plane id: a record
    /// names its Plane by its resource, `plane/<plane>/…`, which several Planes of one kind share,
    /// so the record of such a space reaches its trails by the plane id it names (Host Space
    /// Capabilities, Audit).
    apart: BTreeMap<[u8; 16], Arc<dyn Trails>>,
    registry: Arc<[ActionSchema]>,
    stamp: Stamp,
    time: Arc<TimeGuard>,
    pseudonyms: Option<ResourcePseudonyms>,
    health: OnceLock<Health>,
    lost: AtomicU64,
    dropped: AtomicU64,
    /// Drops not yet marked, by the resource of the access trail that has the gap.
    pending_drops: Mutex<BTreeMap<String, u64>>,
    /// How long `access` and `operations` day files are kept.
    retention: OnceLock<std::time::Duration>,
    /// What the export of each trail allows retention to delete (WP-5.9).
    egress: OnceLock<Arc<dyn EgressFloor>>,
    /// How long `security` day files are kept; for ever unless set.
    retention_security: OnceLock<std::time::Duration>,
    /// What seals the trails; `None` while nothing does.
    signer: std::sync::RwLock<Option<Arc<dyn CheckpointSigner>>>,
    /// The Audit Plane the platform record the Host holds names: what every record names when it
    /// is written (`req1-iam-community.md` Audit Plane, Bound).
    audit_plane: std::sync::RwLock<Option<String>>,
    witness: OnceLock<Arc<dyn CheckpointWitness>>,
    /// The key the cursors of the queries are issued under, drawn for the process...
    cursors: CursorKey,
    /// ...unless a root every instance holds gave one (WP-28.6).
    shared_cursors: OnceLock<CursorKey>,
    /// The trails whose last seal failed: `audit_checkpoint` is restored once none is left.
    unsealed: Mutex<std::collections::BTreeSet<(Class, String)>>,
    /// The last day of each trail of which this process wrote or read whole every record, and the
    /// digest of the last of them.
    whole: Mutex<BTreeMap<HeldTrail, (String, Digest)>>,
    /// The trails the witness left a checkpoint of unanswered: `audit_witness` likewise.
    unwitnessed: Mutex<std::collections::BTreeSet<(Class, String)>>,
    /// The spaces whose trails the Host keeps and never ships: the Audit Plane's own.
    unshipped: std::sync::RwLock<std::collections::BTreeSet<[u8; 16]>>,
}

/// A trail the Host holds, with the plane id of the space it is kept apart in, when it is.
type SpacedTrail = (Option<[u8; 16]>, Listed);

/// A trail the Host holds: the space it is kept apart in, when it is, its class and its resource.
pub type HeldTrail = (Option<[u8; 16]>, Class, String);

/// The trails the Host ships ([`Engine::shipped_trails`]).
#[derive(Debug, Default)]
pub struct ShippedTrails {
    pub held: Vec<HeldTrail>,
    /// Those that do not say what they are of: named by their class and digest, with why.
    pub unreadable: Vec<(Class, ship::Unreadable)>,
}

/// A trail by its name, `<class>:<resource>`.
pub(crate) fn trail_name(class: Class, resource: &str) -> String {
    format!("{}:{resource}", class.as_str())
}

/// What the shipping of a trail allows retention to delete (`req1-iam-community.md` Audit Plane,
/// Retention: "The Host deletes a trail's day only once the seal that closes it is acknowledged").
pub trait EgressFloor: Send + Sync {
    /// `None` when nothing gates the trail of `(class, resource)` that the space `space` keeps, the
    /// Host when `None`: retention as configured. Otherwise the last checkpoint the Audit Plane
    /// acknowledged, by its file name, and `Some(None)` while none is.
    fn acknowledged(
        &self,
        space: Option<[u8; 16]>,
        class: Class,
        resource: &str,
    ) -> Option<Option<String>>;
}

/// Where a `security` record was written: its trail as the audit routes name it
/// (`<class>:<resource>`), its sequence and its digest (BUG-0095).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub trail: String,
    pub seq: u64,
    pub digest: Digest,
}

/// The audit engine of one process.
pub struct Engine {
    inner: Arc<Inner>,
    /// The trails the index names that this start found gone (BUG-0156).
    found_lost: Vec<String>,
    /// The trails as the file backend keeps them: what a test of that backend's files reads.
    #[cfg(test)]
    files: Option<Arc<FileTrails>>,
    access: Mutex<Option<SyncSender<Box<AuditRecord>>>>,
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine").finish_non_exhaustive()
    }
}

impl Engine {
    /// Records each trail found gone where the Host's own security record is kept: the trail
    /// is gone and its records with it, and what is left is to say so (BUG-0156).
    fn record_lost(&self) {
        for trail in self.found_lost.clone() {
            if let Err(error) = self.append(
                &AuditEvent::system(AUDIT_TRAIL_LOST, "permguard").on(&trail),
                None,
            ) {
                tracing::error!(
                    event.name = "audit.trail_lost_unrecorded",
                    component = "host",
                    trail = %trail,
                    error = %error,
                    "the loss of an audit trail could not be recorded"
                );
            }
        }
    }

    /// Removes the sealed `access` and `operations` day files older than `retention`, from the
    /// trails opened from now on.
    pub fn retain_for(&self, retention: std::time::Duration) {
        let _ = self.inner.retention.set(retention);
    }

    /// Removes the sealed `security` day files older than `retention`, from the trails opened
    /// from now on; without it a `security` trail keeps every day (owner decision of 2026-10-11).
    pub fn retain_security_for(&self, retention: std::time::Duration) {
        let _ = self.inner.retention_security.set(retention);
    }

    /// Bounds retention by the export of each trail from now on (WP-5.9): a day goes only once
    /// the seal that closes it was acknowledged, while a required task exports its trail.
    pub fn gate_retention_with(&self, egress: Arc<dyn EgressFloor>) {
        let _ = self.inner.egress.set(egress);
    }

    /// Issues and opens the cursors of its queries under the key `root` derives for this Host,
    /// from now on: on a backend other instances share, the root every instance reads, so a
    /// cursor one instance issued opens at another, wherever the next page is asked (iteration
    /// 03, WP-28.6). Without it a cursor is issued under a key drawn for the process, and dies
    /// with it. Set once, before the engine answers a query; a second root changes nothing.
    pub fn cursors_from_root(&self, root: &[u8]) -> Result<(), Refused> {
        let refused = |error: crate::secrets::SecretsError| {
            Refused::Storage(format!("the root of the audit queries' cursors: {error}"))
        };
        let version = crate::secrets::KeyVersion::new(1)
            .ok_or_else(|| Refused::Storage("the cursor key version".to_owned()))?;
        let key = crate::secrets::HostLocal::new(
            crate::secrets::Root::from_material(root, version).map_err(refused)?,
            self.inner.stamp.host_id,
        )
        .key(crate::secrets::HostPurpose::StreamCursor, QUERY_CURSORS)
        .map_err(refused)?;
        let _ = self.inner.shared_cursors.set(CursorKey::from_key(&key));
        Ok(())
    }

    /// Seals every ended day of every trail with `signer` from now on, until
    /// [`Engine::seal_no_more`]: a second signer changes nothing while it does.
    pub fn seal_with(&self, signer: Arc<dyn CheckpointSigner>) {
        self.inner
            .signer
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .get_or_insert(signer);
    }

    /// Seals nothing from now on, and gives the signer back: a ring records what it does in this
    /// engine, and each would keep the other open for good. A day no seal closed is kept for as
    /// long as nothing seals it; one sealed already still goes once it is past its retention.
    pub fn seal_no_more(&self) {
        *self
            .inner
            .signer
            .write()
            .unwrap_or_else(PoisonError::into_inner) = None;
    }

    /// Names `audit_plane` in every record written from now on: the Audit Plane the platform
    /// record the Host holds names, given again each time the Host follows another record.
    pub fn name_audit_plane(&self, audit_plane: String) {
        *self
            .inner
            .audit_plane
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(audit_plane);
    }

    /// Asks `witness` to co-sign every checkpoint from now on.
    pub fn witness_with(&self, witness: Arc<dyn CheckpointWitness>) {
        let _ = self.inner.witness.set(witness);
    }

    /// The engine over `trails`, the trails of the Host on whatever backend keeps them, with
    /// the process's registry; `lost` names the trails found gone, each recorded in the Host's
    /// own security trail.
    pub fn over(
        trails: Arc<dyn Trails>,
        lost: Vec<String>,
        stamp: Stamp,
        time: Arc<TimeGuard>,
        pseudonyms: Option<ResourcePseudonyms>,
    ) -> Result<Self, Refused> {
        Self::over_registry(trails, lost, REGISTRY, stamp, time, pseudonyms)
    }

    /// [`Engine::over`] with `registry`: the process's registry and the actions its Planes
    /// register ([`registry_with`]), or a test's own. The trails of each space of a kind the Host
    /// runs several Planes of are the ones `trails` keeps apart ([`Trails::apart`]).
    pub fn over_registry(
        trails: Arc<dyn Trails>,
        lost: Vec<String>,
        registry: impl Into<Arc<[ActionSchema]>>,
        stamp: Stamp,
        time: Arc<TimeGuard>,
        pseudonyms: Option<ResourcePseudonyms>,
    ) -> Result<Self, Refused> {
        let apart = trails.apart().map_err(Refused::Storage)?;
        let engine = Self::over_with_queue(
            trails,
            apart,
            lost,
            registry,
            stamp,
            time,
            pseudonyms,
            ACCESS_QUEUE,
        )?;
        engine.record_lost();
        Ok(engine)
    }

    #[allow(clippy::too_many_arguments)]
    fn over_with_queue(
        trails: Arc<dyn Trails>,
        apart: BTreeMap<[u8; 16], Arc<dyn Trails>>,
        found_lost: Vec<String>,
        registry: impl Into<Arc<[ActionSchema]>>,
        stamp: Stamp,
        time: Arc<TimeGuard>,
        pseudonyms: Option<ResourcePseudonyms>,
        queue: usize,
    ) -> Result<Self, Refused> {
        let registry = registry.into();
        check_registry(&registry).map_err(Refused::Fact)?;
        for trail in &found_lost {
            tracing::error!(
                event.name = "audit.trail_lost",
                component = "host",
                trail = %trail,
                "an audit trail the volume held is gone: its records were deleted with it"
            );
        }
        let inner = Arc::new(Inner {
            trails,
            apart,
            registry,
            stamp,
            time,
            pseudonyms,
            health: OnceLock::new(),
            lost: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            pending_drops: Mutex::new(BTreeMap::new()),
            retention: OnceLock::new(),
            egress: OnceLock::new(),
            retention_security: OnceLock::new(),
            signer: std::sync::RwLock::new(None),
            audit_plane: std::sync::RwLock::new(None),
            witness: OnceLock::new(),
            cursors: CursorKey::draw().ok_or_else(|| {
                Refused::Storage("the system has no source of randomness".to_owned())
            })?,
            shared_cursors: OnceLock::new(),
            unsealed: Mutex::new(std::collections::BTreeSet::new()),
            whole: Mutex::default(),
            unwitnessed: Mutex::new(std::collections::BTreeSet::new()),
            unshipped: std::sync::RwLock::new(std::collections::BTreeSet::new()),
        });
        let (sender, receiver) = std::sync::mpsc::sync_channel::<Box<AuditRecord>>(queue);
        let writer = {
            let inner = Arc::clone(&inner);
            std::thread::Builder::new()
                .name("audit-access".to_owned())
                .spawn(move || {
                    for record in receiver {
                        inner.write_access(*record);
                    }
                    inner.mark_drops();
                })
                .map_err(|error| Refused::Storage(format!("starting the access writer: {error}")))?
        };
        Ok(Self {
            inner,
            found_lost,
            #[cfg(test)]
            files: None,
            access: Mutex::new(Some(sender)),
            writer: Mutex::new(Some(writer)),
        })
    }

    /// Reports `operations` losses on `health`'s Host component, from now on.
    pub fn observe(&self, health: Health) {
        let _ = self.inner.health.set(health);
    }

    /// How many `operations` records could not be written.
    pub fn lost(&self) -> u64 {
        self.inner.lost.load(Ordering::SeqCst)
    }

    /// How many `access` records the full queue dropped.
    pub fn dropped(&self) -> u64 {
        self.inner.dropped.load(Ordering::SeqCst)
    }

    /// The directory of the trail of `(class, resource)`, on the file backend.
    #[cfg(test)]
    pub(crate) fn trail_dir(
        &self,
        class: Class,
        resource: &str,
    ) -> Result<permguard_host_core::storage::Dir, Refused> {
        trail::directory(self.files().root(resource), class, resource, false)
            .map_err(|error| Refused::Storage(error.to_string()))
    }

    /// The trails as the file backend keeps them.
    #[cfg(test)]
    #[allow(clippy::expect_used)]
    pub(crate) fn files(&self) -> &FileTrails {
        self.files
            .as_ref()
            .expect("the engine of a test is on the file backend")
    }

    /// Every trail the Host holds, with the space it is kept apart in when it is.
    fn trails(&self) -> Result<Vec<SpacedTrail>, Refused> {
        let mut held: Vec<SpacedTrail> = self
            .inner
            .trails
            .held()
            .map_err(Refused::Storage)?
            .into_iter()
            .map(|listed| (None, listed))
            .collect();
        for (space, trails) in &self.inner.apart {
            held.extend(
                trails
                    .held()
                    .map_err(Refused::Storage)?
                    .into_iter()
                    .map(|listed| (Some(*space), listed)),
            );
        }
        Ok(held)
    }

    /// The checkpoint of the interval of every trail (`audit.checkpoint_interval`): every ended
    /// day no seal closed yet sealed, the last day checkpointed up to its last record, and a trail
    /// with no record since its newest checkpoint given a silent one, so no trail is ever silent
    /// (`req1-iam-community.md` Audit Plane, Never silent); then deletes what retention allows,
    /// and asks the witness for the co-signatures still missing; answers the checkpoints written.
    /// A trail that fails is logged and the others go on.
    pub fn sweep(&self) -> Result<Vec<String>, Refused> {
        let today = trail::day_name(self.inner.time.now_secs());
        let mut written = Vec::new();
        let mut visited = Vec::new();
        for (space, listed) in self.trails()? {
            let Listed { class, digest, .. } = listed;
            let resource = match listed.resource {
                Ok(resource) => resource,
                Err(error) => {
                    tracing::error!(
                        event.name = "audit.sweep_failed",
                        component = "host",
                        class = class.as_str(),
                        trail = %digest,
                        error = %error,
                        "an audit trail could not be swept"
                    );
                    continue;
                }
            };
            // What the last run of the work wrote is what the sweep wrote.
            let mut swept = Vec::new();
            let held = self.inner.trails_in(space).hold(
                class,
                &resource,
                self.inner.retention_of(class),
                &mut |trail| {
                    swept = self
                        .inner
                        .maintain(trail, space, class, &resource, &today, true);
                    true
                },
            );
            match held {
                Ok(()) => written.extend(swept),
                Err(error) => tracing::error!(
                    event.name = "audit.sweep_failed",
                    component = "host",
                    class = class.as_str(),
                    error = %error,
                    "an audit trail could not be swept"
                ),
            }
            visited.push((space, class, resource));
        }
        self.inner.ask_witness(&visited);
        // What no trail changes any more goes where the backend keeps it for good; a failure is
        // said, and the next sweep moves it.
        let settled = std::iter::once(&self.inner.trails)
            .chain(self.inner.apart.values())
            .try_for_each(|trails| trails.settle().map(|_| ()));
        if let Err(error) = settled {
            tracing::error!(
                event.name = "audit.settle_failed",
                component = "host",
                error = %error,
                "sealed audit days could not be moved to where they are kept; the next sweep retries"
            );
        }
        Ok(written)
    }

    /// Every trail on the volume, by class and resource (WP-5.9: what an export ships); a trail
    /// whose `META.cbor` cannot be read refuses the listing rather than being skipped. The trails
    /// a space keeps apart, beside another Plane of its kind, are not among them: a class and a
    /// resource do not tell them from that Plane's.
    pub fn trails_held(&self) -> Result<Vec<(Class, String)>, Refused> {
        self.trails()?
            .into_iter()
            .filter(|(space, _)| space.is_none())
            .map(|(_, listed)| Ok((listed.class, listed.readable()?)))
            .collect()
    }

    /// Keeps the trails of the space `plane_id` out of what the Host ships from now on: the Audit
    /// Plane's own space, which keeps its trail in its own store (`req1-iam-community.md` Audit
    /// Plane, One per Host: "but not the Audit Plane's own space").
    pub fn keep_unshipped(&self, plane_id: [u8; 16]) {
        self.inner
            .unshipped
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(plane_id);
    }

    /// What the Host ships to its Audit Plane (`req1-iam-community.md` Audit Plane, One per Host):
    /// every trail it holds but those of a space that keeps its own ([`Engine::keep_unshipped`]).
    /// One whose `META.cbor` cannot be read is said beside the others, with its space: it stops
    /// none of them.
    pub fn shipped_trails(&self) -> Result<ShippedTrails, Refused> {
        let unshipped = self
            .inner
            .unshipped
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let ships = |space: Option<[u8; 16]>| space.is_none_or(|space| !unshipped.contains(&space));
        let mut trails = ShippedTrails::default();
        for (apart, listed) in self.trails()? {
            match listed.resource {
                Ok(resource) => {
                    if ships(apart.or_else(|| self.space_of(&resource))) {
                        trails.held.push((apart, listed.class, resource));
                    }
                }
                Err(reason) => {
                    let plane_id = apart.or(listed.space);
                    if ships(plane_id) {
                        let unreadable = ship::Unreadable {
                            trail: trail_name(listed.class, &listed.digest),
                            plane_id,
                            reason,
                        };
                        trails.unreadable.push((listed.class, unreadable));
                    }
                }
            }
        }
        Ok(trails)
    }

    /// Every trail the Host holds by class and resource, those a space keeps apart beside another
    /// Plane of its kind included, each with that space. A trail whose `META.cbor` cannot be read
    /// refuses the listing rather than being skipped.
    pub fn every_trail(&self) -> Result<Vec<HeldTrail>, Refused> {
        self.trails()?
            .into_iter()
            .map(|(space, listed)| Ok((space, listed.class, listed.readable()?)))
            .collect()
    }

    /// The bytes of the `ANCHOR.cbor` of `(class, resource)`, when retention deleted a prefix.
    pub fn anchor_bytes(&self, class: Class, resource: &str) -> Result<Option<Vec<u8>>, Refused> {
        self.anchor_bytes_in(None, class, resource)
    }

    /// [`Engine::anchor_bytes`] of the trail the space `space` keeps apart, or the Host's when
    /// `None`.
    pub fn anchor_bytes_in(
        &self,
        space: Option<[u8; 16]>,
        class: Class,
        resource: &str,
    ) -> Result<Option<Vec<u8>>, Refused> {
        match self.inner.trails_in(space).view(class, resource) {
            Ok(Some(held)) => held
                .anchor()
                .map_err(|error| Refused::Storage(error.to_string())),
            Ok(None) => Ok(None),
            Err(error) => Err(Refused::Storage(error)),
        }
    }

    /// The resource the records of the space `plane_id` itself are kept under, `plane/<plane>`;
    /// `None` for one the trails do not run.
    pub fn root_of(&self, plane_id: &[u8; 16]) -> Option<String> {
        self.inner.trails.root_of(plane_id)
    }

    /// The space whose trails keep the records of `resource`: `None` for the Host's own.
    pub fn space_of(&self, resource: &str) -> Option<[u8; 16]> {
        self.inner.trails.space_of(resource)
    }

    /// Whether a checkpoint signer is registered: without one this process seals nothing.
    pub fn seals(&self) -> bool {
        self.inner.signer().is_some()
    }

    /// Whether the registered signer's key set has never held a key: a Host's first start, before
    /// the key service's startup pass gives the ring its first key. No seal can be made until it
    /// does, and nothing has failed.
    pub fn awaits_first_key(&self) -> bool {
        self.inner
            .signer()
            .is_some_and(|signer| signer.key_set_epoch() == 0)
    }

    /// Checkpoints every trail on the volume now, as [`Engine::checkpoint`] does one (WP-4.9: the
    /// evidence an identity reset seals before its rings retire); answers the newest checkpoint
    /// of each trail holding records. Refused at the first trail that cannot be checkpointed, and
    /// before any when a `META.cbor` cannot be read: nothing is skipped. The trails sealed before
    /// it keep their checkpoints, which only add to what a trail proves.
    pub fn checkpoint_all(&self) -> Result<Vec<String>, Refused> {
        let mut written = Vec::new();
        for (space, class, resource) in self.every_trail()? {
            written.extend(self.checkpoint_in(space, class, &resource)?);
        }
        Ok(written)
    }

    /// Checkpoints the trail of `(class, resource)` now: its ended days sealed, its last day up to
    /// its last record; answers the newest checkpoint's file name, `None` when the trail holds
    /// no record. Refused when no signer is registered or the trail does not exist.
    pub fn checkpoint(&self, class: Class, resource: &str) -> Result<Option<String>, Refused> {
        Ok(self.checkpoint_in(None, class, resource)?)
    }

    /// [`Engine::checkpoint`] of the trail of `(class, resource)` the space `space` keeps apart,
    /// or the Host's when `None`.
    fn checkpoint_in(
        &self,
        space: Option<[u8; 16]>,
        class: Class,
        resource: &str,
    ) -> Result<Option<String>, Unsealed> {
        let sealed = self.seal_in(space, class, resource, true)?;
        self.inner
            .ask_witness(&[(space, class, resource.to_owned())]);
        Ok(sealed.last_checkpoint.map(|newest| newest.name))
    }

    /// The seal of [`Engine::checkpoint_in`], its co-signature left to the next sweep: answers
    /// where the trail stands then, every record it holds sealed. With `verify` the last day is read
    /// again whole; without it only when this process neither wrote nor read all of it.
    pub(super) fn seal_in(
        &self,
        space: Option<[u8; 16]>,
        class: Class,
        resource: &str,
        verify: bool,
    ) -> Result<trail::State, Unsealed> {
        let trails = self.inner.trails_in(space);
        let signer = self.inner.signer().ok_or_else(|| {
            Unsealed::Signer("no checkpoint signer is registered in this process".to_owned())
        })?;
        // A checkpoint is of a trail that exists: asking for one never creates it.
        if trails
            .view(class, resource)
            .map_err(Unsealed::Trail)?
            .is_none()
        {
            return Err(Unsealed::Trail(format!(
                "the Host holds no {} trail of {resource}",
                class.as_str()
            )));
        }
        let today = trail::day_name(self.inner.time.now_secs());
        let mut sealed = Err(Unsealed::Trail("the trail was not held".to_owned()));
        trails
            .hold(
                class,
                resource,
                self.inner.retention_of(class),
                &mut |trail| {
                    let (host_id, now) = (self.inner.stamp.host_id, self.inner.time.now_secs());
                    let key = (space, class, resource.to_owned());
                    let written = if !verify && self.inner.knows(&key, trail) {
                        trail.checkpoint_unread(&today, signer.as_ref(), host_id, now)
                    } else {
                        trail.checkpoint_now(&today, signer.as_ref(), host_id, now)
                    };
                    sealed = written.map(|_| {
                        let state = trail.state();
                        if state
                            .last_checkpoint
                            .as_ref()
                            .is_some_and(|newest| newest.head == state.previous)
                        {
                            self.inner.known(key, trail);
                        }
                        state
                    });
                    true
                },
            )
            .map_err(Unsealed::Trail)?;
        match sealed {
            Ok(state) => {
                self.inner.sealed(class, resource);
                Ok(state)
            }
            Err(error) => {
                self.inner.seal_failed(class, resource, &error);
                Err(error)
            }
        }
    }

    /// What the trail of `(class, resource)` is kept in, to read from where a reader stopped:
    /// `None` when the Host holds no such trail. What the holds are checked against (BUG-0365).
    pub fn trail_view(
        &self,
        class: Class,
        resource: &str,
    ) -> Result<Option<Box<dyn trail::TrailStore>>, String> {
        self.trail_view_in(None, class, resource)
    }

    /// [`Engine::trail_view`] of the trail the space `space` keeps apart, or the Host's when
    /// `None`.
    pub fn trail_view_in(
        &self,
        space: Option<[u8; 16]>,
        class: Class,
        resource: &str,
    ) -> Result<Option<Box<dyn trail::TrailStore>>, String> {
        self.inner.trails_in(space).view(class, resource)
    }

    /// Where `held` continues now: its next sequence and its newest checkpoint, without reading its
    /// records. `None` when the Host holds no such trail.
    pub fn trail_state(&self, held: &HeldTrail) -> Result<Option<trail::State>, String> {
        let (space, class, resource) = held;
        self.inner
            .trails_in(*space)
            .state(*class, resource, self.inner.retention_of(*class))
    }

    /// The digest of the record `seq` of `held`, as the records after it chain to it up to `last`, the
    /// sequence and the digest of one known: what stands past `last` counts for nothing. `None` when
    /// `last` comes before it, or what is held does not lead to `last`.
    pub fn digest_up_to(
        &self,
        held: &HeldTrail,
        seq: u64,
        last: &(u64, Digest),
    ) -> Result<Option<Digest>, String> {
        if seq >= last.0 {
            return Ok((seq == last.0).then(|| last.1.clone()));
        }
        let store = backlog::view(self, held)?;
        let (mut digest, mut previous) = (None, None);
        for stored in backlog::Records::of(store.as_ref(), None, seq + 1, last.0 + 1)? {
            let stored = stored?;
            let names = stored.record.previous;
            if previous.as_ref().is_some_and(|previous| *previous != names) {
                return Ok(None);
            }
            digest.get_or_insert(names);
            previous = Some(record::digest_of(&stored.bytes));
        }
        Ok(digest.filter(|_| previous.as_ref() == Some(&last.1)))
    }

    /// The records of `held` from `from` on, in order, up to where the trail continues now. Those
    /// retention deleted, which its anchor says, are passed over; any other that is missing or does
    /// not read is refused, never the end of the trail: whoever looks for the last record of a kind
    /// would take it for none. So is a trail that ends before `from`, which its caller read past.
    pub fn records_from(&self, held: &HeldTrail, from: u64) -> Result<Vec<AuditRecord>, String> {
        let store = backlog::view(self, held)?;
        let end = self.trail_state(held)?.map_or(0, |state| state.next_seq);
        if end < from {
            return Err(format!(
                "it continues at {end}, before {from}, where it was read to: records are lost"
            ));
        }
        let retained = trail::anchor(store.as_ref())
            .map_err(|error| error.to_string())?
            .map_or(0, |anchor| anchor.low_watermark);
        backlog::Records::of(store.as_ref(), None, from.max(retained), end)?
            .map(|stored| Ok(stored?.record))
            .collect()
    }

    /// The epoch of the key set that signs the checkpoints now; `None` when nothing signs them.
    pub fn signing_epoch(&self) -> Option<u64> {
        self.inner.signer().map(|signer| signer.key_set_epoch())
    }

    /// One page of the records of `(class, resource)`, with the gaps it cannot show.
    pub fn read(&self, class: Class, resource: &str, query: &Query) -> Result<Page, QueryError> {
        self.page(class, resource, query, false)
    }

    /// Whether the trail of `(class, resource)` holds a record of one of the `(action, target)`
    /// pairs: `None` when retention deleted a part of it, which may have held it. A trail never
    /// written holds none.
    pub fn holds(
        &self,
        class: Class,
        resource: &str,
        wanted: &[(&str, &str)],
    ) -> Result<Option<bool>, QueryError> {
        let mut cursor = None;
        loop {
            let page = self.read(
                class,
                resource,
                &Query {
                    limit: Some(query::MAX_LIMIT),
                    cursor,
                    ..Query::default()
                },
            )?;
            if page.records.iter().any(|record| {
                wanted.iter().any(|(action, target)| {
                    record.action == *action && record.target.as_deref() == Some(*target)
                })
            }) {
                return Ok(Some(true));
            }
            if page.anchor.is_some() {
                return Ok(None);
            }
            match page.next {
                Some(next) => cursor = Some(next),
                None => return Ok(Some(false)),
            }
        }
    }

    /// One page of the export of `(class, resource)` up to the frontier its first page fixed:
    /// every record, from the first kept, whatever its time.
    pub fn export(&self, class: Class, resource: &str, query: &Query) -> Result<Page, QueryError> {
        self.page(class, resource, query, true)
    }

    /// The checkpoints of `(class, resource)`, of the day `period` alone when it names one.
    pub fn checkpoints(
        &self,
        class: Class,
        resource: &str,
        period: Option<&str>,
    ) -> Result<CheckpointList, QueryError> {
        self.checkpoints_in(None, class, resource, period)
    }

    /// [`Engine::checkpoints`] of the trail the space `space` keeps apart, or the Host's when
    /// `None`.
    pub fn checkpoints_in(
        &self,
        space: Option<[u8; 16]>,
        class: Class,
        resource: &str,
        period: Option<&str>,
    ) -> Result<CheckpointList, QueryError> {
        match self.inner.trails_in(space).view(class, resource) {
            Ok(Some(held)) => query::checkpoints(held.as_ref(), period),
            Ok(None) => Ok(CheckpointList::default()),
            Err(error) => Err(QueryError::Storage(error)),
        }
    }

    fn page(
        &self,
        class: Class,
        resource: &str,
        query: &Query,
        export: bool,
    ) -> Result<Page, QueryError> {
        let dir = match self.inner.trails.view(class, resource) {
            Ok(Some(held)) => held,
            Ok(None) => {
                if query.cursor.is_some() {
                    // No cursor was issued for a trail that does not exist.
                    return Err(QueryError::Cursor(
                        "the cursor was issued for another query".to_owned(),
                    ));
                }
                return Ok(Page {
                    records: Vec::new(),
                    gaps: Vec::new(),
                    frontier: 0,
                    next: None,
                    anchor: None,
                });
            }
            Err(error) => return Err(QueryError::Storage(error)),
        };
        let mut next_seq = 0;
        self.inner
            .trails
            .hold(
                class,
                resource,
                self.inner.retention_of(class),
                &mut |trail| {
                    next_seq = trail.next_seq();
                    true
                },
            )
            .map_err(QueryError::Storage)?;
        query::page(
            self.inner
                .shared_cursors
                .get()
                .unwrap_or(&self.inner.cursors),
            dir.as_ref(),
            class,
            resource,
            next_seq,
            query,
            export,
        )
    }

    /// Appends `event`, recorded under `policy` when the engine keeps no pseudonym root of its
    /// own. A `security` failure is answered; an `operations` failure is counted and answered as
    /// written; an `access` record is queued.
    pub fn append(
        &self,
        event: &AuditEvent<'_>,
        policy: Option<&dyn Pseudonymizer>,
    ) -> Result<(), Refused> {
        self.record(event, policy).map(|_| ())
    }

    /// Appends `event` as [`Engine::append`] does, and answers where a `security` record was
    /// written; an `operations` or `access` record, written later or counted, answers `None`.
    pub fn record(
        &self,
        event: &AuditEvent<'_>,
        policy: Option<&dyn Pseudonymizer>,
    ) -> Result<Option<Recorded>, Refused> {
        let schema = self
            .inner
            .registry
            .iter()
            .find(|schema| schema.action == event.action())
            .ok_or_else(|| Refused::Unregistered(event.action().to_owned()))?;
        let record = self.inner.build(schema, event, policy)?;
        match schema.class {
            Class::Security => self.inner.write(record).map(Some).map_err(Refused::Storage),
            Class::Operations => {
                self.inner.write_or_count(record);
                Ok(None)
            }
            Class::Access => {
                let sender = self
                    .access
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                let Some(sender) = sender else {
                    // Closed: the process is stopping, and the record is written here instead.
                    self.inner.write_access(record);
                    return Ok(None);
                };
                let resource = record.resource.clone();
                match sender.try_send(Box::new(record)) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => {
                        self.inner.dropped.fetch_add(1, Ordering::SeqCst);
                        *self
                            .inner
                            .pending_drops
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .entry(resource)
                            .or_default() += 1;
                    }
                }
                Ok(None)
            }
        }
    }

    /// Writes, in the trail of `(class, resource)` the space `apart` keeps apart, or the Host's
    /// when `None`, its handover record (`req1-iam-community.md` Changing the Audit Plane, the
    /// Host's step 2): `audit_plane` the Audit Plane that acknowledged the trail before, and
    /// `checkpoint` the digest of the last checkpoint it acknowledged. Chained and sealed as every
    /// record of the trail, it binds the records past that checkpoint to the Audit Plane the
    /// trail is shipped to next.
    pub fn hand_over(
        &self,
        apart: Option<[u8; 16]>,
        class: Class,
        resource: &str,
        audit_plane: &str,
        checkpoint: &str,
    ) -> Result<Recorded, Refused> {
        let schema = ActionSchema {
            action: HANDOVER,
            class,
            root: HOST,
            facts: &[
                (HANDOVER_AUDIT_PLANE, FactType::Text(2048)),
                (HANDOVER_CHECKPOINT, FactType::Text(80)),
            ],
            max_bytes: 8 * 1024,
            phases: false,
        };
        let facts = [
            (HANDOVER_AUDIT_PLANE, Fact::Text(audit_plane)),
            (HANDOVER_CHECKPOINT, Fact::Text(checkpoint)),
        ];
        let mut event = AuditEvent::new(HANDOVER, Subject::System("audit")).with_facts(&facts);
        if let Some(space) = &apart {
            event = event.in_space(*space);
        }
        let record = self
            .inner
            .assemble(&schema, &event, resource.to_owned(), None)?;
        self.inner.write(record).map_err(Refused::Storage)
    }

    /// Waits for every queued `access` record and stops the writer.
    pub fn close(&self) {
        drop(
            self.access
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take(),
        );
        if let Some(writer) = self
            .writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            let _ = writer.join();
        }
        self.inner.mark_drops();
    }
}

impl Engine {
    /// Checkpoints every trail up to its last record as the process stops, when it seals: a
    /// stopped volume's last day is then covered rather than left open to a rewrite, and a day
    /// that ended while the Host was stopped is still proved by the checkpoint taken at the stop
    /// (BUG-0082). A trail that cannot be read is logged and the others are sealed; a signer that does
    /// not answer ends it, since it would hold the stop for every trail.
    pub fn seal_on_stop(&self) {
        if !self.seals() {
            return;
        }
        let failed = |error: &dyn std::fmt::Display| {
            tracing::error!(
                event.name = "audit.seal_on_stop_failed",
                component = "host",
                error = %error,
                "the audit trails could not all be checkpointed as the process stops"
            );
        };
        let trails = match self.trails() {
            Ok(trails) => trails,
            Err(error) => return failed(&error),
        };
        let mut written = 0;
        for (space, listed) in trails {
            let class = listed.class;
            let resource = match listed.readable() {
                Ok(resource) => resource,
                Err(error) => {
                    failed(&error);
                    continue;
                }
            };
            match self.checkpoint_in(space, class, &resource) {
                Ok(sealed) => written += usize::from(sealed.is_some()),
                Err(error) => {
                    failed(&error);
                    if matches!(error, Unsealed::Signer(_)) {
                        break;
                    }
                }
            }
        }
        if written > 0 {
            tracing::info!(
                event.name = "audit.sealed_on_stop",
                component = "host",
                checkpoints = written,
                "audit trails checkpointed as the process stops"
            );
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.close();
    }
}

impl Stamp {
    /// The stamp of this process: `host_id` from the volume, a `boot_id` drawn now.
    pub fn draw(host_id: HostId, build: &str, config_revision: Digest) -> Result<Self, Refused> {
        use ring::rand::SecureRandom as _;
        let mut boot_id = [0u8; 16];
        ring::rand::SystemRandom::new()
            .fill(&mut boot_id)
            .map_err(|_| Refused::Storage("the system has no source of randomness".to_owned()))?;
        Ok(Self {
            host_id,
            boot_id,
            build: build.to_owned(),
            config_revision,
        })
    }
}

impl Inner {
    /// The trails a record of the space `space` is kept in: the space's own, when it keeps them
    /// apart beside another Plane of its kind, else the Host's, which find a space by resource.
    fn trails_in(&self, space: Option<[u8; 16]>) -> &Arc<dyn Trails> {
        space
            .and_then(|space| self.apart.get(&space))
            .unwrap_or(&self.trails)
    }

    fn build(
        &self,
        schema: &ActionSchema,
        event: &AuditEvent<'_>,
        policy: Option<&dyn Pseudonymizer>,
    ) -> Result<AuditRecord, Refused> {
        if schema.root == SPACE {
            let resource = self.space_root(schema, event)?;
            return self.assemble(schema, event, resource, policy);
        }
        let resource = match event.resource() {
            None => schema.root.to_owned(),
            Some(narrowed)
                if narrowed == schema.root
                    || narrowed.strip_prefix(schema.root).is_some_and(|rest| {
                        rest.strip_prefix('/').is_some_and(|below| {
                            below
                                .split('/')
                                .all(|part| !part.is_empty() && part != "." && part != "..")
                        })
                    }) =>
            {
                narrowed.to_owned()
            }
            Some(other) => {
                return Err(Refused::Resource(format!(
                    "`{}` is recorded under `{}`, and `{other}` is not below it",
                    schema.action, schema.root
                )));
            }
        };
        self.assemble(schema, event, resource, policy)
    }

    /// The resource of a record of an action rooted at [`SPACE`]: the root of the Plane whose
    /// space the record names, `plane/<plane>`, which the event names or the space gives, kept in
    /// that space's trails; a record naming neither a space nor a resource is the Host's own. A
    /// record naming a resource and no space, another space's resource, or a Plane whose trails
    /// are not that space's is refused: no space writes in another's trail. A space the trails do
    /// not run, beside no space of its Plane, is kept under its resource in the Host's own trail,
    /// as every record of a Plane the trails run no space for.
    fn space_root(&self, schema: &ActionSchema, event: &AuditEvent<'_>) -> Result<String, Refused> {
        let refused = |why: String| Refused::Resource(format!("`{}` {why}", schema.action));
        // A record naming no space and no resource is the Host's own: a mutation run in no
        // space, which names no plane id and so stays in the Host's trail.
        let Some(space) = event.space() else {
            return match event.resource() {
                None => Ok(HOST.to_owned()),
                Some(resource) => Err(refused(format!(
                    "names `{resource}` and no space: a space's root is recorded in that space"
                ))),
            };
        };
        // The space's own root when the record narrows none: a phase of a mutation its space's
        // domain applies.
        let root = self.trails.root_of(&space);
        let resource = match (event.resource(), &root) {
            (Some(resource), _) => resource,
            (None, Some(root)) => root.as_str(),
            (None, None) => {
                return Err(refused(format!(
                    "names the space {}, which the Host does not run",
                    permguard_host_core::ids::PlaneId::from_bytes(space)
                )));
            }
        };
        let a_plane = resource
            .strip_prefix("plane/")
            .is_some_and(|plane| !plane.is_empty() && !plane.contains('/'));
        if !a_plane {
            return Err(refused(format!(
                "is recorded under its space's Plane, `plane/<plane>`, and names `{resource}`"
            )));
        }
        // A space kept apart beside another Plane of its kind keeps the record in its own trails
        // by its plane id; any other space is the one the trails keep `plane/<plane>` in. Trails
        // that run neither the space nor that Plane keep it under `plane/<plane>` in the Host's
        // own, as they keep every record of a Plane they run no space for: only trails that name
        // another space, or another root for this one, refuse it.
        let own = self.apart.contains_key(&space)
            || match self.trails.space_of(resource) {
                Some(held) => held == space,
                None => root.is_none(),
            };
        if !own {
            return Err(refused(format!(
                "names `{resource}`, whose trails are not those of the space it names"
            )));
        }
        Ok(resource.to_owned())
    }

    /// The record of `event` under `schema`, in the trail of `resource`, checked already.
    fn assemble(
        &self,
        schema: &ActionSchema,
        event: &AuditEvent<'_>,
        resource: String,
        policy: Option<&dyn Pseudonymizer>,
    ) -> Result<AuditRecord, Refused> {
        let facts = facts_of(schema, event.facts())?;
        let (operation_id, phase) = match (event.operation(), schema.phases) {
            (Some((id, phase)), true) => (Some(*id), Some(phase.as_str().to_owned())),
            (None, false) => (None, None),
            (None, true) => {
                return Err(Refused::Phase(format!(
                    "`{}` records the phase of an operation, and this record names none",
                    schema.action
                )));
            }
            (Some(_), false) => {
                return Err(Refused::Phase(format!(
                    "`{}` is a simple observation, and this record names a phase",
                    schema.action
                )));
            }
        };
        let outcome = event.recorded_outcome();
        if event.target().is_some_and(looks_secret) {
            return Err(Refused::Fact(format!(
                "the target of `{}` is shaped like a token, a key or a proof",
                schema.action
            )));
        }
        let principal = self.principal(event.subject(), &resource, policy)?;
        let component = match schema.root {
            CONTROL => "control-plane".to_owned(),
            DATA => "data-plane".to_owned(),
            // The Plane whose space acts: `plane/<plane>`, checked already.
            SPACE => format!("{}-plane", resource.trim_start_matches("plane/")),
            _ => "host".to_owned(),
        };
        let record = AuditRecord {
            trail: format!("{}:{resource}", schema.class.as_str()),
            seq: 0,
            operation_id,
            phase,
            host_id: self.stamp.host_id,
            boot_id: self.stamp.boot_id,
            plane_id: event.space().or_else(|| self.trails.space_of(&resource)),
            component,
            action: schema.action.to_owned(),
            principal,
            issuer: event.issuer().map(ToOwned::to_owned),
            resource,
            target: event.target().map(ToOwned::to_owned),
            outcome: outcome.as_str().to_owned(),
            facts,
            build: self.stamp.build.clone(),
            config_revision: self.stamp.config_revision.clone(),
            at: self.time.now_secs(),
            monotonic_offset: u64::try_from(self.time.elapsed().as_nanos()).unwrap_or(u64::MAX),
            previous: Digest::compute(b""),
            audit_plane: self
                .audit_plane
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            key: self.signer().map(|signer| record::RecordKey {
                purpose: permguard_host_core::rings::HOST_OPERATIONS.to_owned(),
                epoch: signer.key_set_epoch(),
            }),
        };
        let size = match record.encode() {
            Ok(bytes) => bytes.len(),
            Err(record::RecordError::TooLarge(bytes)) => return Err(Refused::TooLarge(bytes)),
            Err(error) => return Err(Refused::Fact(error.to_string())),
        };
        if size > schema.max_bytes {
            return Err(Refused::TooLarge(size));
        }
        Ok(record)
    }

    /// The principal as the record carries it: the resource-derived pseudonym when the engine
    /// keeps a root, and otherwise the subject rendered as every sink renders it, which masks a
    /// person when no pseudonymiser is configured.
    fn principal(
        &self,
        subject: Subject<'_>,
        resource: &str,
        policy: Option<&dyn Pseudonymizer>,
    ) -> Result<String, Refused> {
        match (subject, &self.pseudonyms) {
            (Subject::Principal(value), Some(pseudonyms)) => pseudonyms
                .pseudonym(resource, "principal", value)
                .ok_or_else(|| {
                    Refused::Fact("the principal's pseudonym could not be derived".to_owned())
                }),
            (other, _) => Ok(other.render(policy)),
        }
    }

    /// How long the day files of a trail of `class` are kept; for ever when `None`.
    fn retention_of(&self, class: Class) -> Option<std::time::Duration> {
        match class {
            Class::Security => self.retention_security.get().copied(),
            Class::Operations | Class::Access => self.retention.get().copied(),
        }
    }

    /// Appends `record` to its trail, opening the trail on first use; a record that starts a new
    /// day seals the days before it and deletes what retention allows.
    fn write(&self, record: AuditRecord) -> Result<Recorded, String> {
        let class = Class::parse(record.trail.split(':').next().unwrap_or_default())
            .ok_or_else(|| format!("`{}` names no class", record.trail))?;
        let resource = record.resource.clone();
        let name = record.trail.clone();
        // What the last run of the work answered is the answer: a backend may run it again
        // when it could not keep what the first run did.
        let mut outcome = Err("the trail was not held".to_owned());
        let key = (self.apart_of(record.plane_id), class, resource.clone());
        self.trails_in(record.plane_id).hold(
            class,
            &resource,
            self.retention_of(class),
            &mut |trail| {
                let known = self.knows(&key, trail);
                match trail.append(record.clone()) {
                    Ok(new_day) => {
                        if known || new_day {
                            self.known(key.clone(), trail);
                        }
                        let recorded = Recorded {
                            trail: name.clone(),
                            seq: trail.next_seq().saturating_sub(1),
                            digest: trail.head().clone(),
                        };
                        if new_day && let Some(today) = trail.last_day().map(ToOwned::to_owned) {
                            self.maintain(trail, record.plane_id, class, &resource, &today, false);
                        }
                        outcome = Ok(recorded);
                        true
                    }
                    Err(error) => {
                        outcome = Err(error.to_string());
                        false
                    }
                }
            },
        )?;
        outcome
    }

    /// Whether this process wrote or read whole every record of the last day of `trail`, up to the
    /// one it continues from.
    fn knows(&self, key: &HeldTrail, trail: &Trail) -> bool {
        self.whole
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .is_some_and(|(day, head)| trail.last_day() == Some(day) && trail.head() == head)
    }

    /// Notes that [`Inner::knows`] holds of `trail` as it is.
    fn known(&self, key: HeldTrail, trail: &Trail) {
        if let Some(day) = trail.last_day() {
            self.whole
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(key, (day.to_owned(), trail.head().clone()));
        }
    }

    /// What seals the trails, when something does.
    fn signer(&self) -> Option<Arc<dyn CheckpointSigner>> {
        self.signer
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The space `space`, when its trails are kept apart beside another Plane of its kind.
    fn apart_of(&self, space: Option<[u8; 16]>) -> Option<[u8; 16]> {
        space.filter(|space| self.apart.contains_key(space))
    }

    /// Seals the days of `trail` before the day file `today`, and with `interval` takes the
    /// checkpoint of the interval besides ([`Trail::seal_interval`]), then deletes what its
    /// retention allows; a failure is logged and degrades a capability, and the record that led
    /// here stands. Answers the checkpoints written. `space` is the space whose record or sweep
    /// led here.
    fn maintain(
        &self,
        trail: &mut Trail,
        space: Option<[u8; 16]>,
        class: Class,
        resource: &str,
        today: &str,
        interval: bool,
    ) -> Vec<String> {
        let mut written = Vec::new();
        if let Some(signer) = self.signer() {
            let (host_id, now) = (self.stamp.host_id, self.time.now_secs());
            let sealed = if interval {
                trail.seal_interval(today, signer.as_ref(), host_id, now)
            } else {
                trail.seal_before(today, signer.as_ref(), host_id, now)
            };
            match sealed {
                Ok(names) => {
                    written = names;
                    self.sealed(class, resource);
                }
                Err(error) => self.seal_failed(class, resource, &error),
            }
        }
        let kept_by = self
            .apart_of(space)
            .or_else(|| self.trails.space_of(resource));
        let egress = self
            .egress
            .get()
            .and_then(|floor| floor.acknowledged(kept_by, class, resource));
        if let Err(error) = trail.prune(today, egress.as_ref().map(|held| held.as_deref())) {
            tracing::error!(
                event.name = "audit.retention_failed",
                component = "host",
                error = %error,
                "sealed audit days past their retention could not be deleted; the next sweep retries"
            );
        }
        written
    }

    /// The trail of `(class, resource)` sealed: `audit_checkpoint` is restored once no trail's
    /// seal is failing.
    fn sealed(&self, class: Class, resource: &str) {
        let mut unsealed = self.unsealed.lock().unwrap_or_else(PoisonError::into_inner);
        unsealed.remove(&(class, resource.to_owned()));
        if unsealed.is_empty()
            && let Some(health) = self.health.get()
        {
            health
                .lifecycle()
                .restore(permguard_core::lifecycle::HOST, CHECKPOINT_CAPABILITY);
        }
    }

    /// Said once in the log until the trail is sealed again: a shipping pass retries it too.
    fn seal_failed(&self, class: Class, resource: &str, error: &Unsealed) {
        let newly = self
            .unsealed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((class, resource.to_owned()));
        if newly {
            tracing::error!(
                event.name = "audit.checkpoint_unsealed",
                component = "host",
                trail = %trail_name(class, resource),
                error = %error,
                "an audit checkpoint could not be sealed; the next sweep retries"
            );
        }
        if let Some(health) = self.health.get() {
            health.lifecycle().degrade(
                permguard_core::lifecycle::HOST,
                CHECKPOINT_CAPABILITY,
                format!("an audit checkpoint could not be sealed: {error}"),
            );
        }
    }

    /// Asks the registered witness to co-sign every checkpoint of `trails` that has no
    /// co-signature yet, outside every trail's lock; the first one unanswered stops the round and
    /// leaves the rest to the next sweep. `audit_witness` is degraded while any trail has a
    /// checkpoint the witness left unanswered, and restored once none has.
    fn ask_witness(&self, trails: &[(Option<[u8; 16]>, Class, String)]) {
        let Some(witness) = self.witness.get() else {
            return;
        };
        let mut unanswered = None;
        let mut answered = Vec::new();
        'trails: for (space, class, resource) in trails {
            let Ok(Some(held)) = self.trails_in(*space).view(*class, resource) else {
                continue;
            };
            let Ok(names) = held.checkpoint_names() else {
                continue;
            };
            for name in checkpoint::ordered(names.iter().cloned()) {
                let cosigned = checkpoint::witness_name(&name);
                if names.contains(&cosigned) {
                    continue;
                }
                let answer = held
                    .checkpoint(&name)
                    .map_err(|error| error.to_string())
                    .and_then(|envelope| witness.cosign(&envelope.unwrap_or_default()))
                    .and_then(|signature| {
                        held.publish_checkpoint(&cosigned, &signature)
                            .map_err(|error| error.to_string())
                    });
                if let Err(error) = answer {
                    unanswered = Some(((*class, resource.clone()), error));
                    break 'trails;
                }
            }
            answered.push((*class, resource.clone()));
        }
        let pending = {
            let mut pending = self
                .unwitnessed
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for key in &answered {
                pending.remove(key);
            }
            if let Some((key, _)) = &unanswered {
                pending.insert(key.clone());
            }
            !pending.is_empty()
        };
        let unanswered = unanswered.map(|(_, error)| error);
        let Some(health) = self.health.get() else {
            if let Some(error) = &unanswered {
                tracing::warn!(
                    event.name = "audit.witness_unanswered",
                    component = "host",
                    error = %error,
                    "the audit witness did not co-sign a checkpoint; the next sweep asks again"
                );
            }
            return;
        };
        match unanswered {
            None if pending => {}
            Some(error) => {
                tracing::warn!(
                    event.name = "audit.witness_unanswered",
                    component = "host",
                    error = %error,
                    "the audit witness did not co-sign a checkpoint; the next sweep asks again"
                );
                health.lifecycle().degrade(
                    permguard_core::lifecycle::HOST,
                    WITNESS_CAPABILITY,
                    format!("the audit witness did not co-sign a checkpoint: {error}"),
                );
            }
            None => health
                .lifecycle()
                .restore(permguard_core::lifecycle::HOST, WITNESS_CAPABILITY),
        }
    }

    /// Writes a record whose loss the caller is not answered: counted, logged, and the Host's
    /// readiness degraded.
    fn write_or_count(&self, record: AuditRecord) {
        let action = record.action.clone();
        if let Err(error) = self.write(record) {
            self.count_loss(&action, &error);
        }
    }

    fn count_loss(&self, action: &str, error: &str) {
        let lost = self.lost.fetch_add(1, Ordering::SeqCst) + 1;
        tracing::error!(
            event.name = "audit.record_unwritten",
            component = "host",
            action = %action,
            error = %error,
            "an audit record could not be written; the operation goes on"
        );
        if let Some(health) = self.health.get() {
            health.lifecycle().degrade(
                permguard_core::lifecycle::HOST,
                CAPABILITY,
                format!("{lost} audit records could not be written"),
            );
        }
    }

    fn write_access(&self, record: AuditRecord) {
        self.mark_drops();
        self.write_or_count(record);
    }

    /// Writes, in each access trail that has a gap, the record that marks it.
    fn mark_drops(&self) {
        let pending = std::mem::take(
            &mut *self
                .pending_drops
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        let Some(schema) = self
            .registry
            .iter()
            .find(|schema| schema.action == "audit.access_dropped")
        else {
            return;
        };
        for (resource, dropped) in pending {
            let facts = [("dropped", Fact::Uint(dropped))];
            let event = AuditEvent::new("audit.access_dropped", Subject::System("audit"))
                .in_resource(&resource)
                .with_facts(&facts);
            match self.build(schema, &event, None) {
                Ok(record) => self.write_or_count(record),
                Err(error) => self.count_loss("audit.access_dropped", &error.to_string()),
            }
        }
    }
}

fn facts_of(
    schema: &ActionSchema,
    facts: &[(&str, Fact<'_>)],
) -> Result<BTreeMap<String, FactValue>, Refused> {
    let mut out = BTreeMap::new();
    for (name, value) in facts {
        let declared = schema
            .facts
            .iter()
            .find(|(declared, _)| declared == name)
            .map(|(_, kind)| *kind)
            .ok_or_else(|| {
                Refused::Fact(format!("`{}` declares no fact `{name}`", schema.action))
            })?;
        let value = match (declared, value) {
            (FactType::Text(max), Fact::Text(text)) => {
                if text.len() > max {
                    return Err(Refused::Fact(format!(
                        "the fact `{name}` of `{}` is longer than {max} bytes",
                        schema.action
                    )));
                }
                if looks_secret(text) {
                    return Err(Refused::Fact(format!(
                        "the fact `{name}` of `{}` is shaped like a token, a key or a proof",
                        schema.action
                    )));
                }
                FactValue::Text((*text).to_owned())
            }
            (FactType::Uint, Fact::Uint(number)) => FactValue::Uint(*number),
            (FactType::Bool, Fact::Bool(flag)) => FactValue::Bool(*flag),
            _ => {
                return Err(Refused::Fact(format!(
                    "the fact `{name}` of `{}` is not of its declared type",
                    schema.action
                )));
            }
        };
        if out.insert((*name).to_owned(), value).is_some() {
            return Err(Refused::Fact(format!(
                "the fact `{name}` of `{}` is given twice",
                schema.action
            )));
        }
    }
    Ok(out)
}

/// Whether a text looks like what a fact or a target may never carry: an authorization header,
/// a PEM block, a compact JWS, JWT or JWE (detached and unsecured forms included), a PASETO, or a
/// well-known API key. A heuristic over shapes, never a proof of absence.
pub(crate) fn looks_secret(text: &str) -> bool {
    let trimmed = text.trim();
    let lower = trimmed.to_ascii_lowercase();
    let scheme = lower.split_whitespace().next().unwrap_or_default();
    if (matches!(scheme, "bearer" | "basic" | "negotiate")
        && lower.split_whitespace().nth(1).is_some())
        || lower.contains("-----begin")
    {
        return true;
    }
    if ["v1.", "v2.", "v3.", "v4."]
        .iter()
        .any(|version| lower.starts_with(version))
        && (lower[3..].starts_with("local.") || lower[3..].starts_with("public."))
    {
        return true;
    }
    if [
        "ghp_",
        "gho_",
        "ghs_",
        "github_pat_",
        "xoxb-",
        "xoxp-",
        "sk-",
        "akia",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix) && trimmed.len() >= 16)
    {
        return true;
    }
    let base64url = |part: &str| {
        part.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let parts: Vec<&str> = trimmed.split('.').collect();
    // JOSE compact forms start with a header that decodes to `{"`: base64url `eyJ`.
    if (parts.len() == 3 || parts.len() == 5)
        && parts[0].starts_with("eyJ")
        && parts.iter().all(|part| base64url(part))
    {
        return true;
    }
    // Any other three long base64url parts, when they carry upper case beside lower case or
    // digits, as random bytes do: a host name such as `controlplane.permguard.internal` is not a
    // token.
    parts.len() == 3
        && parts.iter().all(|part| part.len() >= 8 && base64url(part))
        && trimmed.bytes().any(|b| b.is_ascii_uppercase())
        && trimmed
            .bytes()
            .any(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// The engine as the process's audit sink: every recorder and handle writes through it, and
/// each record goes to `also`, the sink `audit.destination` chose, too.
pub struct HostAuditSink {
    engine: Arc<Engine>,
    also: Option<Arc<dyn AuditSink>>,
}

impl HostAuditSink {
    /// The engine, forwarding to `also` when the destination names one.
    pub fn new(engine: Arc<Engine>, also: Option<Arc<dyn AuditSink>>) -> Self {
        Self { engine, also }
    }

    /// The engine behind the sink.
    pub fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }
}

impl AuditSink for HostAuditSink {
    fn name(&self) -> &'static str {
        "host"
    }

    /// Drains the access queue on a thread of its own, so the caller's shutdown deadline bounds
    /// the wait rather than a blocked worker, then shuts the destination down.
    fn shutdown(&self) -> BoxFuture<'_, Result<(), AuditError>> {
        let engine = Arc::clone(&self.engine);
        Box::pin(async move {
            Closing::start(engine).await;
            match &self.also {
                Some(also) => also.shutdown().await,
                None => Ok(()),
            }
        })
    }

    fn record<'a>(
        &'a self,
        event: &'a AuditEvent<'a>,
        policy: Option<&'a dyn Pseudonymizer>,
    ) -> BoxFuture<'a, Result<(), AuditError>> {
        Box::pin(async move {
            self.engine
                .append(event, policy)
                .map_err(|refused| match refused {
                    Refused::Storage(detail) => AuditError::unavailable(detail),
                    other => AuditError::backend(other.to_string()),
                })?;
            match &self.also {
                Some(also) => also.record(event, policy).await,
                None => Ok(()),
            }
        })
    }
}

/// The engine's close, run on a thread and awaited: completes once the access queue is drained.
struct Closing {
    state: Arc<Mutex<(bool, Option<std::task::Waker>)>>,
}

impl Closing {
    fn start(engine: Arc<Engine>) -> Self {
        let state = Arc::new(Mutex::new((false, None::<std::task::Waker>)));
        let shared = Arc::clone(&state);
        let closing = Arc::clone(&engine);
        let spawned = std::thread::Builder::new()
            .name("audit-close".to_owned())
            .spawn(move || {
                closing.close();
                closing.seal_on_stop();
                let mut held = shared.lock().unwrap_or_else(PoisonError::into_inner);
                held.0 = true;
                if let Some(waker) = held.1.take() {
                    waker.wake();
                }
            });
        if spawned.is_err() {
            // No thread to run it on: closed here, which is no worse than before.
            engine.close();
            engine.seal_on_stop();
            state.lock().unwrap_or_else(PoisonError::into_inner).0 = true;
        }
        Self { state }
    }
}

impl std::future::Future for Closing {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        let mut held = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if held.0 {
            std::task::Poll::Ready(())
        } else {
            held.1 = Some(context.waker().clone());
            std::task::Poll::Pending
        }
    }
}

#[cfg(test)]
mod tests;
