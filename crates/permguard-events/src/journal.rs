// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the temporal path keeps of one ledger's history beside the Host's event stream: the bounds
//! the history is held to, what the plane knows of each occurrence, and why a read or a write of
//! it failed.
//!
//! The records themselves are the Host's: the Data Plane writes every event on its Host's stream
//! engine, which owns the run, the sequence, the flush and the shipping (WP-6.2a). No Plane keeps a
//! journal of its own (`req1-iam-community.md` Files on the volume, S-001).
//!
//! # Why retention is not the acknowledgement
//!
//! A decision record is evidence. Once the control plane acknowledges it, the producer is free to
//! forget it. An event record is evidence **and an input**: it is the history a temporal policy
//! reads. Forgetting it the moment it shipped would silently change what future decisions mean,
//! so what is kept is bounded by what the loaded policies can still ask about, widened by the
//! configured lateness and clock skew ([`Bounds::required_retention`]); a deployment whose
//! configured retention is shorter is refused at load rather than discovering at the first
//! deletion that its policies answer differently.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::record::DigestError;

/// What this ledger already knows about one occurrence id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnownOccurrence {
    /// The id a client retries with.
    pub event_id: String,
    /// The source the occurrence was recorded under, with `event_id` what identifies it (WP-6.2a);
    /// absent for a record that names none, identified by `event_id` alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    /// Where the occurrence sits in this stream.
    pub seq: u64,
    /// The canonical digest of what was recorded under that id.
    pub occurrence_digest: String,
    /// The stable decision identity reserved for this occurrence, when it decides.
    ///
    /// Persisted before the decision log write so a crash between the audit record and the
    /// response commit cannot turn one occurrence into two decision identities on retry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_id: Option<String>,
    /// Which profile routed the occurrence when it was recorded.
    ///
    /// Kept so a completed retry can be answered without loading the profile it was decided
    /// under — which is the point: a retry must survive that profile being updated, or removed.
    /// `None` is an entry written before this was recorded, and reads as "cannot be checked": such
    /// a retry takes the full path rather than being answered from an unverifiable claim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// The event type it was recorded as, kept for the same reason and read the same way.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The answer this plane gave, as it gave it.
    pub response: Value,
}

/// How much one ledger's event stream may hold, and how long its history must be kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The bound on event records, excluding the reserve.
    pub max_bytes: u64,
    /// The largest single record this plane accepts.
    pub max_record_bytes: u64,
    /// The shortest history this deployment promises to keep, before the policy-derived
    /// requirement is applied on top.
    pub retention_minimum: Duration,
    /// How late an event may arrive and still be accepted.
    pub allowed_lateness: Duration,
    /// How far a caller's clock may differ from this one.
    pub clock_skew: Duration,
}

impl Default for Bounds {
    /// The deployment defaults, taken from the configuration that publishes them.
    ///
    /// Read from `permguard_core::config` rather than written here, because these numbers are also
    /// what `permguard config show` prints and what the shipped configuration files document. Two
    /// copies would drift the first time one of them was tuned, and the symptom would be a
    /// deployment whose history behaves differently from what its own configuration says.
    fn default() -> Self {
        Self {
            max_bytes: permguard_core::config::DEFAULT_EVENTS_MAX_BYTES,
            max_record_bytes: permguard_core::config::DEFAULT_EVENTS_MAX_RECORD_BYTES,
            retention_minimum: permguard_core::config::DEFAULT_EVENTS_RETENTION_MINIMUM,
            allowed_lateness: permguard_core::config::DEFAULT_EVENTS_ALLOWED_LATENESS,
            clock_skew: permguard_core::config::DEFAULT_EVENTS_CLOCK_SKEW,
        }
    }
}

impl Bounds {
    /// The history this configuration actually guarantees, given what the loaded policies ask for.
    ///
    /// A policy's `max_window` is how far back it may look. An event that arrives late, or from a
    /// clock that runs behind, must still land inside that window — so the history has to keep
    /// `max_window + allowed_lateness + clock_skew`, and a configured minimum shorter than that is
    /// a configuration whose policies would quietly start answering differently once eviction
    /// caught up with them.
    pub fn required_retention(&self, max_window: Duration) -> Duration {
        max_window
            .saturating_add(self.allowed_lateness)
            .saturating_add(self.clock_skew)
    }

    /// Whether this configuration can serve policies that look back `max_window`.
    pub fn admits(&self, max_window: Duration) -> Result<(), JournalError> {
        let required = self.required_retention(max_window);
        if self.retention_minimum < required {
            return Err(JournalError::Retention {
                configured: self.retention_minimum,
                required,
            });
        }

        Ok(())
    }
}

/// Why a read or a write of a ledger's history failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalError {
    Io(String),
    /// A complete record that is not one — corruption, not a torn write.
    Corrupt(String),
    Malformed(String),
    Digest(DigestError),
    /// The byte bound is reached. Temporal history is never dropped to make room.
    Full,
    /// Configured retention is shorter than the loaded policies need.
    Retention {
        configured: Duration,
        required: Duration,
    },
}

impl std::fmt::Display for JournalError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(detail) => write!(formatter, "{detail}"),
            Self::Corrupt(detail) => write!(formatter, "the ledger's history is damaged: {detail}"),
            Self::Malformed(detail) => write!(formatter, "{detail}"),
            Self::Digest(detail) => write!(formatter, "{detail}"),
            Self::Full => write!(
                formatter,
                "the event stream is full: temporal history is never discarded to make room, because \
                 losing an event silently changes what future decisions mean"
            ),
            Self::Retention {
                configured,
                required,
            } => write!(
                formatter,
                "retention is {configured:?} and the loaded policies look back {required:?}: a \
                 history that forgets what a policy can still ask about changes what future \
                 decisions mean"
            ),
        }
    }
}

impl std::error::Error for JournalError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// Retention is refused before it can silently change what a policy sees.
    #[test]
    fn a_retention_shorter_than_the_loaded_policies_need_is_refused() {
        let bounds = Bounds {
            retention_minimum: Duration::from_secs(60 * 60),
            allowed_lateness: Duration::from_secs(5 * 60),
            clock_skew: Duration::from_secs(30),
            ..Bounds::default()
        };

        // A one-hour window needs an hour plus lateness plus skew — more than the hour configured.
        assert!(matches!(
            bounds.admits(Duration::from_secs(60 * 60)),
            Err(JournalError::Retention { .. })
        ));
        // Half an hour fits comfortably.
        assert!(bounds.admits(Duration::from_secs(30 * 60)).is_ok());
    }
}
