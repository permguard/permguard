// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The session's messages, byte for byte (`contracts/cbor/session.json`, version 2: the
//! membership session on tokens, `req1-iam-community.md` Memberships, Transport).
//!
//! | Message      | Shape                                                                                                  |
//! | ------------ | ------------------------------------------------------------------------------------------------------ |
//! | presentation | {1 identity document, 2 [succession records], 3 epoch-1 public key}: what `GET /host/v1/identity` answers |
//! | `open`       | {1 version, 2 operation, 3? membership_id, 4? task, 5 challenge, 6 declared_assurance}                 |
//! | `proved`     | {1 proof, 2 presentation, 3 statement, 4 attest}                                                       |
//!
//! Every map is closed and canonical; an absent optional member is omitted, never null. The
//! `proof` is the compact JWS `first_contact::SigningCredential::prove` signs, for the `open`'s challenge:
//! the coordinating Control Plane's identifier, its Host identity's first fingerprint and the
//! digest of `statement`, the coordinator's `host.operations` ring statement.

use std::fmt;
use std::str::FromStr;

use permguard_core::assurance::AssuranceProfile;
use permguard_objects::cbor::Value;

use crate::identity::record::{Labelled, RecordError, encode, uint};

/// The `open` version this build speaks.
pub const VERSION: u64 = 2;
/// The RFC 9266 `tls-exporter` length.
pub const EXPORTER_BYTES: usize = 32;
/// The longest `membership_id` or `task` a message carries.
pub const MAX_NAME_BYTES: usize = 128;
/// The largest frame the channel reads: a presentation with a long succession chain fits.
pub const MAX_FRAME_BYTES: usize = 512 * 1024;

/// What a session is opened for: a closed registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// The member asks only who the coordinator is: answered by `proved`, nothing after it.
    Prove,
    /// A member asks to join a membership (WP-11).
    Enroll,
    /// A member runs a task of its membership (WP-11).
    Task,
    /// A member asks its coordinator for the manifests of its membership, or for its revocation
    /// (WP-4.1).
    Membership,
}

impl Operation {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Prove => "prove",
            Self::Enroll => "enroll",
            Self::Task => "task",
            Self::Membership => "membership",
        }
    }
}

impl FromStr for Operation {
    type Err = RecordError;

    fn from_str(value: &str) -> Result<Self, RecordError> {
        match value {
            "prove" => Ok(Self::Prove),
            "enroll" => Ok(Self::Enroll),
            "task" => Ok(Self::Task),
            "membership" => Ok(Self::Membership),
            _ => Err(RecordError("not a session operation".to_owned())),
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A Host's published identity, as a `proved` frame carries the coordinator's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Presentation {
    pub document: Vec<u8>,
    pub successions: Vec<Vec<u8>>,
    pub first_public_key: Vec<u8>,
}

impl Presentation {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        encode(vec![
            (Value::Int(1), Value::Bytes(self.document.clone())),
            (
                Value::Int(2),
                Value::Array(
                    self.successions
                        .iter()
                        .map(|record| Value::Bytes(record.clone()))
                        .collect(),
                ),
            ),
            (Value::Int(3), Value::Bytes(self.first_public_key.clone())),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        bounded(bytes)?;
        let mut map = Labelled::read(bytes, "a presentation")?;
        let presentation = Self {
            document: map.bytes(1)?,
            successions: map.byte_strings(2)?,
            first_public_key: map.bytes(3)?,
        };
        map.finish()?;
        Ok(presentation)
    }
}

/// The member's first frame: what the session is for, and the challenge the coordinator's proof
/// answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Open {
    pub version: u64,
    pub operation: Operation,
    /// The membership a `membership` or `task` session is about; absent otherwise.
    pub membership_id: Option<String>,
    /// The task a `task` session runs; absent otherwise.
    pub task: Option<String>,
    /// The member's first-contact challenge, unpadded base64url of 16 to 64 bytes.
    pub challenge: String,
    /// A declaration for compatibility and audit, never attestation.
    pub declared_assurance: AssuranceProfile,
}

impl Open {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut pairs = vec![
            (Value::Int(1), uint(self.version)?),
            (
                Value::Int(2),
                Value::Text(self.operation.as_str().to_owned()),
            ),
        ];
        if let Some(membership_id) = &self.membership_id {
            pairs.push((Value::Int(3), Value::Text(membership_id.clone())));
        }
        if let Some(task) = &self.task {
            pairs.push((Value::Int(4), Value::Text(task.clone())));
        }
        pairs.push((Value::Int(5), Value::Text(self.challenge.clone())));
        pairs.push((
            Value::Int(6),
            Value::Text(self.declared_assurance.as_str().to_owned()),
        ));
        encode(pairs)
    }

    /// Reads an `open`: a version this build does not speak, an unknown operation or profile, a
    /// name beyond its bound, a membership or task its operation does not take, or a challenge
    /// that is not one is refused here.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        bounded(bytes)?;
        let mut map = Labelled::read(bytes, "an open")?;
        let open = Self {
            version: map.uint(1)?,
            operation: map.text(2)?.parse()?,
            membership_id: map.optional_text(3)?,
            task: map.optional_text(4)?,
            challenge: map.text(5)?,
            declared_assurance: profile(&map.text(6)?)?,
        };
        map.finish()?;
        if open.version != VERSION {
            return Err(RecordError(format!(
                "open version {} is not {VERSION}",
                open.version
            )));
        }
        for name in [open.membership_id.as_deref(), open.task.as_deref()]
            .into_iter()
            .flatten()
        {
            if name.is_empty() || name.len() > MAX_NAME_BYTES {
                return Err(RecordError(format!(
                    "a membership id or task is 1 to {MAX_NAME_BYTES} bytes"
                )));
            }
        }
        let scoped = match open.operation {
            // Who the coordinator is, and an enrollment, name no membership yet and no task.
            Operation::Prove | Operation::Enroll => {
                open.membership_id.is_none() && open.task.is_none()
            }
            // A membership session names the one membership it reads, and no task.
            Operation::Membership => open.membership_id.is_some() && open.task.is_none(),
            // A task session names the one membership and the one task it serves.
            Operation::Task => open.membership_id.is_some() && open.task.is_some(),
        };
        if !scoped {
            return Err(RecordError(
                "the open names a membership or a task its operation does not take".to_owned(),
            ));
        }
        crate::first_contact::check_challenge(&open.challenge).map_err(RecordError)?;
        Ok(open)
    }
}

/// The coordinator's answer to `open`: its first-contact proof for the member's challenge, the
/// Host identity the proof names, the ring statement whose digest it binds, and the Control Plane
/// space's `control.attest` statement, bound to that Host identity by its binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proved {
    pub proof: String,
    /// The coordinator Host identity's presentation.
    pub presentation: Vec<u8>,
    /// The deterministic CBOR of the coordinator's `host.operations` ring statement, what signs
    /// manifests, leases and zone keys.
    pub statement: Vec<u8>,
    /// The deterministic CBOR of the Control Plane space's `control.attest` ring statement, what
    /// signs head statements and import checkpoints.
    pub attest: Vec<u8>,
}

impl Proved {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        encode(vec![
            (Value::Int(1), Value::Text(self.proof.clone())),
            (Value::Int(2), Value::Bytes(self.presentation.clone())),
            (Value::Int(3), Value::Bytes(self.statement.clone())),
            (Value::Int(4), Value::Bytes(self.attest.clone())),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        bounded(bytes)?;
        let mut map = Labelled::read(bytes, "a proved")?;
        let proved = Self {
            proof: map.text(1)?,
            presentation: map.bytes(2)?,
            statement: map.bytes(3)?,
            attest: map.bytes(4)?,
        };
        map.finish()?;
        Ok(proved)
    }
}

fn bounded(bytes: &[u8]) -> Result<(), RecordError> {
    if bytes.len() > MAX_FRAME_BYTES {
        return Err(RecordError(format!(
            "a session message of {} bytes, beyond {MAX_FRAME_BYTES}",
            bytes.len()
        )));
    }
    Ok(())
}

fn profile(name: &str) -> Result<AssuranceProfile, RecordError> {
    name.parse()
        .map_err(|_| RecordError("not an assurance profile".to_owned()))
}

#[cfg(test)]
mod tests;
