// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A key ring as its Host presents it to whoever verifies under it, byte for byte
//! (`contracts/cbor/keys.json`, `contracts/cbor/membership.json`), and its verification.
//!
//! | Record               | Shape                                                                                       |
//! | -------------------- | ------------------------------------------------------------------------------------------- |
//! | ring binding payload | {1 host_id, 2 ring, 3 epoch, 4 key_set_digest, 5 suite, 6 not_before, 7 not_after}, COSE_Sign1 `permguard.host.ring-binding.v1` by the identity key |
//! | ring statement       | {1 ring, 2 epoch, 3 suite, 4 keys, 5 binding}: the keys, and the binding of their set        |
//!
//! The keys of a statement are trusted for one reason: their set is the one a binding names, and
//! the binding is signed by the identity of the Host that presents it ([`verify_statement`]).

use std::fmt;

use permguard_core::domains::protected;
use permguard_core::identifier::HostId;
use permguard_core::keys::Jwk;
use permguard_objects::cbor::Value;
use permguard_objects::cose::Sign1;
use permguard_objects::crypto::suite::Suite;
use permguard_objects::crypto::thumbprint::{self, KeySet};

use crate::published::Verified;
use crate::records::{Labelled, RecordError, encode, uint};
use crate::rings;

/// The most bytes a ring binding's payload takes: a peer presents it (WP-11).
pub const MAX_BINDING_BYTES: usize = 4096;
/// The most bytes a ring binding's envelope takes: its payload's bound, the protected header and
/// the signature. Checked before the envelope is parsed.
pub const MAX_BINDING_ENVELOPE_BYTES: usize = MAX_BINDING_BYTES + 512;
/// The most bytes a ring statement takes, as every record it is carried in.
pub const MAX_RECORD_BYTES: usize = 256 * 1024;
/// The most keys one ring statement carries.
pub const MAX_KEYS: usize = 64;

/// The payload of a ring binding: the identity key vouches for one published set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Binding {
    pub host_id: HostId,
    pub ring: String,
    pub epoch: u64,
    pub key_set_digest: [u8; 32],
    pub suite: Suite,
    pub not_before: u64,
    pub not_after: u64,
}

impl Binding {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        encode(vec![
            (
                Value::Int(1),
                Value::Bytes(self.host_id.as_bytes().to_vec()),
            ),
            (Value::Int(2), Value::Text(self.ring.clone())),
            (Value::Int(3), uint(self.epoch)?),
            (Value::Int(4), Value::Bytes(self.key_set_digest.to_vec())),
            (Value::Int(5), Value::Text(self.suite.name().to_owned())),
            (Value::Int(6), uint(self.not_before)?),
            (Value::Int(7), uint(self.not_after)?),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() > MAX_BINDING_BYTES {
            return Err(RecordError(format!(
                "a ring binding takes at most {MAX_BINDING_BYTES} bytes"
            )));
        }
        let mut map = Labelled::read(bytes, "a ring binding")?;
        let binding = Self {
            host_id: HostId::from_bytes(map.id(1)?),
            ring: map.text(2)?,
            epoch: map.uint(3)?,
            key_set_digest: map.fixed(4)?,
            suite: map.suite(5)?,
            not_before: map.uint(6)?,
            not_after: map.uint(7)?,
        };
        map.finish()?;
        if binding.not_after <= binding.not_before {
            return Err(RecordError(
                "a ring binding ends after it begins".to_owned(),
            ));
        }
        Ok(binding)
    }
}

/// Verifies a ring binding under the identity key `(suite, public_key)` of `host_id`, for `ring`
/// at `now`, and answers what it binds: a binding for another Host or ring, outside its validity
/// or under another key is refused.
pub fn verify_binding(
    envelope: &[u8],
    identity_suite: Suite,
    identity_public_key: &[u8],
    host_id: &HostId,
    ring: &str,
    now: u64,
) -> Result<Binding, String> {
    let binding = attested_binding(envelope, identity_suite, identity_public_key, host_id, ring)?;
    if now < binding.not_before || now >= binding.not_after {
        return Err("the binding is outside its validity".to_owned());
    }
    Ok(binding)
}

/// What a ring binding attests, signed by the identity key `(suite, public_key)` of `host_id` for
/// `ring`, whenever it was valid: what tells a key set the Host's identity once bound, read after
/// the binding's validity, as `restore reconcile` reads the keys an operator kept apart. A
/// binding for another Host or ring, or under another key, is refused.
pub fn attested_binding(
    envelope: &[u8],
    identity_suite: Suite,
    identity_public_key: &[u8],
    host_id: &HostId,
    ring: &str,
) -> Result<Binding, String> {
    if envelope.len() > MAX_BINDING_ENVELOPE_BYTES {
        return Err(format!(
            "a ring binding envelope takes at most {MAX_BINDING_ENVELOPE_BYTES} bytes"
        ));
    }
    let sign1 = Sign1::decode(envelope).map_err(|error| error.to_string())?;
    let payload = sign1
        .verify(
            identity_suite,
            identity_public_key,
            protected::HOST_RING_BINDING,
        )
        .map_err(|error| error.to_string())?;
    let binding = Binding::decode(payload).map_err(|error| error.to_string())?;
    if binding.host_id != *host_id {
        return Err("the binding names another Host".to_owned());
    }
    if binding.ring != ring {
        return Err(format!(
            "the binding names `{}`, not `{ring}`",
            binding.ring
        ));
    }
    Ok(binding)
}

/// A key set as a Host presents it: its keys and the binding of their set to its identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RingStatement {
    pub ring: String,
    pub epoch: u64,
    pub suite: Suite,
    /// The RFC 7517 JSON of each published key.
    pub keys: Vec<String>,
    pub binding: Vec<u8>,
}

impl RingStatement {
    pub fn value(&self) -> Result<Value, RecordError> {
        Ok(Value::Map(vec![
            (Value::Int(1), Value::Text(self.ring.clone())),
            (Value::Int(2), uint(self.epoch)?),
            (Value::Int(3), Value::Text(self.suite.name().to_owned())),
            (
                Value::Int(4),
                Value::Array(self.keys.iter().cloned().map(Value::Text).collect()),
            ),
            (Value::Int(5), Value::Bytes(self.binding.clone())),
        ]))
    }

    pub fn read(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "a ring statement")?;
        let statement = Self {
            ring: map.text(1)?,
            epoch: map.uint(2)?,
            suite: map.suite(3)?,
            keys: map.texts(4)?,
            binding: map.bytes(5)?,
        };
        map.finish()?;
        if statement.keys.is_empty() || statement.keys.len() > MAX_KEYS {
            return Err(RecordError(format!(
                "a ring statement carries 1 to {MAX_KEYS} keys"
            )));
        }
        Ok(statement)
    }

    /// The statement's bytes, as a session's proof, a shipped batch or a journal entry carries it.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let Value::Map(pairs) = self.value()? else {
            return Err(RecordError("a ring statement is a map".to_owned()));
        };
        encode(pairs)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(RecordError(format!(
                "a ring statement takes at most {MAX_RECORD_BYTES} bytes"
            )));
        }
        let value = permguard_objects::cbor::decode_canonical(bytes)
            .map_err(|error| RecordError(format!("a ring statement: {error}")))?;
        Self::read(value)
    }
}

/// Why a ring statement does not verify under the identity that presents it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StatementError {
    /// It names another ring, Host, epoch or key set than its binding, or its binding is not
    /// signed by that identity.
    Unverified(String),
    /// Its binding is signed and does not read.
    Malformed(RecordError),
}

impl fmt::Display for StatementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unverified(detail) => write!(f, "does not verify: {detail}"),
            Self::Malformed(error) => write!(f, "does not verify: {error}"),
        }
    }
}

impl std::error::Error for StatementError {}

impl From<RecordError> for StatementError {
    fn from(error: RecordError) -> Self {
        Self::Malformed(error)
    }
}

/// Verifies a ring statement presented by `owner` (a verified identity chain) at `now`: the
/// binding under the identity key its `kid` names, and the keys digesting to the set it binds.
pub fn verify_statement(
    statement: &RingStatement,
    owner: &Verified,
    now: Option<u64>,
) -> Result<Binding, StatementError> {
    if !rings::has_keys(&statement.ring) {
        return Err(StatementError::Unverified(format!(
            "`{}` is not a ring a membership verifies under",
            statement.ring
        )));
    }
    let sign1 = Sign1::decode(&statement.binding)
        .map_err(|error| StatementError::Unverified(error.to_string()))?;
    let header = sign1
        .header()
        .map_err(|error| StatementError::Unverified(error.to_string()))?;
    let signer = std::str::from_utf8(&header.kid)
        .ok()
        .filter(|text| !text.is_empty() && !text.starts_with('0'))
        .and_then(|text| text.parse::<usize>().ok())
        .filter(|epoch| *epoch >= 1 && *epoch <= owner.public_keys.len())
        .ok_or_else(|| {
            StatementError::Unverified(format!(
                "the binding of `{}` names no identity epoch of its Host",
                statement.ring
            ))
        })?;
    let binding = match now {
        Some(now) => verify_binding(
            &statement.binding,
            owner.suite,
            &owner.public_keys[signer - 1],
            &owner.host_id,
            &statement.ring,
            now,
        )
        .map_err(StatementError::Unverified)?,
        None => {
            let payload = sign1
                .verify(
                    owner.suite,
                    &owner.public_keys[signer - 1],
                    protected::HOST_RING_BINDING,
                )
                .map_err(|error| StatementError::Unverified(error.to_string()))?;
            let binding = Binding::decode(payload)?;
            if binding.host_id != owner.host_id || binding.ring != statement.ring {
                return Err(StatementError::Unverified(
                    "the binding names another Host or ring".to_owned(),
                ));
            }
            binding
        }
    };
    if binding.epoch != statement.epoch || binding.suite != statement.suite {
        return Err(StatementError::Unverified(format!(
            "the binding of `{}` is of another epoch or suite than the statement",
            statement.ring
        )));
    }
    let digest = keys_digest(statement)?;
    if digest != binding.key_set_digest {
        return Err(StatementError::Unverified(format!(
            "the keys of `{}` do not digest to the set its binding names",
            statement.ring
        )));
    }
    Ok(binding)
}

/// The digest of the key set `statement` presents, each key's `kid` its thumbprint in the ring.
pub fn keys_digest(statement: &RingStatement) -> Result<[u8; 32], StatementError> {
    let mut thumbprints = Vec::with_capacity(statement.keys.len());
    for text in &statement.keys {
        let jwk: Jwk = serde_json::from_str(text).map_err(|error| {
            StatementError::Unverified(format!("a key of `{}`: {error}", statement.ring))
        })?;
        let thumbprint = thumbprint::jwk_thumbprint_of(&jwk).ok_or_else(|| {
            StatementError::Unverified(format!(
                "a key of `{}` is no key of a suite",
                statement.ring
            ))
        })?;
        // Its `kid` names the key it holds, in the ring it is presented for.
        if jwk.kid != format!("{}:{thumbprint}", statement.ring) {
            return Err(StatementError::Unverified(format!(
                "a key of `{}` names another kid than its thumbprint",
                statement.ring
            )));
        }
        thumbprints.push(thumbprint);
    }
    let refs: Vec<&str> = thumbprints.iter().map(String::as_str).collect();
    KeySet::new(&statement.ring, statement.epoch, statement.suite, &refs)
        .and_then(|set| set.digest())
        .map_err(|error| StatementError::Unverified(error.to_string()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn a_binding_reads_back_as_written_and_ends_after_it_begins() {
        let binding = Binding {
            host_id: HostId::from_bytes([1; 16]),
            ring: "data.attest".to_owned(),
            epoch: 3,
            key_set_digest: [9; 32],
            suite: Suite::Ed25519Sha256V1,
            not_before: 10,
            not_after: 20,
        };
        assert_eq!(
            Binding::decode(&binding.encode().expect("encodes")).expect("decodes"),
            binding
        );
        let backwards = Binding {
            not_after: 10,
            ..binding
        };
        assert!(Binding::decode(&backwards.encode().expect("encodes")).is_err());
    }
}
