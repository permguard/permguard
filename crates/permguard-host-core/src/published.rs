// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Host identity as another Host published it, and its verification.
//!
//! | Record       | Shape                                                                                                |
//! | ------------ | ---------------------------------------------------------------------------------------------------- |
//! | presentation | {1 identity document, 2 [succession records], 3 epoch-1 public key}: what `GET /host/v1/identity` answers |
//!
//! What a verified identity is trusted for is the caller's to decide: the chain begins at a key it
//! holds a pin of, or proves nothing.

use permguard_core::domains::protected;
use permguard_core::identifier::HostId;
use permguard_objects::cbor::Value;
use permguard_objects::cose::Sign1;
use permguard_objects::crypto::suite::Suite;

use crate::keys::PublicKey;
use crate::records::{self, Document, Labelled, RecordError, Succession, encode};

/// The most succession records a published identity may carry: a bound on the work a peer's
/// presentation costs (WP-2.3), far above any real rotation history.
pub const MAX_SUCCESSIONS: usize = 1024;

/// The most bytes a presentation takes: one with a long succession chain fits.
pub const MAX_PRESENTATION_BYTES: usize = 512 * 1024;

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
        if bytes.len() > MAX_PRESENTATION_BYTES {
            return Err(RecordError(format!(
                "a session message of {} bytes, beyond {MAX_PRESENTATION_BYTES}",
                bytes.len()
            )));
        }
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

/// A Host identity as another Host published it, verified (WP-2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub host_id: HostId,
    pub epoch: u64,
    pub suite: Suite,
    /// The current epoch's public key.
    pub public_key: Vec<u8>,
    /// The fingerprint of every epoch's key, epoch 1 first.
    pub fingerprints: Vec<String>,
    /// Every epoch's public key, epoch 1 first: what verifies a record an earlier key signed.
    pub public_keys: Vec<Vec<u8>>,
    pub document: Document,
}

impl Verified {
    /// The fingerprint of the epoch-1 key: what a pin names.
    pub fn first_fingerprint(&self) -> &str {
        self.fingerprints.first().map_or("", String::as_str)
    }

    /// The fingerprint of the current key.
    pub fn fingerprint(&self) -> &str {
        self.fingerprints.last().map_or("", String::as_str)
    }
}

/// Why an identity another Host published does not verify: its chain, its document, or what they
/// name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublishedError(pub String);

impl std::fmt::Display for PublishedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the Host identity does not verify: {}", self.0)
    }
}

impl std::error::Error for PublishedError {}

impl From<RecordError> for PublishedError {
    fn from(error: RecordError) -> Self {
        Self(error.0)
    }
}

fn unproven(detail: impl std::fmt::Display) -> PublishedError {
    PublishedError(detail.to_string())
}

/// Verifies an identity another Host published: its epoch-1 public key, its succession records
/// in order and its current document, as `GET /host/v1/identity` answers them. The chain is
/// walked from the epoch-1 key, every record verified under the key of the epoch before; the
/// document under the last. Nothing of the document is trusted before its signature: the suite
/// it names is checked against the first key's length and pins every verification. The caller
/// matches [`Verified::first_fingerprint`] to the pin it holds; without that match the result is
/// descriptive, never authority.
pub fn verify_published(
    document: &[u8],
    successions: &[Vec<u8>],
    first_public_key: &[u8],
) -> Result<Verified, PublishedError> {
    if successions.len() > MAX_SUCCESSIONS {
        return Err(unproven(
            "more succession records than any identity carries",
        ));
    }
    let sign1 = Sign1::decode(document).map_err(unproven)?;
    let claimed = Document::decode(sign1.payload_unverified())?;
    let suite = claimed.suite;
    if first_public_key.len() != suite.public_key_len() {
        return Err(unproven(
            "the epoch-1 public key is not a key of the document's suite",
        ));
    }
    let mut key = PublicKey {
        suite,
        bytes: first_public_key.to_vec(),
    };
    let mut fingerprints = vec![key.fingerprint()];
    let mut public_keys = vec![key.bytes.clone()];
    let mut epoch = 1;
    let mut last = None;
    for bytes in successions {
        let envelope = Sign1::decode(bytes).map_err(unproven)?;
        check_kid(&envelope, epoch)?;
        let payload = envelope
            .verify(suite, &key.bytes, protected::HOST_SUCCESSION)
            .map_err(|error| unproven(format!("succession to epoch {}: {error}", epoch + 1)))?;
        let record = Succession::decode(payload)?;
        let next = PublicKey {
            suite,
            bytes: record.public_key.clone(),
        };
        if record.host_id != claimed.host_id
            || record.from_epoch != epoch
            || record.to_epoch != epoch + 1
            || record.previous != last.clone().unwrap_or_else(records::zero_digest)
            || record.fingerprint != next.fingerprint()
            || next.bytes.len() != suite.public_key_len()
        {
            return Err(unproven(format!(
                "the succession to epoch {} does not continue the chain",
                epoch + 1
            )));
        }
        last = Some(records::succession_digest(bytes));
        fingerprints.push(next.fingerprint());
        public_keys.push(next.bytes.clone());
        key = next;
        epoch += 1;
    }
    check_kid(&sign1, epoch)?;
    let payload = sign1
        .verify(suite, &key.bytes, protected::HOST_IDENTITY)
        .map_err(|error| unproven(format!("the identity document: {error}")))?;
    let verified = Document::decode(payload)?;
    if verified.epoch != epoch
        || !verified.host_id.uuid().is_v7()
        || verified.subject != records::subject(&verified.host_id)
        || verified.public_key != key.bytes
        || verified.fingerprint != key.fingerprint()
        || verified.last_succession != last
        || verified.suite != suite
    {
        return Err(unproven(
            "the document does not name the key and chain it was published with",
        ));
    }
    Ok(Verified {
        host_id: verified.host_id,
        epoch,
        suite,
        public_key: key.bytes,
        fingerprints,
        public_keys,
        document: verified,
    })
}

/// The envelope's `kid` names `epoch`, the identity epoch whose key signed it.
pub fn check_kid(envelope: &Sign1, epoch: u64) -> Result<(), PublishedError> {
    let header = envelope.header().map_err(unproven)?;
    if header.kid != epoch.to_string().into_bytes() {
        return Err(unproven(format!(
            "an envelope signed at epoch {epoch} names another kid"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_objects::cbor;

    use super::*;

    #[test]
    fn a_presentation_reads_back_as_written_and_refuses_an_unknown_label() {
        let presentation = Presentation {
            document: vec![1, 2],
            successions: vec![vec![3], vec![4, 5]],
            first_public_key: vec![6; 32],
        };
        let bytes = presentation.encode().expect("encoded");
        assert_eq!(Presentation::decode(&bytes).expect("decoded"), presentation);

        let Value::Map(mut pairs) = cbor::decode_canonical(&bytes).expect("decoded") else {
            panic!("a map")
        };
        pairs.push((Value::Int(99), Value::Int(0)));
        let extended = cbor::encode(&Value::Map(pairs)).expect("encoded");
        assert!(Presentation::decode(&extended).is_err());
    }
}
