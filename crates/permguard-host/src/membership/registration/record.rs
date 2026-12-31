// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The two messages of Key registration (`req1-iam-community.md`), as deterministic CBOR.
//!
//! | Message                | Envelope                                         | Body labels |
//! | ---------------------- | ------------------------------------------------ | ----------- |
//! | Host enrollment        | COSE_Sign1 `permguard.host.enrollment.v1`, by the identity key, its epoch the kid | {1 version, 2 host_id, 3 document, 4 successions, 5 first_public_key, 6 challenge, 7 issued_at, 8 expires_at} |
//! | Space key registration | COSE_Sign `permguard.host.key-registration.v1`, one signature a key: `host/identity`, `credential`, `<set>/<epoch>` | {1 version, 2 identifier, 3 host_id, 4 host_key, 5 plane_id, 6 boot_id, 7? claim_generation, 8? lease_generation, 9 credential_key, 10 keys, 11? previous, 12 challenge, 13 issued_at, 14 expires_at, 15? earlier} |
//! | A registered key       | an item of label 10                              | {1 set, 2 purpose, 3 epoch, 4 suite, 5 public} |
//! | An earlier epoch       | an item of label 15, the Host's own space only    | {1 epoch, 2 suite, 3 keys \[public\], 4 binding} |
//!
//! An earlier epoch (D-942) is a `host.operations` key set the Host no longer signs with, carried
//! to an Audit Plane that receives seals of it past its predecessor's last checkpoint: proved by
//! the identity's binding of that epoch (`binding.cose`), never by the key's own signature, whose
//! private half is destroyed, and kept to verify what it signed before, never as a signer.
//!
//! Exactly one generation is present: `claim_generation` for a Host on a volume, `lease_generation`
//! for a shared Host. A registration carries exactly the signatures of the Host's identity, of the
//! credential and of each key it registers, and no other.

use permguard_core::domains::protected;
use permguard_core::identifier::{HostId, Kind, PermguardId};
use permguard_objects::cbor::Value;
use permguard_objects::cose::{Sign, Sign1};
use permguard_objects::crypto::suite::Suite;
use permguard_objects::digest::Digest;

use super::keys::{Alg, CredentialKey};
use crate::identity::Identity;
use permguard_host_core::published::Verified;
use permguard_host_core::records::{Labelled, RecordError, encode, uint};

/// The contract version both messages speak.
pub const VERSION: u64 = 1;
/// The most bytes an enrollment takes: the Host's published identity, every succession included,
/// as a peer's presentation frame does (`session::record::MAX_FRAME_BYTES`).
pub const MAX_ENROLLMENT_BYTES: usize = 512 * 1024;
/// The most bytes a registration takes.
pub const MAX_REGISTRATION_BYTES: usize = 64 * 1024;
/// The most keys one registration registers.
pub const MAX_KEYS: usize = 16;
/// How long an enrollment or a registration is valid once issued, as Key registration's example
/// gives it: one day.
pub const LIFETIME: u64 = 86_400;
/// The kid of the Host identity's signature.
pub const IDENTITY_KID: &str = "host/identity";
/// The kid of the credential key's signature.
pub const CREDENTIAL_KID: &str = "credential";

/// The generation a registration is made under: the claim generation of a Host on a volume, or
/// the lease generation of a shared Host, never compared across the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Generation {
    Claim(u64),
    Lease(u64),
}

impl Generation {
    /// Its value.
    pub fn value(self) -> u64 {
        match self {
            Self::Claim(value) | Self::Lease(value) => value,
        }
    }

    /// Whether `other` is of the same kind.
    pub fn same_kind(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::Claim(_), Self::Claim(_)) | (Self::Lease(_), Self::Lease(_))
        )
    }
}

/// One key a registration registers, with what it signs: a key with one purpose, never reused for
/// another.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredKey {
    /// The key set: `operations`, `attest`, `tokens`, `trust`.
    pub set: String,
    /// What it signs: the Host's ring it belongs to, such as `data.attest`.
    pub purpose: String,
    /// The set's epoch the key is published at.
    pub epoch: u64,
    /// The suite of the key.
    pub suite: Suite,
    /// The suite's raw public key.
    pub public: Vec<u8>,
}

impl RegisteredKey {
    /// The kid its signature names: `<set>/<epoch>`.
    pub fn kid(&self) -> String {
        format!("{}/{}", self.set, self.epoch)
    }

    /// The digest that tells the key apart from every other: of its public bytes.
    pub fn digest(&self) -> String {
        Digest::compute(&self.public).to_string()
    }

    fn encode(&self) -> Result<Value, RecordError> {
        Ok(Value::Map(vec![
            (Value::Int(1), Value::Text(self.set.clone())),
            (Value::Int(2), Value::Text(self.purpose.clone())),
            (Value::Int(3), uint(self.epoch)?),
            (Value::Int(4), Value::Text(self.suite.name().to_owned())),
            (Value::Int(5), Value::Bytes(self.public.clone())),
        ]))
    }

    fn decode(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "a registered key")?;
        let key = Self {
            set: map.text(1)?,
            purpose: map.text(2)?,
            epoch: map.uint(3)?,
            suite: map.suite(4)?,
            public: map.bytes(5)?,
        };
        map.finish()?;
        let name = |text: &str| {
            !text.is_empty()
                && text.len() <= 64
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'.' || byte == b'_')
        };
        if !name(&key.set) || key.set.contains('.') || !name(&key.purpose) {
            return Err(RecordError(
                "a registered key's set and purpose are lower-case names".to_owned(),
            ));
        }
        if key.public.len() != key.suite.public_key_len() {
            return Err(RecordError(
                "a registered key's public bytes are not of its suite".to_owned(),
            ));
        }
        Ok(key)
    }
}

/// An earlier epoch of the Host's `host.operations` key set, carried for verification only
/// (D-942): its published keys, which digest to the set the binding names, and the identity's
/// binding of that epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EarlierEpoch {
    pub epoch: u64,
    pub suite: Suite,
    /// The raw public key of each key the set published at that epoch.
    pub keys: Vec<Vec<u8>>,
    /// The identity's `binding.cose` of that epoch, a COSE_Sign1.
    pub binding: Vec<u8>,
}

impl EarlierEpoch {
    fn encode(&self) -> Result<Value, RecordError> {
        Ok(Value::Map(vec![
            (Value::Int(1), uint(self.epoch)?),
            (Value::Int(2), Value::Text(self.suite.name().to_owned())),
            (
                Value::Int(3),
                Value::Array(self.keys.iter().cloned().map(Value::Bytes).collect()),
            ),
            (Value::Int(4), Value::Bytes(self.binding.clone())),
        ]))
    }

    fn decode(value: Value) -> Result<Self, RecordError> {
        let mut map = Labelled::from_value(value, "an earlier epoch")?;
        let earlier = Self {
            epoch: map.uint(1)?,
            suite: map.suite(2)?,
            keys: map.byte_strings(3)?,
            binding: map.bytes(4)?,
        };
        map.finish()?;
        if earlier.keys.is_empty() || earlier.keys.len() > MAX_KEYS {
            return Err(RecordError(
                "an earlier epoch publishes 1 to 16 keys".to_owned(),
            ));
        }
        if earlier
            .keys
            .iter()
            .any(|key| key.len() != earlier.suite.public_key_len())
        {
            return Err(RecordError(
                "an earlier epoch's public bytes are not of its suite".to_owned(),
            ));
        }
        Ok(earlier)
    }

    /// Its keys, each with the RFC 7638 thumbprint it is published by.
    pub fn thumbprints(&self) -> Result<Vec<String>, String> {
        self.keys
            .iter()
            .map(|public| {
                permguard_objects::crypto::thumbprint::jwk_thumbprint(self.suite, public)
                    .map_err(|error| error.to_string())
            })
            .collect()
    }

    /// Proves it under the Host identity `identity`: its binding signed by an epoch of that
    /// identity, for the Host's `host.operations` ring at this epoch, naming the digest its keys
    /// make. Its validity window is not checked: it vouches for what the set signed before.
    pub fn prove(&self, identity: &permguard_host_core::published::Verified) -> Result<(), String> {
        let thumbprints = self.thumbprints()?;
        let refs: Vec<&str> = thumbprints.iter().map(String::as_str).collect();
        let digest = crate::keys::ring::key_set_digest(
            permguard_host_core::rings::HOST_OPERATIONS,
            self.epoch,
            self.suite,
            &refs,
        )?;
        let proved = identity.public_keys.iter().any(|public| {
            permguard_host_core::statement::attested_binding(
                &self.binding,
                identity.suite,
                public,
                &identity.host_id,
                permguard_host_core::rings::HOST_OPERATIONS,
            )
            .is_ok_and(|binding| binding.epoch == self.epoch && binding.key_set_digest == digest)
        });
        if proved {
            Ok(())
        } else {
            Err(format!(
                "the earlier `{}` epoch {} is bound by no binding of the Host's identity to the \
                 keys it carries",
                permguard_host_core::rings::HOST_OPERATIONS,
                self.epoch
            ))
        }
    }
}

/// The body of a space's key registration: what ties the identifier, the Host, the space and its
/// keys together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    /// The workload: the token's `sub`.
    pub identifier: PermguardId,
    pub host_id: HostId,
    /// The Host identity's key, by the fingerprint of its first epoch: what a pin names.
    pub host_key: String,
    /// The space; the Host's own space is the nil plane id.
    pub plane_id: [u8; 16],
    pub boot_id: [u8; 16],
    pub generation: Generation,
    /// The RFC 7638 thumbprint of the credential key the call proves.
    pub credential_key: String,
    pub keys: Vec<RegisteredKey>,
    /// The digest of the registration it replaces; none at the first.
    pub previous: Option<Digest>,
    /// The coordinator's single-use challenge.
    pub challenge: String,
    pub issued_at: u64,
    pub expires_at: u64,
    /// The Host's own space only: earlier `host.operations` epochs, carried to verify what they
    /// signed before, never to sign (D-942).
    pub earlier: Vec<EarlierEpoch>,
}

impl Body {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut pairs = vec![
            (Value::Int(1), uint(VERSION)?),
            (Value::Int(2), Value::Text(self.identifier.to_string())),
            (
                Value::Int(3),
                Value::Bytes(self.host_id.as_bytes().to_vec()),
            ),
            (Value::Int(4), Value::Text(self.host_key.clone())),
            (Value::Int(5), Value::Bytes(self.plane_id.to_vec())),
            (Value::Int(6), Value::Bytes(self.boot_id.to_vec())),
        ];
        match self.generation {
            Generation::Claim(value) => pairs.push((Value::Int(7), uint(value)?)),
            Generation::Lease(value) => pairs.push((Value::Int(8), uint(value)?)),
        }
        pairs.push((Value::Int(9), Value::Text(self.credential_key.clone())));
        pairs.push((
            Value::Int(10),
            Value::Array(
                self.keys
                    .iter()
                    .map(RegisteredKey::encode)
                    .collect::<Result<_, _>>()?,
            ),
        ));
        if let Some(previous) = &self.previous {
            pairs.push((Value::Int(11), Value::Text(previous.to_string())));
        }
        pairs.push((Value::Int(12), Value::Text(self.challenge.clone())));
        pairs.push((Value::Int(13), uint(self.issued_at)?));
        pairs.push((Value::Int(14), uint(self.expires_at)?));
        if !self.earlier.is_empty() {
            pairs.push((
                Value::Int(15),
                Value::Array(
                    self.earlier
                        .iter()
                        .map(EarlierEpoch::encode)
                        .collect::<Result<_, _>>()?,
                ),
            ));
        }
        encode(pairs)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut map = Labelled::read(bytes, "a key registration")?;
        let version = map.uint(1)?;
        if version != VERSION {
            return Err(RecordError(format!(
                "a key registration of version {version}; this build reads {VERSION}"
            )));
        }
        let identifier = map.text(2)?;
        let identifier = PermguardId::parse(&identifier)
            .map_err(|why| RecordError(format!("a registration's identifier: {why}")))?;
        let host_id = HostId::from_bytes(map.id(3)?);
        let host_key = map.text(4)?;
        let plane_id = map.id(5)?;
        let boot_id = map.id(6)?;
        let generation = match (map.optional_uint(7)?, map.optional_uint(8)?) {
            (Some(claim), None) => Generation::Claim(claim),
            (None, Some(lease)) => Generation::Lease(lease),
            _ => {
                return Err(RecordError(
                    "a key registration carries exactly one generation".to_owned(),
                ));
            }
        };
        let credential_key = map.text(9)?;
        let keys = map
            .array(10)?
            .into_iter()
            .map(RegisteredKey::decode)
            .collect::<Result<Vec<_>, _>>()?;
        let previous = map.optional_digest(11)?;
        let challenge = map.text(12)?;
        let issued_at = map.uint(13)?;
        let expires_at = map.uint(14)?;
        let earlier = match map.optional_array(15)? {
            // Present only when it carries one: an empty list is written as none.
            Some(items) if items.is_empty() => {
                return Err(RecordError(
                    "a key registration's earlier epochs, when present, carry one".to_owned(),
                ));
            }
            Some(items) => items
                .into_iter()
                .map(EarlierEpoch::decode)
                .collect::<Result<Vec<_>, _>>()?,
            None => Vec::new(),
        };
        map.finish()?;
        let body = Self {
            identifier,
            host_id,
            host_key,
            plane_id,
            boot_id,
            generation,
            credential_key,
            keys,
            previous,
            challenge,
            issued_at,
            expires_at,
            earlier,
        };
        body.check()?;
        Ok(body)
    }

    /// What every body holds, whoever wrote it.
    fn check(&self) -> Result<(), RecordError> {
        let refused = |why: &str| Err(RecordError(format!("a key registration: {why}")));
        // None for a space that holds no key set of its own, the Inventory Plane's: its
        // registration still binds its identifier, plane id and boot to the Host.
        if self.keys.len() > MAX_KEYS {
            return refused("it registers at most 16 keys");
        }
        let mut kids = std::collections::BTreeSet::new();
        if !self.keys.iter().all(|key| kids.insert(key.kid())) {
            return refused("it registers each key set's epoch once");
        }
        if Digest::parse(&self.host_key).is_err() {
            return refused("its host_key is not a fingerprint");
        }
        if !permguard_objects::crypto::thumbprint::is_thumbprint(&self.credential_key) {
            return refused("its credential key is not a thumbprint");
        }
        if crate::first_contact::check_challenge(&self.challenge).is_err() {
            return refused("its challenge is not one a coordinator issues");
        }
        if self.expires_at <= self.issued_at || self.expires_at - self.issued_at > LIFETIME {
            return refused("it is valid for at most a day after it is issued");
        }
        // The Host's own space names the Host itself; any other names a Plane.
        let host = self.plane_id == [0; 16];
        if host != (self.identifier.kind() == Kind::Host) {
            return refused("the Host's own space registers the Host's identifier, and only it");
        }
        // Earlier epochs: the Host's own `host.operations` only, each once, each below the epoch it
        // registers as the one that signs now.
        if !self.earlier.is_empty() {
            if !host {
                return refused("only the Host's own space carries earlier epochs");
            }
            let active = self
                .keys
                .iter()
                .filter(|key| key.purpose == permguard_host_core::rings::HOST_OPERATIONS)
                .map(|key| key.epoch)
                .max();
            let Some(active) = active else {
                return refused("earlier epochs go with the `host.operations` key that signs now");
            };
            if self.earlier.len() > MAX_KEYS {
                return refused("it carries at most 16 earlier epochs");
            }
            let mut epochs = std::collections::BTreeSet::new();
            for earlier in &self.earlier {
                if earlier.epoch >= active {
                    return refused(
                        "an earlier epoch is below the `host.operations` epoch it registers",
                    );
                }
                if !epochs.insert(earlier.epoch) {
                    return refused("it carries each earlier epoch once");
                }
            }
        }
        Ok(())
    }
}

/// A space's key registration, as it travels: one COSE_Sign of its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    envelope: Sign,
    body: Body,
    bytes: Vec<u8>,
}

/// Signs what the Host registers beside its identity: the credential key, and each key.
pub trait Countersigner {
    /// Adds this key's signature to `envelope` under `kid`.
    fn countersign(&self, envelope: &mut Sign, kid: &[u8]) -> Result<(), String>;
}

impl Registration {
    /// `body` signed by `identity`, by `credential` and by each of `keys`, given in the order of
    /// the body's keys: one signature a key, over the same bytes.
    pub fn sign(
        body: Body,
        identity: &Identity,
        credential: &dyn Countersigner,
        keys: &[&dyn Countersigner],
    ) -> Result<Self, RecordError> {
        body.check()?;
        if keys.len() != body.keys.len() {
            return Err(RecordError(
                "every key a registration registers signs it".to_owned(),
            ));
        }
        let mut envelope = Sign::new(protected::HOST_KEY_REGISTRATION, body.encode()?)
            .map_err(|error| RecordError(error.to_string()))?;
        identity
            .countersign(&mut envelope, IDENTITY_KID.as_bytes())
            .map_err(|error| RecordError(format!("the Host identity did not sign: {error}")))?;
        credential
            .countersign(&mut envelope, CREDENTIAL_KID.as_bytes())
            .map_err(|error| RecordError(format!("the credential did not sign: {error}")))?;
        for (key, signer) in body.keys.iter().zip(keys) {
            signer
                .countersign(&mut envelope, key.kid().as_bytes())
                .map_err(|error| RecordError(format!("{} did not sign: {error}", key.kid())))?;
        }
        let bytes = envelope
            .encode()
            .map_err(|error| RecordError(error.to_string()))?;
        Self::decode(&bytes)
    }

    /// Reads a registration: its envelope, its body, and exactly the signatures it must carry.
    /// Nothing is verified here: who signed is [`Registration::verify`]'s.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() > MAX_REGISTRATION_BYTES {
            return Err(RecordError(
                "a key registration is out of its bound".to_owned(),
            ));
        }
        let envelope = Sign::decode(bytes).map_err(|error| RecordError(error.to_string()))?;
        let content_type = envelope
            .content_type()
            .map_err(|error| RecordError(error.to_string()))?;
        if content_type != protected::HOST_KEY_REGISTRATION {
            return Err(RecordError(format!(
                "a `{content_type}` is not a key registration"
            )));
        }
        let body = Body::decode(envelope.payload_unverified())?;
        let mut expected: Vec<String> = vec![IDENTITY_KID.to_owned(), CREDENTIAL_KID.to_owned()];
        expected.extend(body.keys.iter().map(RegisteredKey::kid));
        let mut signed: Vec<String> = envelope
            .signers()
            .map_err(|error| RecordError(error.to_string()))?
            .into_iter()
            .map(|signer| String::from_utf8_lossy(&signer.kid).into_owned())
            .collect();
        expected.sort();
        signed.sort();
        if signed != expected {
            return Err(RecordError(
                "a key registration is signed by the Host's identity, the credential and each \
                 key it registers, and by no other"
                    .to_owned(),
            ));
        }
        Ok(Self {
            envelope,
            body,
            bytes: bytes.to_vec(),
        })
    }

    pub fn body(&self) -> &Body {
        &self.body
    }

    /// The wire form.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The digest a successor names as its `previous`.
    pub fn digest(&self) -> Digest {
        Digest::compute(&self.bytes)
    }

    /// Verifies every signature: the Host identity's under `identity`, the credential's under
    /// the key the call proved, and each registered key's under itself; nothing signs itself, the
    /// body standing apart.
    pub fn verify(
        &self,
        identity: (Suite, &[u8]),
        credential: &CredentialKey,
    ) -> Result<(), String> {
        let (suite, public) = identity;
        self.envelope
            .verify(
                protected::HOST_KEY_REGISTRATION,
                IDENTITY_KID.as_bytes(),
                |alg, bytes, signature| {
                    alg == Alg::of_suite(suite).cose()
                        && suite.verify(public, bytes, signature).is_ok()
                },
            )
            .map_err(|_| "the registration is not signed by the Host's identity key".to_owned())?;
        self.envelope
            .verify(
                protected::HOST_KEY_REGISTRATION,
                CREDENTIAL_KID.as_bytes(),
                |alg, bytes, signature| credential.verifies(alg, bytes, signature),
            )
            .map_err(|_| "the registration is not signed by the credential key".to_owned())?;
        for key in &self.body.keys {
            self.envelope
                .verify(
                    protected::HOST_KEY_REGISTRATION,
                    key.kid().as_bytes(),
                    |alg, bytes, signature| {
                        alg == Alg::of_suite(key.suite).cose()
                            && key.suite.verify(&key.public, bytes, signature).is_ok()
                    },
                )
                .map_err(|_| format!("the registration is not signed by the key {}", key.kid()))?;
        }
        Ok(())
    }
}

/// The body of a Host's enrollment at a coordinator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentBody {
    pub host_id: HostId,
    /// The Host's published identity: its signed document, every succession, and its first key.
    pub document: Vec<u8>,
    pub successions: Vec<Vec<u8>>,
    pub first_public_key: Vec<u8>,
    pub challenge: String,
    pub issued_at: u64,
    pub expires_at: u64,
}

impl EnrollmentBody {
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        encode(vec![
            (Value::Int(1), uint(VERSION)?),
            (
                Value::Int(2),
                Value::Bytes(self.host_id.as_bytes().to_vec()),
            ),
            (Value::Int(3), Value::Bytes(self.document.clone())),
            (
                Value::Int(4),
                Value::Array(self.successions.iter().cloned().map(Value::Bytes).collect()),
            ),
            (Value::Int(5), Value::Bytes(self.first_public_key.clone())),
            (Value::Int(6), Value::Text(self.challenge.clone())),
            (Value::Int(7), uint(self.issued_at)?),
            (Value::Int(8), uint(self.expires_at)?),
        ])
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut map = Labelled::read(bytes, "a Host enrollment")?;
        let version = map.uint(1)?;
        if version != VERSION {
            return Err(RecordError(format!(
                "a Host enrollment of version {version}; this build reads {VERSION}"
            )));
        }
        let body = Self {
            host_id: HostId::from_bytes(map.id(2)?),
            document: map.bytes(3)?,
            successions: map.byte_strings(4)?,
            first_public_key: map.bytes(5)?,
            challenge: map.text(6)?,
            issued_at: map.uint(7)?,
            expires_at: map.uint(8)?,
        };
        map.finish()?;
        if crate::first_contact::check_challenge(&body.challenge).is_err() {
            return Err(RecordError(
                "a Host enrollment's challenge is not one a coordinator issues".to_owned(),
            ));
        }
        if body.expires_at <= body.issued_at || body.expires_at - body.issued_at > LIFETIME {
            return Err(RecordError(
                "a Host enrollment is valid for at most a day after it is issued".to_owned(),
            ));
        }
        Ok(body)
    }
}

/// A Host's enrollment, read and verified: its identity key bound to its `host_id`, by the
/// published identity it carries and the challenge that key signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enrollment {
    body: EnrollmentBody,
    identity: Verified,
    bytes: Vec<u8>,
}

impl Enrollment {
    /// `identity`'s enrollment for the coordinator's `challenge`, issued at `now`.
    pub fn sign(identity: &Identity, challenge: &str, now: u64) -> Result<Self, RecordError> {
        let presented = identity
            .presented()
            .map_err(|error| RecordError(format!("the Host identity: {error}")))?;
        let body = EnrollmentBody {
            host_id: identity.host_id(),
            document: presented.document,
            successions: presented.successions,
            first_public_key: identity.first_public_key().to_vec(),
            challenge: challenge.to_owned(),
            issued_at: now,
            expires_at: now.saturating_add(LIFETIME),
        };
        let bytes = identity
            .sign(protected::HOST_ENROLLMENT, body.encode()?)
            .map_err(|error| RecordError(format!("the Host identity did not sign: {error}")))?;
        Self::decode(&bytes)
    }

    /// Reads and verifies an enrollment: the published identity it carries verifies from its first
    /// key, names its `host_id`, and its current key signed the body.
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        if bytes.len() > MAX_ENROLLMENT_BYTES {
            return Err(RecordError(
                "a Host enrollment is out of its bound".to_owned(),
            ));
        }
        let envelope = Sign1::decode(bytes).map_err(|error| RecordError(error.to_string()))?;
        let body = EnrollmentBody::decode(envelope.payload_unverified())?;
        let identity = permguard_host_core::published::verify_published(
            &body.document,
            &body.successions,
            &body.first_public_key,
        )
        .map_err(|error| RecordError(format!("the Host identity: {error}")))?;
        if identity.host_id != body.host_id {
            return Err(RecordError(
                "the enrollment names another host_id than its identity".to_owned(),
            ));
        }
        let header = envelope
            .header()
            .map_err(|error| RecordError(error.to_string()))?;
        if header.kid != identity.epoch.to_string().into_bytes() {
            return Err(RecordError(
                "the enrollment is signed by another epoch than its identity's current one"
                    .to_owned(),
            ));
        }
        envelope
            .verify(
                identity.suite,
                &identity.public_key,
                protected::HOST_ENROLLMENT,
            )
            .map_err(|_| {
                RecordError("the enrollment is not signed by the Host's identity key".to_owned())
            })?;
        Ok(Self {
            body,
            identity,
            bytes: bytes.to_vec(),
        })
    }

    pub fn body(&self) -> &EnrollmentBody {
        &self.body
    }

    /// The Host identity it proves.
    pub fn identity(&self) -> &Verified {
        &self.identity
    }

    /// The `host_key` a registration of this Host names: its identity's first fingerprint.
    pub fn host_key(&self) -> &str {
        self.identity.first_fingerprint()
    }

    /// The wire form.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
