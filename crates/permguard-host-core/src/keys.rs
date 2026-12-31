// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A key as whoever signs with it holds it: its public half, the provider that keeps its private
//! half, and the key of a credential a custody holds.
//!
//! A program signs through a [`KeyProvider`] and never reads the private half: where the key is,
//! a file, a token or a KMS, is the provider's.

use std::fmt;
use std::path::Path;
use std::sync::Arc;

use permguard_core::credential::KeyCustodian;
use permguard_objects::crypto::suite::Suite;
use permguard_objects::crypto::thumbprint;
use permguard_objects::digest::Digest;
use x509_parser::prelude::{FromDer as _, X509Certificate};

use crate::storage::StorageError;

/// How a provider keeps the private keys it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Custody {
    /// The private bytes are on the volume in the clear: the `custody.plaintext` relaxation.
    Plaintext,
    /// Envelope-encrypted on the volume, one DEK per blob under a key-encryption key (WP-3.2).
    Encrypted,
    /// Non-exportable keys in a PKCS#11 token (WP-3.2).
    Hsm,
    /// Non-exportable keys in a remote KMS (WP-3.2).
    Kms,
}

/// A public key and its suite.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub suite: Suite,
    pub bytes: Vec<u8>,
}

impl PublicKey {
    /// `sha256:` over the canonical public key, the suite's raw encoding: the value an operator
    /// pins out of band.
    pub fn fingerprint(&self) -> String {
        Digest::compute(&self.bytes).to_string()
    }
}

/// Why a provider refused.
#[derive(Debug)]
pub enum KeyError {
    /// No key is held in the slot.
    Absent(String),
    /// The slot already holds a key: a key is generated once.
    Exists(String),
    /// The key held does not read as the suite asked.
    Malformed(String),
    /// What keeps the provider's keys could not be read or written.
    Unavailable(Box<dyn std::error::Error + Send + Sync>),
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent(slot) => write!(f, "no key is held in `{slot}`"),
            Self::Exists(slot) => {
                write!(f, "`{slot}` already holds a key; a key is generated once")
            }
            Self::Malformed(detail) => f.write_str(detail),
            Self::Unavailable(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for KeyError {}

impl From<StorageError> for KeyError {
    fn from(error: StorageError) -> Self {
        Self::Unavailable(Box::new(error))
    }
}

/// Where a Host's private keys live.
pub trait KeyProvider: Send + Sync {
    /// The provider's name, for the log and the status.
    fn name(&self) -> &'static str;
    /// How it keeps keys.
    fn custody(&self) -> Custody;
    /// Generates a key of `suite` in `slot`, which must be empty, and answers its public half.
    fn generate(&self, slot: &str, suite: Suite) -> Result<PublicKey, KeyError>;
    /// Generates a key of `suite` in the slot named by its RFC 7638 thumbprint, and answers the
    /// slot and the public half: a ring's key (WP-3.1).
    fn generate_addressed(&self, suite: Suite) -> Result<(String, PublicKey), KeyError>;
    /// The slots the provider holds a key in.
    fn slots(&self) -> Result<Vec<String>, KeyError>;
    /// The public half of the key in `slot`, read as `suite`.
    fn public(&self, slot: &str, suite: Suite) -> Result<PublicKey, KeyError>;
    /// Signs `message` with the key in `slot`, read as `suite`.
    fn sign(&self, slot: &str, suite: Suite, message: &[u8]) -> Result<Vec<u8>, KeyError>;
    /// Destroys the key in `slot`.
    fn destroy(&self, slot: &str) -> Result<(), KeyError>;

    /// Forgets what this process holds of the key in `slot`, so the next use reads the slot
    /// again: a key another instance put there, or one an undone attempt made, is never used
    /// from memory (iteration 03, WP-28.5). A provider that holds nothing in memory forgets
    /// nothing.
    fn forget(&self, _slot: &str) {}
}

/// The custody "ring" a credential's held key is named under: the token's label
/// `credential:<thumbprint>`, the KMS key's name `pg-credential-<random>`, the reference a ring's
/// key is kept under in the same custody.
pub const HELD: &str = "credential";

/// A credential's private key held by the Host's key custody, `pkcs11` or `kms`, so it is never
/// a file (`req1-iam-community.md` The key is the identity): every TLS handshake and DPoP proof of
/// the space signs through it, and its bytes never reach this process.
pub struct HeldKey {
    custody: KeyCustodian,
    provider: Arc<dyn KeyProvider>,
    slot: String,
    suite: Suite,
    public: Vec<u8>,
    reference: String,
}

impl fmt::Debug for HeldKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeldKey")
            .field("custody", &self.custody.as_str())
            .field("reference", &self.reference)
            .finish_non_exhaustive()
    }
}

impl HeldKey {
    /// The key of the certificate at `certificate`, held by `custody` under `reference`: `provider`
    /// opens the custody over the slot it is given, the key's thumbprint. Refused when the custody
    /// holds no such key, or holds another one under it, so a held key is always its certificate's.
    pub fn of_certificate(
        custody: KeyCustodian,
        reference: &str,
        certificate: &Path,
        provider: impl FnOnce(&str) -> Result<Arc<dyn KeyProvider>, KeyError>,
    ) -> Result<Self, String> {
        let (suite, public) = public_key_of(certificate)?;
        // A slot is the key's thumbprint, so a reference names the certificate's key or nothing.
        let slot = thumbprint::jwk_thumbprint(suite, &public)
            .map_err(|error| format!("{}: {error}", certificate.display()))?;
        let refused = |error: KeyError| {
            format!(
                "the credential key `{}:{reference}`: {error}",
                custody.as_str()
            )
        };
        let provider = provider(&slot).map_err(refused)?;
        let found = provider.public(&slot, suite).map_err(refused)?;
        if found.bytes != public {
            return Err(format!(
                "the credential key `{}:{reference}` is not the key of {}",
                custody.as_str(),
                certificate.display()
            ));
        }
        Ok(Self {
            custody,
            provider,
            slot,
            suite,
            public,
            reference: reference.to_owned(),
        })
    }

    /// The custody that holds it: `pkcs11` or `kms`.
    pub fn custody(&self) -> &'static str {
        self.custody.as_str()
    }

    /// Its suite: Ed25519, or ECDSA P-256.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// Its public half: Ed25519's 32 bytes, P-256's uncompressed point.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// Signs `message` in the custody: `R ‖ S` for Ed25519, `r ‖ s` for P-256.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.provider
            .sign(&self.slot, self.suite, message)
            .map_err(|error| error.to_string())
    }
}

/// The suite and public half of the key the certificate at `path` names: Ed25519's 32 bytes, or
/// P-256's uncompressed point. Any other key is refused: a held key signs in one of the suites the
/// Host's custodies hold.
pub fn public_key_of(path: &Path) -> Result<(Suite, Vec<u8>), String> {
    use x509_parser::oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_SIG_ED25519};

    let der = certificate_der(path)?;
    let (_, certificate) = X509Certificate::from_der(&der)
        .map_err(|error| format!("{}: the certificate does not read: {error}", path.display()))?;
    let spki = certificate.public_key();
    let public = spki.subject_public_key.data.to_vec();
    let algorithm = &spki.algorithm;
    if algorithm.algorithm == OID_SIG_ED25519 && public.len() == 32 {
        return Ok((Suite::Ed25519Sha256V1, public));
    }
    let curve = algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.as_oid().ok());
    if algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY
        && curve.as_ref() == Some(&OID_EC_P256)
        && public.len() == 65
    {
        return Ok((Suite::P256Sha256V1, public));
    }
    Err(format!(
        "{}: a key held by the custody is Ed25519 or ECDSA P-256",
        path.display()
    ))
}

/// The first certificate of the PEM file at `path`, in DER.
pub fn certificate_der(path: &Path) -> Result<Vec<u8>, String> {
    let pem = std::fs::read_to_string(path)
        .map_err(|error| format!("reading {}: {error}", path.display()))?;
    let block = x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes())
        .next()
        .ok_or_else(|| format!("{}: the PEM holds no certificate", path.display()))?
        .map_err(|error| format!("{}: the PEM does not read: {error}", path.display()))?;
    if block.label != "CERTIFICATE" {
        return Err(format!(
            "{}: a `{}` block where a certificate is expected",
            path.display(),
            block.label
        ));
    }
    Ok(block.contents)
}
