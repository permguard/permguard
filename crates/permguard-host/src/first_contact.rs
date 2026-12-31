// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The first-contact proof a Control Plane gives a workspace remote (`req1-iam-community.md`
//! Workspace remotes, Resolution; CL Memberships, "Serve the first-contact proof on a Control
//! Plane's public listener").
//!
//! A caller names the Control Plane before any contact, by its identifier, and sends a challenge
//! of its own. The Control Plane answers with its Host identity and signed key ring, as before,
//! and with one proof that binds them to who it is: its credential, and a signature by the
//! credential's key over the challenge, the identifier, the Host identity's fingerprint and the
//! key ring's digest.
//!
//! | Member          | What it binds                                                         |
//! | --------------- | --------------------------------------------------------------------- |
//! | `challenge`     | the caller's, single use: a proof is never replayed to another caller |
//! | `identifier`    | the Control Plane the credential names: the one the caller expects   |
//! | `host_identity` | the fingerprint of the Host identity's epoch-1 key, what a pin names  |
//! | `key_ring`      | `sha256:` and the hex of the ring statement presented beside it       |
//!
//! On the wire the proof is a compact JWS whose header names its own type, [`PROOF_TYPE`], and
//! carries the credential's chain in `x5c` (RFC 7515, section 4.1.6): the signature is never
//! valid as a token, a DPoP proof or anything else. The caller checks the chain against the
//! Identity Sources the Authority Plane publishes for the identifier it expects, the signature
//! under the chain's end entity, and every member against what it sent and what it was presented.

use std::path::PathBuf;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair};
use serde::{Deserialize, Serialize};
use x509_parser::prelude::{FromDer as _, X509Certificate};
/// The key an SVID is read with, zeroized when dropped.
pub use zeroize::Zeroizing;

use permguard_core::identifier::PermguardId;

use crate::credential::{KeyAt, Source, SpaceCredential};
use crate::identity::Suite;
use permguard_host_core::keys::HeldKey;

/// The `typ` of a first-contact proof.
pub const PROOF_TYPE: &str = "permguard-first-contact+jwt";

/// The fewest and the most bytes a challenge holds.
pub const CHALLENGE_BYTES: std::ops::RangeInclusive<usize> = 16..=64;

/// The most bytes a proof takes on the wire: a chain of a few certificates and a signature.
pub const MAX_PROOF_BYTES: usize = 64 * 1024;

/// The OID of an Ed25519 public key (RFC 8410).
const ED25519: &str = "1.3.101.112";

/// What a proof binds, as its payload states it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    /// The caller's challenge, unpadded base64url.
    pub challenge: String,
    /// The identifier the credential names.
    pub identifier: String,
    /// The fingerprint of the Host identity's epoch-1 key.
    pub host_identity: String,
    /// The digest of the ring statement presented beside the proof.
    pub key_ring: String,
}

/// The digest a proof names for a ring statement: `sha256:` and the hex of its bytes.
pub fn ring_digest(statement: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, statement);
    format!("sha256:{}", permguard_core::encoding::hex(digest.as_ref()))
}

/// Checks a challenge as it travels: unpadded base64url of 16 to 64 bytes.
pub fn check_challenge(challenge: &str) -> Result<(), String> {
    let bytes = URL_SAFE_NO_PAD
        .decode(challenge)
        .map_err(|_| "the challenge is not unpadded base64url".to_owned())?;
    if !CHALLENGE_BYTES.contains(&bytes.len()) {
        return Err(format!(
            "the challenge holds {} bytes: a challenge holds {} to {}",
            bytes.len(),
            CHALLENGE_BYTES.start(),
            CHALLENGE_BYTES.end()
        ));
    }
    Ok(())
}

/// A new challenge of 32 random bytes, unpadded base64url.
pub fn challenge() -> Result<String, String> {
    let mut bytes = [0u8; 32];
    ring::rand::SecureRandom::fill(&SystemRandom::new(), &mut bytes)
        .map_err(|_| "the system's random source refused a challenge".to_owned())?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Signs `claims` with the credential `chain_pem` names and its key `key_pem`: a compact JWS of
/// [`PROOF_TYPE`] whose `x5c` carries the chain. Refused when the key is not the certificate's.
pub fn sign(chain_pem: &[u8], key_pem: &[u8], claims: &Claims) -> Result<String, String> {
    signed(chain_pem, claims, |leaf| Signer::of(leaf, key_pem))
}

/// Signs `claims` with the credential `chain_pem` names and the key `signer` gives for its end
/// entity in DER.
fn signed(
    chain_pem: &[u8],
    claims: &Claims,
    signer: impl FnOnce(&[u8]) -> Result<Signer, String>,
) -> Result<String, String> {
    check_challenge(&claims.challenge)?;
    let chain = permguard_host_core::x509::pem_certificates(
        std::str::from_utf8(chain_pem).map_err(|_| "the credential is not PEM text".to_owned())?,
    )?;
    let leaf = chain
        .first()
        .ok_or_else(|| "the credential holds no certificate".to_owned())?;
    let signer = signer(leaf)?;
    let header = serde_json::json!({
        "typ": PROOF_TYPE,
        "alg": signer.alg(),
        "x5c": chain.iter().map(|der| STANDARD.encode(der)).collect::<Vec<_>>(),
    });
    let payload =
        serde_json::to_vec(claims).map_err(|error| format!("the proof's claims: {error}"))?;
    let signing = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(payload)
    );
    let signature = signer.sign(signing.as_bytes())?;
    Ok(format!("{signing}.{}", URL_SAFE_NO_PAD.encode(signature)))
}

/// A proof verified under the end entity of the chain it carries: its claims and the chain, in
/// DER, end entity first, for the caller to check against the Identity Sources it trusts. Only the
/// signature is checked here: who the chain proves, and every claim, are the caller's.
pub fn verify(proof: &str) -> Result<(Claims, Vec<Vec<u8>>), String> {
    if proof.len() > MAX_PROOF_BYTES {
        return Err(format!(
            "the proof takes {} bytes, over the {MAX_PROOF_BYTES} allowed",
            proof.len()
        ));
    }
    let mut parts = proof.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("the proof is not a compact JWS".to_owned());
    };
    let decode = |part: &str, what: &str| {
        URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|_| format!("the proof's {what} is not unpadded base64url"))
    };
    let header: serde_json::Value = serde_json::from_slice(&decode(header, "header")?)
        .map_err(|_| "the proof's header is not JSON".to_owned())?;
    if header["typ"].as_str() != Some(PROOF_TYPE) {
        return Err(format!("the proof is not of the type `{PROOF_TYPE}`"));
    }
    let alg = header["alg"]
        .as_str()
        .ok_or_else(|| "the proof names no algorithm".to_owned())?;
    let chain = header["x5c"]
        .as_array()
        .filter(|chain| !chain.is_empty())
        .ok_or_else(|| "the proof carries no credential (`x5c`)".to_owned())?
        .iter()
        .map(|certificate| {
            certificate
                .as_str()
                .and_then(|text| STANDARD.decode(text).ok())
                .ok_or_else(|| "a certificate of the proof's `x5c` is not base64".to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    let (_, leaf) = X509Certificate::from_der(&chain[0])
        .map_err(|error| format!("the proof's credential does not read: {error}"))?;
    let public = leaf.public_key().subject_public_key.data.as_ref();
    let algorithm: &dyn signature::VerificationAlgorithm = match alg {
        "ES256" => &signature::ECDSA_P256_SHA256_FIXED,
        "ES384" => &signature::ECDSA_P384_SHA384_FIXED,
        "EdDSA" => &signature::ED25519,
        "PS256" => &signature::RSA_PSS_2048_8192_SHA256,
        other => {
            return Err(format!(
                "the proof is signed with `{other}`, which is not read"
            ));
        }
    };
    let signed = proof
        .rsplit_once('.')
        .map(|(signed, _)| signed)
        .unwrap_or_default();
    signature::UnparsedPublicKey::new(algorithm, public)
        .verify(signed.as_bytes(), &decode(signature, "signature")?)
        .map_err(|_| "the proof's signature does not verify under its credential".to_owned())?;
    let claims: Claims = serde_json::from_slice(&decode(payload, "payload")?)
        .map_err(|error| format!("the proof's claims do not read: {error}"))?;
    Ok((claims, chain))
}

/// What reads a space's X.509-SVID with its key from the Workload API: `permguard-peer-client`'s, which
/// the Host crate does not link, handed to the Host's composition as a context extension.
pub trait SvidKeys: Send + Sync {
    /// The SVID `id` the Workload API at `socket` gives now: its chain and its key, both PEM.
    fn read(&self, socket: &str, id: &str) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String>;
}

/// The context extension that carries [`SvidKeys`].
#[derive(Clone)]
pub struct SvidKeysOf(pub Arc<dyn SvidKeys>);

/// A space that proves who it is at first contact: its credential's certificate, read again for
/// every proof, so a certificate replaced on disk, or an SVID rotated, is the one the next proof
/// carries, and its key, a file read with it, a key the Host's custody holds, which signs there,
/// or the SVID's own key.
#[derive(Clone)]
pub struct SigningCredential {
    /// The identifier the space proves, as the Host read it at start: its certificate's URI SAN,
    /// or what the published Identity Sources map an SVID's SPIFFE ID or an external PKI's names
    /// to. `None` for a credential given as files alone ([`Self::at`]), whose certificate's URI SAN
    /// names it at each proof.
    identifier: Option<PermguardId>,
    material: Material,
}

#[derive(Clone)]
enum Material {
    Files {
        certificate: PathBuf,
        chain: Option<PathBuf>,
        key: KeyAt,
    },
    Svid {
        socket: String,
        id: String,
        keys: Arc<dyn SvidKeys>,
    },
}

impl std::fmt::Debug for SigningCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.material {
            Material::Files { certificate, .. } => f
                .debug_struct("SigningCredential")
                .field("certificate", certificate)
                .finish_non_exhaustive(),
            Material::Svid { id, .. } => f
                .debug_struct("SigningCredential")
                .field("svid", id)
                .finish_non_exhaustive(),
        }
    }
}

/// The key a proof signs with, as read now.
enum KeyRead {
    Pem(Zeroizing<Vec<u8>>),
    Held(Arc<HeldKey>),
}

impl SigningCredential {
    /// The credential the Host read for a space at start. An SVID proves its identifier only
    /// when `svids` reads its key from the Workload API: `None` without it.
    pub fn of(credential: &SpaceCredential, svids: Option<&SvidKeysOf>) -> Option<Self> {
        let material = match &credential.source {
            Source::Files {
                certificate,
                chain,
                key,
            } => Material::Files {
                certificate: certificate.clone(),
                chain: chain.clone(),
                key: key.clone(),
            },
            Source::Svid { socket, id } => Material::Svid {
                socket: socket.clone(),
                id: id.clone(),
                keys: Arc::clone(&svids?.0),
            },
        };
        Some(Self {
            identifier: Some(credential.identifier.clone()),
            material,
        })
    }

    /// The credential at `certificate` and `key`.
    pub fn at(certificate: PathBuf, key: PathBuf) -> Self {
        Self {
            identifier: None,
            material: Material::Files {
                certificate,
                chain: None,
                key: KeyAt::File(key),
            },
        }
    }

    /// The chain, PEM, the certificate then its intermediates, and the key, as they are now.
    fn read(&self) -> Result<(Vec<u8>, KeyRead), String> {
        match &self.material {
            Material::Files {
                certificate,
                chain: intermediates,
                key,
            } => {
                let read = |path: &PathBuf| {
                    std::fs::read(path)
                        .map_err(|error| format!("reading {}: {error}", path.display()))
                };
                let mut chain = read(certificate)?;
                if let Some(intermediates) = intermediates {
                    chain.push(b'\n');
                    chain.extend(read(intermediates)?);
                }
                let key = match key {
                    KeyAt::File(path) => KeyRead::Pem(Zeroizing::new(
                        std::fs::read(path)
                            .map_err(|error| format!("reading {}: {error}", path.display()))?,
                    )),
                    KeyAt::Held(key) => KeyRead::Held(Arc::clone(key)),
                };
                Ok((chain, key))
            }
            Material::Svid { socket, id, keys } => {
                let (chain, key) = keys.read(socket, id)?;
                Ok((chain, KeyRead::Pem(key)))
            }
        }
    }

    /// The proof of the Host `presentation` and the ring `statement` presented beside it, for the
    /// caller's `challenge`: the identifier the credential proves, the fingerprint of the Host
    /// identity's epoch-1 key, as a pin names it, and the statement's digest.
    pub fn prove(
        &self,
        challenge: &str,
        presentation: &[u8],
        statement: &[u8],
    ) -> Result<String, String> {
        use permguard_host_core::published::Presentation;
        let presented = Presentation::decode(presentation)
            .map_err(|error| format!("the Host presentation does not parse: {error}"))?;
        let identity = permguard_host_core::published::verify_published(
            &presented.document,
            &presented.successions,
            &presented.first_public_key,
        )
        .map_err(|error| format!("the Host identity does not verify: {error}"))?;
        let identifier = match (&self.identifier, &self.material) {
            (Some(identifier), _) => identifier.clone(),
            (None, Material::Files { certificate, .. }) => {
                crate::credential::identifier_of(certificate)?
            }
            (None, Material::Svid { id, .. }) => {
                return Err(format!("the SVID {id} names no identifier"));
            }
        };
        self.sign(&Claims {
            challenge: challenge.to_owned(),
            identifier: identifier.to_string(),
            host_identity: identity.first_fingerprint().to_owned(),
            key_ring: ring_digest(statement),
        })
    }

    /// `claims` signed with the credential as it is now: its key file read with the certificate,
    /// its key signing in the custody, or the SVID's key read with it.
    pub(crate) fn sign(&self, claims: &Claims) -> Result<String, String> {
        let (chain, key) = self.read()?;
        match key {
            KeyRead::Pem(key) => sign(&chain, &key, claims),
            KeyRead::Held(key) => signed(&chain, claims, |leaf| Signer::held(leaf, &key)),
        }
    }
}

impl SigningCredential {
    /// The end entity of the credential as it is now, in DER, and the key that signs for it.
    fn leaf_and_signer(&self) -> Result<(Vec<u8>, Signer), String> {
        let (chain, key) = self.read()?;
        let leaf = permguard_host_core::x509::pem_certificates(
            std::str::from_utf8(&chain).map_err(|_| "the credential is not PEM text".to_owned())?,
        )?
        .into_iter()
        .next()
        .ok_or_else(|| "the credential holds no certificate".to_owned())?;
        let signer = match key {
            KeyRead::Pem(key) => Signer::of(&leaf, &key)?,
            KeyRead::Held(key) => Signer::held(&leaf, &key)?,
        };
        Ok((leaf, signer))
    }

    /// The RFC 7638 thumbprint of the credential's key as it is now: what a key registration's
    /// `credential` names (`req1-iam-community.md` Key registration).
    pub fn thumbprint(&self) -> Result<String, String> {
        let (leaf, _) = self.leaf_and_signer()?;
        permguard_host_core::x509::key_of(&leaf)
            .ok_or_else(|| "the credential's key has no RFC 7638 thumbprint".to_owned())
    }

    /// Adds the credential key's signature to `envelope` under `kid`, when the key is still the
    /// one of `thumbprint`: a certificate replaced meanwhile signs nothing the body does not name.
    pub fn countersign(
        &self,
        envelope: &mut permguard_objects::cose::Sign,
        kid: &[u8],
        thumbprint: &str,
    ) -> Result<(), String> {
        let (leaf, signer) = self.leaf_and_signer()?;
        if permguard_host_core::x509::key_of(&leaf).as_deref() != Some(thumbprint) {
            return Err("the credential's key changed since the registration named it".to_owned());
        }
        let alg =
            crate::membership::registration::keys::Alg::of_jose(signer.alg()).ok_or_else(|| {
                "the credential's key signs with no algorithm a registration reads".to_owned()
            })?;
        envelope
            .add(alg.cose(), kid, |bytes| signer.sign(bytes))
            .map_err(|error| error.to_string())
    }
}

/// The key a proof is signed with: the credential's, checked against its certificate.
enum Signer {
    Ecdsa(EcdsaKeyPair, &'static str),
    Ed25519(Ed25519KeyPair),
    Rsa(RsaKeyPair),
    /// A key the Host's custody holds: Ed25519 or ECDSA P-256, signing there.
    Held(Arc<HeldKey>),
}

impl Signer {
    /// The key `key` the custody holds, refused unless it is the key of the certificate `leaf`.
    fn held(leaf: &[u8], key: &Arc<HeldKey>) -> Result<Self, String> {
        let (_, certificate) = X509Certificate::from_der(leaf)
            .map_err(|error| format!("the credential does not read: {error}"))?;
        if certificate.public_key().subject_public_key.data.as_ref() != key.public() {
            return Err(format!(
                "the credential's certificate is not of the key the custody holds ({key:?})"
            ));
        }
        Ok(Self::Held(Arc::clone(key)))
    }

    /// The key `key_pem` holds, PKCS#8 or, for RSA, PKCS#1, refused unless it is the key of the
    /// certificate `leaf`.
    fn of(leaf: &[u8], key_pem: &[u8]) -> Result<Self, String> {
        let (_, certificate) = X509Certificate::from_der(leaf)
            .map_err(|error| format!("the credential does not read: {error}"))?;
        let spki = certificate.public_key();
        let public = spki.subject_public_key.data.as_ref();
        let mismatch = || "the credential's key is not the key of its certificate".to_owned();
        let block = x509_parser::pem::Pem::iter_from_buffer(key_pem)
            .next()
            .ok_or_else(|| "the credential's key file holds no PEM".to_owned())?
            .map_err(|_| "the credential's key is not PEM".to_owned())?;
        let random = SystemRandom::new();
        let signer = match block.label.as_str() {
            "PRIVATE KEY" if spki.algorithm.algorithm.to_id_string() == ED25519 => Self::Ed25519(
                Ed25519KeyPair::from_pkcs8_maybe_unchecked(&block.contents)
                    .map_err(|error| format!("the Ed25519 key does not read: {error}"))?,
            ),
            "PRIVATE KEY" => {
                if let Ok(pair) = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    &block.contents,
                    &random,
                ) {
                    Self::Ecdsa(pair, "ES256")
                } else if let Ok(pair) = EcdsaKeyPair::from_pkcs8(
                    &signature::ECDSA_P384_SHA384_FIXED_SIGNING,
                    &block.contents,
                    &random,
                ) {
                    Self::Ecdsa(pair, "ES384")
                } else {
                    Self::Rsa(RsaKeyPair::from_pkcs8(&block.contents).map_err(|error| {
                        format!(
                            "the credential's key is none a proof is signed with (EC P-256, \
                             P-384, Ed25519 or RSA): {error}"
                        )
                    })?)
                }
            }
            "RSA PRIVATE KEY" => Self::Rsa(
                RsaKeyPair::from_der(&block.contents)
                    .map_err(|error| format!("the RSA key does not read: {error}"))?,
            ),
            other => {
                return Err(format!(
                    "the credential's key is a `{other}` block: write it as PKCS#8 (`openssl \
                     pkcs8 -topk8 -nocrypt`)"
                ));
            }
        };
        let held = match &signer {
            Self::Ecdsa(pair, _) => pair.public_key().as_ref().to_vec(),
            Self::Ed25519(pair) => pair.public_key().as_ref().to_vec(),
            Self::Rsa(pair) => pair.public_key().as_ref().to_vec(),
            Self::Held(key) => key.public().to_vec(),
        };
        if held != public {
            return Err(mismatch());
        }
        Ok(signer)
    }

    fn alg(&self) -> &'static str {
        match self {
            Self::Ecdsa(_, alg) => alg,
            Self::Ed25519(_) => "EdDSA",
            Self::Rsa(_) => "PS256",
            Self::Held(key) => match key.suite() {
                Suite::Ed25519Sha256V1 => "EdDSA",
                Suite::P256Sha256V1 => "ES256",
            },
        }
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        let random = SystemRandom::new();
        match self {
            Self::Ecdsa(pair, _) => pair
                .sign(&random, message)
                .map(|signature| signature.as_ref().to_vec()),
            Self::Ed25519(pair) => Ok(pair.sign(message).as_ref().to_vec()),
            Self::Rsa(pair) => {
                let mut signature = vec![0; pair.public().modulus_len()];
                pair.sign(&signature::RSA_PSS_SHA256, &random, message, &mut signature)
                    .map(|()| signature)
            }
            // The custody signs as a JWS takes it: `R ‖ S` for Ed25519, `r ‖ s` for P-256.
            Self::Held(key) => {
                return key
                    .sign(message)
                    .map_err(|error| format!("the proof could not be signed: {error}"));
            }
        }
        .map_err(|_| "the proof could not be signed".to_owned())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    const CONTROL_PLANE: &str =
        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";

    fn claims() -> Claims {
        Claims {
            challenge: challenge().expect("a challenge"),
            identifier: CONTROL_PLANE.to_owned(),
            host_identity: "sha256:21fe".to_owned(),
            key_ring: ring_digest(b"statement"),
        }
    }

    /// A credential of `identifier` with a key of its own, the PEM of its certificate and key.
    fn credential(identifier: &str) -> (String, String) {
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
        params.subject_alt_names = vec![rcgen::SanType::URI(identifier.try_into().expect("a URI"))];
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let certificate = params.self_signed(&key).expect("signed");
        (certificate.pem(), key.serialize_pem())
    }

    /// A proof verifies under its own credential, and gives back what it binds and the chain.
    #[test]
    fn a_proof_verifies_under_the_credential_it_carries() {
        let (certificate, key) = credential(CONTROL_PLANE);
        let claims = claims();
        let proof = sign(certificate.as_bytes(), key.as_bytes(), &claims).expect("signed");
        let (verified, chain) = verify(&proof).expect("verified");
        assert_eq!(verified, claims);
        assert_eq!(chain.len(), 1);
    }

    /// A proof whose claims or signature changed, or another key than the certificate's, is
    /// refused.
    #[test]
    fn an_altered_proof_or_another_key_is_refused() {
        let (certificate, key) = credential(CONTROL_PLANE);
        let proof = sign(certificate.as_bytes(), key.as_bytes(), &claims()).expect("signed");
        let (signed, signature) = proof.rsplit_once('.').expect("three parts");
        let (header, _) = signed.split_once('.').expect("a header");
        let mut forged = claims();
        forged.identifier =
            "permguard://acme.com/global/eu-west-1/platform/control-plane/payments".into();
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&forged).expect("claims"));
        assert!(verify(&format!("{header}.{payload}.{signature}")).is_err());
        let (_, other_key) = credential(CONTROL_PLANE);
        assert!(sign(certificate.as_bytes(), other_key.as_bytes(), &claims()).is_err());
        let mut short = claims();
        short.challenge = URL_SAFE_NO_PAD.encode([0u8; 4]);
        assert!(sign(certificate.as_bytes(), key.as_bytes(), &short).is_err());
        assert!(verify("a.b").is_err());
    }

    /// The Workload API of a test: the SVIDs it gives, the next one at each read.
    struct Rotating(std::sync::Mutex<Vec<(String, String)>>);

    impl SvidKeys for Rotating {
        fn read(&self, _socket: &str, _id: &str) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
            let (certificate, key) = self.0.lock().expect("held").remove(0);
            Ok((certificate.into_bytes(), Zeroizing::new(key.into_bytes())))
        }
    }

    /// D-510 (CL Memberships, the first-contact proof): a Control Plane attested by an X.509-SVID
    /// proves, at first contact, the identifier the published mapping gave its space, signed with
    /// the SVID's own key as the Workload API gives it now, so a rotated SVID signs the next proof;
    /// without a reader of the Workload API it proves nothing.
    #[test]
    fn an_svid_space_proves_its_mapped_identifier_with_the_svid_it_holds_now() {
        let spiffe = "spiffe://acme.com/global/eu-west-1/platform/control-plane/billing";
        let svid = SpaceCredential {
            space: None,
            identifier: PermguardId::parse(CONTROL_PLANE).expect("an identifier"),
            source: Source::Svid {
                socket: "unix:///run/spire/sockets/agent.sock".to_owned(),
                id: spiffe.to_owned(),
            },
        };
        assert!(SigningCredential::of(&svid, None).is_none());
        let (first, second) = (credential(spiffe), credential(spiffe));
        let keys = SvidKeysOf(Arc::new(Rotating(std::sync::Mutex::new(vec![
            first.clone(),
            second.clone(),
        ]))));
        let credential = SigningCredential::of(&svid, Some(&keys)).expect("an SVID's credential");
        assert_eq!(
            credential
                .identifier
                .as_ref()
                .map(ToString::to_string)
                .as_deref(),
            Some(CONTROL_PLANE)
        );
        let leaf = |pem: &str| {
            permguard_host_core::x509::pem_certificates(pem)
                .expect("PEM")
                .remove(0)
        };
        for held in [first, second] {
            let (verified, chain) =
                verify(&credential.sign(&claims()).expect("signed")).expect("the proof verifies");
            assert_eq!(verified, claims_with(&verified));
            assert_eq!(chain[0], leaf(&held.0), "signed with the SVID read now");
        }
    }

    /// `claims()` with the challenge of `verified`, which `claims()` draws anew.
    fn claims_with(verified: &Claims) -> Claims {
        Claims {
            challenge: verified.challenge.clone(),
            ..claims()
        }
    }
}
