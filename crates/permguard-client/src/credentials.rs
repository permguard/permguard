// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a client shows on a connection and sends on a request (`req1-iam-community.md` SDKs, Token
//! profiles, Run a Plane with its credential).
//!
//! A client with a credential always offers its certificate on the wire, and asks the token of
//! the listener's profile, which the handshake tells: a listener that asks for a client certificate
//! runs mTLS, and takes the token bound to the certificate (`x5t#S256`); one that asks for none
//! runs TLS, and takes the token bound to the key (`jkt`) with a DPoP proof. The credential is
//! read again for every connection: a certificate replaced on disk is the one the next connection
//! shows and the one its token is asked with, so a certificate, its token and the connection that
//! shows them rotate together (SEC-020).
//!
//! The transports ([`crate::http`], [`crate::grpc`]) ask an [`Authorizer`] for the credential a
//! connection shows and for the headers of each request on it; [`crate::token_source`] is the one
//! that gets the tokens.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustls::client::ResolvesClientCert;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use zeroize::Zeroizing;

use crate::dpop::ProofKey;
use crate::failure::Failure;

/// How the listener a connection reached authenticates its callers, as its handshake showed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Listener {
    /// It asked for no client certificate: a token bound to a key travels with a DPoP proof.
    Tls,
    /// It asked for a client certificate: a token bound to it travels with it.
    Mtls,
}

impl Listener {
    /// The profile of a connection whose handshake did, or did not, ask for a certificate.
    pub fn asked(certificate: bool) -> Self {
        if certificate { Self::Mtls } else { Self::Tls }
    }
}

/// A credential as read now: the certificate, the key it was issued for, and what a token is
/// bound to. Never printed: `Debug` names its `client_id` and the thumbprints.
pub struct Certificate {
    /// The `client_id` at the token endpoint: the Permguard ID its `permguard://` URI SAN names,
    /// or an X.509-SVID's SPIFFE ID, its one URI SAN. `None` for a certificate an external PKI
    /// names by its own names alone, which the rules of its Identity Source map to a Permguard ID
    /// (`req1-iam-community.md` An external PKI).
    pub client_id: Option<String>,
    /// The certificate and the chain after it, as the files hold them.
    chain: Vec<CertificateDer<'static>>,
    /// The PEM of the chain, for a transport that takes text.
    chain_pem: Vec<u8>,
    key: Key,
    /// The SHA-256 of the certificate in DER: what `cnf.x5t#S256` names.
    pub x5t: String,
    /// The key a DPoP proof is signed with: its thumbprint is what `cnf.jkt` names.
    pub proof_key: ProofKey,
    /// When the certificate stops being valid (seconds since the epoch): no token outlives it.
    pub not_after: u64,
    /// The SHA-256 of the certificate and key files: another digest is another credential.
    digest: [u8; 32],
}

/// Where a credential's private key is: its PEM, read from its file, or the Host's custody.
enum Key {
    Pem(Zeroizing<Vec<u8>>),
    Held(Arc<permguard_host_core::keys::HeldKey>),
}

impl std::fmt::Debug for Certificate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Certificate")
            .field("client_id", &self.client_id)
            .field("x5t", &self.x5t)
            .field("jkt", &self.proof_key.jkt())
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl Certificate {
    /// Reads the credential at `certificate` and `key`: the Permguard ID or SPIFFE ID its URI SAN
    /// names, its end of validity, its thumbprint, and the key, refused unless it is the
    /// certificate's.
    pub fn read(certificate: &Path, key: &Path) -> Result<Self, String> {
        let (chain_pem, key_pem) = read_files(certificate, None, &KeyAt::File(key.to_path_buf()))?;
        Self::of(chain_pem, key_pem).map_err(|error| format!("{}: {error}", certificate.display()))
    }

    /// The credential of the PEM texts `chain_pem` and `key_pem`.
    pub fn of(chain_pem: Vec<u8>, key_pem: Zeroizing<Vec<u8>>) -> Result<Self, String> {
        let digest = digest_of(&chain_pem, &key_pem);
        Self::read_chain(chain_pem, digest, |leaf| {
            Ok((ProofKey::of_certificate(leaf, &key_pem)?, Key::Pem(key_pem)))
        })
    }

    /// The credential of the PEM text `chain_pem` whose key the Host's custody holds: `key`,
    /// already matched to the certificate. Every handshake and proof it makes signs in the
    /// custody (`req1-iam-community.md` The key is the identity).
    pub fn held(
        chain_pem: Vec<u8>,
        key: Arc<permguard_host_core::keys::HeldKey>,
    ) -> Result<Self, String> {
        let digest = digest_of(&chain_pem, format!("{key:?}").as_bytes());
        Self::read_chain(chain_pem, digest, |_| {
            Ok((ProofKey::held(Arc::clone(&key))?, Key::Held(key)))
        })
    }

    /// The credential of `chain_pem`, its key and proof key from `key` given the leaf in DER.
    fn read_chain(
        chain_pem: Vec<u8>,
        digest: [u8; 32],
        key: impl FnOnce(&[u8]) -> Result<(ProofKey, Key), String>,
    ) -> Result<Self, String> {
        use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};

        let chain = CertificateDer::pem_slice_iter(&chain_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "the certificate's PEM does not read".to_owned())?;
        let leaf = chain
            .first()
            .ok_or_else(|| "the file holds no certificate".to_owned())?;
        let (_, parsed) = X509Certificate::from_der(leaf.as_ref())
            .map_err(|error| format!("the certificate does not read: {error}"))?;
        let uris: Vec<&str> = parsed
            .subject_alternative_name()
            .ok()
            .flatten()
            .map(|extension| {
                extension
                    .value
                    .general_names
                    .iter()
                    .filter_map(|name| match name {
                        GeneralName::URI(uri) => Some(*uri),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default();
        let client_id = client_id_of(&uris)?;
        let not_after = u64::try_from(parsed.validity().not_after.timestamp()).unwrap_or(0);
        let (proof_key, key) = key(leaf.as_ref())?;
        let x5t = {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(ring::digest::digest(&ring::digest::SHA256, leaf.as_ref()))
        };
        Ok(Self {
            client_id,
            chain,
            chain_pem,
            key,
            x5t,
            proof_key,
            not_after,
            digest,
        })
    }

    /// What a message names the credential by: its `client_id`, else its certificate's thumbprint.
    pub fn named(&self) -> String {
        self.client_id
            .clone()
            .unwrap_or_else(|| format!("the certificate x5t#S256 {}", self.x5t))
    }

    /// Whether `other` holds the same certificate and key.
    pub fn same_as(&self, other: &Self) -> bool {
        self.digest == other.digest
    }

    /// The certificate chain, as a handshake presents it.
    pub fn chain(&self) -> Vec<CertificateDer<'static>> {
        self.chain.clone()
    }

    /// The chain's PEM, and the key's when the key is a file: `None` for a key the Host's custody
    /// holds, which a transport shows only through [`Self::certified`].
    pub fn pem(&self) -> (&[u8], Option<&[u8]>) {
        let key = match &self.key {
            Key::Pem(pem) => Some(pem.as_slice()),
            Key::Held(_) => None,
        };
        (&self.chain_pem, key)
    }

    /// The certificate and key as a TLS client presents them: a key the custody holds signs the
    /// handshake there.
    pub(crate) fn certified(&self) -> Result<Arc<CertifiedKey>, String> {
        let signing = match &self.key {
            Key::Pem(pem) => {
                let key = PrivateKeyDer::from_pem_slice(pem)
                    .map_err(|_| "the credential's key is not a PEM private key".to_owned())?;
                // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen
                // again.
                #[allow(deprecated)]
                let provider = rustls::crypto::ring::default_provider();
                provider
                    .key_provider
                    .load_private_key(key)
                    .map_err(|error| format!("the credential's key: {error}"))?
            }
            Key::Held(key) => held_signing_key(key)?,
        };
        Ok(Arc::new(CertifiedKey::new(self.chain(), signing)))
    }
}

/// The `client_id` a certificate whose URI SANs are `uris` is asked a token with: its one
/// `permguard://` URI SAN, the Permguard ID it names; an X.509-SVID's SPIFFE ID, its one URI SAN;
/// none for a certificate an external PKI names by its own names, a URI or a DNS name the rules of
/// its Identity Source map (`req1-iam-community.md` An external PKI, 5. Exchange it for a token,
/// step 4). Two Permguard IDs are refused: a credential proves one.
fn client_id_of(uris: &[&str]) -> Result<Option<String>, String> {
    let named: Vec<&str> = uris
        .iter()
        .copied()
        .filter(|uri| permguard_core::identifier::has_scheme(uri))
        .collect();
    match (named.as_slice(), uris) {
        ([one], _) => Ok(Some((*one).to_owned())),
        ([], [svid]) if svid.starts_with(permguard_host_core::spiffe::SCHEME) => {
            Ok(Some((*svid).to_owned()))
        }
        ([], _) => Ok(None),
        (many, _) => Err(format!(
            "the certificate names {} Permguard IDs as URI SANs: a credential proves one",
            many.len()
        )),
    }
}

/// The rustls signing key of a key the Host's custody holds: a handshake signs there, the client's
/// or a listener's.
pub fn held_signing_key(
    key: &Arc<permguard_host_core::keys::HeldKey>,
) -> Result<Arc<dyn rustls::sign::SigningKey>, String> {
    use permguard_objects::crypto::suite::Suite;
    let algorithm = match key.suite() {
        Suite::Ed25519Sha256V1 => permguard_tls::HeldAlgorithm::Ed25519,
        Suite::P256Sha256V1 => permguard_tls::HeldAlgorithm::EcdsaP256,
    };
    let signer = Arc::clone(key);
    permguard_tls::HeldKey::signing(
        algorithm,
        key.public(),
        Arc::new(move |message: &[u8]| signer.sign(message)),
    )
}

/// A certificate credential, read again whenever a connection needs it, a new [`Certificate`]
/// only when what it reads changed: a certificate in files, its key a file, PEM or held by the
/// Host's custody, or the X.509-SVID the SPIFFE Workload API gives.
#[derive(Debug)]
pub struct CertificateCredential {
    source: Source,
    /// The Permguard ID its certificate is asked a token as, when its holder knows it: a Host's
    /// space, whose identifier is fixed at start, whatever names its certificate carries.
    named: Option<String>,
    held: std::sync::Mutex<Option<Arc<Certificate>>>,
    /// Whether the log said the held pair is kept while a new one does not load: once, until a
    /// pair loads again.
    keeping: AtomicBool,
}

/// Where a certificate credential is read from.
#[derive(Debug)]
enum Source {
    Files(CertificateFiles),
    /// A certificate file, its intermediates' file when there is one, and the key the Host's
    /// custody holds, matched to the certificate it opened with.
    Held {
        certificate: PathBuf,
        chain: Option<PathBuf>,
        key: Arc<permguard_host_core::keys::HeldKey>,
    },
    /// The X.509-SVID the Workload API gives (`req1-iam-community.md` CLI, SDKs), read from the
    /// one reader this process keeps for its socket and SPIFFE ID.
    #[cfg(feature = "grpc")]
    Workload(Arc<crate::workload_api::WorkloadApi>),
}

/// A certificate, its intermediates' file when there is one, and its key: what `credential.cert`,
/// `credential.chain` and `credential.key` or `credential.key_ref` name.
#[derive(Clone)]
pub struct CertificateFiles {
    pub certificate: PathBuf,
    pub chain: Option<PathBuf>,
    pub key: KeyAt,
}

/// Where a certificate's key, read as PEM, is: a file, or the PEM a reference resolved to.
#[derive(Clone)]
pub enum KeyAt {
    File(PathBuf),
    Pem(Zeroizing<Vec<u8>>),
}

impl CertificateFiles {
    /// Shows this certificate on every TLS handshake `tls` makes.
    pub fn shown_on(&self, tls: &mut crate::tls::TlsOptions) {
        tls.cert_file = Some(self.certificate.clone());
        tls.chain_file.clone_from(&self.chain);
        match &self.key {
            KeyAt::File(key) => tls.key_file = Some(key.clone()),
            KeyAt::Pem(pem) => tls.key_pem = Some(crate::tls::Secret::new(pem.to_vec())),
        }
    }
}

impl std::fmt::Debug for CertificateFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateFiles")
            .field("certificate", &self.certificate)
            .field("chain", &self.chain)
            .field(
                "key",
                &match &self.key {
                    KeyAt::File(path) => path.display().to_string(),
                    KeyAt::Pem(_) => crate::tls::Secret::MASK.to_owned(),
                },
            )
            .finish()
    }
}

impl CertificateCredential {
    /// The certificate at `certificate`, its key at `key`.
    pub fn new(certificate: PathBuf, key: PathBuf) -> Self {
        Self::files(CertificateFiles {
            certificate,
            chain: None,
            key: KeyAt::File(key),
        })
    }

    /// The certificate, intermediates and key `files` name.
    pub fn files(files: CertificateFiles) -> Self {
        Self::of(Source::Files(files))
    }

    /// The certificate at `certificate`, whose key the Host's custody holds: `key`, matched to
    /// the certificate it opened with. A certificate replaced on disk must be of the same key.
    pub fn held(certificate: PathBuf, key: Arc<permguard_host_core::keys::HeldKey>) -> Self {
        Self::of(Source::Held {
            certificate,
            chain: None,
            key,
        })
    }

    /// This credential, its certificate followed by the intermediates the file `chain` holds.
    /// Refused for an SVID, whose chain is the one the Workload API gives.
    pub fn with_chain(mut self, chain: PathBuf) -> Result<Self, String> {
        match &mut self.source {
            Source::Files(CertificateFiles { chain: kept, .. })
            | Source::Held { chain: kept, .. } => {
                *kept = Some(chain);
                Ok(self)
            }
            #[cfg(feature = "grpc")]
            Source::Workload(_) => Err(
                "an SVID's chain is the one the Workload API gives: a chain file names the \
                 intermediates of a certificate file"
                    .to_owned(),
            ),
        }
    }

    /// The X.509-SVID the Workload API at `socket` gives, the one of `id` when it gives several:
    /// read from the reader this process shares for that socket and SPIFFE ID, which renews it in
    /// the background ([`crate::workload_api::WorkloadApi::shared`]).
    #[cfg(feature = "grpc")]
    pub fn svid(socket: &str, id: Option<&str>) -> Result<Self, String> {
        crate::workload_api::WorkloadApi::shared(socket, id)
            .map(|api| Self::of(Source::Workload(api)))
    }

    /// This credential, asked a token as `identifier`, the Permguard ID its holder knows it proves:
    /// `/token` then refuses a certificate its source's rules map elsewhere (5. Exchange it for a
    /// token, step 4). A certificate naming another Permguard ID does not read.
    pub fn naming(mut self, identifier: String) -> Self {
        self.named = Some(identifier);
        self
    }

    fn of(source: Source) -> Self {
        Self {
            source,
            named: None,
            held: std::sync::Mutex::new(None),
            keeping: AtomicBool::new(false),
        }
    }

    /// The credential as its source holds it now: the one held while it is unchanged, else the
    /// new one, so a certificate replaced on disk, or an SVID the Workload API rotated, is what
    /// the next connection shows.
    ///
    /// A pair of files caught mid-rotation, a file missing or cut short, or a certificate and a key
    /// that do not match, as a rotation that writes the certificate before its key leaves them,
    /// keeps the pair held while it is valid, and the log says so once; the new pair is taken at
    /// the first use once both agree (`req1-iam-community.md` Run a Plane with its credential,
    /// Replacement half done). A pair held past its `not_after` is never kept: the read fails. An
    /// SVID follows its Workload API's renewal, which keeps the SVID held until its end.
    pub fn current(&self) -> Result<Arc<Certificate>, String> {
        let read = self.read();
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let error = match read.and_then(|read| self.taken(held.as_ref(), read)) {
            Ok(read) => {
                if self.keeping.swap(false, Ordering::Relaxed) {
                    tracing::info!(
                        event.name = "client.credential_reloaded",
                        component = "client",
                        certificate = %read.named(),
                        "the certificate and its key agree again: the pair read is taken"
                    );
                }
                *held = Some(Arc::clone(&read));
                return Ok(read);
            }
            Err(error) => error,
        };
        // An SVID's Workload API keeps the one held itself, and refuses it past its end.
        let keeps = match &self.source {
            Source::Files(_) | Source::Held { .. } => true,
            #[cfg(feature = "grpc")]
            Source::Workload(_) => false,
        };
        let now = permguard_core::time::unix_now();
        let Some(kept) = held.as_ref().filter(|kept| keeps && kept.not_after > now) else {
            return Err(error);
        };
        if !self.keeping.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                event.name = "client.credential_not_reloaded",
                component = "client",
                certificate = %kept.named(),
                error = %error,
                not_after = %permguard_core::time::to_rfc3339(
                    i64::try_from(kept.not_after).unwrap_or(0)
                ),
                "the new certificate and key do not load: the pair held is used until they agree \
                 or it ends"
            );
        }
        Ok(Arc::clone(kept))
    }

    /// What the source holds now.
    fn read(&self) -> Result<Material, String> {
        let (chain_pem, key_pem, digest, named) = match &self.source {
            Source::Files(CertificateFiles {
                certificate,
                chain,
                key,
            }) => {
                let (chain_pem, key_pem) = read_files(certificate, chain.as_deref(), key)?;
                let digest = digest_of(&chain_pem, &key_pem);
                (
                    chain_pem,
                    Some(key_pem),
                    digest,
                    certificate.display().to_string(),
                )
            }
            Source::Held {
                certificate,
                chain,
                key,
            } => {
                let chain_pem = read_certificates(certificate, chain.as_deref())?;
                let digest = digest_of(&chain_pem, format!("{key:?}").as_bytes());
                (chain_pem, None, digest, certificate.display().to_string())
            }
            #[cfg(feature = "grpc")]
            Source::Workload(api) => {
                let (chain_pem, key_pem) = api.fetch()?;
                let digest = digest_of(&chain_pem, &key_pem);
                (chain_pem, Some(key_pem), digest, api.to_string())
            }
        };
        Ok(Material {
            chain_pem,
            key_pem,
            digest,
            named,
        })
    }

    /// The credential `material` makes: `held` while it is its own, else a new one, refused unless
    /// its key is its certificate's and it names the identifier this credential is asked as.
    fn taken(
        &self,
        held: Option<&Arc<Certificate>>,
        material: Material,
    ) -> Result<Arc<Certificate>, String> {
        let Material {
            chain_pem,
            key_pem,
            digest,
            named,
        } = material;
        if let Some(kept) = held
            && kept.digest == digest
        {
            return Ok(Arc::clone(kept));
        }
        let mut read = match (&self.source, key_pem) {
            (_, Some(key_pem)) => Certificate::of(chain_pem, key_pem),
            (
                Source::Held {
                    certificate, key, ..
                },
                None,
            ) => {
                held_matches(certificate, key)?;
                Certificate::held(chain_pem, Arc::clone(key))
            }
            (_, None) => unreachable!("only a key the custody holds is not read"),
        }
        .map_err(|error| format!("{named}: {error}"))?;
        if let Some(identifier) = &self.named {
            if read
                .client_id
                .as_ref()
                .is_some_and(|client_id| client_id != identifier)
            {
                return Err(format!(
                    "{named}: the certificate names {}, not {identifier}",
                    read.named()
                ));
            }
            read.client_id = Some(identifier.clone());
        }
        Ok(Arc::new(read))
    }
}

/// What a certificate credential's source holds now, before it is read as a [`Certificate`].
struct Material {
    /// The certificate and its intermediates, PEM.
    chain_pem: Vec<u8>,
    /// The key's PEM when it is read: none for a key the custody holds.
    key_pem: Option<Zeroizing<Vec<u8>>>,
    /// What tells a change.
    digest: [u8; 32],
    /// What the source is named in an error.
    named: String,
}

/// Refuses a certificate at `certificate` that is not of the key the custody holds: a replaced
/// certificate keeps its key, or the space opens its new key.
fn held_matches(
    certificate: &Path,
    key: &permguard_host_core::keys::HeldKey,
) -> Result<(), String> {
    let (suite, public) = permguard_host_core::keys::public_key_of(certificate)?;
    if suite != key.suite() || public != key.public() {
        return Err(format!(
            "{}: the certificate is not of the key the custody holds ({key:?})",
            certificate.display()
        ));
    }
    Ok(())
}

/// The certificate's bytes, then its intermediates', when a file holds them.
fn read_certificates(certificate: &Path, chain: Option<&Path>) -> Result<Vec<u8>, String> {
    let mut pem = std::fs::read(certificate)
        .map_err(|error| format!("reading {}: {error}", certificate.display()))?;
    if let Some(chain) = chain {
        pem.push(b'\n');
        pem.extend(
            std::fs::read(chain)
                .map_err(|error| format!("reading {}: {error}", chain.display()))?,
        );
    }
    Ok(pem)
}

/// The certificate's bytes, its intermediates' and the key's, the key's wiped once dropped.
fn read_files(
    certificate: &Path,
    chain: Option<&Path>,
    key: &KeyAt,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    let chain_pem = read_certificates(certificate, chain)?;
    let key_pem = match key {
        KeyAt::File(key) => Zeroizing::new(
            std::fs::read(key).map_err(|error| format!("reading {}: {error}", key.display()))?,
        ),
        KeyAt::Pem(pem) => pem.clone(),
    };
    Ok((chain_pem, key_pem))
}

/// The SHA-256 of a credential's two files: another digest is another credential.
fn digest_of(chain_pem: &[u8], key_pem: &[u8]) -> [u8; 32] {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(chain_pem);
    context.update(key_pem);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(context.finish().as_ref());
    digest
}

/// `failure`, a refusal of the client's own credential toward the listener at `address`: when it
/// is that the listener asks for a certificate the credential does not have, the sentence starts
/// with the address, which is the listener's (`req1-iam-community.md` Example 4).
pub fn at_address(failure: Failure, address: &str) -> Failure {
    if failure.reason == permguard_core::codes::client::TLS_CLIENT_CERTIFICATE_REQUIRED {
        return Failure {
            detail: format!("{address} {}", failure.detail),
            ..failure
        };
    }
    failure
}

/// What a client sends to authenticate: asked by the transports for every connection and every
/// request on it.
pub trait Authorizer: Send + Sync + std::fmt::Debug {
    /// The credential the next connection shows, read now; none for a client without one.
    fn certificate(&self) -> Result<Option<Arc<Certificate>>, Failure>;

    /// Obtains, before the request is sent and outside any runtime, what a request on a connection
    /// to `listener` showing `certificate` needs: a token served from a cache costs nothing.
    fn prepare(
        &self,
        listener: Listener,
        certificate: Option<&Arc<Certificate>>,
    ) -> Result<(), Failure>;

    /// The headers of one request of `method` to `url` (without query) on such a connection, with
    /// the `nonce` the connection was given, once it was given one: `Authorization`, and toward a
    /// TLS listener its `DPoP` proof.
    fn headers(
        &self,
        listener: Listener,
        certificate: Option<&Arc<Certificate>>,
        method: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> Result<Vec<(&'static str, String)>, Failure>;

    /// The listener refused what was sent: a token is dropped, and the next request obtains
    /// another.
    fn refused(&self) {}
}

/// A credential past its `notAfter`: no new token is asked with it and no connection shows it,
/// and renewing it is its holder's to do, a usage error on every transport.
pub(crate) fn expired(certificate: &Certificate) -> Failure {
    Failure {
        class: "validation".to_owned(),
        reason: permguard_core::codes::client::USAGE.to_owned(),
        detail: format!(
            "the credential of {} expired at {}: no new token is asked with it; renew the \
             certificate",
            certificate.named(),
            permguard_core::time::to_rfc3339(i64::try_from(certificate.not_after).unwrap_or(0))
        ),
        usage: true,
    }
}

/// What a request to a server not proved yet sends of `inner`, the client's credential: the
/// credential on the handshake of a listener that asks for a certificate, its public half, and
/// nothing else, no token obtained, no `Authorization` header and no DPoP proof
/// (`req1-iam-community.md` CL CLI: a command checks the Plane's proof before sending anything
/// else).
#[derive(Debug)]
pub(crate) struct ShowingOnly(pub(crate) Arc<dyn Authorizer>);

impl Authorizer for ShowingOnly {
    /// A credential past its `notAfter` is refused as the token source refuses it.
    fn certificate(&self) -> Result<Option<Arc<Certificate>>, Failure> {
        let certificate = self.0.certificate()?;
        match &certificate {
            Some(shown) if shown.not_after <= permguard_core::time::unix_now() => {
                Err(expired(shown))
            }
            _ => Ok(certificate),
        }
    }

    fn prepare(&self, _: Listener, _: Option<&Arc<Certificate>>) -> Result<(), Failure> {
        Ok(())
    }

    fn headers(
        &self,
        _: Listener,
        _: Option<&Arc<Certificate>>,
        _: &str,
        _: &str,
        _: Option<&str>,
    ) -> Result<Vec<(&'static str, String)>, Failure> {
        Ok(Vec::new())
    }
}

/// The client certificate a connection shows, its credential's or none, and whether its server
/// asked for one: one per connection, so the handshake tells that connection's listener profile.
/// A client with its own credential shows that credential alone, never another configured beside
/// it: one credential at a time.
#[derive(Debug)]
pub(crate) struct Showing {
    certified: Option<Arc<CertifiedKey>>,
    asked: AtomicBool,
}

impl Showing {
    /// The listener the handshake reached.
    pub(crate) fn listener(&self) -> Listener {
        Listener::asked(self.asked.load(Ordering::SeqCst))
    }
}

impl ResolvesClientCert for Showing {
    fn resolve(&self, _: &[&[u8]], _: &[rustls::SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        self.asked.store(true, Ordering::SeqCst);
        self.certified.clone()
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// A connection's TLS configuration: `base`, showing `certificate`, or no certificate without one,
/// and telling whether its server asked for one.
pub(crate) fn showing(
    base: &Arc<rustls::ClientConfig>,
    certificate: Option<&Arc<Certificate>>,
) -> Result<(Arc<rustls::ClientConfig>, Arc<Showing>), String> {
    let showing = Arc::new(Showing {
        certified: certificate
            .map(|certificate| certificate.certified())
            .transpose()?,
        asked: AtomicBool::new(false),
    });
    let mut config = (**base).clone();
    config.client_auth_cert_resolver = Arc::clone(&showing) as Arc<dyn ResolvesClientCert>;
    Ok((Arc::new(config), showing))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    const ORDERS: &str =
        "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders";

    /// A self-signed certificate naming `uris` and `dns`, with its key, both PEM.
    fn certificate(uris: &[&str], dns: &[&str]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let mut params = rcgen::CertificateParams::new(
            dns.iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
        .expect("parameters");
        for uri in uris {
            params.subject_alt_names.push(rcgen::SanType::URI(
                rcgen::string::Ia5String::try_from(*uri).expect("a URI"),
            ));
        }
        let certificate = params.self_signed(&key).expect("signed");
        (
            certificate.pem().into_bytes(),
            Zeroizing::new(key.serialize_pem().into_bytes()),
        )
    }

    fn client_id(uris: &[&str], dns: &[&str]) -> Result<Option<String>, String> {
        let (chain, key) = certificate(uris, dns);
        Certificate::of(chain, key).map(|read| read.client_id.clone())
    }

    /// An external PKI, 5. Exchange it for a token (step 4): a certificate names its `client_id`
    /// by its `permguard://` URI SAN, an X.509-SVID by its SPIFFE ID; one an external PKI names by
    /// its own URI or DNS name names none, its source's rules mapping it at `/token`; two
    /// Permguard IDs do not read.
    #[test]
    fn a_certificate_names_its_client_id_only_by_a_permguard_id_or_an_svid() {
        assert_eq!(client_id(&[ORDERS], &[]), Ok(Some(ORDERS.to_owned())));
        assert_eq!(
            client_id(
                &[ORDERS, "https://id.acme.internal/app/orders"],
                &["orders.acme.com"]
            ),
            Ok(Some(ORDERS.to_owned())),
            "the Permguard ID among the PKI's own names"
        );
        let svid = "spiffe://acme.com/ns/checkout/sa/checkout";
        assert_eq!(client_id(&[svid], &[]), Ok(Some(svid.to_owned())));
        assert_eq!(
            client_id(&["https://id.acme.internal/app/orders"], &[]),
            Ok(None)
        );
        assert_eq!(client_id(&[], &["orders.apps.acme.internal"]), Ok(None));
        let refused = client_id(
            &[
                ORDERS,
                "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/invoices",
            ],
            &[],
        )
        .expect_err("two Permguard IDs");
        assert!(refused.contains("2 Permguard IDs"), "{refused}");
    }

    /// A Host's space is asked a token as the identifier it read at start: a certificate an
    /// external PKI names by its own names is asked as that identifier, and one naming another
    /// Permguard ID does not read.
    #[test]
    fn a_credential_named_is_asked_as_its_identifier() {
        let dir =
            std::env::temp_dir().join(format!("permguard-client-named-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a directory");
        let write = |stem: &str, uris: &[&str], dns: &[&str]| {
            let (chain, key) = certificate(uris, dns);
            let (pem, key_path) = (
                dir.join(format!("{stem}.pem")),
                dir.join(format!("{stem}.key")),
            );
            std::fs::write(&pem, chain).expect("written");
            std::fs::write(&key_path, key.as_slice()).expect("written");
            (pem, key_path)
        };
        let dp = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01";
        let (pem, key) = write("pki", &[], &["billing-dp-01.dp.eu-west-1.acme.internal"]);
        let read = CertificateCredential::new(pem.clone(), key.clone())
            .current()
            .expect("read");
        assert_eq!(read.client_id, None);
        assert!(read.named().starts_with("the certificate x5t#S256 "));
        let named = CertificateCredential::new(pem, key)
            .naming(dp.to_owned())
            .current()
            .expect("read");
        assert_eq!(named.client_id.as_deref(), Some(dp));
        let (pem, key) = write("other", &[ORDERS], &[]);
        let refused = CertificateCredential::new(pem, key)
            .naming(dp.to_owned())
            .current()
            .expect_err("another Permguard ID");
        assert!(
            refused.contains(&format!("the certificate names {ORDERS}, not {dp}")),
            "{refused}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }
}
