// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a client shows on a connection and sends on a request (`req1-iam-community.md` SDKs, Token
//! profiles, Run a Plane with its attestation).
//!
//! A client with an attestation always offers its certificate on the wire, and asks the token of
//! the listener's profile, which the handshake tells: a listener that asks for a client certificate
//! runs mTLS, and takes the token bound to the certificate (`x5t#S256`); one that asks for none
//! runs TLS, and takes the token bound to the key (`jkt`) with a DPoP proof. The attestation is
//! read again for every connection: a certificate replaced on disk is the one the next connection
//! shows and the one its token is asked with, so a certificate, its token and the connection that
//! shows them rotate together (SEC-020).
//!
//! The transports ([`crate::http`], [`crate::grpc`]) ask an [`Authorizer`] for the attestation a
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

/// An attestation as read now: the certificate, the key it was issued for, and what a token is
/// bound to. Never printed: `Debug` names the identifier and the thumbprints.
pub struct Attested {
    /// The identifier its one URI SAN names: the `client_id` at the token endpoint.
    pub identifier: String,
    /// The certificate and the chain after it, as the files hold them.
    chain: Vec<CertificateDer<'static>>,
    /// The PEM of the chain, for a transport that takes text.
    chain_pem: Vec<u8>,
    key_pem: Zeroizing<Vec<u8>>,
    /// The SHA-256 of the certificate in DER: what `cnf.x5t#S256` names.
    pub x5t: String,
    /// The key a DPoP proof is signed with: its thumbprint is what `cnf.jkt` names.
    pub proof_key: ProofKey,
    /// When the certificate stops being valid (seconds since the epoch): no token outlives it.
    pub not_after: u64,
    /// The SHA-256 of the certificate and key files: another digest is another attestation.
    digest: [u8; 32],
}

impl std::fmt::Debug for Attested {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Attested")
            .field("identifier", &self.identifier)
            .field("x5t", &self.x5t)
            .field("jkt", &self.proof_key.jkt())
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

impl Attested {
    /// Reads the attestation at `certificate` and `key`: the certificate's one URI SAN, its end of
    /// validity, its thumbprint, and the key, refused unless it is the certificate's.
    pub fn read(certificate: &Path, key: &Path) -> Result<Self, String> {
        let (chain_pem, key_pem) = read_files(certificate, key)?;
        Self::of(chain_pem, key_pem).map_err(|error| format!("{}: {error}", certificate.display()))
    }

    /// The attestation of the PEM texts `chain_pem` and `key_pem`.
    pub fn of(chain_pem: Vec<u8>, key_pem: Zeroizing<Vec<u8>>) -> Result<Self, String> {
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
        let [identifier] = uris.as_slice() else {
            return Err(format!(
                "the certificate holds {} URI SANs: an attestation holds exactly one, the \
                 workload's identifier",
                uris.len()
            ));
        };
        let not_after = u64::try_from(parsed.validity().not_after.timestamp()).unwrap_or(0);
        let proof_key = ProofKey::of_certificate(leaf.as_ref(), &key_pem)?;
        let x5t = {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(ring::digest::digest(&ring::digest::SHA256, leaf.as_ref()))
        };
        let digest = digest_of(&chain_pem, &key_pem);
        Ok(Self {
            identifier: (*identifier).to_owned(),
            chain,
            chain_pem,
            key_pem,
            x5t,
            proof_key,
            not_after,
            digest,
        })
    }

    /// Whether `other` holds the same certificate and key.
    pub fn same_as(&self, other: &Self) -> bool {
        self.digest == other.digest
    }

    /// The certificate chain, as a handshake presents it.
    pub fn chain(&self) -> Vec<CertificateDer<'static>> {
        self.chain.clone()
    }

    /// The chain's PEM, and the key's.
    pub fn pem(&self) -> (&[u8], &[u8]) {
        (&self.chain_pem, &self.key_pem)
    }

    /// The certificate and key as a TLS client presents them.
    pub(crate) fn certified(&self) -> Result<Arc<CertifiedKey>, String> {
        let key = PrivateKeyDer::from_pem_slice(&self.key_pem)
            .map_err(|_| "the attestation's key is not a PEM private key".to_owned())?;
        // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let signing = provider
            .key_provider
            .load_private_key(key)
            .map_err(|error| format!("the attestation's key: {error}"))?;
        Ok(Arc::new(CertifiedKey::new(self.chain(), signing)))
    }
}

/// An attestation kept in files: read again whenever a connection needs it, a new [`Attested`]
/// only when the files changed.
#[derive(Debug)]
pub struct AttestationFiles {
    certificate: PathBuf,
    key: PathBuf,
    held: std::sync::Mutex<Option<Arc<Attested>>>,
}

impl AttestationFiles {
    /// The attestation at `certificate` and `key`.
    pub fn new(certificate: PathBuf, key: PathBuf) -> Self {
        Self {
            certificate,
            key,
            held: std::sync::Mutex::new(None),
        }
    }

    /// The attestation as the files hold it now: the one held while they are unchanged, else the
    /// new one, so a certificate replaced on disk is what the next connection shows.
    pub fn current(&self) -> Result<Arc<Attested>, String> {
        let (chain_pem, key_pem) = read_files(&self.certificate, &self.key)?;
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(kept) = held.as_ref()
            && kept.digest == digest_of(&chain_pem, &key_pem)
        {
            return Ok(Arc::clone(kept));
        }
        let read = Arc::new(
            Attested::of(chain_pem, key_pem)
                .map_err(|error| format!("{}: {error}", self.certificate.display()))?,
        );
        *held = Some(Arc::clone(&read));
        Ok(read)
    }
}

/// The certificate and key files' bytes, the key's wiped once dropped.
fn read_files(certificate: &Path, key: &Path) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), String> {
    let chain_pem = std::fs::read(certificate)
        .map_err(|error| format!("reading {}: {error}", certificate.display()))?;
    let key_pem = Zeroizing::new(
        std::fs::read(key).map_err(|error| format!("reading {}: {error}", key.display()))?,
    );
    Ok((chain_pem, key_pem))
}

/// The SHA-256 of an attestation's two files: another digest is another attestation.
fn digest_of(chain_pem: &[u8], key_pem: &[u8]) -> [u8; 32] {
    let mut context = ring::digest::Context::new(&ring::digest::SHA256);
    context.update(chain_pem);
    context.update(key_pem);
    let mut digest = [0u8; 32];
    digest.copy_from_slice(context.finish().as_ref());
    digest
}

/// What a client sends to authenticate: asked by the transports for every connection and every
/// request on it.
pub trait Authorizer: Send + Sync + std::fmt::Debug {
    /// The attestation the next connection shows, read now; none for a client without one.
    fn attested(&self) -> Result<Option<Arc<Attested>>, Failure>;

    /// Obtains, before the request is sent and outside any runtime, what a request on a connection
    /// to `listener` showing `attested` needs: a token served from a cache costs nothing.
    fn prepare(&self, listener: Listener, attested: Option<&Arc<Attested>>) -> Result<(), Failure>;

    /// The headers of one request of `method` to `url` (without query) on such a connection, with
    /// the `nonce` the connection was given, once it was given one: `Authorization`, and toward a
    /// TLS listener its `DPoP` proof.
    fn headers(
        &self,
        listener: Listener,
        attested: Option<&Arc<Attested>>,
        method: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> Result<Vec<(&'static str, String)>, Failure>;

    /// The listener refused what was sent: a token is dropped, and the next request obtains
    /// another.
    fn refused(&self) {}
}

/// The client certificate a connection shows, its attestation's or none, and whether its server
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

/// A connection's TLS configuration: `base`, showing `attested`, or no certificate without one,
/// and telling whether its server asked for one.
pub(crate) fn showing(
    base: &Arc<rustls::ClientConfig>,
    attested: Option<&Arc<Attested>>,
) -> Result<(Arc<rustls::ClientConfig>, Arc<Showing>), String> {
    let showing = Arc::new(Showing {
        certified: attested.map(|attested| attested.certified()).transpose()?,
        asked: AtomicBool::new(false),
    });
    let mut config = (**base).clone();
    config.client_auth_cert_resolver = Arc::clone(&showing) as Arc<dyn ResolvesClientCert>;
    Ok((Arc::new(config), showing))
}
