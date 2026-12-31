// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The client side of TLS: who we trust, and who we say we are.
//!
//! # One-way and mutual are the same handshake
//!
//! A TLS endpoint always authenticates itself to us, and we check it against a trust anchor — the
//! platform's store, or an authority given by name with `--tls-ca-file`, which is what a private
//! certificate authority needs. Mutual TLS adds one thing: a certificate and key of *our own*, sent
//! when the server asks for one. That is why there is no `mtls` mode here. There is material or
//! there is not, and the server decides whether it needs it.
//!
//! # Skipping verification
//!
//! `--tls-skip-verify` turns off the check that the endpoint is who it says it is, which leaves
//! encryption with no authentication — the connection is private with *somebody*. It exists because
//! a development runtime with a self-signed certificate is a real situation, and it says so on
//! stderr every time it is used, because the failure it hides is exactly the one worth seeing.
//!
//! When the certificate is fine but the *name* does not match — an endpoint reached by IP address,
//! whose certificate names a host — `--tls-server-name` is the answer, and it keeps verification on.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};

/// A secret the client carries: a bearer token, or a private key read through a reference
/// (TC-1). It never prints itself: `Debug` and `Display` render [`Secret::MASK`], the same
/// width whatever the secret's length, so neither a report nor `-v` nor an error says how long it
/// is. Its bytes are wiped when the last clone of it is dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Arc<[u8]>);

impl Secret {
    /// What a masked secret prints as: fixed width.
    pub const MASK: &'static str = "********";

    /// Holds `bytes`, copied into the secret's own buffer and wiped where they were.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self {
        let bytes = zeroize::Zeroizing::new(bytes.into());
        Self(Arc::from(bytes.as_slice()))
    }

    /// The secret itself, for the one place that sends or parses it.
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        if let Some(bytes) = Arc::get_mut(&mut self.0) {
            zeroize::Zeroize::zeroize(bytes);
        }
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(Self::MASK)
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(Self::MASK)
    }
}

/// What the operator supplied for reaching TLS endpoints.
#[derive(Clone, Debug, Default)]
pub struct TlsOptions {
    /// The authority the endpoint's certificate is checked against, instead of the platform store.
    pub ca_file: Option<PathBuf>,
    /// Our own certificate, for a server that asks for one.
    pub cert_file: Option<PathBuf>,
    /// The intermediate certificates sent after `cert_file`'s.
    pub chain_file: Option<PathBuf>,
    /// The key belonging to that certificate.
    pub key_file: Option<PathBuf>,
    /// The name to check the endpoint's certificate against, when it is not the endpoint's host.
    ///
    /// Every connection made with [`TlsOptions::client_config`] checks this name, whichever name
    /// its connector asks for from the URL. The server is asked for (SNI) the connector's name:
    /// [`TlsOptions::name_for`] gives the one to ask for, when the server picks its certificate
    /// by it. `skip_verify` and `server_trust` check no DNS name, so this one neither.
    pub server_name: Option<String>,
    /// Whether to accept any certificate at all.
    pub skip_verify: bool,
    /// The key, read through a `SecretRef` instead of `key_file` (TC-1).
    pub key_pem: Option<Secret>,
    /// The operator's bearer token, sent on every request over either transport (TC-1).
    pub token: Option<Secret>,
    /// The client's credential, when the client gets its own tokens: what each connection shows
    /// and each request carries (`credentials.rs`). Never beside `token`.
    pub authorizer: Option<std::sync::Arc<dyn crate::credentials::Authorizer>>,
    /// Who the server must prove to be by its credential, in place of its DNS name: the
    /// Platform Plane and the Authority Plane under `auth.client.platform_anchor`
    /// (`req1-iam-community.md` Who the server is). Neither `ca_file` nor `skip_verify` then
    /// changes what is checked.
    pub server_trust: Option<ServerTrusted>,
    /// The identifier the server's certificate must name as its one URI SAN, checked after its
    /// DNS name, `ca_file` and `skip_verify` as they say: a Plane the client names by identifier
    /// (`req1-iam-community.md` Who the server is, CL CLI). `--tls-skip-verify` never skips it.
    pub expect_identifier: Option<String>,
}

/// A server proved by its credential, as [`TlsOptions::server_trust`] holds it.
#[derive(Clone)]
pub struct ServerTrusted(pub Arc<dyn permguard_core::tls::ServerTrust>);

impl fmt::Debug for ServerTrusted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ServerTrusted")
    }
}

impl TlsOptions {
    /// Resolves every path against the working directory.
    ///
    /// A relative path in a runbook means "next to the runbook", and `--workdir` is what says where
    /// that is. An absolute path is left alone.
    pub fn rooted_at(mut self, workdir: &Path) -> Self {
        for path in [
            &mut self.ca_file,
            &mut self.cert_file,
            &mut self.chain_file,
            &mut self.key_file,
        ] {
            if let Some(value) = path.as_ref().filter(|value| value.is_relative()) {
                *path = Some(workdir.join(value));
            }
        }

        self
    }

    /// These options sending no credential, what a request to a server not proved yet is sent
    /// with (`req1-iam-community.md` CL CLI, Workspace remotes): the client certificate, or the
    /// client's own credential, still shown to a listener that asks for one, and no token, so
    /// no `Authorization` header and no DPoP proof.
    pub fn showing_only(&self) -> Self {
        Self {
            token: None,
            authorizer: self.authorizer.as_ref().map(|authorizer| {
                std::sync::Arc::new(crate::credentials::ShowingOnly(std::sync::Arc::clone(
                    authorizer,
                ))) as std::sync::Arc<dyn crate::credentials::Authorizer>
            }),
            ..self.clone()
        }
    }

    /// Whether the operator supplied a client identity.
    pub fn is_mutual(&self) -> bool {
        self.cert_file.is_some()
            || self.chain_file.is_some()
            || self.key_file.is_some()
            || self.key_pem.is_some()
    }

    /// The name an endpoint's certificate is checked against.
    pub fn name_for<'a>(&'a self, host: &'a str) -> &'a str {
        self.server_name.as_deref().unwrap_or(host)
    }

    /// Builds the configuration a TLS connection is made with: every check these options ask is in
    /// it, so a connector that takes a name from its URL checks no less than this client's own.
    pub fn client_config(&self) -> Result<Arc<ClientConfig>, Error> {
        // A name no certificate can be checked against is refused here, whatever is checked: it is
        // never left out of the check, nor discovered at the first connection.
        let name = self.server_name.as_deref().map(server_name).transpose()?;
        // The provider is passed in rather than installed process-wide: a CLI has one job and then
        // exits, and process-global state that has to be installed before first use is a footgun in
        // a library that a later command might link.
        // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(|error| Error::Config {
                detail: error.to_string(),
            })?;

        let builder =
            if let Some(trusted) = &self.server_trust {
                builder.dangerous().with_custom_certificate_verifier(
                    permguard_tls::TrustedServer::new(Arc::clone(&trusted.0)),
                )
            } else {
                let verifier: Arc<dyn ServerCertVerifier> = if self.skip_verify {
                    Arc::new(AcceptAnyServer {
                        provider: Arc::clone(&provider),
                    })
                } else {
                    let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
                        Arc::new(self.roots()?),
                        Arc::clone(&provider),
                    )
                    .build()
                    .map_err(|error| Error::Config {
                        detail: error.to_string(),
                    })?;
                    match name {
                        Some(name) => Arc::new(CheckingName { inner, name }),
                        None => inner,
                    }
                };
                let verifier = match &self.expect_identifier {
                    Some(expected) => Arc::new(ExpectingIdentifier {
                        inner: verifier,
                        expected: expected.clone(),
                    }),
                    None => verifier,
                };
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
            };

        let key = self.key()?;
        if self.chain_file.is_some() && self.cert_file.is_none() {
            return Err(Error::Incomplete {
                missing: "certificate",
            });
        }
        let config = match (self.cert_file.as_deref(), key) {
            (Some(certificate), Some(key)) => builder
                .with_client_auth_cert(self.certificates(certificate)?, key)
                .map_err(|error| Error::ClientAuth {
                    detail: error.to_string(),
                })?,
            (None, None) => builder.with_no_client_auth(),
            // Half a client identity is not a posture, it is a typo, and the handshake it produces
            // fails with a message from the server about a certificate the operator thinks they sent.
            (Some(_), None) => return Err(Error::Incomplete { missing: "key" }),
            (None, Some(_)) => {
                return Err(Error::Incomplete {
                    missing: "certificate",
                });
            }
        };

        Ok(Arc::new(config))
    }

    /// The certificate at `certificate`, then the intermediates `chain_file` holds.
    fn certificates(&self, certificate: &Path) -> Result<Vec<CertificateDer<'static>>, Error> {
        let mut certificates = load_certificates(certificate)?;
        if let Some(chain) = &self.chain_file {
            certificates.extend(load_certificates(chain)?);
        }
        Ok(certificates)
    }

    /// The client certificate's PEM, then the intermediates', for a transport that takes bytes.
    pub fn certificate_pem_bytes(&self) -> Result<Option<Vec<u8>>, String> {
        let Some(certificate) = &self.cert_file else {
            return Ok(None);
        };
        let mut pem = std::fs::read(certificate)
            .map_err(|error| format!("reading {}: {error}", certificate.display()))?;
        if let Some(chain) = &self.chain_file {
            pem.push(b'\n');
            pem.extend(
                std::fs::read(chain)
                    .map_err(|error| format!("reading {}: {error}", chain.display()))?,
            );
        }
        Ok(Some(pem))
    }

    /// The client key: the one a reference resolved, or the one in `key_file`.
    fn key(&self) -> Result<Option<PrivateKeyDer<'static>>, Error> {
        if let Some(pem) = &self.key_pem {
            return PrivateKeyDer::from_pem_slice(pem.expose())
                .map(Some)
                .map_err(|_| Error::Config {
                    detail: "the key the reference names is not a PEM private key".to_owned(),
                });
        }
        self.key_file.as_deref().map(load_key).transpose()
    }

    /// The client key's PEM, for a transport that takes bytes: the reference's or `key_file`'s.
    pub fn key_pem_bytes(&self) -> Result<Option<Vec<u8>>, String> {
        if let Some(pem) = &self.key_pem {
            return Ok(Some(pem.expose().to_vec()));
        }
        self.key_file
            .as_deref()
            .map(|path| {
                std::fs::read(path).map_err(|error| format!("reading {}: {error}", path.display()))
            })
            .transpose()
    }

    /// Refuses to carry the token to an endpoint that is not verified TLS (TC-1, owner decision of
    /// 2026-10-10): in the clear it could be read on the way, and with verification skipped it
    /// could be handed to whoever answered. A loopback is no exception.
    pub fn token_allowed(&self, tls: bool) -> Result<(), String> {
        if self.token.is_some() && self.authorizer.is_some() {
            return Err(
                "one credential at a time: a token given, or the client's own credential"
                    .to_owned(),
            );
        }
        if self.token.is_none() && self.authorizer.is_none() {
            return Ok(());
        }
        if !tls {
            return Err(
                "a token is sent only over verified TLS: this endpoint is in the clear; \
                 use https:// or grpcs://, or drop --token-file"
                    .to_owned(),
            );
        }
        if self.skip_verify {
            return Err(
                "a token is sent only over verified TLS: --tls-skip-verify would hand it \
                 to whoever answered; trust the authority with --tls-ca-file instead"
                    .to_owned(),
            );
        }
        Ok(())
    }

    /// The `Authorization` value the token makes, when there is one: refused when the token could
    /// break out of a header (a control character), which no token issued for this does.
    pub fn bearer(&self) -> Result<Option<String>, String> {
        let Some(token) = &self.token else {
            return Ok(None);
        };
        let text = std::str::from_utf8(token.expose())
            .ok()
            .filter(|text| {
                !text.is_empty() && text.bytes().all(|byte| (0x21..0x7f).contains(&byte))
            })
            .ok_or_else(|| {
                "the token is not one printable word: it cannot travel in a header".to_owned()
            })?;
        Ok(Some(format!("Bearer {text}")))
    }

    /// The trust anchors an endpoint's certificate is checked against. An authority that
    /// constrains URI names is refused, naming the DNS form to use: the verifier refuses every
    /// certificate with a URI SAN under it, so no Plane serving its credential could be reached
    /// (`req1-iam-community.md` Credentials, 1. Create the CA).
    fn roots(&self) -> Result<RootCertStore, Error> {
        let mut roots = RootCertStore::empty();

        if let Some(path) = self.ca_file.as_deref() {
            for certificate in load_certificates(path)? {
                permguard_host_core::x509::check_no_uri_subtree(certificate.as_ref()).map_err(
                    |detail| Error::Material {
                        path: path.to_path_buf(),
                        detail,
                    },
                )?;
                roots.add(certificate).map_err(|error| Error::Material {
                    path: path.to_path_buf(),
                    detail: error.to_string(),
                })?;
            }

            return Ok(roots);
        }

        // No authority named, so the platform's store — which is what a certificate from a public
        // authority is checked against, and the only sane default for a client.
        let native = rustls_native_certs::load_native_certs();

        for certificate in native.certs {
            let _ = roots.add(certificate);
        }

        if roots.is_empty() {
            return Err(Error::NoRoots {
                detail: native
                    .errors
                    .first()
                    .map(ToString::to_string)
                    .unwrap_or_else(|| "the platform store holds no certificates".to_owned()),
            });
        }

        Ok(roots)
    }
}

/// The name to present and check, as rustls wants it.
pub fn server_name(name: &str) -> Result<ServerName<'static>, Error> {
    ServerName::try_from(name.to_owned()).map_err(|_| Error::ServerName {
        name: name.to_owned(),
    })
}

/// Reads a PEM file of certificates: the client's own, as it presents them.
///
/// Public because whoever names a client certificate by its digest reads the same bytes this
/// client sends.
pub fn load_certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, Error> {
    let certificates: Vec<_> = CertificateDer::pem_file_iter(path)
        .map_err(|error| Error::Material {
            path: path.to_path_buf(),
            detail: error.to_string(),
        })?
        .collect::<Result<_, _>>()
        .map_err(|error| Error::Material {
            path: path.to_path_buf(),
            detail: error.to_string(),
        })?;

    if certificates.is_empty() {
        return Err(Error::Material {
            path: path.to_path_buf(),
            detail: "it holds no certificate".to_owned(),
        });
    }

    Ok(certificates)
}

fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, Error> {
    PrivateKeyDer::from_pem_file(path).map_err(|error| Error::Material {
        path: path.to_path_buf(),
        detail: error.to_string(),
    })
}

/// A verifier that checks nothing, for `--tls-skip-verify`.
///
/// Signature verification is still real — it has to be, or the handshake cannot complete. What is
/// dropped is the question of whose certificate it is.
#[derive(Debug)]
struct AcceptAnyServer {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for AcceptAnyServer {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The server's certificate checked as `inner` checks it, against `name` in place of the name the
/// connection asked for: [`TlsOptions::server_name`], enforced whichever connector the
/// configuration is given to.
#[derive(Debug)]
struct CheckingName {
    inner: Arc<dyn ServerCertVerifier>,
    name: ServerName<'static>,
}

impl ServerCertVerifier for CheckingName {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _asked: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        self.inner
            .verify_server_cert(end_entity, intermediates, &self.name, ocsp_response, now)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// The server's certificate checked as `inner` checks it, then its one URI SAN against the
/// identifier expected: a server that names another, or none, is refused in the handshake, before
/// anything is sent (`req1-iam-community.md` Who the server is, SEC-021).
#[derive(Debug)]
struct ExpectingIdentifier {
    inner: Arc<dyn ServerCertVerifier>,
    expected: String,
}

impl ServerCertVerifier for ExpectingIdentifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        let why = match permguard_host_core::x509::uri_of(end_entity.as_ref()) {
            Ok(named) if named == self.expected => return Ok(verified),
            Ok(named) => format!(
                "the server is not {}: its certificate names {named}",
                self.expected
            ),
            Err(why) => format!("the server is not proved to be {}: {why}", self.expected),
        };
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::Other(rustls::OtherError(Arc::new(NotExpected(why)))),
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Why a server was not the identifier expected, carried by the handshake's error, which rustls
/// writes with `Debug`: both read as the reason.
struct NotExpected(String);

impl fmt::Debug for NotExpected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for NotExpected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NotExpected {}

/// Why the handshake `refused` was refused, when it is a server that is not the identifier
/// expected ([`TlsOptions::expect_identifier`]): what the REST transport answers it as.
#[cfg(any(feature = "http", test))]
pub(crate) fn not_expected(refused: &rustls::Error) -> Option<String> {
    match refused {
        rustls::Error::InvalidCertificate(rustls::CertificateError::Other(other)) => other
            .0
            .downcast_ref::<NotExpected>()
            .map(|why| why.0.clone()),
        _ => None,
    }
}

/// Every way the client side of TLS can be misconfigured.
#[derive(Debug)]
pub enum Error {
    Material { path: PathBuf, detail: String },
    NoRoots { detail: String },
    ClientAuth { detail: String },
    Incomplete { missing: &'static str },
    ServerName { name: String },
    Config { detail: String },
}

impl Error {
    /// The stable code for this failure.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Material { .. } => permguard_core::codes::client::TLS_MATERIAL_UNREADABLE,
            Self::NoRoots { .. } => permguard_core::codes::client::TLS_NO_TRUST_ANCHORS,
            Self::ClientAuth { .. } => permguard_core::codes::client::TLS_CLIENT_IDENTITY_REJECTED,
            Self::Incomplete { .. } => {
                permguard_core::codes::client::TLS_CLIENT_IDENTITY_INCOMPLETE
            }
            Self::ServerName { .. } => permguard_core::codes::client::TLS_SERVER_NAME_INVALID,
            Self::Config { .. } => permguard_core::codes::client::TLS_UNSUPPORTED,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Material { path, detail } => {
                write!(f, "reading {}: {detail}", path.display())
            }
            Self::NoRoots { detail } => write!(
                f,
                "no certificate authority to check the endpoint against: {detail}. Pass --tls-ca-file"
            ),
            Self::ClientAuth { detail } => {
                write!(f, "the client certificate and key were refused: {detail}")
            }
            Self::Incomplete { missing } => write!(
                f,
                "a client identity needs both a certificate and a key, and the {missing} is missing"
            ),
            Self::ServerName { name } => {
                write!(
                    f,
                    "`{name}` is not a name a certificate can be checked against"
                )
            }
            Self::Config { detail } => write!(f, "building the TLS configuration: {detail}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn a_secret_never_prints_itself() {
        let short = Secret::new(b"ab".to_vec());
        let long = Secret::new(vec![b'x'; 300]);
        for secret in [&short, &long] {
            assert_eq!(format!("{secret}"), Secret::MASK);
            assert_eq!(format!("{secret:?}"), Secret::MASK);
        }
        let options = TlsOptions {
            token: Some(Secret::new(b"op-token-value".to_vec())),
            key_pem: Some(Secret::new(b"-----BEGIN PRIVATE KEY-----".to_vec())),
            ..TlsOptions::default()
        };
        let printed = format!("{options:?}");
        assert!(!printed.contains("op-token-value"), "{printed}");
        assert!(!printed.contains("PRIVATE KEY"), "{printed}");
        assert_eq!(
            options.bearer().expect("one word").as_deref(),
            Some("Bearer op-token-value")
        );
        for broken in [
            b"two words".to_vec(),
            b"line\r\nInjected: yes".to_vec(),
            Vec::new(),
        ] {
            let options = TlsOptions {
                token: Some(Secret::new(broken)),
                ..TlsOptions::default()
            };
            assert!(options.bearer().is_err());
        }
    }

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "permguard-cli-tls-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");
        dir
    }

    /// Self-signed material, enough for the loading paths — the handshake
    /// itself belongs to the transport tests.
    fn write_material(dir: &Path) -> (PathBuf, PathBuf) {
        let key =
            rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key generates");
        let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .expect("params build")
            .self_signed(&key)
            .expect("the certificate signs");
        let cert_path = dir.join("client.pem");
        let key_path = dir.join("client.key");
        std::fs::write(&cert_path, cert.pem()).expect("the certificate writes");
        std::fs::write(&key_path, key.serialize_pem()).expect("the key writes");
        (cert_path, key_path)
    }

    #[test]
    fn relative_paths_root_at_the_workdir_and_absolute_ones_stay() {
        let rooted = TlsOptions {
            ca_file: Some(PathBuf::from("ca.pem")),
            cert_file: Some(PathBuf::from("/abs/client.pem")),
            ..Default::default()
        }
        .rooted_at(Path::new("/work"));

        assert_eq!(rooted.ca_file.expect("kept"), PathBuf::from("/work/ca.pem"));
        assert_eq!(
            rooted.cert_file.expect("kept"),
            PathBuf::from("/abs/client.pem")
        );
    }

    #[test]
    fn any_half_of_an_identity_counts_as_mutual_so_the_pairing_check_fires() {
        assert!(!TlsOptions::default().is_mutual());
        // Even half an identity flags mutual: the loading path is where the
        // missing half becomes an explicit error rather than a silent one-way.
        assert!(
            TlsOptions {
                cert_file: Some("c.pem".into()),
                ..Default::default()
            }
            .is_mutual()
        );
    }

    #[test]
    fn the_server_name_override_wins_over_the_host() {
        let options = TlsOptions {
            server_name: Some("control.internal".into()),
            ..Default::default()
        };
        assert_eq!(options.name_for("10.0.0.9"), "control.internal");
        assert_eq!(TlsOptions::default().name_for("10.0.0.9"), "10.0.0.9");
    }

    #[test]
    fn a_config_builds_from_real_material() {
        let dir = scratch();
        let (cert, key) = write_material(&dir);

        // A private CA plus a client identity: the mutual-TLS shape.
        let config = TlsOptions {
            ca_file: Some(cert.clone()),
            cert_file: Some(cert),
            key_file: Some(key),
            ..Default::default()
        }
        .client_config();
        assert!(config.is_ok(), "{config:?}");

        // Verification off still builds — and is a choice the caller made.
        let config = TlsOptions {
            skip_verify: true,
            ..Default::default()
        }
        .client_config();
        assert!(config.is_ok(), "{config:?}");
    }

    #[test]
    fn missing_or_broken_material_is_refused_with_the_path() {
        let dir = scratch();

        let missing = TlsOptions {
            ca_file: Some(dir.join("nope.pem")),
            ..Default::default()
        }
        .client_config();
        assert!(missing.is_err());

        std::fs::write(dir.join("garbage.pem"), "not pem").expect("writes");
        let garbage = TlsOptions {
            ca_file: Some(dir.join("garbage.pem")),
            ..Default::default()
        }
        .client_config();
        assert!(garbage.is_err());

        // A certificate whose key is missing: half an identity is none.
        let (cert, _) = write_material(&dir);
        let half = TlsOptions {
            cert_file: Some(cert),
            key_file: Some(dir.join("nope.key")),
            ..Default::default()
        }
        .client_config();
        assert!(half.is_err());
    }

    #[test]
    fn server_names_parse_or_refuse() {
        assert!(server_name("control.example.com").is_ok());
        assert!(server_name("127.0.0.1").is_ok());
        assert!(server_name("").is_err());
    }

    /// The lab's Control Plane: its credential names its identifier as its one URI SAN beside
    /// the DNS name its listener answers to (`req1-iam-community.md` Who the server is).
    const CONTROL_PLANE: &str =
        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";

    /// A listener serving `ca`'s credential for `uri` and `dns`, and its key.
    fn served(
        ca: &permguard_host_core::x509::testing::Ca,
        uri: &str,
        dns: &str,
    ) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let (der, key) = ca.issue_server(uri, &[dns]);
        (
            vec![CertificateDer::from(der)],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
    }

    /// One TLS handshake, in memory, between `client` asking for `name` and a server showing
    /// `chain`: what the client's verification answers.
    fn handshake(
        client: Arc<ClientConfig>,
        name: &str,
        (chain, key): (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>),
    ) -> Result<(), rustls::Error> {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(chain, key)?;
        let mut server = rustls::ServerConnection::new(Arc::new(server))?;
        let mut client =
            rustls::ClientConnection::new(client, server_name(name).expect("a server name"))?;
        let mut wire = Vec::new();
        for _ in 0..8 {
            if !client.is_handshaking() && !server.is_handshaking() {
                return Ok(());
            }
            wire.clear();
            client.write_tls(&mut wire).expect("written");
            server.read_tls(&mut wire.as_slice()).expect("read");
            server.process_new_packets()?;
            wire.clear();
            server.write_tls(&mut wire).expect("written");
            client.read_tls(&mut wire.as_slice()).expect("read");
            client.process_new_packets()?;
        }
        panic!("the handshake never ended");
    }

    /// The fact behind `req1-iam-community.md` Credentials, 1. Create the CA: the verifier every
    /// rustls client checks a server with (`rustls-webpki` 0.103, the workspace's) implements no
    /// URI subtree and refuses each certificate with a URI SAN under one, even a URI inside it;
    /// under a DNS subtree a certificate with a DNS SAN inside it and a URI SAN passes, and one
    /// with a DNS SAN outside it is refused.
    #[test]
    fn webpki_refuses_any_uri_subtree_and_holds_a_dns_one() {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verify = |ca: &permguard_host_core::x509::testing::Ca, dns: &str| {
            let mut roots = RootCertStore::empty();
            roots.add(CertificateDer::from(ca.der())).expect("a root");
            let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::clone(&provider),
            )
            .build()
            .expect("a verifier");
            let (chain, _) = served(ca, CONTROL_PLANE, dns);
            verifier
                .verify_server_cert(
                    &chain[0],
                    &[],
                    &server_name(dns).expect("a name"),
                    &[],
                    UnixTime::now(),
                )
                .map(drop)
        };
        let refused = verify(
            &permguard_host_core::x509::testing::Ca::uri_constrained("acme CA", "acme.com"),
            "cp.billing.acme.com",
        )
        .expect_err("a URI subtree refuses the URI SAN inside it");
        assert!(
            refused.to_string().contains("NameConstraintViolation"),
            "{refused}"
        );
        let domain = permguard_host_core::x509::testing::Ca::new("acme CA", Some("acme.com"));
        verify(&domain, "cp.billing.acme.com").expect("a DNS subtree leaves the URI SAN alone");
        let outside = verify(&domain, "cp.billing.pluto.com").expect_err("a DNS name outside");
        assert!(
            outside.to_string().contains("NameConstraintViolation"),
            "{outside}"
        );
    }

    /// The lab-shaped chain through the CLI's own TLS configuration: a Plane named by identifier,
    /// its listener serving a credential (URI SAN and DNS name) of the domain's CA limited by a
    /// DNS subtree, checked against that CA by `--tls-ca-file`, is proved; a DNS name outside the
    /// subtree and another identifier are refused in the handshake.
    #[test]
    fn a_plane_attested_under_a_dns_constrained_ca_is_proved_through_the_cli_s_tls() {
        let dir = scratch();
        let ca = permguard_host_core::x509::testing::Ca::new("acme CA", Some("acme.com"));
        let ca_file = dir.join("acme-ca.pem");
        std::fs::write(&ca_file, ca.pem()).expect("written");
        let client = |expected: &str| {
            TlsOptions {
                ca_file: Some(ca_file.clone()),
                expect_identifier: Some(expected.to_owned()),
                ..TlsOptions::default()
            }
            .client_config()
            .expect("a configuration")
        };
        handshake(
            client(CONTROL_PLANE),
            "cp.billing.acme.com",
            served(&ca, CONTROL_PLANE, "cp.billing.acme.com"),
        )
        .expect("the Control Plane is proved");
        let outside = handshake(
            client(CONTROL_PLANE),
            "cp.billing.pluto.com",
            served(&ca, CONTROL_PLANE, "cp.billing.pluto.com"),
        )
        .expect_err("a DNS name outside the CA's domain");
        assert!(
            outside.to_string().contains("NameConstraintViolation"),
            "{outside}"
        );
        let other = handshake(
            client("permguard://acme.com/global/eu-west-1/platform/control-plane/payments"),
            "cp.billing.acme.com",
            served(&ca, CONTROL_PLANE, "cp.billing.acme.com"),
        )
        .expect_err("another identifier");
        assert!(
            not_expected(&other).is_some_and(|why| why.contains("control-plane/payments")),
            "{other}"
        );
    }

    /// `server_name` is checked by the configuration itself: a connector that asks for its URL's
    /// host, not for that name, reaches the server whose certificate holds the name and no other.
    #[test]
    fn a_server_name_is_checked_whatever_name_the_connection_asks_for() {
        let dir = scratch();
        let ca = permguard_host_core::x509::testing::Ca::new("acme CA", None);
        let ca_file = dir.join("acme-ca.pem");
        std::fs::write(&ca_file, ca.pem()).expect("written");
        let checking = |name: Option<&str>| TlsOptions {
            ca_file: Some(ca_file.clone()),
            server_name: name.map(str::to_owned),
            ..TlsOptions::default()
        };
        let reaching = |options: &TlsOptions, host: &str| {
            handshake(
                options.client_config().expect("a configuration"),
                host,
                served(&ca, CONTROL_PLANE, "cp.billing.acme.com"),
            )
        };
        let named = |refused: &rustls::Error| refused.to_string().contains("not valid for name");

        // The URL's host is an address or another name: the name given is the one checked.
        for host in ["10.0.0.9", "ingress.example.com", "cp.billing.acme.com"] {
            reaching(&checking(Some("cp.billing.acme.com")), host).expect("the name it holds");
            let refused = reaching(&checking(Some("cp.payments.acme.com")), host)
                .expect_err("a name its certificate does not hold");
            assert!(named(&refused), "{host}: {refused}");
        }

        // With none given, the name asked for is checked, as ever.
        reaching(&checking(None), "cp.billing.acme.com").expect("the host's own name");
        let refused = reaching(&checking(None), "10.0.0.9").expect_err("another host");
        assert!(named(&refused), "{refused}");

        // The name is checked beside the identifier expected, neither in place of the other.
        let both = |name: &str, identifier: &str| TlsOptions {
            expect_identifier: Some(identifier.to_owned()),
            ..checking(Some(name))
        };
        let other = "permguard://acme.com/global/eu-west-1/platform/control-plane/payments";
        reaching(&both("cp.billing.acme.com", CONTROL_PLANE), "10.0.0.9").expect("both hold");
        let refused = reaching(&both("cp.billing.acme.com", other), "10.0.0.9")
            .expect_err("another identifier");
        assert!(not_expected(&refused).is_some(), "{refused}");
        let refused = reaching(&both("cp.payments.acme.com", CONTROL_PLANE), "10.0.0.9")
            .expect_err("another name");
        assert!(named(&refused), "{refused}");
    }

    /// Under `skip_verify` and `server_trust` no DNS name is checked, so a `server_name` changes
    /// nothing there; the trust given still decides.
    #[test]
    fn a_server_name_changes_nothing_where_no_name_is_checked() {
        struct Trusting(bool);
        impl permguard_core::tls::ServerTrust for Trusting {
            fn verify(&self, _: &[Vec<u8>], _: u64) -> Result<(), String> {
                self.0.then_some(()).ok_or_else(|| "not trusted".to_owned())
            }
        }
        let ca = permguard_host_core::x509::testing::Ca::new("acme CA", None);
        let reaching = |options: TlsOptions| {
            handshake(
                TlsOptions {
                    server_name: Some("cp.payments.acme.com".to_owned()),
                    ..options
                }
                .client_config()
                .expect("a configuration"),
                "10.0.0.9",
                served(&ca, CONTROL_PLANE, "cp.billing.acme.com"),
            )
        };
        reaching(TlsOptions {
            skip_verify: true,
            ..TlsOptions::default()
        })
        .expect("nothing is checked");
        let trusting = |trusts| TlsOptions {
            server_trust: Some(ServerTrusted(Arc::new(Trusting(trusts)))),
            ..TlsOptions::default()
        };
        reaching(trusting(true)).expect("the trust given proves it");
        reaching(trusting(false)).expect_err("the trust given refuses it");
    }

    /// A name that does not parse is refused before any connection, whatever would be checked: it
    /// is never read as none.
    #[test]
    fn a_server_name_that_does_not_parse_is_refused() {
        for skip_verify in [false, true] {
            for name in ["", "not a name"] {
                let refused = TlsOptions {
                    server_name: Some(name.to_owned()),
                    skip_verify,
                    ..TlsOptions::default()
                }
                .client_config()
                .expect_err("refused");
                assert!(matches!(refused, Error::ServerName { .. }), "{refused:?}");
            }
        }
    }

    /// `--tls-ca-file` naming a CA that constrains URI names is refused before any connection,
    /// with the file, why, and the DNS form to use: never trusted with the constraint stripped.
    #[test]
    fn a_ca_file_that_constrains_uri_names_is_refused_naming_the_dns_form() {
        let dir = scratch();
        let ca_file = dir.join("acme-ca.pem");
        std::fs::write(
            &ca_file,
            permguard_host_core::x509::testing::Ca::uri_constrained("acme CA", "acme.com").pem(),
        )
        .expect("written");
        let refused = TlsOptions {
            ca_file: Some(ca_file.clone()),
            ..TlsOptions::default()
        }
        .client_config()
        .expect_err("refused");
        let Error::Material { path, detail } = &refused else {
            panic!("a refusal of the material: {refused:?}");
        };
        assert_eq!(path, &ca_file);
        assert!(detail.contains("constrains URI names"), "{detail}");
        assert!(
            detail.contains("nameConstraints=critical,permitted;DNS:<domain>"),
            "{detail}"
        );
    }
}
