// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Reading transport material off the disk, and building a listener configuration out of it.
//!
//! # What a client certificate is checked against
//!
//! Nothing but itself, on an `attestation` listener (`req1-iam-community.md` Configure a
//! listener): the client proves its key in the handshake and the certificate is within its dates.
//! The Authority Plane checked the chain at `/token`, and its own listener, which asks for a
//! certificate without requiring one, verifies it against the authorities it holds now. No listener
//! reads a client authority, an allow list or a revocation list off the disk.
//!
//! # Every connection proves the key
//!
//! An `attestation` listener resumes no session and takes no early data: a resumed session would
//! carry a certificate's proof from an earlier handshake, and early data would arrive before any
//! proof at all.

use std::sync::Arc;

use anyhow::{Context, Result};
use rustls::ServerConfig;
use rustls::server::NoServerSessionStorage;
use rustls::server::danger::ClientCertVerifier;

use permguard_core::tls::ClientTrust;
use permguard_core::{ClientAuth, TlsSettings, TlsVersion};

use crate::digest::digest;
pub use permguard_tls::{load_certificates, load_key};

/// A key the Host's custody holds, which a listener's handshake signs through (D-961).
pub type HeldKey = Arc<dyn rustls::sign::SigningKey>;

/// Builds the TLS configuration a listener serves with: `trust`, when given, is what the
/// Authority Plane's own listener verifies a presented client certificate against; `held`, the
/// key the Host's custody holds when the settings name one by its reference.
pub fn server_config(
    settings: &TlsSettings,
    trust: Option<&Arc<dyn ClientTrust>>,
    held: Option<&HeldKey>,
) -> Result<Arc<ServerConfig>> {
    Ok(build(settings, trust, held)?.config)
}

/// The one certificate a listener serves, its key held by the Host's custody.
#[derive(Debug)]
struct HeldCertificate(Arc<rustls::sign::CertifiedKey>);

impl rustls::server::ResolvesServerCert for HeldCertificate {
    fn resolve(
        &self,
        _hello: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// The configuration of a listener that serves `attestations`, each picked by its server name: TLS
/// 1.3 only, a client certificate required and its key proved in a full handshake, its dates
/// checked and no authority, as an `attestation` listener (`req1-iam-community.md` Configure a
/// listener), no session resumed and no early data.
pub(crate) fn attestations_config(
    attestations: Arc<crate::attestations::Attestations>,
) -> Result<Arc<ServerConfig>> {
    // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut config = ServerConfig::builder_with_provider(permguard_tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("the pinned algorithm policy refuses TLS 1.3")?
        .with_client_cert_verifier(permguard_tls::AttestationClients::new())
        .with_cert_resolver(attestations);
    config.session_storage = Arc::new(NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    config.max_early_data_size = 0;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

/// A listener's configuration, and the certificate it serves.
pub(crate) struct Built {
    pub(crate) config: Arc<ServerConfig>,
    /// The fingerprint of the certificate served.
    pub(crate) fingerprint: String,
}

/// Builds the configuration and says which certificate it ended up with.
///
/// The fingerprint is what makes a reload verifiable: a log record saying material was re-read, with
/// no way to tell whether it is the same material, is a record that answers nothing.
pub(crate) fn build(
    settings: &TlsSettings,
    trust: Option<&Arc<dyn ClientTrust>>,
    held: Option<&HeldKey>,
) -> Result<Built> {
    // rustls asks for a process-wide provider; installing it more than once is not an error worth
    // reporting, because the second caller wanted exactly what the first one installed.
    // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let certificates = load_certificates(settings.certificate())?;

    let leaf = certificates
        .first()
        .map(|certificate| digest(certificate.as_ref()))
        .unwrap_or_default();

    let versions: &[&'static rustls::SupportedProtocolVersion] = match settings.min_version() {
        TlsVersion::V1_2 => &[&rustls::version::TLS12, &rustls::version::TLS13],
        TlsVersion::V1_3 => &[&rustls::version::TLS13],
    };

    let builder = ServerConfig::builder_with_provider(permguard_tls::provider())
        .with_protocol_versions(versions)
        .context("the pinned algorithm policy refuses these TLS versions")?;

    let verifier: Option<Arc<dyn ClientCertVerifier>> = match (settings.client_auth(), trust) {
        (ClientAuth::Attestation, _) => Some(permguard_tls::AttestationClients::new()),
        (ClientAuth::None, Some(trust)) => {
            Some(permguard_tls::TrustedClients::new(Arc::clone(trust)))
        }
        (ClientAuth::None, None) => None,
    };
    let builder = match verifier {
        Some(verifier) => builder.with_client_cert_verifier(verifier),
        None => builder.with_no_client_auth(),
    };
    let mut config = match (settings.held_key(), held) {
        // The key the custody holds signs every handshake; the certificate is read as a file's is.
        (Some(_), Some(held)) => builder.with_cert_resolver(Arc::new(HeldCertificate(Arc::new(
            rustls::sign::CertifiedKey::new(certificates, Arc::clone(held)),
        )))),
        (Some(reference), None) => anyhow::bail!(
            "the listener's key is `{reference}`, which the Host's custody holds, and no key of the \
             custody was opened for it"
        ),
        (None, _) => builder
            .with_single_cert(certificates, load_key(settings.key())?)
            .with_context(|| {
                format!(
                    "using the certificate {} with the key {}",
                    settings.certificate().display(),
                    settings.key().display()
                )
            })?,
    };

    if settings.is_mutual() {
        // Every connection proves the key in a full handshake: no session resumed, by its id or
        // by a ticket, and no early data.
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        config.max_early_data_size = 0;
    }

    // Without this a client speaking HTTP/2 — which every gRPC client does — cannot negotiate it.
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

    Ok(Built {
        config: Arc::new(config),
        fingerprint: leaf,
    })
}
