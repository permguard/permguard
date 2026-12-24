// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The certificate on the other end of a connection, proving a key (`req1-iam-community.md`
//! Transport, Configure a listener, Where the checks run).
//!
//! | Verifier                   | Asks                | Checks                                                              |
//! | -------------------------- | ------------------- | ------------------------------------------------------------------- |
//! | [`CredentialClients`]     | required            | the handshake signature, the dates, `clientAuth` when an EKU is stated; no authority |
//! | [`TrustedClients`]         | asked, not required | the same, and a chain to an authority the [`ClientTrust`] holds now |
//! | [`CredentialServer`]      | the server's        | the handshake signature, the dates, `serverAuth` when an EKU is stated; no authority |
//! | [`TrustedServer`]         | the server's        | the same, and the identifier expected, chained to what the [`ServerTrust`] holds now |
//!
//! A `credential` listener names no authority: the Authority Plane checked the chain at `/token`
//! and wrote the certificate's thumbprint into the token, so the listener proves only the key and
//! that the certificate is current. The Authority Plane's own listener asks for a certificate
//! without requiring one, verified against every authority it registered: [`TrustedClients`], whose
//! trust the Authority Plane rebuilds and swaps on each change, so a connection is never dropped
//! for it. A Host reaching a Plane checks who answers by its credential ([`TrustedServer`]),
//! never by the name it dialled (`req1-iam-community.md` Who the server is).

use std::sync::Arc;

use permguard_core::tls::{ClientTrust, ServerTrust};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, Error, OtherError, SignatureScheme,
};
use x509_parser::prelude::{FromDer, X509Certificate};

/// Which end of a connection a certificate authenticates: what its extended key usage must
/// allow when it states one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Client,
    Server,
}

/// Checks that `certificate` is within its dates at `now` and that its extended key usage, when
/// it states one, allows `end`; with no authority.
fn current(certificate: &CertificateDer<'_>, end: End, now: UnixTime) -> Result<(), Error> {
    let (_, parsed) = X509Certificate::from_der(certificate.as_ref())
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    let now = i64::try_from(now.as_secs()).unwrap_or(i64::MAX);
    let validity = parsed.validity();
    if now < validity.not_before.timestamp() {
        return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
    }
    if now > validity.not_after.timestamp() {
        return Err(Error::InvalidCertificate(CertificateError::Expired));
    }
    let usage = parsed
        .extended_key_usage()
        .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
    if let Some(usage) = usage {
        let allowed = usage.value.any
            || match end {
                End::Client => usage.value.client_auth,
                End::Server => usage.value.server_auth,
            };
        if !allowed {
            return Err(Error::InvalidCertificate(CertificateError::InvalidPurpose));
        }
    }
    Ok(())
}

/// A `client_auth: credential` listener's verifier: a client certificate is required, and the
/// client proves its key in the handshake; the certificate is within its dates and allows client
/// authentication when it states an extended key usage. No authority is consulted.
#[derive(Debug)]
pub struct CredentialClients {
    algorithms: WebPkiSupportedAlgorithms,
}

impl CredentialClients {
    /// The verifier over the signature algorithms of [`crate::provider`].
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            algorithms: crate::provider().signature_verification_algorithms,
        })
    }
}

impl ClientCertVerifier for CredentialClients {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // No authority, so none to hint: a client offers the one certificate it holds.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        current(end_entity, End::Client, now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The Authority Plane's own listener's verifier (`req1-iam-community.md` Who can use mTLS, The
/// listener follows): a client certificate is asked and not required, since the key sets and the
/// status lists are read with none; one presented proves its key in the handshake, is within its dates, and chains to
/// an authority `trust` holds at the moment of the handshake.
pub struct TrustedClients {
    trust: Arc<dyn ClientTrust>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for TrustedClients {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TrustedClients")
            .finish_non_exhaustive()
    }
}

impl TrustedClients {
    /// The verifier of client certificates against the anchors `trust` holds.
    pub fn new(trust: Arc<dyn ClientTrust>) -> Arc<Self> {
        Arc::new(Self {
            trust,
            algorithms: crate::provider().signature_verification_algorithms,
        })
    }
}

impl ClientCertVerifier for TrustedClients {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        // The anchors change at runtime: no list of their names is sent, and a client offers
        // the one certificate it holds.
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        current(end_entity, End::Client, now)?;
        let chain: Vec<Vec<u8>> = std::iter::once(end_entity)
            .chain(intermediates)
            .map(|certificate| certificate.as_ref().to_vec())
            .collect();
        self.trust
            .verify(&chain, now.as_secs())
            .map_err(|_| Error::InvalidCertificate(CertificateError::UnknownIssuer))?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// A server proved by its key alone: the handshake signature, its dates, and `serverAuth` when it
/// states an extended key usage. No authority and no name: what proves who answers is the session
/// the caller runs on the connection, as a pinned peer Host session signs the connection's
/// exporter (RFC 9266).
#[derive(Debug)]
pub struct CredentialServer {
    algorithms: WebPkiSupportedAlgorithms,
}

impl CredentialServer {
    /// The verifier over the signature algorithms of [`crate::provider`].
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            algorithms: crate::provider().signature_verification_algorithms,
        })
    }
}

impl ServerCertVerifier for CredentialServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        current(end_entity, End::Server, now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// A server proved to be the identifier expected (`req1-iam-community.md` Who the server is): the
/// handshake signature, its dates, `serverAuth` when it states an extended key usage, and its chain
/// verified by `trust` at the moment of the handshake, which checks its one URI SAN against the
/// identifier expected under the authority it roots that trust in. The name the caller dialled is
/// not checked: it says where, never who.
pub struct TrustedServer {
    trust: Arc<dyn ServerTrust>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl std::fmt::Debug for TrustedServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TrustedServer")
            .finish_non_exhaustive()
    }
}

impl TrustedServer {
    /// The verifier of the servers `trust` proves.
    pub fn new(trust: Arc<dyn ServerTrust>) -> Arc<Self> {
        Arc::new(Self {
            trust,
            algorithms: crate::provider().signature_verification_algorithms,
        })
    }
}

impl ServerCertVerifier for TrustedServer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        current(end_entity, End::Server, now)?;
        let chain: Vec<Vec<u8>> = std::iter::once(end_entity)
            .chain(intermediates)
            .map(|certificate| certificate.as_ref().to_vec())
            .collect();
        self.trust.verify(&chain, now.as_secs()).map_err(|why| {
            Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
                CredentialRefused(why),
            ))))
        })?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// Why a server's credential was refused, carried by the handshake's error to the caller's log,
/// which rustls writes with `Debug`: both read as the reason.
struct CredentialRefused(String);

impl std::fmt::Debug for CredentialRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, formatter)
    }
}

impl std::fmt::Display for CredentialRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "the server's credential: {}", self.0)
    }
}

impl std::error::Error for CredentialRefused {}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// A self-signed certificate valid from `from` to `to`, its extended key usage `usage`.
    fn certificate(
        from: (i32, u8, u8),
        to: (i32, u8, u8),
        usage: Vec<rcgen::ExtendedKeyUsagePurpose>,
    ) -> CertificateDer<'static> {
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
        params.not_before = rcgen::date_time_ymd(from.0, from.1, from.2);
        params.not_after = rcgen::date_time_ymd(to.0, to.1, to.2);
        params.extended_key_usages = usage;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        params.self_signed(&key).expect("signed").der().clone()
    }

    fn at(year: i32) -> UnixTime {
        UnixTime::since_unix_epoch(std::time::Duration::from_secs(
            u64::try_from((year - 1970) as i64 * 365 * 86_400).expect("after the epoch"),
        ))
    }

    /// `req1-iam-community.md` Where the checks run: on `credential` listeners a certificate is
    /// required and checked for its dates, with no authority: a self-signed one within its dates
    /// passes, one expired or not yet valid is refused.
    #[test]
    fn a_credential_listener_checks_the_dates_and_no_authority() {
        let clients = CredentialClients::new();
        assert!(clients.client_auth_mandatory(), "required");
        let current = certificate((2020, 1, 1), (2040, 1, 1), Vec::new());
        clients
            .verify_client_cert(&current, &[], at(2030))
            .expect("no authority asked");
        assert!(matches!(
            clients.verify_client_cert(&current, &[], at(2041)),
            Err(Error::InvalidCertificate(CertificateError::Expired))
        ));
        assert!(matches!(
            clients.verify_client_cert(&current, &[], at(2019)),
            Err(Error::InvalidCertificate(CertificateError::NotValidYet))
        ));
    }

    /// A credential used for mTLS allows client authentication when it states an extended key
    /// usage, and a server's allows server authentication (`req1-iam-community.md` Configure a
    /// listener).
    #[test]
    fn a_stated_extended_key_usage_must_allow_the_end_it_authenticates() {
        let server_only = certificate(
            (2020, 1, 1),
            (2040, 1, 1),
            vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth],
        );
        assert!(matches!(
            CredentialClients::new().verify_client_cert(&server_only, &[], at(2030)),
            Err(Error::InvalidCertificate(CertificateError::InvalidPurpose))
        ));
        let both = certificate(
            (2020, 1, 1),
            (2040, 1, 1),
            vec![
                rcgen::ExtendedKeyUsagePurpose::ClientAuth,
                rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            ],
        );
        CredentialClients::new()
            .verify_client_cert(&both, &[], at(2030))
            .expect("client authentication allowed");
        let name = ServerName::try_from("localhost").expect("a name");
        CredentialServer::new()
            .verify_server_cert(&both, &[], &name, &[], at(2030))
            .expect("server authentication allowed");
        let client_only = certificate(
            (2020, 1, 1),
            (2040, 1, 1),
            vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth],
        );
        assert!(matches!(
            CredentialServer::new().verify_server_cert(&client_only, &[], &name, &[], at(2030)),
            Err(Error::InvalidCertificate(CertificateError::InvalidPurpose))
        ));
    }

    /// A server proved by its credential is checked by its trust at each handshake, whatever name was dialled:
    /// a refusal is the trust's, with its reason, and a client-only certificate serves nobody.
    #[test]
    fn a_server_is_the_one_its_trust_proves() {
        struct Expected(Vec<u8>);
        impl ServerTrust for Expected {
            fn verify(&self, chain: &[Vec<u8>], _now: u64) -> Result<(), String> {
                if chain.first() == Some(&self.0) {
                    Ok(())
                } else {
                    Err("another identifier".to_owned())
                }
            }
        }
        let server = certificate(
            (2020, 1, 1),
            (2040, 1, 1),
            vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth],
        );
        let other = certificate((2020, 1, 1), (2040, 1, 1), Vec::new());
        let verifier = TrustedServer::new(Arc::new(Expected(server.as_ref().to_vec())));
        let name = ServerName::try_from("anywhere.example").expect("a name");
        verifier
            .verify_server_cert(&server, &[], &name, &[], at(2030))
            .expect("the identifier expected");
        let refused = verifier
            .verify_server_cert(&other, &[], &name, &[], at(2030))
            .expect_err("another identifier");
        assert!(
            refused.to_string().contains("another identifier"),
            "{refused}"
        );
        assert!(matches!(
            verifier.verify_server_cert(&server, &[], &name, &[], at(2041)),
            Err(Error::InvalidCertificate(CertificateError::Expired))
        ));
    }

    /// The trust a [`TrustedClients`] reads is the one in force at each handshake: what it refuses
    /// is an unknown issuer, and a certificate is never required.
    #[test]
    fn the_trusted_clients_ask_without_requiring_and_follow_their_trust() {
        #[derive(Default)]
        struct Swapped(std::sync::Mutex<bool>);
        impl ClientTrust for Swapped {
            fn verify(&self, _chain: &[Vec<u8>], _now: u64) -> Result<(), String> {
                if *self.0.lock().expect("held") {
                    Ok(())
                } else {
                    Err("no authority".to_owned())
                }
            }
        }
        let trust = Arc::new(Swapped::default());
        let clients = TrustedClients::new(Arc::clone(&trust) as Arc<dyn ClientTrust>);
        assert!(clients.offer_client_auth() && !clients.client_auth_mandatory());
        let current = certificate((2020, 1, 1), (2040, 1, 1), Vec::new());
        assert!(matches!(
            clients.verify_client_cert(&current, &[], at(2030)),
            Err(Error::InvalidCertificate(CertificateError::UnknownIssuer))
        ));
        *trust.0.lock().expect("held") = true;
        clients
            .verify_client_cert(&current, &[], at(2030))
            .expect("the trust now in force");
    }
}
