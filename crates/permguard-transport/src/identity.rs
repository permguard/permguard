// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Carrying who the client is from the handshake to the handler.
//!
//! `rustls` finishes a mutual handshake knowing exactly which certificate the client presented, and
//! then the connection becomes a stream of requests that know nothing about it. This is the piece
//! that keeps the answer: an acceptor that reads the peer certificate once per connection and hands
//! every request on that connection an [`Arc<PeerIdentity>`] extension.
//!
//! # Once per connection, not once per request
//!
//! Parsing a certificate costs something, and a connection presents the same one for its whole life
//! — a gRPC channel may carry thousands of calls. Doing it in the acceptor rather than in a
//! middleware is what makes the cost proportional to connections rather than to traffic.
//!
//! # What a missing identity means
//!
//! No extension at all, which is different from an empty one. A surface that asks no client
//! certificate never sees this type, and a surface that asks one can treat absence as "no key
//! proved" without wondering whether it merely failed to parse — because a client whose
//! certificate does not parse never completes the handshake in the first place.
//!
//! # Which proof of a key the connection carries
//!
//! Every request also carries the connection's [`ListenerProfile`] (`req1-iam-community.md` Token
//! profiles, Accept or refuse): `Attestation` when the handshake proved the key of a client
//! certificate, `Tls` otherwise. The listener decides it, never the token: an `attestation`
//! listener proves a key on every connection, a TLS listener on none, and the Authority Plane's own
//! listener, which asks for a certificate without requiring one, on the connections that present
//! one.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};

use axum_server::accept::Accept;
use axum_server::tls_rustls::RustlsAcceptor;
use rustls::pki_types::CertificateDer;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::server::TlsStream;
use x509_parser::prelude::{FromDer, X509Certificate};

use permguard_core::authz::ListenerProfile;
use permguard_core::{ChannelBinding, PeerIdentity};

/// The address of the client a request came from, on every request: what a per-source bound keys on
/// (WP-8.1). The connection's own address, on TLS and in the clear alike, unless the connection
/// comes from one of the deployment's trusted proxies: then the client those proxies name
/// (Iteration 06, D12), resolved once by the listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerAddress(pub std::net::IpAddr);

/// The URL callers reach the listener a request came on at, its `public_url`, on every request:
/// what a DPoP proof's `htu` names, joined to the request's path, never what the request says its
/// host was. Read by a route that checks a proof itself, the token endpoint's (RFC 9449, section 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerUrl(pub std::sync::Arc<str>);

/// Accepts a cleartext connection and remembers the address it came from.
#[derive(Debug, Clone, Default)]
pub(crate) struct ClearPeerAcceptor;

impl<I, S> Accept<I, S> for ClearPeerAcceptor
where
    I: AsyncRead + AsyncWrite + crate::guard::PeerIp + Unpin + Send + 'static,
    S: Send + 'static,
{
    type Stream = I;
    type Service = WithPeer<S>;
    type Future = std::future::Ready<io::Result<(Self::Stream, Self::Service)>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let address = stream
            .peer_ip()
            .map(|ip| Arc::new(PeerAddress(ip.to_canonical())));

        std::future::ready(Ok((
            stream,
            WithPeer {
                inner: service,
                address,
                identity: None,
                binding: None,
                profile: ListenerProfile::Tls,
                shown: None,
            },
        )))
    }
}

/// Terminates TLS and remembers who was on the other end.
#[derive(Clone)]
pub struct PeerAcceptor {
    inner: RustlsAcceptor,
    /// The spaces' attestations the handshake picked from, by server name: each request is told
    /// which space the connection was shown.
    attestations: Option<Arc<crate::attestations::Attestations>>,
}

impl PeerAcceptor {
    /// Wraps the acceptor that does the handshake.
    pub(crate) fn new(inner: RustlsAcceptor) -> Self {
        Self {
            inner,
            attestations: None,
        }
    }

    /// Tells every request which of `attestations` its connection was shown.
    pub(crate) fn showing(
        mut self,
        attestations: Option<Arc<crate::attestations::Attestations>>,
    ) -> Self {
        self.attestations = attestations;
        self
    }
}

impl std::fmt::Debug for PeerAcceptor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("PeerAcceptor").finish()
    }
}

impl<I, S> Accept<I, S> for PeerAcceptor
where
    I: AsyncRead + AsyncWrite + crate::guard::PeerIp + Unpin + Send + 'static,
    S: Send + 'static,
{
    type Stream = TlsStream<Lingering<I>>;
    // The handshake's own acceptor wraps the service to hand every request what the TLS layer
    // knows of the connection (`axum-server` 0.9): the peer's identity is added around that.
    type Service = WithPeer<axum_server::tls::TlsService<S>>;
    type Future = Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send>>;

    fn accept(&self, stream: I, service: S) -> Self::Future {
        let address = stream
            .peer_ip()
            .map(|ip| Arc::new(PeerAddress(ip.to_canonical())));
        let established = Arc::new(AtomicBool::new(false));
        let handshake = self.inner.accept(
            Lingering {
                inner: Some(stream),
                established: Arc::clone(&established),
            },
            service,
        );
        let attestations = self.attestations.clone();

        Box::pin(async move {
            let (stream, service) = handshake.await?;
            established.store(true, Ordering::SeqCst);
            // The space whose attestation the handshake showed, picked by the name the caller
            // asked: the one audience its tokens may name.
            let shown = attestations
                .and_then(|attestations| attestations.shown(stream.get_ref().1.server_name()))
                .map(Arc::new);

            // `peer_certificates` is populated only when the verifier asked for one and one was
            // presented, so a surface that asks none produces no identity and pays for no parsing.
            let identity = stream.get_ref().1.peer_certificates().and_then(|chain| {
                let first = <[CertificateDer<'_>]>::first(chain)?;
                identity_of(first).map(|identity| {
                    Arc::new(
                        identity.with_chain(
                            chain
                                .iter()
                                .map(|certificate| certificate.as_ref().to_vec())
                                .collect(),
                        ),
                    )
                })
            });
            // Computed once, here, where the connection is: a request handler never sees the TLS
            // state, so the binding a peer session signs cannot come from anywhere else (WP-2.3).
            let binding = channel_binding(stream.get_ref().1).map(Arc::new);
            // The handshake proved a client certificate's key, or proved none.
            let profile = if identity.is_some() {
                ListenerProfile::Attestation
            } else {
                ListenerProfile::Tls
            };

            Ok((
                stream,
                WithPeer {
                    inner: service,
                    address,
                    identity,
                    binding,
                    profile,
                    shown,
                },
            ))
        })
    }
}

/// How long a connection whose handshake failed is kept open for its client to read the refusal.
const LINGER: std::time::Duration = std::time::Duration::from_secs(1);
/// How much of what such a client sent is read and dropped before the connection is closed.
const LINGER_BYTES: usize = 64 * 1024;

/// A connection a TLS handshake is made on. When the handshake fails, the connection is closed so
/// that its client reads the refusal: the alert the handshake wrote last is followed by the end
/// of the connection's write side, and what the client sent is read and dropped, at most
/// [`LINGER_BYTES`] within [`LINGER`], before it is closed. A socket closed with bytes it never
/// read is reset, and the reset can reach the client before the alert: the client then reads a
/// reset where the server refused it, plaintext sent to a TLS listener or a certificate the
/// listener does not accept (D-316).
pub struct Lingering<I: AsyncRead + AsyncWrite + Unpin + Send + 'static> {
    inner: Option<I>,
    /// Set once the handshake completed: the connection then closes as any other.
    established: Arc<AtomicBool>,
}

impl<I: AsyncRead + AsyncWrite + Unpin + Send + 'static> Lingering<I> {
    fn io(&mut self) -> io::Result<&mut I> {
        self.inner
            .as_mut()
            .ok_or_else(|| io::Error::from(io::ErrorKind::NotConnected))
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncRead for Lingering<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.io() {
            Ok(io) => Pin::new(io).poll_read(context, buffer),
            Err(error) => Poll::Ready(Err(error)),
        }
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin + Send + 'static> AsyncWrite for Lingering<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.io() {
            Ok(io) => Pin::new(io).poll_write(context, bytes),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.io() {
            Ok(io) => Pin::new(io).poll_flush(context),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.io() {
            Ok(io) => Pin::new(io).poll_shutdown(context),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.io() {
            Ok(io) => Pin::new(io).poll_write_vectored(context, buffers),
            Err(error) => Poll::Ready(Err(error)),
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.as_ref().is_some_and(I::is_write_vectored)
    }
}

impl<I: AsyncRead + AsyncWrite + Unpin + Send + 'static> Drop for Lingering<I> {
    fn drop(&mut self) {
        if self.established.load(Ordering::SeqCst) {
            return;
        }
        // Outside a runtime there is nothing to linger on: the connection closes as it is.
        let (Some(io), Ok(runtime)) = (self.inner.take(), tokio::runtime::Handle::try_current())
        else {
            return;
        };
        runtime.spawn(linger(io));
    }
}

/// Ends the write side of `io`, after the alert its failed handshake wrote, and reads what its
/// client sent until the client closes, at most [`LINGER_BYTES`] within [`LINGER`].
async fn linger<I: AsyncRead + AsyncWrite + Unpin>(mut io: I) {
    let drained = async {
        if std::future::poll_fn(|context| Pin::new(&mut io).poll_shutdown(context))
            .await
            .is_err()
        {
            return;
        }
        let mut sink = [0u8; 4096];
        let mut read = 0;
        while read < LINGER_BYTES {
            let mut buffer = tokio::io::ReadBuf::new(&mut sink);
            match std::future::poll_fn(|context| Pin::new(&mut io).poll_read(context, &mut buffer))
                .await
            {
                Ok(()) if !buffer.filled().is_empty() => read += buffer.filled().len(),
                _ => return,
            }
        }
    };
    let _ = tokio::time::timeout(LINGER, drained).await;
}

/// A service that hands every request the identity of the connection it arrived on.
#[derive(Clone)]
pub struct WithPeer<S> {
    inner: S,
    address: Option<Arc<PeerAddress>>,
    identity: Option<Arc<PeerIdentity>>,
    binding: Option<Arc<ChannelBinding>>,
    profile: ListenerProfile,
    shown: Option<Arc<crate::attestations::ShownSpace>>,
}

impl<S, B> tower_service::Service<http::Request<B>> for WithPeer<S>
where
    S: tower_service::Service<http::Request<B>>,
{
    type Response = S::Response;
    type Error = S::Error;
    type Future = S::Future;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, mut request: http::Request<B>) -> Self::Future {
        if let Some(address) = &self.address {
            request.extensions_mut().insert(Arc::clone(address));
        }
        if let Some(identity) = &self.identity {
            request.extensions_mut().insert(Arc::clone(identity));
        }
        if let Some(binding) = &self.binding {
            request.extensions_mut().insert(Arc::clone(binding));
        }
        request.extensions_mut().insert(self.profile);
        if let Some(shown) = &self.shown {
            request.extensions_mut().insert(Arc::clone(shown));
        }

        self.inner.call(request)
    }
}

pub use permguard_tls::{EXPORTER_LABEL, channel_binding};

/// Reads what a certificate asserts about its holder.
///
/// Returns nothing when the certificate cannot be parsed, which in practice cannot happen here: a
/// certificate that reached this point was already parsed and verified by the handshake. It is
/// expressed as an option anyway, because "we could not tell who this is" must never be expressible
/// as an identity that happens to be empty.
pub fn identity_of(certificate: &CertificateDer<'_>) -> Option<PeerIdentity> {
    let (_, parsed) = X509Certificate::from_der(certificate.as_ref()).ok()?;

    // The Common Name only when the subject carries exactly one: with two or more, which one names
    // the holder is the order they were written in, and an identity that depends on order is no
    // identity (BUG-0051). Such a certificate is named by its `dn:` or `sha256:` alone.
    let mut names = parsed.subject().iter_common_name();
    let common_name = match (names.next(), names.next()) {
        (Some(only), None) => only.as_str().ok().map(str::to_owned),
        _ => None,
    };

    // The URI names, in certificate order: what an attestation names its workload by. A SAN
    // extension that does not parse yields no names, and the certificate still has its
    // fingerprint and key.
    let san_uris: Vec<String> = parsed
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    x509_parser::extensions::GeneralName::URI(uri) => Some((*uri).to_owned()),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();

    Some(
        PeerIdentity::new(
            parsed.subject().to_string(),
            common_name,
            fingerprint(certificate),
            permguard_core::encoding::hex(parsed.raw_serial()),
        )
        .with_san_uris(san_uris)
        .with_spki_sha256(crate::digest::digest(parsed.public_key().raw)),
    )
}

/// Returns the SHA-256 of a certificate, lowercase hex — the value every other tool prints.
///
/// One line, because the digest itself lives in [`crate::digest`]: a reload record, a token's
/// binding and an audit chain all have to agree on what "the fingerprint of these bytes" is, and
/// two implementations of it eventually do not.
pub fn fingerprint(certificate: &CertificateDer<'_>) -> String {
    crate::digest::digest(certificate.as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_something_that_is_not_a_certificate_yields_no_identity() {
        let nonsense = CertificateDer::from(vec![0_u8; 16]);

        assert!(identity_of(&nonsense).is_none());
    }

    /// A self-signed certificate whose subject carries `names` as Common Names, in order.
    fn certificate_named(names: &[&str]) -> CertificateDer<'static> {
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name = rcgen::DistinguishedName::new();
        for (at, name) in names.iter().enumerate() {
            // rcgen keeps one entry per type: a second Common Name goes in under its OID.
            let kind = if at == 0 {
                rcgen::DnType::CommonName
            } else {
                rcgen::DnType::CustomDnType(vec![2, 5, 4, 3])
            };
            params.distinguished_name.push(kind, *name);
        }
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .unwrap_or_else(|_| unreachable!("a key"));
        params
            .self_signed(&key)
            .unwrap_or_else(|_| unreachable!("a certificate"))
            .der()
            .clone()
    }

    /// BUG-0051: a subject with more than one Common Name has none to be identified by, whatever
    /// their order; a subject with one keeps it.
    #[test]
    fn test_a_subject_with_two_common_names_is_named_by_neither() {
        let one = identity_of(&certificate_named(&["local-operator"]))
            .unwrap_or_else(|| unreachable!("an identity"));
        assert_eq!(one.common_name(), Some("local-operator"));
        for names in [
            ["local-operator", "intruder"],
            ["intruder", "local-operator"],
        ] {
            let both = identity_of(&certificate_named(&names))
                .unwrap_or_else(|| unreachable!("an identity"));
            assert_eq!(both.common_name(), None, "{names:?}");
            assert_eq!(
                both.fingerprint().len(),
                64,
                "still named by its fingerprint"
            );
        }
    }

    #[test]
    fn test_a_fingerprint_is_a_sha256() {
        let certificate = CertificateDer::from(b"not really a certificate".to_vec());

        // 32 bytes, two characters each — and the value every other tool prints for these bytes.
        assert_eq!(fingerprint(&certificate).len(), 64);
    }
}
