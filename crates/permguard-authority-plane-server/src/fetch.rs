// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The trust fetcher's network (`req1-iam-community.md` The bundle: an endpoint or a fixed root):
//! one HTTP/1.1 `GET` a fetch, under the egress rules and limits of
//! `permguard_authority_plane::fetcher`, which plans, stores and paces the fetches. The Plane's
//! domain opens no connection; this server package gives it the network.
//!
//! | Rule        | Here                                                                             |
//! | ----------- | -------------------------------------------------------------------------------- |
//! | DNS         | the host resolved once, by [`permguard_core::resolve`], every address admitted by [`Egress`] before any is tried |
//! | Addresses   | tried in the resolver's order, each within [`CONNECT_TIMEOUT`], the next only when the connection to the one before fails; once one is joined, a TLS or HTTP failure is the fetch's own (`req3-oidc-private-issuers.md` Every address the issuer resolves to) |
//! | Redirects   | refused, as every status but 200                                                 |
//! | Limits      | [`FETCH_TIMEOUT`] the whole fetch, [`MAX_ANSWER_BYTES`] the answer               |
//! | Credentials | none: no client certificate, no header but `Host` and `Accept`                  |
//! | Freshness   | the answer's `Cache-Control` `max-age`, which paces a JWKS's refresh             |
//! | `https_web` | the platform's roots                                                             |
//! | `https_spiffe` | an X.509-SVID of `endpoint_spiffe_id`, under the bundle the source holds      |
//! | `oidc` with `tls.anchor` | the server's certificate for its host, verified as for the platform's roots but under the anchor's CA certificates alone, each within its validity |

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use permguard_authority_plane::fetcher::{
    Egress, Endpoint, FETCH_TIMEOUT, Fetch, Fetched, MAX_ANSWER_BYTES, Refused, Target, max_age_of,
};
use permguard_host::spiffe::SpiffeId;
use permguard_host::x509;

/// How long one address is given to accept the connection before the next is tried
/// (`req3-oidc-private-issuers.md` Every address the issuer resolves to, Bound): 3 seconds, so an
/// address that never answers, an IPv6 one on a network without IPv6 egress, takes 3 of
/// [`FETCH_TIMEOUT`]'s 10 and leaves 7 for the next address, the TLS handshake and the answer. A
/// server that is up accepts a connection in milliseconds, even across regions.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// The fetcher: the egress rules and the platform's roots an `https_web` endpoint is trusted by.
pub struct HttpFetch {
    egress: Egress,
    web: Arc<rustls::RootCertStore>,
}

impl std::fmt::Debug for HttpFetch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpFetch")
            .field("egress", &self.egress)
            .finish_non_exhaustive()
    }
}

impl HttpFetch {
    /// A fetcher under `egress`, trusting an `https_web` endpoint by `web`.
    pub fn new(egress: Egress, web: rustls::RootCertStore) -> Self {
        Self {
            egress,
            web: Arc::new(web),
        }
    }

    /// A fetcher under `egress`, trusting an `https_web` endpoint by the platform's roots.
    pub fn with_platform_roots(egress: Egress) -> Self {
        let mut roots = rustls::RootCertStore::empty();
        for certificate in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(certificate);
        }
        Self::new(egress, roots)
    }

    /// The answer `url` gives, `accept` its media type, its endpoint trusted as `endpoint` says:
    /// within [`FETCH_TIMEOUT`] and [`MAX_ANSWER_BYTES`], every address the name resolves to
    /// admitted by the egress rules, no redirect followed, no credential sent.
    async fn fetch(
        &self,
        url: &str,
        accept: &str,
        endpoint: &Endpoint,
    ) -> Result<Fetched, Refused> {
        let target = self.egress.target(url)?;
        tokio::time::timeout(FETCH_TIMEOUT, self.exchange(url, accept, &target, endpoint))
            .await
            .map_err(|_| {
                Refused::Failed(format!(
                    "{url}: no complete answer within {}s",
                    FETCH_TIMEOUT.as_secs()
                ))
            })?
    }

    async fn exchange(
        &self,
        url: &str,
        accept: &str,
        target: &Target,
        endpoint: &Endpoint,
    ) -> Result<Fetched, Refused> {
        let failed = |what: &str, error: &dyn std::fmt::Display| {
            Refused::Failed(format!("{url}: {what}: {error}"))
        };
        // Resolved once; every address is checked, then tried in turn.
        let (host, port) = (target.host.clone(), target.port);
        let addresses =
            tokio::task::spawn_blocking(move || permguard_core::resolve::addresses(&host, port))
                .await
                .map_err(|error| failed("resolving its host", &error))?
                .map_err(|error| failed("resolving its host", &error))?;
        self.exchange_at(url, accept, target, endpoint, &addresses)
            .await
    }

    /// [`Self::exchange`] once `target`'s host has resolved to `addresses`, in the resolver's
    /// order (`req3-oidc-private-issuers.md` Every address the issuer resolves to): every address
    /// admitted by the egress rules before any is tried, one refused refusing the whole fetch; then
    /// each tried in turn, within [`CONNECT_TIMEOUT`], until one accepts the connection. A failure
    /// after that, of TLS or of HTTP, is the fetch's own: no other address is tried, so a server
    /// never gets one request twice.
    async fn exchange_at(
        &self,
        url: &str,
        accept: &str,
        target: &Target,
        endpoint: &Endpoint,
        addresses: &[SocketAddr],
    ) -> Result<Fetched, Refused> {
        let failed = |what: &str, error: &dyn std::fmt::Display| {
            Refused::Failed(format!("{url}: {what}: {error}"))
        };
        if addresses.is_empty() {
            return Err(Refused::Failed(format!(
                "{url}: its host resolves to nothing"
            )));
        }
        for address in addresses {
            self.egress.admits(address.ip())?;
        }
        let tcp = connect(addresses)
            .await
            .map_err(|error| failed("connecting", &error))?;
        let request = http::Request::get(&target.path)
            .header(http::header::HOST, &target.authority)
            .header(http::header::ACCEPT, accept)
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .map_err(|error| failed("the request", &error))?;
        let response = if target.secure {
            let name = rustls::pki_types::ServerName::try_from(target.host.clone())
                .map_err(|error| failed("its host name", &error))?;
            let stream = tokio_rustls::TlsConnector::from(self.tls(endpoint)?)
                .connect(name, tcp)
                .await
                .map_err(|error| failed("the TLS handshake", &error))?;
            send(hyper_util::rt::TokioIo::new(stream), request).await
        } else {
            send(hyper_util::rt::TokioIo::new(tcp), request).await
        }
        .map_err(|error| failed("the exchange", &error))?;
        let status = response.status();
        if status.is_redirection() {
            return Err(Refused::Failed(format!(
                "{url} answered {status}: a redirect is never followed"
            )));
        }
        if status != http::StatusCode::OK {
            return Err(Refused::Failed(format!("{url} answered {status}")));
        }
        let max_age = response
            .headers()
            .get(http::header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok())
            .and_then(max_age_of);
        use http_body_util::BodyExt as _;
        let bytes = http_body_util::Limited::new(response.into_body(), MAX_ANSWER_BYTES)
            .collect()
            .await
            .map_err(|error| failed("reading the answer, at most 1 MiB", &error))?
            .to_bytes();
        Ok(Fetched {
            body: bytes.to_vec(),
            max_age,
        })
    }

    /// The TLS a fetch shows no certificate on, its server trusted as `endpoint` says.
    fn tls(&self, endpoint: &Endpoint) -> Result<Arc<rustls::ClientConfig>, Refused> {
        let builder = rustls::ClientConfig::builder_with_provider(permguard_tls::provider())
            .with_safe_default_protocol_versions()
            .map_err(|error| Refused::Failed(format!("the TLS configuration: {error}")))?;
        let config = match endpoint {
            Endpoint::Web => builder
                .with_root_certificates(Arc::clone(&self.web))
                .with_no_client_auth(),
            Endpoint::Anchored { roots } => builder
                .with_root_certificates(Arc::new(anchored(
                    roots,
                    permguard_core::time::unix_now(),
                )?))
                .with_no_client_auth(),
            Endpoint::Spiffe { id, roots } => builder
                .dangerous()
                .with_custom_certificate_verifier(permguard_tls::TrustedServer::new(Arc::new(
                    SvidEndpoint {
                        id: id.clone(),
                        roots: roots.clone(),
                    },
                )))
                .with_no_client_auth(),
        };
        Ok(Arc::new(config))
    }
}

/// A connection to the first of `addresses` that accepts one, tried in order, each within
/// [`CONNECT_TIMEOUT`] (`req3-oidc-private-issuers.md` Every address the issuer resolves to, Order,
/// Bound, Failure); when none does, the failure names each address and why it was not joined.
async fn connect(addresses: &[SocketAddr]) -> Result<tokio::net::TcpStream, String> {
    let mut tried = Vec::with_capacity(addresses.len());
    for address in addresses {
        match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => tried.push(format!("{address}: {error}")),
            Err(_) => tried.push(format!(
                "{address}: no connection within {}s",
                CONNECT_TIMEOUT.as_secs()
            )),
        }
    }
    Err(format!(
        "no address accepted a connection: {}",
        tried.join("; ")
    ))
}

/// The roots of an `oidc` source's `tls.anchor` (`req3-oidc-private-issuers.md` Replaces,
/// Verification, Expiry later): its CA certificates alone, never the platform's, each within its
/// validity at `now`, since WebPKI reads a root as a name and a key and never checks its dates.
fn anchored(roots: &[Vec<u8>], now: u64) -> Result<rustls::RootCertStore, Refused> {
    let refused =
        |why: &dyn std::fmt::Display| Refused::Failed(format!("the source's `tls.anchor`: {why}"));
    if roots.is_empty() {
        return Err(refused(&"it holds no CA certificate"));
    }
    let mut store = rustls::RootCertStore::empty();
    for der in roots {
        x509::check_valid_at(der, now).map_err(|why| refused(&why))?;
        store
            .add(rustls::pki_types::CertificateDer::from(der.clone()))
            .map_err(|error| refused(&error))?;
    }
    Ok(store)
}

async fn send<S>(
    stream: S,
    request: http::Request<http_body_util::Empty<bytes::Bytes>>,
) -> Result<http::Response<hyper::body::Incoming>, String>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(stream)
        .await
        .map_err(|error| error.to_string())?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    sender
        .send_request(request)
        .await
        .map_err(|error| error.to_string())
}

/// An `https_spiffe` endpoint: an X.509-SVID of its trust domain under the bundle held, its SPIFFE
/// ID the one the source names.
struct SvidEndpoint {
    id: SpiffeId,
    roots: Vec<Vec<u8>>,
}

impl permguard_core::tls::ServerTrust for SvidEndpoint {
    fn verify(&self, chain: &[Vec<u8>], now: u64) -> Result<(), String> {
        let svid = x509::verify_svid_server(chain, &self.roots, now).map_err(|why| why.0)?;
        if svid.spiffe_id != self.id {
            return Err(format!(
                "the endpoint shows `{}`, not `{}`",
                svid.spiffe_id, self.id
            ));
        }
        Ok(())
    }
}

impl Fetch for HttpFetch {
    fn get<'a>(
        &'a self,
        url: &'a str,
        accept: &'a str,
        endpoint: &'a Endpoint,
    ) -> permguard_core::BoxFuture<'a, Result<Fetched, Refused>> {
        Box::pin(self.fetch(url, accept, endpoint))
    }
}

#[cfg(test)]
mod tests;
