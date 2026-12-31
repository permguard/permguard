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
//! | Credentials | none to a destination: no client certificate, no header but `Host` and `Accept`; to the proxy alone, on `CONNECT`, `Proxy-Authorization: Basic` |
//! | Proxy       | `authorityPlane.egress.proxy`: `CONNECT` to it, then the destination's TLS inside the tunnel under the trust it has without one; a 502, 503 or 504, the proxy unable to reach the address `CONNECT` named, moves to the next checked address; any other answer but 2xx fails the fetch with the proxy's status ([`PROXY_ANSWER_TIMEOUT`], [`MAX_PROXY_ANSWER_BYTES`]) |
//! | Its address | the operator's configuration, not a destination: never judged by the egress rules, its addresses tried in turn within [`CONNECT_TIMEOUT`] each |
//! | Resolve     | `local`: the destination resolved and every address checked before `CONNECT`, which names a checked address, in the resolver's order, so the proxy resolves nothing again; `proxy`: a destination named by a name is `CONNECT`ed by that name, unresolved; one named by an address is still checked |
//! | Bypass      | a name equal to the host, a `.suffix` it ends with, or one range holding every address it resolves to: reached directly, as without a proxy, under the egress rules |
//! | Freshness   | the answer's `Cache-Control` `max-age`, which paces a JWKS's refresh             |
//! | `https_web` | the platform's roots                                                             |
//! | `https_spiffe` | an X.509-SVID of `endpoint_spiffe_id`, under the bundle the source holds      |
//! | `oidc` with `tls.anchor` | the server's certificate for its host, verified as for the platform's roots but under the anchor's CA certificates alone, each within its validity |
//! | A failure   | a [`Refused`] made where it failed: the reason a tenant reads, the address and what failed by its kind, the destination's own TLS, status and answer included; the proxy, its answers, the addresses a name resolved to and an error of this Host's own in its detail alone, for the log (SEC-072) |

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, anyhow, bail};
use permguard_authority_plane::fetcher::{
    Egress, Endpoint, FETCH_TIMEOUT, Failure, Fetch, Fetched, MAX_ANSWER_BYTES, Proxied, Refused,
    Rule, Target, max_age_of,
};
use permguard_core::PlaneContext;
use permguard_core::planes::settings::{
    EgressProxy, EgressProxyPassword, Resolve, SETTING_AUTHORITY_EGRESS_PROXY_CA,
    SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF, authority_egress_proxy,
};
use permguard_host_core::spiffe::SpiffeId;
use permguard_host_core::x509;
use zeroize::Zeroizing;

/// How long one address is given to accept the connection before the next is tried
/// (`req3-oidc-private-issuers.md` Every address the issuer resolves to, Bound): 3 seconds, so an
/// address that never answers, an IPv6 one on a network without IPv6 egress, takes 3 of
/// [`FETCH_TIMEOUT`]'s 10 and leaves 7 for the next address, the TLS handshake and the answer. A
/// server that is up accepts a connection in milliseconds, even across regions.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// How long the egress proxy is given to answer `CONNECT`, its status line and headers, once its
/// connection is open: 5 seconds, so a proxy that holds the request, or trickles its answer, fails
/// the fetch well within [`FETCH_TIMEOUT`]. A proxy answers once it has joined the destination,
/// which takes a server that is up milliseconds.
pub const PROXY_ANSWER_TIMEOUT: Duration = Duration::from_secs(5);
/// The longest answer to `CONNECT` read, its status line and headers together: 8 KiB, the least a
/// reader of HTTP/1.1 takes, and far beyond the few lines a proxy answers with.
pub const MAX_PROXY_ANSWER_BYTES: usize = 8 * 1024;

/// How a host's addresses are found: [`permguard_core::resolve::addresses`], but in a test.
type Resolver = Arc<dyn Fn(&str, u16) -> std::io::Result<Vec<SocketAddr>> + Send + Sync>;

/// The fetcher: the egress rules, the platform's roots an `https_web` endpoint is trusted by, and
/// the forward proxy it reaches destinations through, when one is configured.
pub struct HttpFetch {
    egress: Egress,
    web: Arc<rustls::RootCertStore>,
    proxy: Option<Proxy>,
    resolver: Resolver,
}

impl std::fmt::Debug for HttpFetch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpFetch")
            .field("egress", &self.egress)
            .field("proxy", &self.proxy)
            .finish_non_exhaustive()
    }
}

/// The forward proxy of `authorityPlane.egress.proxy`, read for the fetcher at the start.
struct Proxy {
    settings: EgressProxy,
    /// The TLS an `https://` proxy is spoken to with, under its `ca` or the platform's roots;
    /// `None` for an `http://` one.
    tls: Option<Arc<rustls::ClientConfig>>,
    /// `Basic` and the base64 of `user:password`, held zeroized: the `Proxy-Authorization` of
    /// `CONNECT` and of nothing else.
    authorization: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Proxy {
    /// Names the proxy and what is set, never the credentials.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Proxy")
            .field("url", &self.settings.url)
            .field("resolve", &self.settings.resolve)
            .field("bypass", &self.settings.bypass)
            .field("authorization", &self.authorization.is_some())
            .finish()
    }
}

impl HttpFetch {
    /// A fetcher under `egress`, trusting an `https_web` endpoint by `web`.
    pub fn new(egress: Egress, web: rustls::RootCertStore) -> Self {
        Self {
            egress,
            web: Arc::new(web),
            proxy: None,
            resolver: Arc::new(permguard_core::resolve::addresses),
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

    /// The fetcher the Authority Plane of `context` runs: under `egress`, trusting an `https_web`
    /// endpoint by the platform's roots, through `authorityPlane.egress.proxy` when the
    /// configuration names one, its password the one the composition resolved from
    /// `password_ref`. Refused at the start when the proxy's CA does not read or its password was
    /// not resolved.
    pub fn configured(egress: Egress, context: &PlaneContext<'_>) -> anyhow::Result<Self> {
        let fetch = Self::with_platform_roots(egress);
        match authority_egress_proxy(context.config())? {
            Some(settings) => fetch.through(
                settings,
                context.extension::<EgressProxyPassword>().as_deref(),
            ),
            None => Ok(fetch),
        }
    }

    /// This fetcher through the proxy `settings` names, `password` its Basic credentials'
    /// password: its CA read and its credentials encoded once, here. With `resolve: proxy`, the
    /// delegation is said at `warn`, naming the proxy.
    fn through(
        mut self,
        settings: EgressProxy,
        password: Option<&EgressProxyPassword>,
    ) -> anyhow::Result<Self> {
        let tls = if settings.secure {
            let roots = match &settings.ca {
                Some(path) => Arc::new(proxy_roots(path).with_context(|| {
                    format!(
                        "reading the egress proxy's CA certificates \
                         `authorityPlane.egress.proxy.ca` ({SETTING_AUTHORITY_EGRESS_PROXY_CA}), {}",
                        path.display()
                    )
                })?),
                None => Arc::clone(&self.web),
            };
            Some(Arc::new(
                rustls::ClientConfig::builder_with_provider(permguard_tls::provider())
                    .with_safe_default_protocol_versions()
                    .context("the egress proxy's TLS configuration")?
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            ))
        } else {
            None
        };
        let authorization = match (&settings.user, password) {
            (None, _) => None,
            (Some(user), Some(password)) => Some(basic(user, password.expose())),
            (Some(_), None) => bail!(
                "the egress proxy's password `authorityPlane.egress.proxy.password_ref` \
                 ({SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF}) is resolved by the composition, \
                 and this one resolved none"
            ),
        };
        if settings.resolve == Resolve::Proxy {
            tracing::warn!(
                event.name = "authority.egress_proxy_resolves",
                component = permguard_authority_plane::COMPONENT,
                proxy = %settings.url,
                "the trust fetcher's destinations named by a name are resolved by the egress \
                 proxy {}, not by this Host (`resolve: proxy`): the egress rules judge none of \
                 their addresses, and the proxy's own allow list is the control",
                settings.url
            );
        }
        self.proxy = Some(Proxy {
            settings,
            tls,
            authorization,
        });
        Ok(self)
    }

    /// This fetcher, resolving hosts with `resolver`: what a test answers for a name no resolver
    /// knows, or counts.
    #[cfg(test)]
    fn with_resolver(mut self, resolver: Resolver) -> Self {
        self.resolver = resolver;
        self
    }

    /// The answer `url` gives, `accept` its media type, its endpoint trusted as `endpoint` says:
    /// within [`FETCH_TIMEOUT`] and [`MAX_ANSWER_BYTES`], the proxy's time included, every address
    /// the name resolves to admitted by the egress rules, no redirect followed, no credential sent
    /// but the proxy's own, on `CONNECT`.
    async fn fetch(
        &self,
        url: &str,
        accept: &str,
        endpoint: &Endpoint,
    ) -> Result<Fetched, Refused> {
        let target = self.egress.target(url)?;
        tokio::time::timeout(FETCH_TIMEOUT, self.exchange(url, accept, &target, endpoint))
            .await
            .map_err(|_| Refused::new(url, Failure::Timeout))?
    }

    /// Directly, without a proxy, or with one: directly when `bypass` names the destination,
    /// through the proxy otherwise (`req4-egress-proxy-otlp-tls.md` Part 2).
    async fn exchange(
        &self,
        url: &str,
        accept: &str,
        target: &Target,
        endpoint: &Endpoint,
    ) -> Result<Fetched, Refused> {
        let Some(proxy) = &self.proxy else {
            // Resolved once; every address is checked, then tried in turn.
            let addresses = self.resolve(url, &target.host, target.port).await?;
            return self
                .exchange_at(url, accept, target, endpoint, &addresses)
                .await;
        };
        let named = target.host.parse::<IpAddr>().is_err();
        if named && proxy.settings.bypasses_name(&target.host) {
            let addresses = self.resolve(url, &target.host, target.port).await?;
            return self
                .exchange_at(url, accept, target, endpoint, &addresses)
                .await;
        }
        if named && proxy.settings.resolve == Resolve::Proxy {
            // The proxy resolves the name, and its allow list judges it: the Host never does.
            let authority = [format!("{}:{}", target.host, target.port)];
            return self
                .tunnelled(url, accept, target, endpoint, proxy, &authority)
                .await;
        }
        // Resolved once, every address checked before anything is sent; `CONNECT` names a
        // checked address, so what the proxy reaches is what the rules judged, never what its own
        // resolver answers for the name later.
        let addresses = self.resolve(url, &target.host, target.port).await?;
        self.checked(url, &addresses)?;
        let all: Vec<IpAddr> = addresses.iter().map(SocketAddr::ip).collect();
        if proxy.settings.bypasses_addresses(&all) {
            return self
                .exchange_at(url, accept, target, endpoint, &addresses)
                .await;
        }
        let authorities: Vec<String> = addresses.iter().map(SocketAddr::to_string).collect();
        self.tunnelled(url, accept, target, endpoint, proxy, &authorities)
            .await
    }

    /// The addresses `host` resolves to at `port`, once, on a blocking thread. The resolver's error
    /// is this Host's, the detail.
    async fn resolve(&self, url: &str, host: &str, port: u16) -> Result<Vec<SocketAddr>, Refused> {
        let (resolver, host) = (Arc::clone(&self.resolver), host.to_owned());
        tokio::task::spawn_blocking(move || resolver(&host, port))
            .await
            .map_err(|error| {
                Refused::detailed(
                    url,
                    Failure::Platform,
                    format!("{url}: resolving its host: {error}"),
                )
            })?
            .map_err(|error| {
                Refused::detailed(
                    url,
                    Failure::Unresolved,
                    format!("{url}: resolving its host: {error}"),
                )
            })
    }

    /// The first of `addresses`, once every one is admitted by the egress rules: one refused
    /// refuses the whole fetch, and so does none at all.
    fn checked(&self, url: &str, addresses: &[SocketAddr]) -> Result<SocketAddr, Refused> {
        let Some(first) = addresses.first() else {
            return Err(Refused::detailed(
                url,
                Failure::Unresolved,
                format!("{url}: its host resolves to nothing"),
            ));
        };
        for address in addresses {
            self.egress.admits(url, address.ip())?;
        }
        Ok(*first)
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
        self.checked(url, addresses)?;
        let tcp = connect(addresses).await.map_err(|error| {
            Refused::detailed(
                url,
                Failure::NoConnection,
                format!("{url}: connecting: {error}"),
            )
        })?;
        self.speak(url, accept, target, endpoint, tcp).await
    }

    /// [`Self::exchange`] through the proxy: for each of `authorities` in turn, its connection
    /// opened, its TLS spoken when it is an `https://` one, `CONNECT authority` sent with its
    /// credentials; once it answers 2xx, the destination spoken to inside the tunnel as it is
    /// without a proxy. A 502, 503 or 504, the proxy unable to reach that authority, moves to the
    /// next, as [`connect`] moves to the next address without a proxy, the destination having been
    /// sent nothing; any other failure is the fetch's. The proxy's addresses are the operator's
    /// configuration, not a destination: the egress rules never judge them. A failure of the
    /// proxy is said to the tenant as the platform's egress, never naming it: its URL, the
    /// addresses `CONNECT` named and its answers are the detail.
    async fn tunnelled(
        &self,
        url: &str,
        accept: &str,
        target: &Target,
        endpoint: &Endpoint,
        proxy: &Proxy,
        authorities: &[String],
    ) -> Result<Fetched, Refused> {
        let proxied = |how: Proxied, error: &dyn std::fmt::Display| {
            Refused::detailed(
                url,
                Failure::Proxy(how),
                format!("{url}: the egress proxy {}: {error}", proxy.settings.url),
            )
        };
        let failed = |what: &str, error: &dyn std::fmt::Display| {
            proxied(Proxied::Failed, &format!("{what}: {error}"))
        };
        let (resolver, host, port) = (
            Arc::clone(&self.resolver),
            proxy.settings.host.clone(),
            proxy.settings.port,
        );
        let addresses = tokio::task::spawn_blocking(move || resolver(&host, port))
            .await
            .map_err(|error| failed("resolving its host", &error))?
            .map_err(|error| failed("resolving its host", &error))?;
        if addresses.is_empty() {
            return Err(failed("resolving its host", &"it resolves to nothing"));
        }
        let mut unreachable = Vec::with_capacity(authorities.len());
        let mut tunnel = None;
        for authority in authorities {
            match Self::open(proxy, &addresses, authority).await {
                Ok(opened) => {
                    tunnel = Some(opened);
                    break;
                }
                Err(NoTunnel::Unreachable(error)) => {
                    unreachable.push(format!("CONNECT {authority}: {error}"));
                }
                Err(NoTunnel::Refused(error)) => return Err(proxied(Proxied::Refused, &error)),
                Err(NoTunnel::Failed(error)) => return Err(proxied(Proxied::Failed, &error)),
            }
        }
        let Some(tunnel) = tunnel else {
            return Err(proxied(Proxied::NoAddress, &unreachable.join("; ")));
        };
        self.speak(
            url,
            accept,
            target,
            endpoint,
            hyper_util::rt::TokioIo::new(tunnel),
        )
        .await
    }

    /// A tunnel to `authority` through the proxy, a new connection to it at `addresses`: its TLS
    /// spoken when it is an `https://` one, then `CONNECT authority` with its credentials.
    async fn open(
        proxy: &Proxy,
        addresses: &[SocketAddr],
        authority: &str,
    ) -> Result<hyper::upgrade::Upgraded, NoTunnel> {
        let failed = |what: &str, error: &dyn std::fmt::Display| {
            NoTunnel::Failed(format!("{what}: {error}"))
        };
        let tcp = connect(addresses)
            .await
            .map_err(|error| failed("connecting", &error))?;
        let authorization = proxy.authorization.as_ref().map(|value| value.as_str());
        match &proxy.tls {
            Some(tls) => {
                let name = rustls::pki_types::ServerName::try_from(proxy.settings.host.clone())
                    .map_err(|error| failed("its host name", &error))?;
                let stream = tokio_rustls::TlsConnector::from(Arc::clone(tls))
                    .connect(name, tcp)
                    .await
                    .map_err(|error| failed("the TLS handshake", &error))?;
                open_tunnel(stream, authority, authorization).await
            }
            None => open_tunnel(tcp, authority, authorization).await,
        }
    }

    /// The `GET` of `target` over `stream`, joined to its destination already, directly or
    /// through the proxy's tunnel: its TLS under `endpoint`'s trust, its answer read within the
    /// limits. What fails here is the destination's, its TLS, its status or its answer, and its
    /// tenant reads it whole.
    async fn speak<S>(
        &self,
        url: &str,
        accept: &str,
        target: &Target,
        endpoint: &Endpoint,
        stream: S,
    ) -> Result<Fetched, Refused>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let request = http::Request::get(&target.path)
            .header(http::header::HOST, &target.authority)
            .header(http::header::ACCEPT, accept)
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .map_err(|error| {
                Refused::detailed(
                    url,
                    Failure::Egress(Rule::Request),
                    format!("{url}: the request: {error}"),
                )
            })?;
        let tls = |what: &str, error: &dyn std::fmt::Display| {
            Refused::new(url, Failure::Tls(format!("{what}: {error}")))
        };
        let response = if target.secure {
            let name = rustls::pki_types::ServerName::try_from(target.host.clone())
                .map_err(|error| tls("its host name", &error))?;
            let stream = tokio_rustls::TlsConnector::from(self.tls(url, endpoint)?)
                .connect(name, stream)
                .await
                .map_err(|error| tls("the TLS handshake", &error))?;
            send(hyper_util::rt::TokioIo::new(stream), request).await
        } else {
            send(hyper_util::rt::TokioIo::new(stream), request).await
        }
        .map_err(|error| Refused::new(url, Failure::Answer(format!("the exchange: {error}"))))?;
        let status = response.status();
        if status != http::StatusCode::OK {
            return Err(Refused::new(
                url,
                Failure::Status {
                    status: status.to_string(),
                    redirect: status.is_redirection(),
                },
            ));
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
            .map_err(|error| {
                Refused::new(
                    url,
                    Failure::Answer(format!("reading it, at most 1 MiB: {error}")),
                )
            })?
            .to_bytes();
        Ok(Fetched {
            body: bytes.to_vec(),
            max_age,
        })
    }

    /// The TLS a fetch of `url` shows no certificate on, its server trusted as `endpoint` says.
    fn tls(&self, url: &str, endpoint: &Endpoint) -> Result<Arc<rustls::ClientConfig>, Refused> {
        let builder = rustls::ClientConfig::builder_with_provider(permguard_tls::provider())
            .with_safe_default_protocol_versions()
            .map_err(|error| {
                Refused::detailed(
                    url,
                    Failure::Platform,
                    format!("{url}: the TLS configuration: {error}"),
                )
            })?;
        let config = match endpoint {
            Endpoint::Web => builder
                .with_root_certificates(Arc::clone(&self.web))
                .with_no_client_auth(),
            Endpoint::Anchored { roots } => builder
                .with_root_certificates(Arc::new(anchored(
                    url,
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
/// The anchor is its tenant's own: a failure of it is said whole, as the fetch of `url`'s TLS.
fn anchored(url: &str, roots: &[Vec<u8>], now: u64) -> Result<rustls::RootCertStore, Refused> {
    let refused = |why: &dyn std::fmt::Display| {
        Refused::new(
            url,
            Failure::Tls(format!("the source's `tls.anchor`: {why}")),
        )
    };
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

/// The CA certificates of an `https://` proxy, in the PEM file at `path`: every one a CA, and the
/// proxy's only roots.
fn proxy_roots(path: &Path) -> anyhow::Result<rustls::RootCertStore> {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in permguard_tls::load_certificates(path)? {
        x509::check_ca(certificate.as_ref()).map_err(|why| anyhow!(why))?;
        roots
            .add(certificate)
            .map_err(|error| anyhow!("a CA certificate is not a trust anchor: {error}"))?;
    }
    Ok(roots)
}

/// `Basic` and the base64 of `user:password`, as `Proxy-Authorization` carries them (RFC 7617),
/// every copy zeroized.
fn basic(user: &str, password: &str) -> Zeroizing<String> {
    use base64::Engine as _;
    let credentials = Zeroizing::new(format!("{user}:{password}"));
    let encoded =
        Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(credentials.as_bytes()));
    let mut value = Zeroizing::new(String::with_capacity(6 + encoded.len()));
    value.push_str("Basic ");
    value.push_str(&encoded);
    value
}

/// A task aborted when this is dropped: the proxy's connection never outlives the fetch that
/// opened it, a fetch that gave up included.
struct Aborting(tokio::task::JoinHandle<()>);

impl Drop for Aborting {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Why the proxy opened no tunnel, what failed and why: the operator's detail, never a tenant's
/// reason.
enum NoTunnel {
    /// A 502, 503 or 504: the proxy could not reach the address `CONNECT` named, which the next
    /// checked address may still be.
    Unreachable(String),
    /// A 403: the proxy's own rules refuse the destination.
    Refused(String),
    /// Any other failure: the fetch's own.
    Failed(String),
}

/// Whether a proxy's answer to `CONNECT` says it could not reach the destination it named: a 502,
/// 503 or 504 (`req4-egress-proxy-otlp-tls.md` Part 2, Tunnel).
fn unreachable(status: http::StatusCode) -> bool {
    matches!(
        status,
        http::StatusCode::BAD_GATEWAY
            | http::StatusCode::SERVICE_UNAVAILABLE
            | http::StatusCode::GATEWAY_TIMEOUT
    )
}

/// `CONNECT authority` over `stream`, the proxy's connection, `authorization` its
/// `Proxy-Authorization`: the tunnel once the proxy answers 2xx; its status otherwise. The answer,
/// status line and headers, is read within [`PROXY_ANSWER_TIMEOUT`] and [`MAX_PROXY_ANSWER_BYTES`].
async fn open_tunnel<S>(
    stream: S,
    authority: &str,
    authorization: Option<&str>,
) -> Result<hyper::upgrade::Upgraded, NoTunnel>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let failed = |error: String| NoTunnel::Failed(format!("CONNECT {authority}: {error}"));
    let exchange = async {
        let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
            .max_header_size(MAX_PROXY_ANSWER_BYTES)
            .handshake::<_, http_body_util::Empty<bytes::Bytes>>(hyper_util::rt::TokioIo::new(
                stream,
            ))
            .await
            .map_err(|error| failed(error.to_string()))?;
        let _connection = Aborting(tokio::spawn(async move {
            let _ = connection.with_upgrades().await;
        }));
        let mut request = http::Request::connect(authority).header(http::header::HOST, authority);
        if let Some(authorization) = authorization {
            let mut value = http::HeaderValue::from_str(authorization)
                .map_err(|_| failed("the proxy's credentials are no header value".to_owned()))?;
            value.set_sensitive(true);
            request = request.header(http::header::PROXY_AUTHORIZATION, value);
        }
        let request = request
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .map_err(|error| failed(error.to_string()))?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|error| failed(error.to_string()))?;
        let status = response.status();
        if unreachable(status) {
            return Err(NoTunnel::Unreachable(format!("answered {status}")));
        }
        if status == http::StatusCode::FORBIDDEN {
            return Err(NoTunnel::Refused(format!(
                "CONNECT {authority}: answered {status}"
            )));
        }
        if !status.is_success() {
            return Err(failed(format!("answered {status}")));
        }
        hyper::upgrade::on(response)
            .await
            .map_err(|error| failed(error.to_string()))
    };
    tokio::time::timeout(PROXY_ANSWER_TIMEOUT, exchange)
        .await
        .map_err(|_| {
            failed(format!(
                "no complete answer within {}s",
                PROXY_ANSWER_TIMEOUT.as_secs()
            ))
        })?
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
