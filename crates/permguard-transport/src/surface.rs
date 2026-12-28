// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One listener: bound before it serves, and drained before it stops.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use axum::Router;
use axum::body::Body;
use axum::error_handling::HandleErrorLayer;
use axum::extract::DefaultBodyLimit;
use axum_server::accept::Accept;
use axum_server::tls_rustls::{RustlsAcceptor, RustlsConfig};
use http::StatusCode;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use tokio::task::JoinHandle;
use tower::limit::GlobalConcurrencyLimitLayer;
use tower::load_shed::LoadShedLayer;
use tower::{BoxError, ServiceBuilder};
use tower_http::catch_panic::CatchPanicLayer;
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::timeout::{RequestBodyTimeoutLayer, TimeoutLayer};

use permguard_core::{Limits, Metrics, TlsSettings};

use crate::drain;
use crate::guard::LimitedAcceptor;
use crate::identity::{ClearPeerAcceptor, PeerAcceptor};
use crate::material::server_config;
use crate::measure;
use crate::reload;
use crate::request;
use crate::serve;

/// A listener that is up, and the things needed to take it down again.
pub struct Surface {
    address: SocketAddr,
    control: serve::Control,
    task: JoinHandle<()>,
    /// Kept alive for as long as the surface is: the registry that SIGHUP walks holds only a weak
    /// reference, so dropping this is what takes the surface out of it.
    material: Option<Arc<reload::Reloadable>>,
    watcher: Option<JoinHandle<()>>,
    /// Raised when the drain starts: the long-lived answers of the streaming paths end on it
    /// (BUG-0222), so a peer's open watch does not hold the drain for its whole budget.
    draining: tokio::sync::watch::Sender<bool>,
}

impl std::fmt::Debug for Surface {
    /// Says what a listener is, which is the address it got. The rest is machinery.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Surface")
            .field("address", &self.address)
            .finish_non_exhaustive()
    }
}

/// A listener being described, before it is bound.
///
/// A builder rather than a widening argument list: what a listener needs has grown from an address
/// and a router to bounds, measurement and a name, and each of those arrived as one more positional
/// argument that every call site had to get in the right order. Named, they read at the call site and
/// the next one costs nothing.
pub struct Listener<'a> {
    surface: &'static str,
    address: &'a str,
    router: Router,
    tls: Option<&'a TlsSettings>,
    limits: Limits,
    metrics: Metrics,
    authenticator: Option<std::sync::Arc<dyn permguard_core::authz::Authenticator>>,
    streaming: Vec<String>,
    /// Paths whose `Authorization: Basic` is the route's own client credential (an OAuth token
    /// endpoint), passed to it unread by the boundary.
    client_authentication: Vec<String>,
    /// Paths where the token a caller presents is the route's own to verify, an STS's API,
    /// passed to it unread by the boundary.
    own_tokens: Vec<String>,
    /// Paths answered to anybody on a listener that admits a connection without a certificate
    /// only for a token, beside the probes and the discovery documents.
    readable_by_anyone: Vec<String>,
    /// An ingress or a sidecar terminates TLS in front of this listener (`upstream_tls`).
    upstream_tls: bool,
    /// The proxies whose forwarding header names the client (Iteration 06, D12).
    trusted_proxies: permguard_core::proxies::TrustedProxies,
    /// The identifiers this listener answers as: a token's `aud` must be one of them.
    serving: Vec<permguard_core::identifier::PermguardId>,
    /// What a client certificate is verified against on a TLS listener that asks for one without
    /// requiring it: the Authority Plane's own.
    client_trust: Option<Arc<dyn permguard_core::tls::ClientTrust>>,
    /// Where callers reach this listener (`public_url`), when the configuration says.
    public_url: Option<String>,
    /// The spaces' credentials it serves, picked by server name, in place of one certificate.
    credentials: Option<Arc<crate::credentials::Credentials>>,
    /// The key the Host's custody holds, when the TLS settings name one by its reference.
    held_key: Option<crate::material::HeldKey>,
    /// How long an HTTP/2 connection may have no stream open: [`serve::IDLE`], fixed (req5 P5),
    /// shorter in this crate's tests alone.
    idle: Duration,
}

impl<'a> Listener<'a> {
    /// The identifiers this listener answers as, each from its credential: the Plane it serves,
    /// or on the Host's Operations API the Host and its spaces. A token whose `aud` is none of
    /// them is refused (`req1-iam-community.md` One audience a Plane); none, every token.
    pub fn serving(mut self, identifiers: Vec<permguard_core::identifier::PermguardId>) -> Self {
        self.serving = identifiers;

        self
    }

    /// Serves `credentials`, each space's picked by the server name its caller asks, in place
    /// of one certificate (`req1-iam-community.md` APIs, the Peer API): mutual TLS 1.3, a client
    /// certificate's key proved on every connection with no authority, as a `credential`
    /// listener; a token's `aud` must name the space the connection was shown, and nothing else.
    pub fn credentials(mut self, credentials: Arc<crate::credentials::Credentials>) -> Self {
        self.credentials = Some(credentials);

        self
    }

    /// Where callers reach this listener, its configured `public_url`: what a DPoP proof's `htu`
    /// names (`req1-iam-community.md` What a Plane checks). Without one, `https://` and the bound
    /// address, `http://` for a listener in the clear behind no TLS terminator.
    pub fn public_url(mut self, public_url: Option<String>) -> Self {
        self.public_url = public_url;

        self
    }

    /// Paths whose request body is a long-lived stream of bounded messages, the peer channel
    /// (WP-2.3): exempt from the cumulative body limit, which would end the stream after
    /// `limits.body_bytes()` in total. The service behind each bounds every message itself.
    pub fn streaming(mut self, paths: impl IntoIterator<Item = String>) -> Self {
        self.streaming = paths.into_iter().collect();

        self
    }

    /// Paths where `Authorization: Basic` is the route's to answer, an OAuth token endpoint's:
    /// the boundary passes it unread there and only there.
    pub fn client_authentication(mut self, paths: impl IntoIterator<Item = String>) -> Self {
        self.client_authentication = paths.into_iter().collect();

        self
    }

    /// Paths where the token a caller presents is one the route issued or trusts itself, not the
    /// Authority Plane's: the boundary passes `Authorization` and `DPoP` unread there, and the
    /// route verifies them. A path, or a prefix ending in `/`; a token in the clear is refused
    /// there as anywhere.
    pub fn own_tokens(mut self, paths: impl IntoIterator<Item = String>) -> Self {
        self.own_tokens = paths.into_iter().collect();

        self
    }

    /// Paths whose documents anybody may read, served to a caller with neither a certificate nor
    /// a token where the listener otherwise refuses one (BUG-0487): a path, or a prefix ending in
    /// `/`.
    pub fn readable_by_anyone(mut self, paths: impl IntoIterator<Item = String>) -> Self {
        self.readable_by_anyone = paths.into_iter().collect();

        self
    }

    /// Asks a client certificate on this TLS listener without requiring one, and verifies one
    /// presented against `trust`, as it stands at each handshake (`req1-iam-community.md` Who can
    /// use mTLS): the Authority Plane's own listener. A listener with `client_auth: credential`
    /// requires a certificate and checks no authority, whatever is given here.
    pub fn client_trust(
        mut self,
        trust: Option<Arc<dyn permguard_core::tls::ClientTrust>>,
    ) -> Self {
        self.client_trust = trust;

        self
    }

    /// Signs this listener's handshakes with `held`, the key the Host's custody holds, which its
    /// TLS settings name by its reference: a Plane's listener serving its own credential, its
    /// key in custody (D-961).
    pub fn held_key(mut self, held: Option<crate::material::HeldKey>) -> Self {
        self.held_key = held;

        self
    }

    /// Closes an HTTP/2 connection with no stream open past `idle` in place of [`serve::IDLE`]:
    /// for this crate's tests alone, the bound being no setting.
    #[cfg(test)]
    pub(crate) fn idle_http2(mut self, idle: Duration) -> Self {
        self.idle = idle;

        self
    }

    /// Serves this listener over TLS as `tls` describes, or in the clear when it is `None`.
    pub fn tls(mut self, tls: Option<&'a TlsSettings>) -> Self {
        self.tls = tls;

        self
    }

    /// Bounds what this listener will spend. Defaults to [`Limits::default`].
    pub fn limits(mut self, limits: Limits) -> Self {
        self.limits = limits;

        self
    }

    /// Records what this listener does into `metrics`. Defaults to recording nothing.
    pub fn metrics(mut self, metrics: Metrics) -> Self {
        self.metrics = metrics;

        self
    }

    /// The Host's credential mapper: every request this surface answers carries the actor it
    /// decided, before any handler runs. Without one, `NoRules` decides: nobody is anonymous,
    /// every credential is unmapped.
    pub fn authenticator(
        mut self,
        authenticator: Option<std::sync::Arc<dyn permguard_core::authz::Authenticator>>,
    ) -> Self {
        self.authenticator = authenticator;

        self
    }

    /// Says an ingress or a sidecar terminates TLS in front of this listener, which serves in the
    /// clear: a bearer token is accepted on it although it is neither TLS nor loopback (WP-8.1).
    pub fn upstream_tls(mut self, upstream_tls: bool) -> Self {
        self.upstream_tls = upstream_tls;

        self
    }

    /// The proxies in front of this listener: a connection from one of them has its client read
    /// from the forwarding header they write, as far back as the hops they name (Iteration 06, D12).
    pub fn trusted_proxies(mut self, proxies: permguard_core::proxies::TrustedProxies) -> Self {
        self.trusted_proxies = proxies;

        self
    }

    /// Binds the address and starts serving.
    ///
    /// Returns once the socket is bound and the server is running, so a caller that got a [`Surface`]
    /// back knows the port is genuinely theirs.
    pub async fn start(self) -> Result<Surface> {
        let Self {
            surface,
            address,
            router,
            tls,
            limits,
            metrics,
            authenticator,
            streaming,
            client_authentication,
            own_tokens,
            readable_by_anyone,
            upstream_tls,
            trusted_proxies,
            serving: audiences,
            client_trust,
            public_url,
            credentials,
            held_key,
            idle,
        } = self;

        let parsed: SocketAddr = address
            .parse()
            .with_context(|| format!("reading the listen address `{address}`"))?;

        // Bound here, synchronously, so "the port is taken" is an error from `start`.
        let listener =
            std::net::TcpListener::bind(parsed).with_context(|| format!("binding {parsed}"))?;
        listener
            .set_nonblocking(true)
            .with_context(|| format!("preparing the listener on {parsed}"))?;
        let bound = listener
            .local_addr()
            .with_context(|| format!("reading back the address of {parsed}"))?;

        // A listener that asks a certificate without requiring one is a TLS listener: one that
        // demands one checks no authority, so a trust given beside it is never read.
        let client_trust =
            client_trust.filter(|_| tls.is_some_and(|settings| !settings.is_mutual()));
        let secured = match tls {
            Some(settings) => Some((
                settings,
                RustlsConfig::from_config(server_config(
                    settings,
                    client_trust.as_ref(),
                    held_key.as_ref(),
                )?),
            )),
            None => None,
        };
        // The spaces' credentials, each picked by its server name: the listener's own TLS.
        let picked = credentials
            .as_ref()
            .map(|credentials| {
                crate::material::credentials_config(Arc::clone(credentials))
                    .map(RustlsConfig::from_config)
            })
            .transpose()?;
        let encrypted = tls.is_some() || picked.is_some();

        // Where callers reach it: what the configuration says, else the bound address.
        let public_url = public_url.unwrap_or_else(|| {
            let scheme = if encrypted || upstream_tls {
                "https"
            } else {
                "http"
            };
            format!("{scheme}://{bound}")
        });

        // A bearer token travels only over TLS (WP-8.1): on a cleartext listener that is neither
        // on a loopback address nor behind a declared TLS terminator, one is refused unread.
        let clear_bearer_refused = !encrypted && !parsed.ip().is_loopback() && !upstream_tls;
        // A client certificate proves its caller's key on every connection.
        let listener_authenticates =
            picked.is_some() || tls.is_some_and(permguard_core::TlsSettings::is_mutual);
        // A listener that asks for a certificate and admits a connection without one does so for
        // a bearer token to authenticate it: nobody is served there as anonymous (BUG-0263).
        let anonymous_refused = client_trust.is_some();

        let control = serve::Control::new();
        let serving = control.clone();
        let (draining, drained) = tokio::sync::watch::channel(false);
        let accepting = secured
            .as_ref()
            .map(|(_, config)| config.clone())
            .or(picked);

        let measuring = metrics.clone();
        let task = tokio::spawn(async move {
            // A ceiling on requests in flight, and a refusal rather than a queue once it is reached.
            // The two belong together: a concurrency limit on its own makes an overloaded surface
            // slow instead of full, which is worse — the client waits, the memory the wait costs is
            // still spent, and nobody is told anything. Shedding turns that into an answer.
            //
            // One bound for the whole surface, as the setting says (TS-4): the layer is applied to
            // every route of the router, and a per-application limit would give each route a
            // bound of its own — a surface of ten routes would hold ten times the requests it
            // was configured for.
            // Said once when the surface starts shedding and once when it stops, with the count
            // (req5 P9); each request shed is counted in the surface's metrics by its 503.
            let shedding = permguard_core::shedding::Episode::new();
            let overload = ServiceBuilder::new()
                .layer(HandleErrorLayer::new(
                    move |grpc: crate::gate::SpeaksGrpc, error: BoxError| {
                        overloaded(surface, std::sync::Arc::clone(&shedding), grpc, error)
                    },
                ))
                .layer(LoadShedLayer::new())
                .layer(GlobalConcurrencyLimitLayer::new(
                    limits.concurrent_requests() as usize,
                ));

            // Applied here rather than by each surface, so no surface can be added without them.
            // Innermost first: the body limit sits closest to the handler, the identity outermost so
            // even a request that is refused before reaching a handler is named in the log and in the
            // answer the client gets.
            // Who the request acts as, decided once for every request this surface answers: the
            // handlers read the actor and never build one (WP-2.4). Always installed: a surface
            // given no mapper decides with `NoRules`, which maps no credential, so a composition
            // that forgot its mapper is closed to credentials rather than open. Applied before
            // the proxy resolution below, which is therefore the outer layer.
            let authenticator = authenticator
                .unwrap_or_else(|| std::sync::Arc::new(permguard_core::authz::NoRules));
            // Whether a caller can be authenticated here at all (BUG-0183): read by discovery
            // before it offers what only an authenticated caller is given.
            // A token counts only under TLS: in the clear it is taken on loopback alone, no
            // `permguard` command sends one there, and the listener publishes
            // `authentication: none`, which discovery has to agree with.
            let router = router.layer(axum::Extension(
                permguard_core::authz::ListenerAuthenticates(
                    listener_authenticates
                        || (accepting.is_some() && authenticator.verifies_bearer_tokens()),
                ),
            ));
            // Where callers reach it, for a route that checks a DPoP proof itself.
            let router = router.layer(axum::Extension(crate::ListenerUrl(Arc::from(
                public_url.as_str(),
            ))));
            let layer = crate::actor::ActorLayer::new(authenticator)
                .refusing_clear_bearer(clear_bearer_refused)
                .client_authentication(client_authentication)
                .own_tokens(own_tokens)
                .serving(audiences)
                .public_url(Some(public_url));
            // The probes and the discovery documents answer nobody in particular.
            let layer = if anonymous_refused {
                layer.refusing_anonymous(
                    PROBE_PATHS
                        .iter()
                        .map(|path| (*path).to_owned())
                        .chain(std::iter::once("/.well-known/".to_owned()))
                        .chain(readable_by_anyone),
                )
            } else {
                layer
            };
            let router = router.layer(layer);
            // The client a trusted proxy names, in place of the proxy, before anything reads it:
            // a handler sees one address and never a forwarding header (Iteration 06, D12).
            let router = if trusted_proxies.is_empty() {
                router
            } else {
                let proxies = Arc::new(trusted_proxies);
                router.layer(axum::middleware::from_fn(move |request, next| {
                    crate::client::resolve(Arc::clone(&proxies), request, next)
                }))
            };

            // The probes answer whatever the requests in flight hold: a pod whose budget slow or
            // abusive callers spend is still seen alive and asked whether it is ready, rather than
            // restarted for it (BUG-0060, DEC-0015).
            let overload = StreamingExempt::new(
                overload,
                PROBE_PATHS.iter().map(|path| (*path).to_owned()).collect(),
            );
            let body_streaming = streaming.clone();
            // The request bytes in flight (BUG-0056), outside of which are the probes and the
            // streaming routes, as they are outside the request budget.
            let budget = crate::inflight::Budget::new(
                surface,
                limits.inflight_body_bytes(),
                limits.body_bytes(),
                streaming
                    .iter()
                    .cloned()
                    .chain(PROBE_PATHS.iter().map(|path| (*path).to_owned()))
                    .collect(),
            );
            let ending = drain::EndOnDrainLayer::new(streaming.clone(), drained);
            let header_fields = limits.header_fields();
            let body_bytes = limits.body_bytes();
            let service = router
                // Innermost of all, so it is between the handlers and everything else: a panic there
                // becomes an answer rather than a connection that closes with nothing on it. Without
                // it the client sees a transport error, which sends whoever reports it to the
                // network — and the surface loses the one request that would have explained itself.
                .layer(CatchPanicLayer::custom(panicked))
                // A streaming answer is a conversation with no end of its own: it ends when the
                // drain starts, so the drain waits for requests, not for peers (BUG-0222).
                .layer(ending)
                .layer(DefaultBodyLimit::max(limits.body_bytes()))
                .layer(StreamingExempt::new(
                    RequestBodyLimitLayer::new(limits.body_bytes()),
                    streaming.clone(),
                ))
                // The limit's own answer is a bare `413` with a line of text: refused here with the
                // surface's error body instead, like every other refusal (BUG-0160), and a body
                // past it refused so that the client hears it (BUG-0395).
                .layer(StreamingExempt::new(
                    axum::middleware::from_fn(
                        move |request: http::Request<Body>, next: axum::middleware::Next| {
                            refuse_too_large(body_bytes, request, next)
                        },
                    ),
                    streaming,
                ))
                // A body that stops arriving is bounded by the header's own deadline, between two
                // of its frames, not by the request's: a connection that sends its head and
                // withholds its body cannot hold a slot of the budget for the whole request
                // timeout (BUG-0060). A streaming route's body is its conversation, and exempt.
                .layer(StreamingExempt::new(
                    RequestBodyTimeoutLayer::new(limits.header_timeout()),
                    body_streaming,
                ))
                .layer(TimeoutLayer::with_status_code(
                    StatusCode::REQUEST_TIMEOUT,
                    limits.request_timeout(),
                ))
                // Inside the request budget: a request shed for the count spends no bytes.
                .layer(axum::middleware::from_fn(move |request, next| {
                    crate::inflight::charge(std::sync::Arc::clone(&budget), request, next)
                }))
                .layer(overload)
                // A head of more fields than `limits.header_fields` (BUG-0329): HTTP/2 carries
                // it as one list hyper bounds only in bytes, so it is refused here, with the
                // surface's error body, before it spends a slot of the budget.
                .layer(axum::middleware::from_fn(
                    move |request: http::Request<Body>, next: axum::middleware::Next| async move {
                        if request.headers().len() > header_fields as usize {
                            let grpc = request
                                .headers()
                                .get(http::header::CONTENT_TYPE)
                                .and_then(|value| value.to_str().ok())
                                .is_some_and(|value| value.starts_with("application/grpc"));
                            return crate::gate::header_fields_exceeded(header_fields, grpc);
                        }
                        next.run(request).await
                    },
                ))
                .layer(measure::MeasureLayer::new(surface, measuring.clone()))
                .layer(request::IdentityLayer::new());

            // Each connection as the limits say, and an HTTP/2 one with no stream open closed
            // with GOAWAY past `idle`, `serve::IDLE` outside this crate's tests (req5 P5); over
            // TLS, the protocol is read from the stream the acceptor decrypted.
            let builder = Arc::new(connection_builder(&limits));
            let listener = match tokio::net::TcpListener::from_std(listener) {
                Ok(listener) => listener,
                Err(error) => {
                    tracing::warn!(
                        event.name = "surface.failed",
                        address = %bound,
                        error = %error,
                        "the listener stopped on its own"
                    );
                    return;
                }
            };
            match accepting {
                Some(config) => {
                    let acceptor = NoDelay(
                        LimitedAcceptor::new(
                            PeerAcceptor::new(
                                RustlsAcceptor::new(config)
                                    .handshake_timeout(limits.handshake_timeout()),
                            )
                            .showing(credentials),
                            limits.clone(),
                        )
                        .measured(surface, measuring.clone()),
                    );
                    serve::serve(listener, acceptor, service, builder, serving, idle).await;
                }
                None => {
                    let acceptor = NoDelay(
                        LimitedAcceptor::new(ClearPeerAcceptor, limits.clone())
                            .measured(surface, measuring.clone()),
                    );
                    serve::serve(listener, acceptor, service, builder, serving, idle).await;
                }
            }
        });

        let (material, watcher) = match secured {
            Some((settings, config)) => {
                // Before anything is served, so a deployment that started with an expired certificate
                // says so in its first seconds rather than at the first handshake that fails.
                measure::record_certificate_expiry(surface, &metrics, settings);

                let material = Arc::new(
                    reload::Reloadable::new(bound, settings.clone(), config)
                        .measured(surface, metrics.clone())
                        .trusting(client_trust)
                        .holding(held_key),
                );
                reload::register(&material);

                let watcher = settings.reload().map(|interval| {
                    let watched = Arc::downgrade(&material);

                    tokio::spawn(reload::watch(watched, interval))
                });

                (Some(material), watcher)
            }
            None => (None, None),
        };

        Ok(Surface {
            address: bound,
            control,
            task,
            material,
            watcher,
            draining,
        })
    }
}

impl Surface {
    /// Describes a listener called `surface`, on `address`, serving `router`.
    ///
    /// Nothing is bound until [`Listener::start`].
    pub fn listener<'a>(surface: &'static str, address: &'a str, router: Router) -> Listener<'a> {
        Listener {
            surface,
            address,
            router,
            tls: None,
            limits: Limits::default(),
            metrics: Metrics::none(),
            authenticator: None,
            streaming: Vec::new(),
            client_authentication: Vec::new(),
            own_tokens: Vec::new(),
            readable_by_anyone: Vec::new(),
            upstream_tls: false,
            trusted_proxies: permguard_core::proxies::TrustedProxies::default(),
            serving: Vec::new(),
            client_trust: None,
            public_url: None,
            credentials: None,
            held_key: None,
            idle: serve::IDLE,
        }
    }

    /// Returns the address actually bound, which is what to log.
    ///
    /// Not the address that was asked for: port zero is a real configuration, and reporting `:0` back
    /// to an operator would be useless.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Stops accepting connections, at once, and lets the ones open finish what they carry:
    /// the first step of a drain (WP-2.7). Nothing waits here; [`Surface::finish`] waits.
    pub fn stop_intake(&self) {
        self.draining.send_replace(true);
        self.control.graceful_shutdown(None);
    }

    /// Waits for the connections still open to finish their requests, until `deadline`; what is
    /// still open then is cut. Returns the address and whether everything finished: `false` means
    /// requests were cut at the deadline, which makes the drain incomplete. Stops the intake too,
    /// for a caller that did not.
    ///
    /// When the caller gives up on this future (its own deadline passed), the serving task is left
    /// to end on its own: the intake is already stopped and the process is about to exit.
    pub async fn finish(self, deadline: tokio::time::Instant) -> Result<(SocketAddr, bool)> {
        if let Some(watcher) = self.watcher {
            watcher.abort();
        }
        drop(self.material);

        self.draining.send_replace(true);
        self.control.graceful_shutdown(None);
        let mut task = self.task;
        let complete = match tokio::time::timeout_at(deadline, &mut task).await {
            Ok(joined) => {
                joined.with_context(|| {
                    format!("waiting for the listener on {} to finish", self.address)
                })?;
                true
            }
            Err(_) => {
                // The drain deadline passed with requests still open: they are cut, and the
                // caller reports the drain incomplete.
                self.control.shutdown();
                task.await.with_context(|| {
                    format!("waiting for the listener on {} to stop", self.address)
                })?;
                false
            }
        };

        Ok((self.address, complete))
    }

    /// Stops accepting, lets what is in flight finish within `grace`, and waits for it to be over.
    ///
    /// Waiting is the point. Asking a server to stop and returning immediately reports a shutdown
    /// that has not happened, and the process exits underneath the requests it promised to finish.
    pub async fn stop(self, grace: Duration) -> Result<SocketAddr> {
        if let Some(watcher) = self.watcher {
            watcher.abort();
        }

        // Dropping the last strong reference is what removes this surface from the set SIGHUP walks.
        drop(self.material);

        self.draining.send_replace(true);
        self.control.graceful_shutdown(Some(grace));
        self.task
            .await
            .with_context(|| format!("waiting for the listener on {} to finish", self.address))?;

        Ok(self.address)
    }
}

/// A body limit every path gets except the streaming ones.
#[derive(Clone)]
struct StreamingExempt<L> {
    limit: L,
    paths: Arc<[String]>,
}

impl<L> StreamingExempt<L> {
    fn new(limit: L, paths: Vec<String>) -> Self {
        Self {
            limit,
            paths: paths.into(),
        }
    }
}

impl<L, S> tower_layer::Layer<S> for StreamingExempt<L>
where
    L: tower_layer::Layer<S>,
    S: Clone,
{
    type Service = Exempting<L::Service, S>;

    fn layer(&self, inner: S) -> Self::Service {
        Exempting {
            limited: self.limit.layer(inner.clone()),
            plain: inner,
            paths: Arc::clone(&self.paths),
        }
    }
}

/// The limited service, or the plain one for a streaming path.
#[derive(Clone)]
struct Exempting<Limited, Plain> {
    limited: Limited,
    plain: Plain,
    paths: Arc<[String]>,
}

impl<Limited, Plain, B, LB, PB> tower_service::Service<http::Request<B>>
    for Exempting<Limited, Plain>
where
    Limited: tower_service::Service<http::Request<B>, Response = http::Response<LB>>,
    Plain: tower_service::Service<
            http::Request<B>,
            Response = http::Response<PB>,
            Error = Limited::Error,
        >,
    Limited::Future: Send + 'static,
    Plain::Future: Send + 'static,
    LB: axum::body::HttpBody<Data = axum::body::Bytes> + Send + 'static,
    LB::Error: Into<BoxError>,
    PB: axum::body::HttpBody<Data = axum::body::Bytes> + Send + 'static,
    PB::Error: Into<BoxError>,
{
    type Response = http::Response<Body>;
    type Error = Limited::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        match self.limited.poll_ready(context) {
            std::task::Poll::Ready(Ok(())) => self.plain.poll_ready(context),
            other => other,
        }
    }

    fn call(&mut self, request: http::Request<B>) -> Self::Future {
        if self.paths.iter().any(|path| path == request.uri().path()) {
            let answer = self.plain.call(request);
            Box::pin(async move { answer.await.map(|response| response.map(Body::new)) })
        } else {
            let answer = self.limited.call(request);
            Box::pin(async move { answer.await.map(|response| response.map(Body::new)) })
        }
    }
}

/// The health probes every surface answers outside the request budget (BUG-0060): REST's, and the
/// standard gRPC health service.
const PROBE_PATHS: &[&str] = &[
    "/health",
    "/healthz",
    "/readyz",
    "/livez",
    "/grpc.health.v1.Health/Check",
];

/// Bounds what a client may do to a connection before it becomes a request.
///
/// Everything a request goes through — the timeout, the body limit, the concurrency ceiling — starts
/// once the protocol has a request to hand over. A client that never finishes sending one is therefore
/// invisible to all of it, and the only thing bounding it is the connection limit. Spending a thousand
/// sockets is not an attack, it is an afternoon.
///
/// # The timer that has to be here
///
/// hyper carries a thirty-second default for the header read, and **discards it unless a timer is
/// installed** — it warns and serves without one. Nothing between this and hyper installs one, so
/// without these lines the default is a line in someone else's documentation and the surface has no
/// defence against a slow header at all. Setting it and forgetting the timer is worse: hyper panics.
pub(crate) fn connection_builder(limits: &Limits) -> Builder<TokioExecutor> {
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout())
        // The head, bounded in bytes as well as in time: a client that sends fast can otherwise
        // make this buffer whatever hyper's default happens to be, per connection, repeatedly.
        // Never below hyper's own floor, which it enforces with a panic per connection: the
        // configuration refuses a smaller value, and a `Limits` built in code gets the floor
        // (BUG-0495).
        .max_buf_size(
            limits
                .header_bytes()
                .max(permguard_core::limits::MIN_HEADER_BYTES),
        )
        // And in fields, the setting of one name for both protocols (BUG-0329): hyper's parser
        // refuses a head past it with a bare `431`, before any request exists.
        .max_headers(limits.header_fields() as usize);

    builder
        .http2()
        .timer(TokioTimer::new())
        // One connection may not open more streams than the whole surface will serve requests. A
        // stream is cheaper than a connection and therefore a cheaper way to spend the same budget:
        // without this, one socket can hold as much of the surface as a thousand.
        .max_concurrent_streams(limits.concurrent_requests())
        // The same bound, in HTTP/2's vocabulary: what one request's header list may total.
        .max_header_list_size(limits.header_bytes() as u32)
        // A peer whose TCP connection died without a FIN — a pulled cable, a NAT that forgot it —
        // keeps its streams and their buffers until something notices. A PING notices in seconds
        // where the OS would take hours. The interval is its own thing on purpose: it is how often to
        // check a *quiet* connection is still there, which has nothing to do with how long a client
        // gets to send a request head, and it must be longer than the time allowed for the answer or
        // a peer with a slow link gets hung up on between the ping and its reply.
        .keep_alive_interval(Some(permguard_core::limits::KEEP_ALIVE_INTERVAL))
        .keep_alive_timeout(limits.header_timeout());
    builder
}

/// Turns a panic in a handler into an answer, and into a record somebody can find.
///
/// The process survives a panic either way — it unwinds into the connection's task and stops there.
/// What differs is what the client gets: without this, a connection that closes mid-answer, which is
/// indistinguishable from a network fault and gets investigated as one. With it, a 500 and a log
/// record naming the panic, on a connection that stays up for the next request.
///
/// It deliberately does not tell the client *what* panicked. A panic message names internals, and the
/// client is not the audience for those; the log is.
fn panicked(payload: Box<dyn std::any::Any + Send + 'static>) -> http::Response<Body> {
    // A panic carries a `&str` when it was `panic!("literal")` and a `String` when it was formatted.
    // Anything else is a payload nobody here can read, and saying so is better than saying nothing.
    let reported = payload
        .downcast_ref::<&'static str>()
        .map(|message| (*message).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "a panic carrying something unprintable".to_owned());

    tracing::error!(
        event.name = "surface.panicked",
        component = "transport",
        panic.message = %reported,
        "a handler panicked; the connection was kept and the client told nothing about it"
    );

    let mut response = http::Response::new(Body::from("internal error\n"));
    *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );

    response
}

/// What a client is told when the surface is already serving as much as it is allowed to.
///
/// 503 and not 500: the request was not wrong and nothing is broken. It is a "come back", and a
/// client that reads status codes will treat it as one — which is the difference between a load spike
/// that recovers and one that turns into a retry storm against an endpoint the client thinks is
/// faulty. Typed, in the caller's protocol (TS-4, P5): class `unavailable` and the generic code,
/// like every refusal, over HTTP and over gRPC alike.
///
/// Said once when the surface starts shedding and once when it stops, with how many it shed
/// (req5 P9): one warning a request filled the log's queue under a flood, which then dropped every
/// other record.
async fn overloaded(
    surface: &'static str,
    shedding: Arc<permguard_core::shedding::Episode>,
    crate::gate::SpeaksGrpc(grpc): crate::gate::SpeaksGrpc,
    _error: BoxError,
) -> axum::response::Response {
    crate::shed(
        &shedding,
        surface,
        "requests",
        "refusing requests: the surface is already serving as many as it is allowed to",
    );

    crate::gate::unavailable(permguard_core::limits::OVERLOADED, grpc)
}

/// Sets `TCP_NODELAY` on every accepted connection, then accepts it as `A` does: an HTTP/2 answer
/// is several frames (headers, data, trailers), and Nagle's algorithm would hold the last of them
/// back until the client's delayed acknowledgement, some forty milliseconds on every gRPC call.
#[derive(Clone, Debug)]
struct NoDelay<A>(A);

impl<A, S> Accept<tokio::net::TcpStream, S> for NoDelay<A>
where
    A: Accept<tokio::net::TcpStream, S>,
{
    type Stream = A::Stream;
    type Service = A::Service;
    type Future = A::Future;

    fn accept(&self, stream: tokio::net::TcpStream, service: S) -> Self::Future {
        // A refusal to set the option leaves the connection as it was: slower, never unserved.
        let _ = stream.set_nodelay(true);
        self.0.accept(stream, service)
    }
}

/// Bounds the bodies of `router`'s routes at `limit`, below the bound of the surface that serves
/// them: for the routes of a plane whose surface carries a larger ceiling for its protocol batches
/// (BUG-0496). A body past `limit` is refused `413 body_too_large` naming it, before it is read
/// whole, as the surface refuses one past its own.
pub fn bound_body(router: Router, limit: usize) -> Router {
    router
        .layer(DefaultBodyLimit::max(limit))
        .layer(RequestBodyLimitLayer::new(limit))
        .layer(axum::middleware::from_fn(
            move |request: http::Request<Body>, next: axum::middleware::Next| {
                refuse_too_large(limit, request, next)
            },
        ))
}

/// How much of a body declared past the limit is read and discarded before the refusal, and for how
/// long at most (BUG-0395).
///
/// A `413` answered before the body is read, on a connection then closed with the body still
/// arriving, makes the kernel reset the connection, and a client still sending sees the reset
/// rather than the answer: an outage, where the answer was `body_too_large`. Reading the rest of a
/// body that overshot by a little lets the answer through; a larger one, or one that does not
/// arrive in time, is cut off as before. What is read is discarded, never buffered.
const LINGER_BYTES: u64 = 4 * 1024 * 1024;
const LINGER_TIME: Duration = Duration::from_secs(5);

/// A body past `limit`, refused with the surface's error body naming `limit`.
///
/// Over HTTP a body that declares its length past `limit` is refused before it reaches a handler,
/// once the rest of it is read off the connection (`LINGER_BYTES`). Over gRPC, where a body
/// declares no length, the body is counted as it is read, and a request whose body went past
/// `limit` is answered `INVALID_ARGUMENT` `body_too_large` rather than whatever the service made of
/// a body that broke off (BUG-0395). Otherwise the limit layers' own bare `413` is answered with
/// the error body; an answer a handler already gave as JSON, its own `413`, is left as it is.
async fn refuse_too_large(
    limit: usize,
    request: http::Request<Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let grpc = request
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/grpc"));
    if grpc {
        let exceeded = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let request = request.map(|body| {
            Body::new(Counted {
                inner: body,
                remaining: limit,
                exceeded: Arc::clone(&exceeded),
            })
        });
        let response = next.run(request).await;
        if exceeded.load(std::sync::atomic::Ordering::Acquire) {
            return crate::gate::body_too_large(limit, true);
        }
        return response;
    }
    let declared = request
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    if let Some(declared) = declared.filter(|declared| *declared > limit as u64) {
        if declared <= LINGER_BYTES {
            let mut body = request.into_body();
            let _ = tokio::time::timeout(LINGER_TIME, async {
                use http_body_util::BodyExt as _;
                while let Some(Ok(_)) = body.frame().await {}
            })
            .await;
        }
        return crate::gate::body_too_large(limit, false);
    }
    let response = next.run(request).await;
    let json = response
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("application/json"));
    if response.status() == StatusCode::PAYLOAD_TOO_LARGE && !json {
        return crate::gate::body_too_large(limit, grpc);
    }
    response
}

/// A gRPC request body counted as it is read: past `remaining` it breaks off, and says so in
/// `exceeded` for the answer to report (BUG-0395).
struct Counted {
    inner: Body,
    remaining: usize,
    exceeded: Arc<std::sync::atomic::AtomicBool>,
}

impl http_body::Body for Counted {
    type Data = axum::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let frame = std::task::ready!(std::pin::Pin::new(&mut self.inner).poll_frame(context));
        if let Some(Ok(frame)) = &frame
            && let Some(data) = frame.data_ref()
        {
            match self.remaining.checked_sub(data.len()) {
                Some(left) => self.remaining = left,
                None => {
                    self.exceeded
                        .store(true, std::sync::atomic::Ordering::Release);
                    return std::task::Poll::Ready(Some(Err(axum::Error::new(
                        "the request body is larger than `limits.body_bytes`",
                    ))));
                }
            }
        }
        std::task::Poll::Ready(frame)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}
