// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The gRPC transport: how a client reaches a server whose endpoint is written `grpc://` or
//! `grpcs://`.
//!
//! One URL, and the scheme *is* the transport — the same rule as HTTP. A client is a synchronous
//! program; tonic is not — a private current-thread runtime bridges the two, and never leaks past
//! this module. What is asked over the channel is the caller's: this names no contract.

use tonic::metadata::AsciiMetadataValue;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};

use crate::failure::Failure;
use crate::narrate::Narrator;
use crate::tls::TlsOptions;

/// How long the probe that diagnoses a failed connection waits.
#[cfg(feature = "http")]
const DIAGNOSIS: std::time::Duration = std::time::Duration::from_secs(3);

/// The code of a status that refuses this client rather than failing to answer (BUG-0086): a
/// denial at the gate, `unauthenticated` or `forbidden` with no class, or a refusal the channel
/// diagnosed as the operator's to fix, class `validation` (a certificate, a scheme). `None` for
/// anything else.
pub fn refusal_of(status: &tonic::Status) -> Option<String> {
    let metadata = |key: &str| {
        status
            .metadata()
            .get(key)
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned)
    };
    let class = metadata(GRPC_ERROR_CLASS);
    let code = metadata(GRPC_ERROR_CODE);
    match status.code() {
        tonic::Code::Unauthenticated if class.is_none() => {
            Some(code.unwrap_or_else(|| permguard_core::codes::common::UNAUTHENTICATED.to_owned()))
        }
        tonic::Code::PermissionDenied if class.is_none() => {
            Some(code.unwrap_or_else(|| permguard_core::codes::common::FORBIDDEN.to_owned()))
        }
        _ if class.as_deref() == Some("validation") => code,
        _ => None,
    }
}

/// Whether a failed call failed on the connection rather than being answered: a transport error,
/// or a stream cancelled or ended with no word from a plane, which names what it refuses in its
/// metadata. On Windows a listener that refuses the client's certificate resets the connection
/// as the request leaves, and the client reads that as "operation was canceled", raised by the
/// HTTP/2 layer rather than by tonic's transport.
#[cfg(feature = "http")]
fn from_the_connection(status: &tonic::Status) -> bool {
    use std::error::Error as _;

    let transport = status
        .source()
        .is_some_and(|source| source.is::<tonic::transport::Error>());
    let unanswered = matches!(status.code(), tonic::Code::Cancelled | tonic::Code::Unknown)
        && status.metadata().get(GRPC_ERROR_CLASS).is_none()
        && status.metadata().get(GRPC_ERROR_CODE).is_none();
    transport || unanswered
}

/// A connection that failed for a reason that is the world's, `unavailable` under `code`, as the
/// HTTP client reports it (BUG-0449, BUG-0493): the listener's handshake and, with `http`, the
/// diagnosis of a failed call.
fn connection_failed(code: &str, message: String) -> tonic::Status {
    let mut metadata = tonic::metadata::MetadataMap::new();
    if let (Ok(class), Ok(code)) = (
        AsciiMetadataValue::try_from("unavailable"),
        AsciiMetadataValue::try_from(code),
    ) {
        metadata.insert(GRPC_ERROR_CLASS, class);
        metadata.insert(GRPC_ERROR_CODE, code);
    }
    tonic::Status::with_metadata(tonic::Code::Unavailable, message, metadata)
}

/// The local reason a failed call is reported under (TC-1): a deadline, an endpoint that could
/// not be reached, or a transport failure after it was.
pub fn reason_of(status: &tonic::Status) -> &'static str {
    match status.code() {
        tonic::Code::DeadlineExceeded => permguard_core::codes::client::TIMEOUT,
        tonic::Code::Unavailable => permguard_core::codes::client::CONNECT_FAILED,
        _ => permguard_core::codes::client::TRANSPORT_FAILED,
    }
}

/// The channel every call of every client generated from a contract goes through (TC-1): one
/// service, so no client can forget the credential.
///
/// With a token given, every call carries it. With the client's own credential
/// (`credentials.rs`), every call carries what the credential gives for the connection's listener:
/// the bearer bound to the certificate the connection shows, toward mTLS, or the `DPoP` token and
/// its proof, toward TLS; the proof carries the nonce the connection was last given, and a call
/// refused `use_dpop_nonce` is signed again with the new one and sent once more on the same
/// connection, never more. A channel stays on one connection, so it pays that round trip once.
#[derive(Clone)]
pub struct AuthChannel(std::sync::Arc<Calls>);

/// What every call of a channel shares.
struct Calls {
    /// The connection of a channel without a credential of its own.
    fixed: Option<Channel>,
    /// The token given, as its `authorization` value.
    bearer: Option<http::HeaderValue>,
    authorizer: Option<std::sync::Arc<dyn crate::credentials::Authorizer>>,
    /// The endpoint's `host:port`, which a proof's URL names.
    authority: String,
    /// The connection showing the client's credential now, with what it learnt.
    session: std::sync::Mutex<Option<Session>>,
}

/// One connection of a channel with the client's credential.
struct Session {
    channel: Channel,
    listener: crate::credentials::Listener,
    certificate: Option<std::sync::Arc<crate::credentials::Certificate>>,
    /// The nonce this connection's replica gave last.
    nonce: Option<String>,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A refusal of the client's own, as a call's status: what [`failure_of`] reads back.
fn status_of_failure(failure: &crate::failure::Failure) -> tonic::Status {
    let mut metadata = tonic::metadata::MetadataMap::new();
    if let (Ok(class), Ok(code)) = (
        AsciiMetadataValue::try_from(failure.class.as_str()),
        AsciiMetadataValue::try_from(failure.reason.as_str()),
    ) {
        metadata.insert(GRPC_ERROR_CLASS, class);
        metadata.insert(GRPC_ERROR_CODE, code);
    }
    let code = if failure.usage {
        tonic::Code::FailedPrecondition
    } else {
        tonic::Code::Unauthenticated
    };
    tonic::Status::with_metadata(code, failure.detail.clone(), metadata)
}

impl tower::Service<http::Request<tonic::body::Body>> for AuthChannel {
    type Response = http::Response<tonic::body::Body>;
    type Error = BoxError;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        // Each call readies the connection it goes on.
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        let calls = std::sync::Arc::clone(&self.0);
        Box::pin(async move {
            use tower::ServiceExt as _;
            let Some(authorizer) = calls.authorizer.clone() else {
                let mut request = request;
                if let Some(bearer) = &calls.bearer {
                    request
                        .headers_mut()
                        .insert(http::header::AUTHORIZATION, bearer.clone());
                }
                let channel = calls
                    .fixed
                    .clone()
                    .ok_or_else(|| BoxError::from(tonic::Status::internal("no connection")))?;
                return channel.oneshot(request).await.map_err(BoxError::from);
            };
            let (channel, listener, certificate, mut nonce) = {
                let session = calls
                    .session
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let session = session.as_ref().ok_or_else(|| {
                    BoxError::from(tonic::Status::internal("the connection was not prepared"))
                })?;
                (
                    session.channel.clone(),
                    session.listener,
                    session.certificate.clone(),
                    session.nonce.clone(),
                )
            };
            // A call is sent again only after a nonce refusal: its body is kept for that.
            let (parts, body) = request.into_parts();
            let bytes = http_body_util::BodyExt::collect(body).await?.to_bytes();
            let url = crate::dpop::grpc_url(&calls.authority, parts.uri.path());
            let mut sent = 0;
            // A call whose token the server refused, revoked by a change of permissions or expired, was
            // served nothing: the token is dropped and the call sent once more with a new one.
            let mut token_renewed = false;
            loop {
                sent += 1;
                let headers = authorizer
                    .headers(
                        listener,
                        certificate.as_ref(),
                        "POST",
                        &url,
                        nonce.as_deref(),
                    )
                    .map_err(|failure| BoxError::from(status_of_failure(&failure)))?;
                let mut request = http::Request::builder()
                    .method(parts.method.clone())
                    .uri(parts.uri.clone())
                    .version(parts.version)
                    .body(tonic::body::Body::new(http_body_util::Full::new(
                        bytes.clone(),
                    )))?;
                *request.headers_mut() = parts.headers.clone();
                let mut proving = false;
                let mut carried_token = false;
                for (name, value) in headers {
                    proving |= name.eq_ignore_ascii_case("dpop");
                    carried_token |= name.eq_ignore_ascii_case("authorization")
                        && (value.starts_with("Bearer ") || value.starts_with("DPoP "));
                    let name = http::HeaderName::from_bytes(name.to_ascii_lowercase().as_bytes())?;
                    request
                        .headers_mut()
                        .insert(name, http::HeaderValue::from_str(&value)?);
                }
                let response = channel.clone().oneshot(request).await?;
                let given = response
                    .headers()
                    .get(permguard_core::api::DPOP_NONCE_HEADER)
                    .and_then(|value| value.to_str().ok())
                    .filter(|value| !value.is_empty())
                    .map(str::to_owned);
                if let Some(given) = &given
                    && let Some(session) = calls
                        .session
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .as_mut()
                        .filter(|session| match (&session.certificate, &certificate) {
                            (Some(held), Some(sent)) => held.same_as(sent),
                            (None, None) => true,
                            _ => false,
                        })
                {
                    session.nonce = Some(given.clone());
                }
                let code = response
                    .headers()
                    .get(GRPC_ERROR_CODE)
                    .and_then(|value| value.to_str().ok())
                    .unwrap_or_default();
                if proving && sent == 1 && crate::dpop::asks_nonce(code) && given.is_some() {
                    nonce = given;
                    continue;
                }
                if response
                    .headers()
                    .get("grpc-status")
                    .and_then(|value| value.to_str().ok())
                    == Some("16")
                {
                    authorizer.refused();
                    if carried_token && !token_renewed && !crate::dpop::asks_nonce(code) {
                        token_renewed = true;
                        if given.is_some() {
                            nonce = given;
                        }
                        continue;
                    }
                }
                return Ok(response);
            }
        })
    }
}

/// How long a gRPC endpoint waits: to connect, for one call, and for a peer to answer a ping.
///
/// Without them a server that accepted the connection and never answered, or a network that
/// dropped it silently, held a call for ever: Permguard Admin's sync of decision and event logs
/// stopped for good, and a data plane shipping its decisions over gRPC stalled. The HTTP client
/// has its own: a connect timeout, and one on every read and write.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub connect: std::time::Duration,
    /// A whole call, generous: a push of a large ledger is one call.
    pub call: std::time::Duration,
    /// HTTP/2 pings while a call waits, and how long a ping waits for its answer: a peer that
    /// stopped answering is dropped within the sum, long before `call`.
    pub ping_every: std::time::Duration,
    pub ping_within: std::time::Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: std::time::Duration::from_secs(10),
            call: std::time::Duration::from_secs(300),
            ping_every: std::time::Duration::from_secs(20),
            ping_within: std::time::Duration::from_secs(20),
        }
    }
}

/// A connected gRPC endpoint: the channel, the runtime that drives it, and
/// how exchanges are narrated.
pub struct GrpcChannel {
    runtime: tokio::runtime::Runtime,
    channel: AuthChannel,
    narrator: Box<dyn Narrator>,
    /// The endpoint as written, and the TLS material without its token or credential: what a
    /// transport failure is diagnosed with (BUG-0050, BUG-0180, BUG-0253).
    endpoint: crate::Endpoint,
    tls: TlsOptions,
    /// How a connection is made: one at first, and a new one whenever the client's credential
    /// changed.
    dial: Box<Dial>,
}

/// What every connection of an endpoint is made with.
struct Dial {
    endpoint: tonic::transport::Endpoint,
    /// `host:port`, what a connection whose TLS this client makes itself is opened to.
    authority: String,
    secure: bool,
    /// The authority the server's certificate is checked against; the platform store when none.
    ca: Option<Vec<u8>>,
    server_name: Option<String>,
    limits: Limits,
}

impl Dial {
    /// A connection showing `identity`, a certificate chain and its key in PEM, when given; lazy:
    /// the first call dials, through a connector bounded whole by `connect`.
    fn channel(
        &self,
        runtime: &tokio::runtime::Runtime,
        identity: Option<(Vec<u8>, Vec<u8>)>,
    ) -> Result<Channel, String> {
        let mut endpoint = self.endpoint.clone();
        if self.secure {
            // The same trust rule as the HTTP client: a named authority
            // replaces the platform store, it never widens it.
            let mut config = match &self.ca {
                Some(pem) => ClientTlsConfig::new().ca_certificate(Certificate::from_pem(pem)),
                None => ClientTlsConfig::new().with_native_roots(),
            };
            if let Some((cert, key)) = identity {
                config = config.identity(Identity::from_pem(cert, key));
            }
            if let Some(name) = &self.server_name {
                config = config.domain_name(name.clone());
            }
            endpoint = endpoint
                .tls_config(config)
                .map_err(|error| error.to_string())?;
        }
        // The connection is made through a connector tonic bounds whole by `connect`, the TLS
        // handshake included: `connect_lazy` bounds the TCP connect alone, and a listener that
        // accepted the connection and never answered its handshake, a frozen plane, held the call
        // for good (BUG-0444).
        let _entered = runtime.enter();
        Ok(endpoint.connect_with_connector_lazy(self.tcp()))
    }

    /// A connection showing a credential, its TLS made here with `config`, which shows it and
    /// verifies the server as `name`: the credential's key signs the handshake wherever it is
    /// held, a file or the Host's custody (`req1-iam-community.md` The key is the identity). Lazy,
    /// as [`Self::channel`], every new connection through the same handshake.
    fn showing_channel(
        &self,
        runtime: &tokio::runtime::Runtime,
        config: std::sync::Arc<rustls::ClientConfig>,
        name: rustls::pki_types::ServerName<'static>,
    ) -> Result<Channel, String> {
        let mut config = (*config).clone();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tls = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
        let endpoint = limited(
            Channel::from_shared(format!("http://{}", self.authority))
                .map_err(|error| error.to_string())?,
            self.limits,
        );
        let tcp = self.tcp();
        let connector = tower::service_fn(move |uri: tonic::codegen::http::Uri| {
            let (tls, name, mut tcp) = (tls.clone(), name.clone(), tcp.clone());
            async move {
                use tower::Service as _;
                let stream = tcp
                    .call(uri)
                    .await
                    .map_err(|error| std::io::Error::other(error.to_string()))?
                    .into_inner();
                let stream = tls.connect(name, stream).await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
            }
        });
        let _entered = runtime.enter();
        Ok(endpoint.connect_with_connector_lazy(connector))
    }

    /// The TCP connector every connection is made through, bounded by `connect`, its name
    /// resolved as [`permguard_core::resolve`] says.
    fn tcp(&self) -> hyper_util::client::legacy::connect::HttpConnector<crate::resolve::Resolver> {
        let mut connector = hyper_util::client::legacy::connect::HttpConnector::new_with_resolver(
            crate::resolve::Resolver,
        );
        connector.enforce_http(false);
        connector.set_nodelay(true);
        connector.set_keepalive(Some(self.limits.ping_every));
        connector.set_connect_timeout(Some(self.limits.connect));
        connector
    }
}

/// `endpoint` with the bounds of `limits`: a call, its connection and its pings.
fn limited(endpoint: tonic::transport::Endpoint, limits: Limits) -> tonic::transport::Endpoint {
    endpoint
        .connect_timeout(limits.connect)
        .timeout(limits.call)
        .tcp_keepalive(Some(limits.ping_every))
        .http2_keep_alive_interval(limits.ping_every)
        .keep_alive_timeout(limits.ping_within)
        .keep_alive_while_idle(true)
}

impl GrpcChannel {
    /// Connects to `grpc://host[:port]` or `grpcs://host[:port]`.
    ///
    /// Connection is lazy — the first call dials — so building a channel is
    /// cheap and the failure surfaces where it can be reported per command.
    pub fn connect(
        url: &str,
        tls: &TlsOptions,
        narrator: Box<dyn Narrator>,
    ) -> Result<Self, String> {
        Self::connect_within(url, tls, narrator, Limits::default())
    }

    /// [`Self::connect`] with explicit [`Limits`].
    pub fn connect_within(
        url: &str,
        tls: &TlsOptions,
        narrator: Box<dyn Narrator>,
        limits: Limits,
    ) -> Result<Self, String> {
        // The one endpoint grammar (DEC-0017): a trailing `/` and an upper-case scheme read as
        // they read everywhere else, and a port, userinfo, query or path that would not is refused.
        let parsed = crate::Endpoint::parse(url).map_err(|error| error.to_string())?;
        if !parsed.is_grpc() {
            return Err(format!(
                "`{url}` is not a gRPC endpoint: write grpc://host:port or grpcs://host:port"
            ));
        }
        let secure = parsed.is_tls();
        let canonical = parsed.to_string();
        let rest = canonical
            .split_once("://")
            .map(|(_, rest)| rest.to_owned())
            .unwrap_or_default();
        tls.token_allowed(secure)?;
        // Only over grpcs: a plain `grpc://` endpoint has no certificate to verify, and the flag
        // means nothing there, as over `http://` (BUG-0331).
        if secure && tls.skip_verify {
            // tonic verifies or refuses; there is no insecure TLS mode, and
            // pretending otherwise would be worse than saying so.
            return Err(
                "--tls-skip-verify is not supported over grpcs: trust the CA with --tls-ca-file"
                    .to_owned(),
            );
        }

        let uri = format!("{}://{rest}", if secure { "https" } else { "http" });
        let endpoint = limited(
            Channel::from_shared(uri).map_err(|error| error.to_string())?,
            limits,
        );
        let ca = tls
            .ca_file
            .as_ref()
            .map(|ca| {
                std::fs::read(ca).map_err(|error| format!("reading {}: {error}", ca.display()))
            })
            .transpose()?;
        let dial = Box::new(Dial {
            endpoint,
            authority: rest,
            secure,
            ca,
            server_name: tls.server_name.clone(),
            limits,
        });

        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| format!("starting the gRPC runtime: {error}"))?;
        let bearer = tls
            .bearer()?
            .map(|value| http::HeaderValue::try_from(value.as_str()))
            .transpose()
            .map_err(|_| "the token cannot travel as gRPC metadata".to_owned())?;
        // Without a credential of the client's own, one connection, showing the configured client
        // certificate; with one, a connection per credential, made when a call needs it.
        let fixed = if tls.authorizer.is_none() {
            let identity = if secure {
                // The identity is read and checked as the HTTP client reads it (BUG-0450): a file
                // holding no certificate or no key, or a certificate and a key that do not belong
                // together, is named here, rather than reported by tonic as a bare `transport
                // error`.
                if tls.is_mutual() {
                    tls.client_config().map_err(|error| error.to_string())?;
                }
                match (tls.certificate_pem_bytes()?, tls.key_pem_bytes()?) {
                    (Some(certificate), Some(key)) => Some((certificate, key)),
                    (None, None) => None,
                    // Half an identity is a typo, as over HTTP.
                    (Some(_), None) => return Err("a client certificate needs its key".to_owned()),
                    (None, Some(_)) => return Err("a client key needs its certificate".to_owned()),
                }
            } else {
                None
            };
            // A server proved by its identifier or its credential is verified by this client's
            // own TLS, as over HTTP: tonic's checks the DNS name alone.
            if secure && (tls.expect_identifier.is_some() || tls.server_trust.is_some()) {
                let name = crate::tls::server_name(tls.name_for(parsed.host()))
                    .map_err(|error| error.to_string())?;
                let config = tls.client_config().map_err(|error| error.to_string())?;
                Some(dial.showing_channel(&runtime, config, name)?)
            } else {
                Some(dial.channel(&runtime, identity)?)
            }
        } else {
            None
        };
        let channel = AuthChannel(std::sync::Arc::new(Calls {
            fixed,
            bearer,
            authorizer: tls.authorizer.clone(),
            authority: parsed.authority(),
            session: std::sync::Mutex::new(None),
        }));

        Ok(Self {
            runtime,
            channel,
            narrator,
            endpoint: parsed,
            tls: TlsOptions {
                token: None,
                authorizer: None,
                ..tls.clone()
            },
            dial,
        })
    }

    /// The channel itself, for a client generated from another contract.
    ///
    /// Cloning a channel is cheap and shares the connection, so a second
    /// service on the same endpoint costs nothing extra.
    pub fn channel(&self) -> AuthChannel {
        self.channel.clone()
    }

    /// With the client's own credential, before a call and outside the runtime: the credential
    /// read again, a new connection when it changed, showing it, with the listener its handshake
    /// tells, and the token that connection's calls carry. A certificate, its token and the
    /// connection that shows them rotate together (SEC-020).
    fn prepare(&self) -> Result<(), tonic::Status> {
        let Some(authorizer) = &self.channel.0.authorizer else {
            return Ok(());
        };
        let certificate = authorizer
            .certificate()
            .map_err(|failure| status_of_failure(&failure))?;
        let mut session = self
            .channel
            .0
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current =
            session
                .as_ref()
                .is_some_and(|session| match (&session.certificate, &certificate) {
                    (Some(held), Some(read)) => held.same_as(read),
                    (None, None) => true,
                    _ => false,
                });
        if !current {
            let unavailable = |detail: String| tonic::Status::unavailable(detail);
            let own_tls = certificate.is_some()
                || self.tls.expect_identifier.is_some()
                || self.tls.server_trust.is_some();
            let channel = match &certificate {
                // Over TLS this client makes itself, so the credential's key signs the handshake
                // wherever it is held, and a server proved by its identifier is checked as over
                // HTTP.
                shown if self.dial.secure && own_tls => {
                    let base = self
                        .tls
                        .client_config()
                        .map_err(|error| unavailable(error.to_string()))?;
                    let (config, _) =
                        crate::credentials::showing(&base, shown.as_ref()).map_err(unavailable)?;
                    let name = crate::tls::server_name(self.tls.name_for(self.endpoint.host()))
                        .map_err(|error| unavailable(error.to_string()))?;
                    self.dial.showing_channel(&self.runtime, config, name)
                }
                _ => self.dial.channel(&self.runtime, None),
            }
            .map_err(unavailable)?;
            let listener = self.listener(certificate.as_ref())?;
            *session = Some(Session {
                channel,
                listener,
                certificate,
                nonce: None,
            });
        }
        let (listener, certificate) = session
            .as_ref()
            .map(|session| (session.listener, session.certificate.clone()))
            .unwrap_or((crate::credentials::Listener::Tls, None));
        drop(session);
        authorizer
            .prepare(listener, certificate.as_ref())
            .map_err(|failure| {
                status_of_failure(&crate::credentials::at_address(
                    failure,
                    &self.endpoint.authority(),
                ))
            })
    }

    /// The listener's profile, told by a handshake that shows `certificate`: whether the server asks
    /// for a client certificate.
    fn listener(
        &self,
        certificate: Option<&std::sync::Arc<crate::credentials::Certificate>>,
    ) -> Result<crate::credentials::Listener, tonic::Status> {
        if !self.endpoint.is_tls() {
            return Ok(crate::credentials::Listener::Tls);
        }
        let failed = |detail: String| {
            connection_failed(
                permguard_core::codes::client::CONNECT_FAILED,
                format!("`{}`: {detail}", self.endpoint),
            )
        };
        let base = self
            .tls
            .client_config()
            .map_err(|error| failed(error.to_string()))?;
        let (config, showing) = crate::credentials::showing(&base, certificate).map_err(failed)?;
        let name = crate::tls::server_name(self.tls.name_for(self.endpoint.host()))
            .map_err(|error| failed(error.to_string()))?;
        let mut tcp =
            permguard_core::resolve::addresses(self.endpoint.host(), self.endpoint.port())
                .map_err(|error| failed(error.to_string()))?
                .into_iter()
                .find_map(|resolved| {
                    std::net::TcpStream::connect_timeout(&resolved, self.dial.limits.connect).ok()
                })
                .ok_or_else(|| {
                    failed("no address it resolves to accepted a connection".to_owned())
                })?;
        let _ = tcp.set_read_timeout(Some(self.dial.limits.connect));
        let _ = tcp.set_write_timeout(Some(self.dial.limits.connect));
        let mut connection = rustls::ClientConnection::new(config, name)
            .map_err(|error| failed(error.to_string()))?;
        // A listener that requires a certificate this client cannot show ends the handshake: the
        // call that follows names the refusal.
        let _ = connection.complete_io(&mut tcp);
        Ok(showing.listener())
    }

    /// Runs one RPC on this endpoint's runtime, narrating it.
    ///
    /// Public so a client built from another contract answers on the same
    /// runtime: two runtimes on one connection is how a synchronous CLI ends
    /// up deadlocked on its own channel.
    pub fn run<T, F>(&self, rpc: &str, future: F) -> Result<T, tonic::Status>
    where
        F: std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
    {
        // Never from a decision (TS-4): the channel dials on its first call, so the call is where
        // the network would be reached.
        if let Err(refused) =
            permguard_core::egress::check(permguard_core::egress::Target::HostPeer)
        {
            self.narrate(rpc, "refused on the decision path");
            return Err(tonic::Status::unavailable(refused.to_string()));
        }
        if let Err(status) = self.prepare() {
            self.narrate(rpc, &format!("{:?}", status.code()));
            return Err(status);
        }
        match self.runtime.block_on(future) {
            Ok(response) => {
                self.narrate(rpc, "OK");
                Ok(response.into_inner())
            }
            Err(status) => {
                self.narrate(rpc, &format!("{:?}", status.code()));
                Err(self.diagnosed(status))
            }
        }
    }

    /// One finished RPC, told to whoever is listening.
    fn narrate(&self, rpc: &str, outcome: &str) {
        self.narrator.exchange("rpc", rpc, 0, outcome, 0);
    }

    /// A failure of the connection itself, rather than an answer, said as the HTTP client says it
    /// (DEC-0008 option A): what the operator has to fix when it is that, a certificate either
    /// side refused or a scheme that does not match the listener, and otherwise the world's, a
    /// name that does not resolve, a port nothing listens on, a connection closed, naming the
    /// endpoint (BUG-0449, BUG-0493). Over HTTP/2 the TLS alert or the socket error that says so
    /// is lost inside the connection, which reports only "transport error", "dns error" or
    /// "operation was canceled", so one plain probe of the same address, over HTTP and with no
    /// token, reads it. What a plane answered keeps its status.
    #[cfg(feature = "http")]
    fn diagnosed(&self, status: tonic::Status) -> tonic::Status {
        // A deadline is the network's: probing it again would only wait twice.
        if !from_the_connection(&status) || status.code() == tonic::Code::DeadlineExceeded {
            return status;
        }
        let secure = self.endpoint.is_tls();
        let Ok(probe) = crate::Endpoint::parse(&format!(
            "{}://{}",
            if secure { "https" } else { "http" },
            self.endpoint.authority()
        )) else {
            return status;
        };
        let refused = crate::http::Client::new(DIAGNOSIS, self.tls.clone(), secure)
            .and_then(|client| client.get(&probe, "/").map(drop));
        let Err(refused) = refused else {
            // The address answers, and the gRPC connection to it failed all the same: the
            // connection's failure, never the command line's own.
            return connection_failed(
                permguard_core::codes::client::TRANSPORT_FAILED,
                format!(
                    "the connection to `{}` failed before it answered: {}",
                    self.endpoint,
                    status.message()
                ),
            );
        };
        if !refused.usage() {
            return connection_failed(refused.reason(), refused.to_string());
        }
        // The scheme the operator wrote, in the sentence that names the one to use.
        let refused = match refused {
            crate::http::Error::PlaintextToTls { .. } => crate::http::Error::PlaintextToTls {
                endpoint: self.endpoint.to_string(),
            },
            crate::http::Error::TlsToPlaintext { .. } => crate::http::Error::TlsToPlaintext {
                endpoint: self.endpoint.to_string(),
            },
            other => other,
        };
        let mut metadata = tonic::metadata::MetadataMap::new();
        if let (Ok(class), Ok(code)) = (
            AsciiMetadataValue::try_from("validation"),
            AsciiMetadataValue::try_from(refused.reason()),
        ) {
            metadata.insert(GRPC_ERROR_CLASS, class);
            metadata.insert(GRPC_ERROR_CODE, code);
        }
        tonic::Status::with_metadata(
            tonic::Code::FailedPrecondition,
            refused.to_string(),
            metadata,
        )
    }

    #[cfg(not(feature = "http"))]
    fn diagnosed(&self, status: tonic::Status) -> tonic::Status {
        status
    }
}

/// A tonic status, in the same sentence shape HTTP refusals take, so scripts
/// and people read one vocabulary whatever the transport.
/// The metadata keys the server puts the structured half of a refusal in —
/// the same two the planes write, so a client reads one convention.
pub use permguard_core::{GRPC_ERROR_CLASS, GRPC_ERROR_CODE};

/// The class and code a gRPC status means, when the server named neither.
fn classify(code: tonic::Code) -> (&'static str, &'static str) {
    match code {
        tonic::Code::InvalidArgument => (
            "validation",
            permguard_core::codes::common::INVALID_ARGUMENT,
        ),
        tonic::Code::AlreadyExists => ("conflict", permguard_core::codes::catalog::NAME_TAKEN),
        tonic::Code::Aborted | tonic::Code::FailedPrecondition => ("conflict", "conflict"),
        tonic::Code::NotFound => ("not_found", "not_found"),
        tonic::Code::Unavailable => ("unavailable", "unavailable"),
        tonic::Code::ResourceExhausted => ("unavailable", "exhausted"),
        // A denial carries a code and no class, as over REST (TC-1).
        tonic::Code::Unauthenticated => ("", permguard_core::codes::common::UNAUTHENTICATED),
        tonic::Code::PermissionDenied => ("", permguard_core::codes::common::FORBIDDEN),
        _ => ("internal", "internal"),
    }
}

/// The refusal a gRPC status carries, as every client here reports it (TC-1): the class and
/// stable code from the metadata the server sent, or what the gRPC code means when it sent none.
pub fn failure_of(status: tonic::Status) -> Failure {
    // The class and the stable code the server sent as metadata, when it sent them: a script
    // that branches on either reads the same value whichever transport carried the refusal.
    // Only a status without them — an older server, or one tonic produced itself — falls back
    // to what its gRPC code means, through the same mapping every gRPC refusal here uses.
    let metadata = |key: &str| {
        status
            .metadata()
            .get(key)
            .and_then(|value| value.to_str().ok())
            .map(ToOwned::to_owned)
    };
    // A denial at the listener's gate carries a code and no class, as over REST (TC-1).
    if matches!(
        status.code(),
        tonic::Code::Unauthenticated | tonic::Code::PermissionDenied
    ) && metadata(GRPC_ERROR_CLASS).is_none()
    {
        let fallback = if status.code() == tonic::Code::Unauthenticated {
            permguard_core::codes::common::UNAUTHENTICATED
        } else {
            permguard_core::codes::common::FORBIDDEN
        };
        return Failure {
            class: String::new(),
            reason: metadata(GRPC_ERROR_CODE).unwrap_or_else(|| fallback.to_owned()),
            detail: status.message().to_owned(),
            usage: true,
        };
    }
    let (derived_class, derived_code) = classify(status.code());
    let class = metadata(GRPC_ERROR_CLASS).unwrap_or_else(|| derived_class.to_owned());
    let reason = metadata(GRPC_ERROR_CODE).unwrap_or_else(|| derived_code.to_owned());
    // A usage error is a mistake in what was asked; the other classes are the world's.
    let usage = matches!(class.as_str(), "validation" | "conflict" | "not_found");

    Failure {
        class,
        reason,
        detail: status.message().to_owned(),
        usage,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use permguard_contracts::authority::v1::GetServerConfigurationRequest;
    use permguard_contracts::authority::v1::authority_plane_client::AuthorityPlaneClient;

    /// A stream cancelled or ended with no word from a plane failed on the connection, and is
    /// diagnosed as one: on Windows a refused client certificate arrives as "operation was
    /// canceled". What a plane answered, named in its metadata, is never probed again.
    #[cfg(feature = "http")]
    #[test]
    fn a_cancelled_call_with_no_answer_is_the_connections() {
        assert!(from_the_connection(&tonic::Status::cancelled(
            "operation was canceled"
        )));
        assert!(from_the_connection(&tonic::Status::unknown(
            "transport error"
        )));
        let mut metadata = tonic::metadata::MetadataMap::new();
        metadata.insert(
            GRPC_ERROR_CLASS,
            AsciiMetadataValue::try_from("internal").unwrap(),
        );
        assert!(!from_the_connection(&tonic::Status::with_metadata(
            tonic::Code::Cancelled,
            "stopping",
            metadata
        )));
        assert!(!from_the_connection(&tonic::Status::invalid_argument(
            "bad"
        )));
        assert!(!from_the_connection(&tonic::Status::unavailable(
            "no route"
        )));
    }

    /// BUG-0444: over `grpcs://` a listener that accepts the connection and never answers, a
    /// frozen plane, fails the call within the channel's bounds rather than holding it for good.
    #[test]
    fn a_grpcs_listener_that_never_answers_fails_the_call_in_time() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bound");
        let port = listener.local_addr().expect("an address").port();
        let held = std::thread::spawn(move || {
            // Accepted, kept open, never written to.
            listener.incoming().take(4).collect::<Vec<_>>()
        });
        let limits = Limits {
            connect: std::time::Duration::from_secs(1),
            call: std::time::Duration::from_secs(2),
            ping_every: std::time::Duration::from_secs(1),
            ping_within: std::time::Duration::from_secs(1),
        };
        let (sent, answered) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let channel = GrpcChannel::connect_within(
                &format!("grpcs://127.0.0.1:{port}"),
                &TlsOptions::default(),
                Box::new(crate::narrate::Silent),
                limits,
            )
            .expect("a channel");
            let _ = sent.send(
                channel
                    .run(
                        "GetServerConfiguration",
                        AuthorityPlaneClient::new(channel.channel())
                            .get_server_configuration(GetServerConfigurationRequest {}),
                    )
                    .map(drop)
                    .map_err(|status| status.code()),
            );
        });
        let answer = answered
            .recv_timeout(std::time::Duration::from_secs(15))
            .expect("the call ends in time");
        // The world's failure, exit 69 on the command line, never a hang or an internal error.
        assert_eq!(answer, Err(tonic::Code::Unavailable));
        drop(held);
    }

    /// BUG-0331: skipping verification means nothing over plain `grpc://`, which has no
    /// certificate, and is accepted there as over `http://`; over `grpcs://` it stays refused.
    #[test]
    fn skip_verify_is_refused_over_grpcs_only() {
        let tls = TlsOptions {
            skip_verify: true,
            ..TlsOptions::default()
        };
        let plain =
            GrpcChannel::connect("grpc://127.0.0.1:1", &tls, Box::new(crate::narrate::Silent));
        assert!(plain.is_ok(), "{:?}", plain.err());
        let refused = GrpcChannel::connect(
            "grpcs://127.0.0.1:1",
            &tls,
            Box::new(crate::narrate::Silent),
        )
        .err()
        .expect("refused over grpcs");
        assert!(refused.contains("not supported over grpcs"), "{refused}");
    }

    fn with(mut status: tonic::Status, class: &str, code: &str) -> tonic::Status {
        status
            .metadata_mut()
            .insert(GRPC_ERROR_CLASS, class.parse().expect("ascii"));
        status
            .metadata_mut()
            .insert(GRPC_ERROR_CODE, code.parse().expect("ascii"));
        status
    }

    #[test]
    fn test_a_refusal_carries_the_class_and_code_the_server_named() {
        let failure = failure_of(with(
            tonic::Status::failed_precondition("the zone holds ledgers"),
            "conflict",
            "zone_not_empty",
        ));

        assert_eq!(failure.class, "conflict", "the metadata, not the gRPC code");
        assert_eq!(failure.reason, "zone_not_empty");
        assert!(failure.usage, "a conflict is the caller's to resolve");
    }

    #[test]
    fn test_without_metadata_the_class_and_code_follow_the_grpc_code() {
        let precondition = failure_of(tonic::Status::failed_precondition("x"));
        assert_eq!(
            (precondition.class.as_str(), precondition.reason.as_str()),
            ("conflict", "conflict")
        );
        let unavailable = failure_of(tonic::Status::unavailable("x"));
        assert_eq!(unavailable.class, "unavailable");
        assert!(
            !unavailable.usage,
            "an unavailable server is the world's problem"
        );
        let unknown = failure_of(tonic::Status::unknown("x"));
        assert_eq!(unknown.class, "internal");
    }
}
