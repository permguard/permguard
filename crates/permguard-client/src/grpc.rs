// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The gRPC transport: how the CLI reaches a server whose remote is written
//! `grpc://` or `grpcs://`.
//!
//! One URL, and the scheme *is* the transport — the same rule as HTTP. Both
//! transports serve the same domain from the same facade on the server, so
//! everything here is translation: the generated wire types of [`crate::v1`]
//! in, the CLI's own vocabulary out. The CLI is a
//! synchronous program; tonic is not — a private current-thread runtime
//! bridges the two, and never leaks past this module.

// A helper every surface shares is idle in a build that selects the few that do not call it.
#![cfg_attr(not(feature = "full"), allow(dead_code, unused_imports))]

use std::cell::RefCell;

use crate::pdp_v1 as pdp;
#[cfg(feature = "notp")]
use crate::remote::{RefAnswer, Remote};
use crate::v1 as proto;
#[cfg(feature = "catalog")]
use permguard_core::catalog::{DEFAULT_REF, FIRST_REVISION, Ledger, LedgerState, Zone};
#[cfg(feature = "catalog")]
use permguard_core::identifier::Tenant;
#[cfg(any(feature = "catalog", feature = "notp"))]
use permguard_core::identifier::{HostId, LedgerId, ZoneId};
#[cfg(feature = "notp")]
use permguard_notp::{
    CommitPushRequest, CommitPushResponse, FetchObjectsRequest, FetchObjectsResponse,
    NegotiatePullRequest, NegotiatePullResponse, NegotiatePushRequest, NegotiatePushResponse,
    UploadObjectsRequest, UploadObjectsResponse,
};
#[cfg(feature = "notp")]
use permguard_objects::digest::Digest;
#[cfg(feature = "notp")]
use permguard_objects::{compress, limits};
use tonic::metadata::AsciiMetadataValue;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};

#[cfg(feature = "catalog")]
use crate::catalog::ServedLedger;
use crate::failure::Failure as CatalogFailure;
use crate::narrate::Narrator;
use crate::tls::TlsOptions;

/// Which plane a probe asks: each answers `GetInfo` and `GetHealth` on its own service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Plane {
    Control,
    Data,
}

/// What a plane says it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaneInfo {
    pub plane: String,
    pub product: String,
    pub version: String,
    pub commit: String,
}

/// How a plane says it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaneHealth {
    pub live: bool,
    pub ready: bool,
    /// Its lifecycle phase (WP-7.4b).
    pub state: String,
    /// What the Host's line says, which names what holds readiness when something does
    /// (BUG-0195).
    pub host_reason: Option<String>,
    /// What it serves without (BUG-0426).
    pub degraded: Vec<Degraded>,
}

/// One capability a plane serves without, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Degraded {
    pub capability: String,
    pub reason: String,
}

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
        self.call(rpc, future)
    }

    /// One finished RPC, told to whoever is listening.
    fn narrate(&self, rpc: &str, outcome: &str) {
        self.narrator.exchange("rpc", rpc, 0, outcome, 0);
    }

    /// Runs one RPC to completion on the private runtime, narrating it.
    fn call<T, F>(&self, rpc: &str, future: F) -> Result<T, tonic::Status>
    where
        F: std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
    {
        // Never from a decision (TS-4): the channel dials on its first call, so the call is where
        // the network would be reached.
        if let Err(refused) =
            permguard_core::egress::check(permguard_core::egress::Target::ControlPlane)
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

    /// What the `plane` says it is and how it is (`GetInfo`, then `GetHealth`), each answered
    /// within `within` (TC-1): `inspect` over gRPC reads them where it reads `/version` and
    /// `/health` over HTTP. Each plane answers them on its own service.
    pub fn probe(
        &self,
        plane: Plane,
        within: std::time::Duration,
    ) -> Result<(PlaneInfo, Result<PlaneHealth, tonic::Status>), tonic::Status> {
        match plane {
            Plane::Control => {
                let mut client =
                    proto::control_plane_client::ControlPlaneClient::new(self.channel.clone());
                let info =
                    self.call_within("GetInfo", within, client.get_info(proto::GetInfoRequest {}))?;
                let health = self
                    .call_within(
                        "GetHealth",
                        within,
                        client.get_health(proto::GetHealthRequest {}),
                    )
                    .map(|health| PlaneHealth {
                        live: health.live,
                        ready: health.ready,
                        host_reason: health
                            .components
                            .iter()
                            .find(|component| component.component == "host")
                            .and_then(|host| host.reason.clone()),
                        degraded: health
                            .degraded
                            .into_iter()
                            .map(|degraded| Degraded {
                                capability: degraded.capability,
                                reason: degraded.reason,
                            })
                            .collect(),
                        state: health.state,
                    });
                Ok((
                    PlaneInfo {
                        plane: info.plane,
                        product: info.product,
                        version: info.version,
                        commit: info.commit,
                    },
                    health,
                ))
            }
            Plane::Data => {
                let mut client = pdp::data_plane_client::DataPlaneClient::new(self.channel.clone());
                let info =
                    self.call_within("GetInfo", within, client.get_info(pdp::GetInfoRequest {}))?;
                let health = self
                    .call_within(
                        "GetHealth",
                        within,
                        client.get_health(pdp::GetHealthRequest {}),
                    )
                    .map(|health| PlaneHealth {
                        live: health.live,
                        ready: health.ready,
                        host_reason: health
                            .components
                            .iter()
                            .find(|component| component.component == "host")
                            .and_then(|host| host.reason.clone()),
                        degraded: health
                            .degraded
                            .into_iter()
                            .map(|degraded| Degraded {
                                capability: degraded.capability,
                                reason: degraded.reason,
                            })
                            .collect(),
                        state: health.state,
                    });
                Ok((
                    PlaneInfo {
                        plane: info.plane,
                        product: info.product,
                        version: info.version,
                        commit: info.commit,
                    },
                    health,
                ))
            }
        }
    }

    /// One RPC bounded by `within`: an endpoint that drops packets costs the deadline, not a hang.
    fn call_within<T, F>(
        &self,
        rpc: &str,
        within: std::time::Duration,
        future: F,
    ) -> Result<T, tonic::Status>
    where
        F: std::future::Future<Output = Result<tonic::Response<T>, tonic::Status>>,
    {
        self.call(rpc, async move {
            tokio::time::timeout(within, future)
                .await
                .unwrap_or_else(|_| Err(tonic::Status::deadline_exceeded("no answer in time")))
        })
    }

    /// The discovery document — the proof this endpoint is a Permguard
    /// control plane — before the remote is remembered.
    pub fn verify_discovery(&self) -> Result<(), String> {
        let document = self
            .discovery()
            .map_err(|status| status.message().to_owned())?;
        plane_document(&document)
    }

    /// The discovery document's JSON, or the status that refused it.
    fn discovery(&self) -> Result<String, tonic::Status> {
        let mut client = proto::control_plane_client::ControlPlaneClient::new(self.channel.clone());
        self.call(
            "GetServerConfiguration",
            client.get_server_configuration(proto::GetServerConfigurationRequest {}),
        )
        .map(|answer| answer.document_json)
    }

    /// The discovery document of whichever other Permguard plane answers here, when the control
    /// plane's is not served: the data plane's, then the Authority Plane's. Over REST every plane
    /// answers one path and names itself; over gRPC each answers under its own service, so the
    /// plane is found by asking each (BUG-0022).
    fn other_plane_document(&self) -> Option<String> {
        let mut data = pdp::data_plane_client::DataPlaneClient::new(self.channel.clone());
        if let Ok(answer) = self.call(
            "GetServerConfiguration",
            data.get_server_configuration(pdp::GetServerConfigurationRequest {}),
        ) {
            return Some(answer.document_json);
        }
        #[cfg(any(
            feature = "authority",
            feature = "documents",
            feature = "authority-refresh"
        ))]
        {
            let mut authority =
                crate::authority_v1::authority_plane_client::AuthorityPlaneClient::new(
                    self.channel.clone(),
                );
            if let Ok(answer) = self.call(
                "GetServerConfiguration",
                authority.get_server_configuration(
                    crate::authority_v1::GetServerConfigurationRequest {},
                ),
            ) {
                return Some(answer.document_json);
            }
        }
        None
    }
}

/// Whether `document` is a Permguard plane's discovery document.
fn plane_document(document: &str) -> Result<(), String> {
    crate::transport::control_plane_document(document.as_bytes())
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

// ---- the catalog, over gRPC --------------------------------------------------------------------

#[cfg(feature = "catalog")]
/// A fence as gRPC answers it.
fn fence_of(fence: Option<proto::Fence>) -> Result<crate::catalog::Fence, CatalogFailure> {
    let fence = fence.ok_or_else(|| CatalogFailure {
        class: "internal".to_owned(),
        reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
        detail: "the answer carries no fence".to_owned(),
        usage: false,
    })?;
    Ok(crate::catalog::Fence {
        tenant: fence.tenant,
        state: fence.state,
        generation: fence.generation,
        in_force: fence.in_force,
        deletion: fence.deletion,
        participants: fence
            .participants
            .into_iter()
            .map(|participant| {
                Ok(crate::catalog::FenceParticipant {
                    data_plane: participant.data_plane,
                    host_id: id_of(
                        "a fence's participant",
                        &participant.host_id,
                        HostId::parse_hyphenated,
                    )?,
                    plane_id: participant.plane_id,
                    acknowledged_generation: participant.acknowledged_generation,
                    cleanup: participant.cleanup,
                    exclusion: participant.exclusion.map(|exclusion| {
                        crate::catalog::FenceExclusion {
                            barrier: exclusion.barrier,
                            stated_by: exclusion.stated_by,
                            at: exclusion.at,
                            approval: exclusion.approval.map(|approval| {
                                crate::catalog::FenceExclusionApproval {
                                    plan_id: approval.plan_id,
                                    planned_by: approval.planned_by,
                                    approved_by: approval.approved_by,
                                    approved_at: approval.approved_at,
                                }
                            }),
                        }
                    }),
                })
            })
            .collect::<Result<_, _>>()?,
        plans: fence
            .plans
            .into_iter()
            .map(|plan| {
                Ok(crate::catalog::FencePlan {
                    plan_id: plan.plan_id,
                    data_plane: plan.data_plane,
                    host_id: plan
                        .host_id
                        .map(|id| id_of("a fence plan's Host", &id, HostId::parse_hyphenated))
                        .transpose()?,
                    barrier: plan.barrier,
                    planned_by: plan.planned_by,
                    expires: plan.expires,
                    approvals_required: plan.approvals_required,
                    approvals: plan
                        .approvals
                        .into_iter()
                        .map(|approval| crate::catalog::FencePlanApproval {
                            principal: approval.principal,
                            approved_at: approval.approved_at,
                        })
                        .collect(),
                })
            })
            .collect::<Result<_, _>>()?,
    })
}

#[cfg(feature = "catalog")]
/// A fence change as gRPC answers it.
fn fence_answer_of(
    answer: proto::FenceResponse,
) -> Result<crate::catalog::FenceAnswer, CatalogFailure> {
    let management = answer.answer.ok_or_else(|| CatalogFailure {
        class: "internal".to_owned(),
        reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
        detail: "the answer carries no management answer".to_owned(),
        usage: false,
    })?;
    Ok(crate::catalog::FenceAnswer {
        answer: permguard_authority_contract::management::ManagementAnswer {
            operation_id: management.operation_id,
            state: management.state,
            revision: management.revision,
            tokens_revoked: management.tokens_revoked,
            propagation: management.propagation,
            bounded_at: management.bounded_at,
            witnessed: management.witnessed,
        },
        fence: fence_of(answer.fence)?,
    })
}

#[cfg(feature = "catalog")]
/// Zones and ledgers over gRPC: the same verbs `zones.rs` speaks over HTTP.
///
/// The second field is the tenant every call names, empty for `application`: the call's
/// resource is built from it on the Control Plane, and a zone of another tenant answers as one
/// that does not exist.
pub struct GrpcAdmin(pub GrpcChannel, pub String);

#[cfg(feature = "catalog")]
impl crate::catalog::Catalog for GrpcAdmin {
    fn list_zones(
        &self,
        page_size: Option<u32>,
        page_token: Option<&str>,
    ) -> Result<crate::catalog::ZonePage, CatalogFailure> {
        GrpcAdmin::list_zones(self, page_size, page_token)
    }

    fn get_zone(&self, zone: &str) -> Result<Zone, CatalogFailure> {
        GrpcAdmin::get_zone(self, zone)
    }

    fn list_ledgers(
        &self,
        zone: &str,
        page: Option<u32>,
        size: Option<u32>,
    ) -> Result<Vec<Ledger>, CatalogFailure> {
        GrpcAdmin::list_ledgers(self, zone, page, size)
    }

    fn get_ledger(&self, zone: &str, ledger: &str) -> Result<ServedLedger, CatalogFailure> {
        GrpcAdmin::get_ledger(self, zone, ledger)
    }

    fn create_zone(&self, name: &str) -> Result<Zone, CatalogFailure> {
        GrpcAdmin::create_zone(self, name)
    }

    fn rename_zone(
        &self,
        zone: &str,
        name: &str,
        expected_revision: u64,
    ) -> Result<Zone, CatalogFailure> {
        GrpcAdmin::rename_zone(self, zone, name, expected_revision)
    }

    fn delete_zone(&self, zone: &str, expected_revision: u64) -> Result<Zone, CatalogFailure> {
        GrpcAdmin::delete_zone(self, zone, expected_revision)
    }

    fn create_ledger(&self, zone: &str, name: &str) -> Result<Ledger, CatalogFailure> {
        GrpcAdmin::create_ledger(self, zone, name)
    }

    fn rename_ledger(
        &self,
        zone: &str,
        ledger: &str,
        name: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        GrpcAdmin::rename_ledger(self, zone, ledger, name, expected_revision)
    }

    fn delete_ledger(
        &self,
        zone: &str,
        ledger: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        GrpcAdmin::delete_ledger(self, zone, ledger, expected_revision)
    }

    fn archive_ledger(
        &self,
        zone: &str,
        ledger: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        GrpcAdmin::archive_ledger(self, zone, ledger, expected_revision)
    }

    fn restore_ledger(
        &self,
        zone: &str,
        ledger: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        GrpcAdmin::restore_ledger(self, zone, ledger, expected_revision)
    }

    fn export_ledger(
        &self,
        zone: &str,
        ledger: &str,
    ) -> Result<crate::catalog::Export, CatalogFailure> {
        let mut client = self.catalog();
        let answer = self
            .0
            .call(
                "ExportLedger",
                client.export_ledger(proto::ExportLedgerRequest {
                    tenant: self.1.clone(),
                    zone: zone.to_owned(),
                    ledger: ledger.to_owned(),
                }),
            )
            .map_err(Self::failure)?;
        Self::export(answer)
    }

    fn get_fence(&self, tenant: &str) -> Result<crate::catalog::Fence, CatalogFailure> {
        let mut client = self.fences();
        let answer = self
            .0
            .call(
                "GetFence",
                client.get_fence(proto::GetFenceRequest {
                    tenant: tenant.to_owned(),
                }),
            )
            .map_err(Self::failure)?;
        fence_of(answer.fence)
    }

    fn set_fence(
        &self,
        tenant: &str,
        state: &str,
        expected_revision: Option<u64>,
    ) -> Result<crate::catalog::FenceAnswer, CatalogFailure> {
        let mut client = self.fences();
        let answer = self
            .0
            .call(
                "SetFence",
                client.set_fence(proto::SetFenceRequest {
                    tenant: tenant.to_owned(),
                    state: state.to_owned(),
                    expected_revision,
                    idempotency_key: crate::catalog::idempotency_key()?,
                }),
            )
            .map_err(Self::failure)?;
        fence_answer_of(answer)
    }

    fn exclude(
        &self,
        tenant: &str,
        exclusion: &crate::catalog::Exclusion,
    ) -> Result<crate::catalog::FenceAnswer, CatalogFailure> {
        let mut client = self.fences();
        let answer = self
            .0
            .call(
                "ExcludeDataPlane",
                client.exclude_data_plane(proto::ExcludeDataPlaneRequest {
                    tenant: tenant.to_owned(),
                    data_plane: exclusion.data_plane.clone(),
                    host_id: exclusion.host_id.clone(),
                    barrier: exclusion.barrier.clone(),
                    idempotency_key: crate::catalog::idempotency_key()?,
                    plan: exclusion.plan.clone(),
                }),
            )
            .map_err(Self::failure)?;
        fence_answer_of(answer)
    }

    fn approve_fence_plan(
        &self,
        tenant: &str,
        plan: &str,
    ) -> Result<crate::catalog::FenceAnswer, CatalogFailure> {
        let mut client = self.fences();
        let answer = self
            .0
            .call(
                "ApprovePlan",
                client.approve_plan(proto::ApproveFencePlanRequest {
                    tenant: tenant.to_owned(),
                    plan_id: plan.to_owned(),
                    idempotency_key: crate::catalog::idempotency_key()?,
                }),
            )
            .map_err(Self::failure)?;
        fence_answer_of(answer)
    }

    fn import(
        &self,
        zone: &str,
        request: &crate::catalog::ImportRequest,
    ) -> Result<crate::catalog::Imported, CatalogFailure> {
        let mut client = self.catalog();
        let answer = self
            .0
            .call(
                "Import",
                client.import(proto::ImportRequest {
                    tenant: self.1.clone(),
                    zone: zone.to_owned(),
                    idempotency_key: crate::catalog::idempotency_key()?,
                    mode: request.mode.clone(),
                    name: request.name.clone().unwrap_or_default(),
                    archive: request.archive.clone(),
                    bundle_manifest: request.bundle_manifest.clone(),
                    bundle_items: request.bundle_items.clone(),
                    pin: request.pin.clone(),
                }),
            )
            .map_err(Self::failure)?;
        Ok(crate::catalog::Imported {
            mode: answer.mode,
            manifest_digest: answer.manifest_digest,
            source_host_id: source_host_of(&answer.source_host_id)?,
            source_zone_id: source_zone_of(&answer.source_zone_id)?,
            archive: answer.archive.map(archive_of).transpose()?,
            ledgers: answer
                .ledgers
                .into_iter()
                .map(ledger_of)
                .collect::<Result<_, _>>()?,
        })
    }

    fn export_zone(&self, zone: &str) -> Result<crate::catalog::Export, CatalogFailure> {
        let mut client = self.catalog();
        let answer = self
            .0
            .call(
                "ExportZone",
                client.export_zone(proto::ExportZoneRequest {
                    tenant: self.1.clone(),
                    zone: zone.to_owned(),
                }),
            )
            .map_err(Self::failure)?;
        Self::export(answer)
    }
}

/// The refusal a gRPC status carries, as every client here reports it (TC-1): the class and
/// stable code from the metadata the server sent, or what the gRPC code means when it sent none.
pub(crate) fn failure_of(status: tonic::Status) -> CatalogFailure {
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
        return CatalogFailure {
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

    CatalogFailure {
        class,
        reason,
        detail: status.message().to_owned(),
        usage,
    }
}

#[cfg(feature = "catalog")]
impl GrpcAdmin {
    fn fences(&self) -> proto::tenant_fence_service_client::TenantFenceServiceClient<AuthChannel> {
        proto::tenant_fence_service_client::TenantFenceServiceClient::new(self.0.channel.clone())
    }

    fn catalog(&self) -> proto::zone_catalog_client::ZoneCatalogClient<AuthChannel> {
        proto::zone_catalog_client::ZoneCatalogClient::new(self.0.channel.clone())
            // An export's archive is as large as the server lets one message be (WP-7.10): the
            // same ceiling REST reads under.
            .max_decoding_message_size(crate::MAX_RESPONSE_BYTES as usize)
    }

    fn failure(status: tonic::Status) -> CatalogFailure {
        failure_of(status)
    }

    fn export(answer: proto::ExportResponse) -> Result<crate::catalog::Export, CatalogFailure> {
        Ok(crate::catalog::Export {
            archive: answer.archive,
            zone_id: id_of("the exported zone", &answer.zone_id, ZoneId::parse)?,
            bundle_digest: answer.bundle_digest,
            bundle_bytes: answer.bundle_bytes,
            exported_at: answer.exported_at,
            ledgers: answer
                .ledgers
                .into_iter()
                .map(exported_ledger_of)
                .collect::<Result<_, _>>()?,
        })
    }

    fn zone(answer: proto::ZoneResponse) -> Result<Zone, CatalogFailure> {
        Self::found_zone(proto::GetZoneResponse { zone: answer.zone })
    }

    fn found_zone(answer: proto::GetZoneResponse) -> Result<Zone, CatalogFailure> {
        zone_of(
            answer
                .zone
                .ok_or_else(|| undecoded("the answer carries no zone"))?,
        )
    }

    fn ledger(answer: proto::LedgerResponse) -> Result<Ledger, CatalogFailure> {
        ledger_of(
            answer
                .ledger
                .ok_or_else(|| undecoded("the answer carries no ledger"))?,
        )
    }

    pub fn create_zone(&self, name: &str) -> Result<Zone, CatalogFailure> {
        let mut client = self.catalog();
        let name = name.to_owned();
        Self::zone(
            self.0
                .call(
                    "CreateZone",
                    client.create_zone(proto::CreateZoneRequest {
                        tenant: self.1.clone(),
                        name,
                        idempotency_key: crate::catalog::idempotency_key()?,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    pub fn list_zones(
        &self,
        page_size: Option<u32>,
        page_token: Option<&str>,
    ) -> Result<crate::catalog::ZonePage, CatalogFailure> {
        let mut client = self.catalog();
        let answer = self
            .0
            .call(
                "ListZones",
                client.list_zones(proto::ListZonesRequest {
                    tenant: self.1.clone(),
                    page_size: page_size.unwrap_or_default(),
                    page_token: page_token.unwrap_or_default().to_owned(),
                }),
            )
            .map_err(Self::failure)?;
        Ok(crate::catalog::ZonePage {
            zones: answer
                .zones
                .into_iter()
                .map(zone_of)
                .collect::<Result<_, _>>()?,
            next_page_token: answer.next_page_token,
        })
    }

    pub fn get_zone(&self, zone: &str) -> Result<Zone, CatalogFailure> {
        let mut client = self.catalog();
        let zone = zone.to_owned();
        Self::found_zone(
            self.0
                .call(
                    "GetZone",
                    client.get_zone(proto::GetZoneRequest {
                        tenant: self.1.clone(),
                        zone,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    pub fn rename_zone(
        &self,
        zone: &str,
        name: &str,
        expected_revision: u64,
    ) -> Result<Zone, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, name) = (zone.to_owned(), name.to_owned());
        Self::zone(
            self.0
                .call(
                    "RenameZone",
                    client.rename_zone(proto::RenameZoneRequest {
                        tenant: self.1.clone(),
                        zone,
                        name,
                        idempotency_key: crate::catalog::idempotency_key()?,
                        expected_revision,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    pub fn delete_zone(&self, zone: &str, expected_revision: u64) -> Result<Zone, CatalogFailure> {
        let mut client = self.catalog();
        let zone = zone.to_owned();
        Self::zone(
            self.0
                .call(
                    "DeleteZone",
                    client.delete_zone(proto::DeleteZoneRequest {
                        tenant: self.1.clone(),
                        zone,
                        idempotency_key: crate::catalog::idempotency_key()?,
                        expected_revision,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    pub fn create_ledger(&self, zone: &str, name: &str) -> Result<Ledger, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, name) = (zone.to_owned(), name.to_owned());
        Self::ledger(
            self.0
                .call(
                    "CreateLedger",
                    client.create_ledger(proto::CreateLedgerRequest {
                        tenant: self.1.clone(),
                        zone,
                        name,
                        idempotency_key: crate::catalog::idempotency_key()?,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    pub fn list_ledgers(
        &self,
        zone: &str,
        page: Option<u32>,
        size: Option<u32>,
    ) -> Result<Vec<Ledger>, CatalogFailure> {
        let mut client = self.catalog();
        let zone = zone.to_owned();
        let answer = self
            .0
            .call(
                "ListLedgers",
                client.list_ledgers(proto::ListLedgersRequest {
                    tenant: self.1.clone(),
                    zone,
                    page,
                    size,
                }),
            )
            .map_err(Self::failure)?;
        answer.ledgers.into_iter().map(ledger_of).collect()
    }

    pub fn get_ledger(&self, zone: &str, ledger: &str) -> Result<ServedLedger, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, ledger) = (zone.to_owned(), ledger.to_owned());
        let mut answer = self
            .0
            .call(
                "GetLedger",
                client.get_ledger(proto::GetLedgerRequest {
                    tenant: self.1.clone(),
                    zone,
                    ledger,
                }),
            )
            .map_err(Self::failure)?;
        let serving_members = answer
            .ledger
            .as_mut()
            .map(|ledger| std::mem::take(&mut ledger.serving_members))
            .unwrap_or_default()
            .into_iter()
            .map(serving_member_of)
            .collect::<Result<_, _>>()?;
        Ok(ServedLedger {
            ledger: Self::ledger(answer)?,
            serving_members,
        })
    }

    pub fn rename_ledger(
        &self,
        zone: &str,
        ledger: &str,
        name: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, ledger, name) = (zone.to_owned(), ledger.to_owned(), name.to_owned());
        Self::ledger(
            self.0
                .call(
                    "RenameLedger",
                    client.rename_ledger(proto::RenameLedgerRequest {
                        tenant: self.1.clone(),
                        zone,
                        ledger,
                        name,
                        idempotency_key: crate::catalog::idempotency_key()?,
                        expected_revision,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    pub fn delete_ledger(
        &self,
        zone: &str,
        ledger: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, ledger) = (zone.to_owned(), ledger.to_owned());
        Self::ledger(
            self.0
                .call(
                    "DeleteLedger",
                    client.delete_ledger(proto::DeleteLedgerRequest {
                        tenant: self.1.clone(),
                        zone,
                        ledger,
                        idempotency_key: crate::catalog::idempotency_key()?,
                        expected_revision,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    /// Archives a ledger (WP-7.3b).
    pub fn archive_ledger(
        &self,
        zone: &str,
        ledger: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, ledger) = (zone.to_owned(), ledger.to_owned());
        Self::ledger(
            self.0
                .call(
                    "ArchiveLedger",
                    client.archive_ledger(proto::ArchiveLedgerRequest {
                        tenant: self.1.clone(),
                        zone,
                        ledger,
                        idempotency_key: crate::catalog::idempotency_key()?,
                        expected_revision,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    /// Restores an archived ledger (WP-7.3b).
    pub fn restore_ledger(
        &self,
        zone: &str,
        ledger: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, ledger) = (zone.to_owned(), ledger.to_owned());
        Self::ledger(
            self.0
                .call(
                    "RestoreLedger",
                    client.restore_ledger(proto::RestoreLedgerRequest {
                        tenant: self.1.clone(),
                        zone,
                        ledger,
                        idempotency_key: crate::catalog::idempotency_key()?,
                        expected_revision,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }
}

#[cfg(any(feature = "catalog", feature = "notp", feature = "host"))]
/// The id an answer names `what` by, in the spelling `read` reads: an answer that names it by
/// anything else is not the one its call has, as over REST.
pub(crate) fn id_of<T>(
    what: &str,
    text: &str,
    read: fn(&str) -> Option<T>,
) -> Result<T, CatalogFailure> {
    read(text).ok_or_else(|| undecoded(format!("the answer names {what} by `{text}`, not its id")))
}

#[cfg(any(feature = "catalog", feature = "notp", feature = "host"))]
/// An answer that is not the one its call has.
fn undecoded(detail: impl Into<String>) -> CatalogFailure {
    CatalogFailure {
        class: "internal".to_owned(),
        reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
        detail: detail.into(),
        usage: false,
    }
}

#[cfg(feature = "catalog")]
/// The revision a record carries: none, which gRPC carries as 0, is a server older than
/// revisions, and reads as over REST.
fn revision_of(revision: u64) -> u64 {
    if revision == 0 {
        FIRST_REVISION
    } else {
        revision
    }
}

#[cfg(feature = "catalog")]
/// A zone as gRPC carries it.
fn zone_of(zone: proto::Zone) -> Result<Zone, CatalogFailure> {
    Ok(Zone {
        tenant: Tenant::parse(&zone.tenant).ok_or_else(|| {
            undecoded(format!(
                "the zone `{}` is of `{}`, which is not a tenant: {}",
                zone.id,
                zone.tenant,
                Tenant::form()
            ))
        })?,
        id: id_of("a zone", &zone.id, ZoneId::parse)?,
        name: zone.name,
        created_at: zone.created_at,
        updated_at: zone.updated_at,
        revision: revision_of(zone.revision),
        operation: None,
    })
}

#[cfg(feature = "catalog")]
/// A ledger as gRPC carries it, the members that serve it aside: a member a server older than it
/// leaves out reads as over REST (WP-7.3b).
fn ledger_of(ledger: proto::Ledger) -> Result<Ledger, CatalogFailure> {
    Ok(Ledger {
        state: match ledger.state.as_str() {
            "" | "active" => LedgerState::Active,
            "archived" => LedgerState::Archived,
            other => {
                return Err(undecoded(format!(
                    "the ledger `{}` is in a state this client does not know: `{other}`",
                    ledger.id
                )));
            }
        },
        default_ref: if ledger.default_ref.is_empty() {
            DEFAULT_REF.to_owned()
        } else {
            ledger.default_ref
        },
        id: id_of("a ledger", &ledger.id, LedgerId::parse)?,
        zone_id: id_of("a ledger's zone", &ledger.zone_id, ZoneId::parse)?,
        name: ledger.name,
        created_at: ledger.created_at,
        updated_at: ledger.updated_at,
        revision: revision_of(ledger.revision),
        operation: None,
        provenance: ledger.provenance.map(provenance_of).transpose()?,
        import_incomplete: ledger.import_incomplete,
    })
}

#[cfg(feature = "catalog")]
/// A serving member as `GetLedger` carries it on gRPC (TC-5).
fn serving_member_of(
    member: proto::ServingMember,
) -> Result<crate::catalog::ServingMember, CatalogFailure> {
    Ok(crate::catalog::ServingMember {
        host_id: id_of(
            "a serving member",
            &member.host_id,
            HostId::parse_hyphenated,
        )?,
        membership_id: member.membership_id,
        task_id: member.task_id,
        declared_assurance: member.declared_assurance,
        assurance: member.assurance_binding_status.map(|assurance| {
            crate::catalog::ServingAssurance {
                verdict: assurance.verdict,
                current: assurance.current,
                policy_revision: assurance.policy_revision,
                claims: assurance
                    .claims
                    .into_iter()
                    .map(|claim| crate::catalog::ServingClaim {
                        control: claim.control,
                        class: claim.class,
                        by: claim.by,
                    })
                    .collect(),
                expires_at: assurance.expires_at,
            }
        }),
        lease_state: member.lease_state,
        last_session_at: member.last_session_at,
        progress: member
            .progress
            .map(|progress| crate::catalog::ServingProgress {
                report_seq: progress.report_seq,
                reported_at: progress.reported_at,
                received_at: progress.received_at,
                state: progress.state,
                checkpoint_digest: progress.checkpoint_digest,
                stale: progress.stale,
            }),
    })
}

#[cfg(any(feature = "catalog", feature = "notp"))]
/// The Host an archive was exported from.
fn source_host_of(text: &str) -> Result<HostId, CatalogFailure> {
    id_of("a source Host", text, HostId::parse_hex)
}

#[cfg(any(feature = "catalog", feature = "notp"))]
/// The zone an archive was exported from.
fn source_zone_of(text: &str) -> Result<ZoneId, CatalogFailure> {
    id_of("a source zone", text, ZoneId::parse)
}

#[cfg(feature = "catalog")]
/// An archive kept as foreign evidence, as gRPC carries it.
fn archive_of(
    record: proto::ArchiveRecord,
) -> Result<crate::catalog::ArchiveRecord, CatalogFailure> {
    Ok(crate::catalog::ArchiveRecord {
        id: record.id,
        name: record.name,
        imported_at: record.imported_at,
        manifest_digest: record.manifest_digest,
        source_host_id: source_host_of(&record.source_host_id)?,
        source_zone_id: source_zone_of(&record.source_zone_id)?,
        source_zone_name: record.source_zone_name,
        ledgers: record
            .ledgers
            .into_iter()
            .map(exported_ledger_of)
            .collect::<Result<_, _>>()?,
    })
}

#[cfg(feature = "catalog")]
/// One ledger an export holds, as gRPC carries it.
fn exported_ledger_of(
    ledger: proto::ExportedLedger,
) -> Result<crate::catalog::ExportedLedger, CatalogFailure> {
    Ok(crate::catalog::ExportedLedger {
        id: id_of("an exported ledger", &ledger.id, LedgerId::parse)?,
        name: ledger.name,
        refs: ledger.refs,
        objects: ledger.objects,
        statements: ledger.statements,
    })
}

#[cfg(any(feature = "catalog", feature = "notp"))]
/// A re-homed ledger's provenance as the wire carries it (WP-7.10).
fn provenance_of(
    provenance: proto::LedgerProvenance,
) -> Result<permguard_core::Provenance, CatalogFailure> {
    Ok(permguard_core::Provenance {
        manifest_digest: provenance.manifest_digest,
        source_host_id: source_host_of(&provenance.source_host_id)?,
        source_zone_id: source_zone_of(&provenance.source_zone_id)?,
        source_ledger_id: id_of(
            "a ledger's source",
            &provenance.source_ledger_id,
            LedgerId::parse,
        )?,
        exported_at: provenance.exported_at,
        heads: provenance
            .heads
            .into_iter()
            .map(|named| permguard_core::ImportedHead {
                r#ref: named.r#ref,
                head: named.head,
            })
            .collect(),
    })
}

// ---- the git-like store, over gRPC --------------------------------------------------------------

#[cfg(feature = "notp")]
/// A remote ledger over gRPC — the same [`Remote`] contract the HTTP
/// implementation satisfies, so the workspace engine cannot tell them apart.
pub struct GrpcRemote {
    channel: GrpcChannel,
    /// The resolved (zone GUID, ledger GUID), set by `resolve` or pre-bound.
    ids: RefCell<Option<(ZoneId, LedgerId)>>,
    /// The refs and heads a re-home imported, as the ledger `resolve` read names them
    /// (BUG-0185).
    imported: RefCell<Vec<permguard_core::ImportedHead>>,
    /// The batch compression the last negotiation advertised — the transport
    /// concern, exactly as on HTTP.
    compression: RefCell<Option<String>>,
    /// The last failure, with the class and code a string loses (BUG-0002, BUG-0087).
    failed: RefCell<Option<CatalogFailure>>,
    /// The tenant of the ledger `resolve` reads, empty for `application`.
    tenant: RefCell<String>,
}

#[cfg(feature = "notp")]
impl GrpcRemote {
    pub fn connect(
        url: &str,
        tls: &TlsOptions,
        narrator: Box<dyn Narrator>,
    ) -> Result<Self, String> {
        Ok(Self {
            channel: GrpcChannel::connect(url, tls, narrator)?,
            ids: RefCell::new(None),
            imported: RefCell::new(Vec::new()),
            compression: RefCell::new(None),
            failed: RefCell::new(None),
            tenant: RefCell::new(String::new()),
        })
    }

    /// Names the tenant of the ledger [`Remote::resolve`] reads (`req1-iam-community.md`
    /// Workspace remotes): the reference's.
    pub fn set_tenant(&self, tenant: &str) {
        *self.tenant.borrow_mut() = tenant.to_owned();
    }

    /// A workspace's first contact (`req1-iam-community.md` Workspace remotes): the Host's
    /// presentation, its ring statement and the proof that binds them to the Control Plane's
    /// identifier for `challenge`.
    pub fn first_contact(&self, challenge: &str) -> Result<crate::connect::FirstContact, String> {
        let mut client = self.store();
        let answer = self
            .channel
            .call(
                "GetRingStatement",
                client.get_ring_statement(proto::GetRingStatementRequest {
                    challenge: challenge.to_owned(),
                }),
            )
            .map_err(|status| self.refused(status))?;
        if answer.proof.is_empty() {
            return Err("the remote answered no first-contact proof".to_owned());
        }
        Ok(crate::connect::FirstContact {
            presentation: answer.presentation,
            statement: answer.statement,
            proof: answer.proof,
        })
    }

    /// The last failure this remote met, taken: its class and code, which the `String` the
    /// engine sees cannot carry.
    pub fn take_failure(&self) -> Option<CatalogFailure> {
        self.failed.borrow_mut().take()
    }

    /// Keeps the status as a failure for [`take_failure`](Self::take_failure) and answers its
    /// sentence, the class and code left to the fields (BUG-0087).
    fn refused(&self, status: tonic::Status) -> String {
        let failure = failure_of(status);
        let said = failure.detail.clone();
        *self.failed.borrow_mut() = Some(failure);
        said
    }

    /// Pre-binds the resolved GUIDs, for workspaces that already carry them.
    pub fn bind(&self, zone_id: ZoneId, ledger_id: LedgerId) {
        *self.ids.borrow_mut() = Some((zone_id, ledger_id));
    }

    /// The discovery check `remote add` runs before remembering the remote.
    pub fn verify_discovery(&self) -> Result<(), String> {
        let document = self.channel.discovery().map_err(|status| {
            // Another plane serves no control-plane discovery at all: it is found by its own
            // discovery and refused by name, the usage error HTTP gives, never as the empty
            // message the status carries nor as an internal failure (BUG-0022).
            if status.code() == tonic::Code::Unimplemented {
                return self
                    .channel
                    .other_plane_document()
                    .and_then(|document| plane_document(&document).err())
                    .unwrap_or_else(|| {
                        "this endpoint serves no control plane: a remote is the control plane, \
                         which clones and applies ledgers — name its endpoint"
                            .to_owned()
                    });
            }
            let said = self.refused(status);
            if said.is_empty() {
                "the endpoint refused the discovery and said nothing".to_owned()
            } else {
                said
            }
        })?;
        plane_document(&document)
    }

    fn store(&self) -> proto::git_like_store_client::GitLikeStoreClient<AuthChannel> {
        proto::git_like_store_client::GitLikeStoreClient::new(self.channel.channel.clone())
            // Above tonic's 4 MiB default, deliberately: a fetch batch is as
            // large as the server negotiated, and the negotiation is the
            // authority — bounded by the crate-wide response ceiling.
            .max_decoding_message_size(crate::MAX_RESPONSE_BYTES as usize)
    }

    fn bound(&self) -> Result<(ZoneId, LedgerId), String> {
        self.ids
            .borrow()
            .ok_or_else(|| "the remote is not bound to a ledger yet".to_owned())
    }

    fn remember_compression(&self, advertised: &str) {
        *self.compression.borrow_mut() =
            (advertised == compress::DEFLATE).then(|| advertised.to_owned());
    }
}

#[cfg(feature = "notp")]
fn parse_digest(text: &str) -> Result<Digest, String> {
    Digest::parse(text).map_err(|error| error.to_string())
}

#[cfg(feature = "notp")]
fn parse_digests(list: Vec<String>) -> Result<Vec<Digest>, String> {
    list.iter().map(|text| parse_digest(text)).collect()
}

#[cfg(feature = "notp")]
/// A ref state the client names, in its proto shape.
fn expected_ref(expected: &permguard_notp::ExpectedRef) -> proto::ExpectedRef {
    proto::ExpectedRef {
        counter: expected.counter,
        digest: expected.digest.to_string(),
    }
}

#[cfg(feature = "notp")]
/// A transfer session id the server issued: exactly 16 bytes.
fn transfer_id(bytes: &[u8]) -> Result<permguard_notp::TransferId, String> {
    bytes
        .try_into()
        .map_err(|_| "the server issued a transfer id that is not 16 bytes".to_owned())
}

#[cfg(feature = "notp")]
impl Remote for GrpcRemote {
    fn resolve(&self, zone: &str, ledger: &str) -> Result<(ZoneId, LedgerId), String> {
        // The zone catalog over the same channel, same runtime: the ledger alone, its zone named
        // as given, as over REST (BUG-0485).
        let mut client =
            proto::zone_catalog_client::ZoneCatalogClient::new(self.channel.channel.clone());
        let ledger = self
            .channel
            .call(
                "GetLedger",
                client.get_ledger(proto::GetLedgerRequest {
                    zone: zone.to_owned(),
                    ledger: ledger.to_owned(),
                    tenant: self.tenant.borrow().clone(),
                }),
            )
            .map_err(|status| self.refused(status))?
            .ledger
            .ok_or_else(|| "the answer carries no ledger".to_owned())?;
        let named = |failure: CatalogFailure| failure.detail;
        let zone_id = id_of("a ledger's zone", &ledger.zone_id, ZoneId::parse).map_err(named)?;
        let ledger_id = id_of("a ledger", &ledger.id, LedgerId::parse).map_err(named)?;
        *self.imported.borrow_mut() = ledger
            .provenance
            .map(provenance_of)
            .transpose()
            .map_err(named)?
            .map(|provenance| provenance.heads)
            .unwrap_or_default();
        self.bind(zone_id, ledger_id);
        Ok((zone_id, ledger_id))
    }

    fn imported_head(&self, r#ref: &str) -> Result<Option<String>, String> {
        Ok(self
            .imported
            .borrow()
            .iter()
            .find(|named| named.r#ref == r#ref)
            .map(|named| named.head.clone()))
    }

    fn keyring(&self) -> Result<Vec<u8>, String> {
        let mut client = self.store();
        let answer = self
            .channel
            .call(
                "GetKeyRing",
                client.get_key_ring(proto::GetKeyRingRequest {}),
            )
            .map_err(|status| self.refused(status))?;
        Ok(answer.jwks)
    }

    fn ring_statement(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        let mut client = self.store();
        let answer = self
            .channel
            .call(
                "GetRingStatement",
                client.get_ring_statement(proto::GetRingStatementRequest {
                    challenge: String::new(),
                }),
            )
            .map_err(|status| self.refused(status))?;
        Ok((answer.presentation, answer.statement))
    }

    fn get_ref(&self, r#ref: &str) -> Result<Option<RefAnswer>, String> {
        let (zone, ledger) = self.bound()?;
        let mut client = self.store();
        let request = proto::GetRefRequest {
            zone: zone.to_string(),
            ledger: ledger.to_string(),
            r#ref: r#ref.to_owned(),
        };
        match self.channel.call("GetRef", client.get_ref(request)) {
            Ok(answer) => Ok(Some(RefAnswer {
                head: answer.head,
                counter: answer.counter,
                statement: answer.statement,
                ref_digest: parse_digest(&answer.ref_digest)?.to_string(),
            })),
            Err(status) if status.code() == tonic::Code::NotFound => Ok(None),
            Err(status) => Err(self.refused(status)),
        }
    }

    fn negotiate_push(
        &self,
        request: &NegotiatePushRequest,
    ) -> Result<NegotiatePushResponse, String> {
        let (zone, ledger) = self.bound()?;
        let mut client = self.store();
        let wire = proto::NegotiatePushRequest {
            zone: zone.to_string(),
            ledger: ledger.to_string(),
            r#ref: request.r#ref.clone(),
            new_head: request.new_head.to_string(),
            expected_ref: request.expected_ref.as_ref().map(expected_ref),
            closure: request
                .closure
                .iter()
                .map(|claim| proto::ObjectClaim {
                    digest: claim.digest.to_string(),
                    size: claim.size,
                })
                .collect(),
            request_id: request.request_id.clone(),
        };
        let answer = self
            .channel
            .call("NegotiatePush", client.negotiate_push(wire))
            .map_err(|status| self.refused(status))?;
        self.remember_compression(&answer.compression);
        Ok(NegotiatePushResponse {
            missing: parse_digests(answer.missing)?,
            max_batch_bytes: answer.max_batch_bytes,
            max_batch_objects: answer.max_batch_objects,
            compression: (!answer.compression.is_empty()).then_some(answer.compression),
            transfer_id: transfer_id(&answer.transfer_id)?,
            reservation: answer.reservation,
            expiry: answer.expiry,
        })
    }

    fn upload(&self, request: &UploadObjectsRequest) -> Result<UploadObjectsResponse, String> {
        let (zone, ledger) = self.bound()?;
        let mut client = self.store();
        let (objects, compression) = match &*self.compression.borrow() {
            Some(algorithm) => (
                request
                    .objects
                    .iter()
                    .map(|o| compress::deflate(o))
                    .collect(),
                algorithm.clone(),
            ),
            None => (request.objects.clone(), String::new()),
        };
        let wire = proto::UploadObjectsRequest {
            zone: zone.to_string(),
            ledger: ledger.to_string(),
            objects,
            compression,
            transfer_id: request.transfer_id.to_vec(),
        };
        let answer = self
            .channel
            .call("UploadObjects", client.upload_objects(wire))
            .map_err(|status| self.refused(status))?;
        Ok(UploadObjectsResponse {
            received: parse_digests(answer.received)?,
            remaining: answer.remaining,
        })
    }

    fn commit_push(&self, request: &CommitPushRequest) -> Result<CommitPushResponse, String> {
        let (zone, ledger) = self.bound()?;
        let mut client = self.store();
        let wire = proto::CommitPushRequest {
            zone: zone.to_string(),
            ledger: ledger.to_string(),
            r#ref: request.r#ref.clone(),
            new_head: request.new_head.to_string(),
            expected_ref: request.expected_ref.as_ref().map(expected_ref),
            transfer_id: request.transfer_id.to_vec(),
            request_id: request.request_id.clone(),
        };
        let answer = self
            .channel
            .call("CommitPush", client.commit_push(wire))
            .map_err(|status| self.refused(status))?;
        Ok(CommitPushResponse {
            head: parse_digest(&answer.head)?,
            counter: answer.counter,
            statement: answer.statement,
            ref_digest: parse_digest(&answer.ref_digest)?,
        })
    }

    fn negotiate_pull(
        &self,
        request: &NegotiatePullRequest,
    ) -> Result<NegotiatePullResponse, String> {
        let (zone, ledger) = self.bound()?;
        let mut client = self.store();
        let wire = proto::NegotiatePullRequest {
            zone: zone.to_string(),
            ledger: ledger.to_string(),
            r#ref: request.r#ref.clone(),
            at: request
                .at
                .as_ref()
                .map(|digest| digest.to_string())
                .unwrap_or_default(),
            have: request
                .have
                .iter()
                .map(|digest| digest.to_string())
                .collect(),
            checkpoint: request.checkpoint.as_ref().map(expected_ref),
        };
        let answer = self
            .channel
            .call("NegotiatePull", client.negotiate_pull(wire))
            .map_err(|status| self.refused(status))?;
        self.remember_compression(&answer.compression);
        Ok(NegotiatePullResponse {
            head: parse_digest(&answer.head)?,
            counter: answer.counter,
            statement: answer.statement,
            missing: parse_digests(answer.missing)?,
            max_batch_bytes: answer.max_batch_bytes,
            max_batch_objects: answer.max_batch_objects,
            compression: (!answer.compression.is_empty()).then_some(answer.compression),
            transfer_id: transfer_id(&answer.transfer_id)?,
            ref_digest: parse_digest(&answer.ref_digest)?,
            expiry: answer.expiry,
        })
    }

    fn fetch(&self, request: &FetchObjectsRequest) -> Result<FetchObjectsResponse, String> {
        let (zone, ledger) = self.bound()?;
        let mut client = self.store();
        let wire = proto::FetchObjectsRequest {
            zone: zone.to_string(),
            ledger: ledger.to_string(),
            digests: request
                .digests
                .iter()
                .map(|digest| digest.to_string())
                .collect(),
            accept_compression: self.compression.borrow().clone().unwrap_or_default(),
            transfer_id: request.transfer_id.to_vec(),
        };
        let mut answer = self
            .channel
            .call("FetchObjects", client.fetch_objects(wire))
            .map_err(|status| self.refused(status))?;
        if !answer.compression.is_empty() {
            if answer.compression != compress::DEFLATE {
                return Err(format!(
                    "the server compressed with `{}`, which was not asked for",
                    answer.compression
                ));
            }
            answer.objects = answer
                .objects
                .iter()
                .map(|bytes| compress::inflate(bytes, limits::MAX_OBJECT_BYTES))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| format!("a fetched object does not decompress: {error}"))?;
        }
        Ok(FetchObjectsResponse {
            objects: answer.objects,
            compression: None,
            expiry: answer.expiry,
        })
    }
}

#[cfg(feature = "pdp")]
/// The data plane's decision endpoint over gRPC.
///
/// It lives beside the channel because that is where the runtime, the TLS
/// material and the narration already are; what a payload *means* lives in
/// [`crate::pdp`], with the trait both transports implement. So this file
/// carries the RPCs and nothing about the contract.
pub struct GrpcPdp(GrpcChannel);

#[cfg(feature = "pdp")]
impl GrpcPdp {
    /// Connects to `grpc://host:port` or `grpcs://host:port`.
    pub fn connect(
        url: &str,
        tls: &TlsOptions,
        narrator: Box<dyn Narrator>,
    ) -> Result<Self, String> {
        Ok(Self(GrpcChannel::connect(url, tls, narrator)?))
    }

    fn client(&self) -> pdp::policy_decision_point_client::PolicyDecisionPointClient<AuthChannel> {
        pdp::policy_decision_point_client::PolicyDecisionPointClient::new(self.0.channel.clone())
    }
}

#[cfg(feature = "pdp")]
impl crate::pdp::Pdp for GrpcPdp {
    fn evaluate(&self, payload: &serde_json::Value) -> Result<serde_json::Value, CatalogFailure> {
        let mut client = self.client();
        // Refused here rather than carried across as less than it says: a payload this transport
        // cannot represent is a bad request, and the caller hears the same thing HTTP tells them.
        // The code is the contract's own — `field_removed` for a field this contract retired,
        // `payload_malformed` for a body its types would not read — so a caller switching on it
        // hears the same word whichever transport carried the request. A field the generated
        // message has no tag for would otherwise be *dropped* here and the plane would answer a
        // request it never saw the whole of.
        let request = request_of(payload).map_err(|why| CatalogFailure {
            class: "validation".to_owned(),
            reason: why.code.to_owned(),
            detail: why.message,
            usage: true,
        })?;
        // The boxcarred RPC when the caller boxcarred, the single one otherwise — the same rule
        // the HTTP client applies to its two paths, and for the same reasons. The server answers
        // both with one handler today, so the verdict does not depend on this; what does is
        // everything *around* it: which RPC a capture shows, which method a metric counts, and
        // which method a future per-method authorization or rate limit is written against. A
        // client that always said `EvaluateMany` would make a single check indistinguishable from
        // a batch of one in every one of those.
        let boxcarred = payload
            .get("evaluations")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|evaluations| !evaluations.is_empty());
        let answer = if boxcarred {
            self.0
                .call("EvaluateMany", client.evaluate_many(request))
                .map_err(failure_of)?
        } else {
            self.0
                .call("Evaluate", client.evaluate(request))
                .map_err(failure_of)?
        };

        Ok(answer_of(answer))
    }

    /// What `permguard.api.pdp.native.v1` offers here, shaped exactly as the HTTP document — so a caller
    /// reading it cannot tell which transport fetched it.
    fn configuration(&self) -> Result<serde_json::Value, CatalogFailure> {
        let mut client = self.client();
        let answer = self
            .0
            .call(
                "GetConfiguration",
                client.get_configuration(pdp::GetConfigurationRequest {}),
            )
            .map_err(failure_of)?;
        let endpoints = answer.endpoints.unwrap_or_default();
        let scope = answer.store_scope.unwrap_or_default();

        let mut document = serde_json::json!({
            "interface": answer.r#interface,
            "pdp": answer.pdp,
            "endpoints": {
                "evaluation": endpoints.evaluation,
                "evaluations": endpoints.evaluations,
            },
            "capabilities": answer.capabilities,
            "store_scope": {
                "in": scope.r#in,
                "zone": scope.zone,
                "ledger": scope.ledger,
                "profile": scope.profile,
            },
        });
        header_json(
            &mut document,
            answer.version,
            answer.component,
            answer.state,
            answer.stage,
            answer.sunset,
            answer.limits,
        );
        // The closed `response_signing` object as the HTTP document writes it (WP-6.6b): the two
        // numbers only when signing is offered.
        if let (Some(object), Some(signing)) = (document.as_object_mut(), answer.response_signing) {
            let state = if signing.state == "optional" {
                serde_json::json!({
                    "state": signing.state,
                    "validity_seconds": signing.validity_seconds,
                    "clock_skew_seconds": signing.clock_skew_seconds,
                })
            } else {
                serde_json::json!({ "state": signing.state })
            };
            object.insert("response_signing".to_owned(), state);
        }
        Ok(document)
    }
}

#[cfg(any(feature = "pdp", feature = "temporal"))]
/// The common header a gRPC configuration answer carries, as the HTTP document spells it
/// (WP-7.4a): `sunset` only when there is one, `limits` by name.
pub(crate) fn header_json(
    document: &mut serde_json::Value,
    version: String,
    component: String,
    state: String,
    stage: String,
    sunset: Option<String>,
    limits: std::collections::HashMap<String, u64>,
) {
    let Some(object) = document.as_object_mut() else {
        return;
    };
    object.insert("version".to_owned(), version.into());
    object.insert("component".to_owned(), component.into());
    object.insert("state".to_owned(), state.into());
    object.insert("stage".to_owned(), stage.into());
    if let Some(sunset) = sunset {
        object.insert("sunset".to_owned(), sunset.into());
    }
    object.insert(
        "limits".to_owned(),
        limits
            .into_iter()
            .map(|(name, value)| (name, serde_json::Value::from(value)))
            .collect::<serde_json::Map<_, _>>()
            .into(),
    );
}

#[cfg(feature = "pdp")]
/// The proto request a JSON payload means, **or a refusal**.
///
/// # One validation, not two
///
/// The payload is first read into `permguard_language_core::request::CheckRequest` — **the very type
/// the data plane deserializes an HTTP body into** — and only then mapped onto the generated
/// message. That ordering is the whole point. This function used to walk the JSON itself, and a
/// hand-written walk is partial by construction: it answered a payload it could not represent by
/// dropping the part it could not, and it drifted from the HTTP reading every time either side
/// gained a field. `context` that was not an object became no context; `evaluations: null` became
/// no evaluations; an unknown `evaluations_semantic` became the default. Each of those was a
/// request refused on one transport and quietly answered against less than it said on the other,
/// which is the contract differing by transport rather than the transport differing.
///
/// What remains here is the one thing serde cannot know: proto carries a single IEEE-754 double,
/// so an integer past 2^53 cannot cross and come back as itself.
fn request_of(
    payload: &serde_json::Value,
) -> Result<pdp::EvaluateRequest, permguard_language_core::Malformed> {
    let request: permguard_language_core::CheckRequest = serde_json::from_value(payload.clone())
        .map_err(|error| permguard_language_core::Malformed {
            code: permguard_core::codes::notp::PAYLOAD_MALFORMED,
            message: error.to_string(),
        })?;
    // Carried with its own code, not flattened into one. A caller that switches on `field_removed`
    // over HTTP switches on `field_removed` over gRPC: a structured refusal whose code depended on
    // the transport would be two contracts with one name.
    request.removed()?;

    // `to_proto` fails only on a number the transport cannot carry exactly: refused with the
    // code both servers answer for it (WP-7.5b, IFACE-06), so the client says what REST says.
    to_proto(&request).map_err(|message| permguard_language_core::Malformed {
        code: permguard_core::codes::notp::VALUE_UNREPRESENTABLE,
        message,
    })
}

#[cfg(feature = "pdp")]
/// The generated message a contract request means. Total, and fallible only on numbers.
fn to_proto(
    request: &permguard_language_core::CheckRequest,
) -> Result<pdp::EvaluateRequest, String> {
    Ok(pdp::EvaluateRequest {
        tenant: text(&request.tenant),
        zone: text(&request.zone),
        ledger: text(&request.ledger),
        // Sent as stated, even empty, for the plane to refuse naming the ledger's (BUG-0012).
        profile: request.profile.clone(),
        subject: entity_of(request.subject.as_ref())?,
        resource: entity_of(request.resource.as_ref())?,
        action: action_of(request.action.as_ref())?,
        context: structure(request.context.as_ref())?,
        principal: entity_of(request.principal.as_ref())?,
        partition_inputs: inputs_of(&request.partition_inputs)?,
        evaluations: request
            .evaluations
            .iter()
            .map(evaluation_of)
            .collect::<Result<Vec<pdp::Evaluation>, String>>()?,
        evaluations_semantic: semantic_of(request),
        request_id: text(&request.request_id),
        // Present when the request names one, empty included: refused as over REST (BUG-0209).
        request_nonce: request.request_nonce.clone(),
    })
}

#[cfg(any(feature = "pdp", feature = "temporal"))]
/// An absent string is an empty one: proto3 has no other way to say it, and the contract's
/// "absent" and "empty" mean the same thing for a name nobody wrote.
fn text(value: &Option<String>) -> String {
    value.clone().unwrap_or_default()
}

#[cfg(any(feature = "pdp", feature = "temporal"))]
/// One JSON value, as proto carries values.
///
/// proto has one number type, an IEEE-754 double. Past 2^53 a double no longer counts one at a
/// time, so an integer beyond it cannot cross and come back as itself — refused rather than
/// rounded, because a number a policy compares against is not a number to approximate.
fn proto_value(value: &serde_json::Value) -> Result<prost_types::Value, String> {
    use prost_types::value::Kind;

    let kind = match value {
        serde_json::Value::Null => Kind::NullValue(0),
        serde_json::Value::Bool(held) => Kind::BoolValue(*held),
        serde_json::Value::Number(held) => {
            // Checked on the integer, not on the double: converting first is what loses the
            // information the check is for — 2^53+1 becomes 2^53 on the way, and a test of the
            // result would say it fits.
            const EXACT: u64 = 9_007_199_254_740_992; // 2^53
            let beyond = match (held.as_i64(), held.as_u64()) {
                (Some(value), _) => value.unsigned_abs() > EXACT,
                (None, Some(value)) => value > EXACT,
                // Not an integer at all: a double either way, and it crosses as itself.
                (None, None) => false,
            };
            if beyond {
                return Err(format!(
                    "`{held}` is beyond the largest integer this transport represents exactly \
                     (2^53): it would arrive as a different number"
                ));
            }

            Kind::NumberValue(
                held.as_f64()
                    .ok_or_else(|| format!("`{held}` is not a number this transport carries"))?,
            )
        }
        serde_json::Value::String(held) => Kind::StringValue(held.clone()),
        serde_json::Value::Array(items) => Kind::ListValue(prost_types::ListValue {
            values: items
                .iter()
                .map(proto_value)
                .collect::<Result<Vec<prost_types::Value>, String>>()?,
        }),
        serde_json::Value::Object(held) => Kind::StructValue(prost_types::Struct {
            fields: held
                .iter()
                .map(|(key, value)| Ok((key.clone(), proto_value(value)?)))
                .collect::<Result<_, String>>()?,
        }),
    };

    Ok(prost_types::Value { kind: Some(kind) })
}

#[cfg(any(feature = "pdp", feature = "temporal"))]
pub(crate) fn structure(
    map: Option<&serde_json::Map<String, serde_json::Value>>,
) -> Result<Option<prost_types::Struct>, String> {
    let Some(map) = map else {
        return Ok(None);
    };

    Ok(Some(prost_types::Struct {
        fields: map
            .iter()
            .map(|(key, value)| Ok((key.clone(), proto_value(value)?)))
            .collect::<Result<_, String>>()?,
    }))
}

#[cfg(feature = "pdp")]
fn entity_of(
    entity: Option<&permguard_language_core::request::EntityBody>,
) -> Result<Option<pdp::Entity>, String> {
    let Some(entity) = entity else {
        return Ok(None);
    };

    Ok(Some(pdp::Entity {
        r#type: text(&entity.kind),
        id: text(&entity.id),
        properties: structure(entity.properties.as_ref())?,
    }))
}

#[cfg(feature = "pdp")]
fn action_of(
    action: Option<&permguard_language_core::request::ActionBody>,
) -> Result<Option<pdp::Action>, String> {
    let Some(action) = action else {
        return Ok(None);
    };

    Ok(Some(pdp::Action {
        name: text(&action.name),
        properties: structure(action.properties.as_ref())?,
    }))
}

#[cfg(feature = "pdp")]
/// The partition inputs, by the name each is addressed to.
///
/// Carried whole, because a transport that dropped one would change which world a partition
/// decides against — the same request answered differently depending on how it travelled.
fn inputs_of(
    inputs: &std::collections::BTreeMap<String, permguard_language_core::PartitionInputBody>,
) -> Result<std::collections::HashMap<String, pdp::PartitionInput>, String> {
    inputs
        .iter()
        .map(|(name, held)| {
            Ok((
                name.clone(),
                pdp::PartitionInput {
                    r#type: text(&held.kind),
                    data: held.data.as_ref().map(proto_value).transpose()?,
                },
            ))
        })
        .collect()
}

#[cfg(feature = "pdp")]
fn evaluation_of(
    evaluation: &permguard_language_core::request::EvaluationBody,
) -> Result<pdp::Evaluation, String> {
    Ok(pdp::Evaluation {
        subject: entity_of(evaluation.subject.as_ref())?,
        resource: entity_of(evaluation.resource.as_ref())?,
        action: action_of(evaluation.action.as_ref())?,
        context: structure(evaluation.context.as_ref())?,
        // Wrapped, so that "states none" survives the trip. An evaluation carrying `{}` replaces
        // the request's defaults with nothing; one carrying no inputs at all inherits them. A
        // bare map cannot tell those apart, and the plane read `{}` as "inherit".
        partition_inputs: match &evaluation.partition_inputs {
            Some(inputs) => Some(pdp::PartitionInputs {
                inputs: inputs_of(inputs)?,
            }),
            None => None,
        },
        request_id: evaluation.request_id.clone(),
    })
}

#[cfg(feature = "pdp")]
fn semantic_of(request: &permguard_language_core::CheckRequest) -> i32 {
    match request
        .options
        .as_ref()
        .and_then(|options| options.evaluations_semantic)
    {
        Some(permguard_language_core::Semantic::DenyOnFirstDeny) => {
            pdp::EvaluationsSemantic::DenyOnFirstDeny as i32
        }
        Some(permguard_language_core::Semantic::PermitOnFirstPermit) => {
            pdp::EvaluationsSemantic::PermitOnFirstPermit as i32
        }
        Some(permguard_language_core::Semantic::ExecuteAll) => {
            pdp::EvaluationsSemantic::ExecuteAll as i32
        }
        // Absent, which the server reads as the default. An unknown spelling never reaches here:
        // the contract's own enum refused it while the payload was being read.
        None => pdp::EvaluationsSemantic::Unspecified as i32,
    }
}

#[cfg(feature = "pdp")]
/// The answer, back as the profile's JSON — so a caller cannot tell which
/// transport carried it, and `-o json` prints the server's decision rather
/// than this client's idea of it.
fn answer_of(answer: pdp::EvaluateResponse) -> serde_json::Value {
    use serde_json::{Map, Value};

    let mut object = Map::new();
    object.insert("decision".to_owned(), Value::Bool(answer.decision));
    if !answer.request_id.is_empty() {
        object.insert("request_id".to_owned(), Value::String(answer.request_id));
    }
    if let Some(context) = answer.context {
        object.insert("context".to_owned(), context_of(context));
    }
    if !answer.evaluations.is_empty() {
        object.insert(
            "evaluations".to_owned(),
            Value::Array(
                answer
                    .evaluations
                    .into_iter()
                    .map(|decision| {
                        let mut entry = Map::new();
                        entry.insert("decision".to_owned(), Value::Bool(decision.decision));
                        if !decision.request_id.is_empty() {
                            entry.insert(
                                "request_id".to_owned(),
                                Value::String(decision.request_id),
                            );
                        }
                        if let Some(context) = decision.context {
                            entry.insert("context".to_owned(), context_of(context));
                        }

                        Value::Object(entry)
                    })
                    .collect(),
            ),
        );
    }

    // The signed response, as the REST answer carries it (WP-6.6b).
    if let Some(attestation) = answer.attestation {
        object.insert(
            "attestation".to_owned(),
            serde_json::json!({
                "protected": attestation.protected,
                "payload": attestation.payload,
                "signature": attestation.signature,
            }),
        );
    }

    Value::Object(object)
}

#[cfg(feature = "pdp")]
fn context_of(context: pdp::DecisionContext) -> serde_json::Value {
    use serde_json::{Map, Value};

    let mut object = Map::new();
    if !context.id.is_empty() {
        object.insert("id".to_owned(), Value::String(context.id));
    }
    for (name, reason) in [
        ("reason_admin", context.reason_admin),
        ("reason_user", context.reason_user),
    ] {
        if let Some(reason) = reason {
            object.insert(
                name.to_owned(),
                serde_json::json!({"code": reason.code, "message": reason.message}),
            );
        }
    }
    if !context.policies.is_empty() {
        object.insert(
            "policies".to_owned(),
            Value::Array(context.policies.into_iter().map(Value::String).collect()),
        );
    }
    if !context.absent_inputs.is_empty() {
        object.insert(
            "absent_inputs".to_owned(),
            Value::Array(
                context
                    .absent_inputs
                    .into_iter()
                    .map(Value::String)
                    .collect(),
            ),
        );
    }
    // The evidence object as the REST answer writes it: every member, `null` where it names
    // nothing (WP-6.6).
    if let Some(evidence) = context.evidence {
        object.insert(
            "evidence".to_owned(),
            serde_json::json!({
                "mode": evidence.mode,
                "status": evidence.status,
                "record_id": evidence.record_id,
                "position": evidence.position.map(|position| serde_json::json!({
                    "host_id": position.host_id,
                    "run": position.run,
                    "sequence": position.sequence,
                })),
            }),
        );
    }

    Value::Object(object)
}

#[cfg(test)]
mod request_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]

    use super::*;
    use serde_json::json;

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
                    .discovery()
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

    fn payload(extra: serde_json::Value) -> serde_json::Value {
        let mut body = json!({
            "zone": "z", "ledger": "l",
            "subject": {"type": "User", "id": "alice"},
            "resource": {"type": "Document", "id": "budget"},
            "action": {"name": "read"}
        });
        for (key, value) in extra.as_object().expect("an object") {
            body[key] = value.clone();
        }

        body
    }

    /// proto carries one number type, an IEEE-754 double. Up to 2^53 a double counts one at a
    /// time; past it, it does not — so an integer beyond that cannot cross and come back as
    /// itself. Refused, rather than arriving at a policy as a different number.
    #[test]
    fn an_integer_this_transport_cannot_carry_exactly_is_refused() {
        const EXACT: i64 = 9_007_199_254_740_992; // 2^53

        for carried in [0, 1, -1, 42, EXACT - 1, EXACT, -EXACT] {
            let request = request_of(&payload(json!({"context": {"n": carried}})))
                .unwrap_or_else(|why| panic!("{carried} must cross: {why}"));
            let held = request
                .context
                .expect("a context")
                .fields
                .remove("n")
                .expect("the number");
            match held.kind {
                Some(prost_types::value::Kind::NumberValue(value)) => {
                    assert_eq!(value as i64, carried, "{carried} changed on the way")
                }
                other => panic!("{carried} became {other:?}"),
            }
        }

        for refused in [EXACT + 1, i64::MAX, i64::MIN] {
            let why = request_of(&payload(json!({"context": {"n": refused}})))
                .expect_err("{refused} cannot cross exactly");
            assert!(why.message.contains("2^53"), "{refused}: {}", why.message);
            // The code both servers answer for it (WP-7.5b), never a generic malformed payload.
            assert_eq!(why.code, permguard_core::codes::notp::VALUE_UNREPRESENTABLE);
        }

        // `u64::MAX` and 2^64 are the pair that used to slip through: `u64::MAX as f64` rounds up
        // to 2^64, so a bound written that way accepted 2^64 and the cast saturated it back.
        let big = serde_json::Number::from(u64::MAX);
        let why = request_of(&payload(json!({"context": {"n": big}})))
            .expect_err("u64::MAX cannot cross exactly");
        assert!(why.message.contains("2^53"), "{}", why.message);

        // A fraction is a double either way, and crosses unchanged.
        let request = request_of(&payload(json!({"context": {"n": 1.5}}))).expect("1.5 crosses");
        assert!(request.context.is_some());
    }

    /// A shape the contract does not accept is refused, not emptied. Every one of these is
    /// refused by the HTTP binding, because both bindings now read the payload with the same
    /// type: answering any of them over gRPC against less than the caller said would be the
    /// contract differing by transport.
    #[test]
    fn a_shape_the_contract_does_not_accept_is_refused_rather_than_dropped() {
        for (what, extra) in [
            (
                "a context that is not an object",
                json!({"context": "nope"}),
            ),
            ("a subject that is not an object", json!({"subject": 7})),
            (
                "a name that is not a string",
                json!({"action": {"name": 7}}),
            ),
            ("evaluations that are not a list", json!({"evaluations": 7})),
            // `null` for a list is not an empty list. It used to become one here and was refused
            // over HTTP: serde applies a default to a *missing* field, never to a stated null.
            ("evaluations that are null", json!({"evaluations": null})),
            (
                "an evaluation that is not an object",
                json!({"evaluations": [7]}),
            ),
            ("options that are not an object", json!({"options": 7})),
            (
                "a semantic nobody defined",
                json!({"options": {"evaluations_semantic": "whatever_i_like"}}),
            ),
            (
                "a semantic that is not a string",
                json!({"options": {"evaluations_semantic": 7}}),
            ),
            (
                "properties that are not an object",
                json!({"subject": {"type": "User", "id": "a", "properties": 7}}),
            ),
            (
                "partition inputs that are not an object",
                json!({"partition_inputs": 7}),
            ),
            (
                "a partition input that is not an object",
                json!({"partition_inputs": {"p": 7}}),
            ),
            (
                "a partition input type that is not a string",
                json!({"partition_inputs": {"p": {"type": 7, "data": {}}}}),
            ),
            (
                "partition inputs that are null",
                json!({"partition_inputs": null}),
            ),
        ] {
            assert!(
                request_of(&payload(extra)).is_err(),
                "{what} was carried across as something else"
            );
        }
    }

    /// And what the contract does accept still crosses, whole and by name.
    #[test]
    fn a_request_this_transport_can_represent_crosses_whole() {
        let request = request_of(&payload(json!({
            "context": {"branch": "main"},
            "action": {"name": "release:signoff", "properties": {"risk": "high"}},
            "options": {"evaluations_semantic": "deny_on_first_deny"},
            "partition_inputs": {
                "admin-cedar": {
                    "type": "permguard.cedar.entities.v1",
                    "data": [{"uid": {"type": "Group", "id": "finance"}}]
                },
                "admin-rego": {
                    "type": "permguard.rego.data.v1",
                    "data": {"frozen_services": ["payments-api"]}
                }
            }
        })))
        .expect("every part of this is representable");

        assert_eq!(
            request.evaluations_semantic,
            pdp::EvaluationsSemantic::DenyOnFirstDeny as i32
        );
        let cedar = request
            .partition_inputs
            .get("admin-cedar")
            .expect("the store");
        assert_eq!(cedar.r#type, "permguard.cedar.entities.v1");
        assert!(matches!(
            cedar.data.as_ref().and_then(|held| held.kind.as_ref()),
            Some(prost_types::value::Kind::ListValue(_))
        ));
        let rego = request
            .partition_inputs
            .get("admin-rego")
            .expect("the document");
        assert_eq!(rego.r#type, "permguard.rego.data.v1");
        assert!(matches!(
            rego.data.as_ref().and_then(|held| held.kind.as_ref()),
            Some(prost_types::value::Kind::StructValue(_))
        ));
        assert!(request.action.expect("an action").properties.is_some());
    }

    /// The removed extension is refused **here**, with the contract's own code.
    ///
    /// It has no tag in the generated message, so a conversion that did not check would drop it
    /// and the plane would answer a request it never saw the whole of: `permit`, against an empty
    /// world, over gRPC — and `field_removed` over HTTP. Same field, same code, either way.
    #[test]
    fn the_old_entities_field_does_not_cross_this_transport_either() {
        let refused = request_of(&payload(
            json!({"entities": {"schema": "cedar", "items": []}}),
        ))
        .expect_err("the field is gone");

        assert_eq!(refused.code, "field_removed");
        assert!(
            refused.message.contains("partition_inputs"),
            "{}",
            refused.message
        );

        // And inside a boxcarred evaluation, where a per-transport check would most easily miss it.
        let refused = request_of(&payload(json!({
            "evaluations": [{"request_id": "one", "entities": {"items": []}}]
        })))
        .expect_err("the field is gone there too");
        assert_eq!(refused.code, "field_removed");
    }

    /// Boxcarred evaluations carry their own inputs across, and the three cases stay apart:
    /// stating nothing inherits, stating something replaces, and stating `{}` replaces with
    /// nothing. A bare map on the wire collapsed the last two — see the wrapper in the proto.
    #[test]
    fn a_boxcarred_evaluation_carries_its_own_inputs() {
        let request = request_of(&payload(json!({
            "partition_inputs": {"p": {"type": "permguard.rego.data.v1", "data": {"from": "top"}}},
            "evaluations": [
                {"request_id": "inherits"},
                {"request_id": "its-own",
                 "partition_inputs": {
                     "p": {"type": "permguard.rego.data.v1", "data": {"from": "the evaluation"}}
                 }},
                {"request_id": "states-none", "partition_inputs": {}}
            ]
        })))
        .expect("it is representable");

        assert!(
            request.evaluations[0].partition_inputs.is_none(),
            "an evaluation that states nothing inherits: the defaults are the request's"
        );
        assert_eq!(
            request.evaluations[1]
                .partition_inputs
                .as_ref()
                .expect("its own")
                .inputs
                .get("p")
                .expect("its own")
                .r#type,
            "permguard.rego.data.v1"
        );
        // Present with no entries: it crosses as present, because "replace the defaults with
        // nothing" is a thing a caller can mean and a bare map could not say.
        let states_none = request.evaluations[2]
            .partition_inputs
            .as_ref()
            .expect("stated, and empty");
        assert!(states_none.inputs.is_empty());
    }
}

#[cfg(test)]
mod failure_tests {
    use super::*;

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
        let failure = GrpcAdmin::failure(with(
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
        let precondition = GrpcAdmin::failure(tonic::Status::failed_precondition("x"));
        assert_eq!(
            (precondition.class.as_str(), precondition.reason.as_str()),
            ("conflict", "conflict")
        );
        let unavailable = GrpcAdmin::failure(tonic::Status::unavailable("x"));
        assert_eq!(unavailable.class, "unavailable");
        assert!(
            !unavailable.usage,
            "an unavailable server is the world's problem"
        );
        let unknown = GrpcAdmin::failure(tonic::Status::unknown("x"));
        assert_eq!(unknown.class, "internal");
    }
}
