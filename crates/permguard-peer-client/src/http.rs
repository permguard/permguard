// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The smallest HTTP client that can ask a Permguard plane what it is.
//!
//! Deliberately not a dependency: one `GET` against an endpoint an operator typed, over a
//! connection that is closed immediately afterwards. What matters is not the feature set but that
//! every way it can fail is a value the caller can act on — a report has to say *why* a plane did
//! not answer, and "connection refused" and "timed out" send an operator to different places.
//!
//! # TLS is the same request over a different stream
//!
//! An `https://` endpoint gets a handshake and then the identical exchange. The handshake is
//! completed before the request is written, so a certificate that is refused is reported as a
//! handshake failure rather than as a strange read error halfway through a response.
//!
//! # Every wait is bounded
//!
//! Connect, write and read each carry the deadline. A stated timeout that only covers reading is
//! worse than no timeout: an endpoint that accepts nothing and answers nothing — a dropped packet, a
//! firewall that blackholes — would hang for as long as the operating system feels like retrying,
//! which is measured in minutes.
//!
//! Each address the host resolves to gets the timeout to accept a connection; once one has, the
//! timeout is a deadline for the whole exchange on it, the TLS handshake, the request and every
//! read of the answer together (req5 P3). A bound per read alone let a peer that sends a byte
//! every few seconds hold one call for hours; past the deadline the call fails as a timeout.

use std::fmt;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::{ClientConfig, ClientConnection, StreamOwned};

use crate::endpoint::Endpoint;
use crate::tls::{self, TlsOptions};

/// What an endpoint answered, bytes untouched.
pub struct RawResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// What an endpoint answered.
pub struct Response {
    /// The HTTP status code.
    pub status: u16,
    /// The response body.
    pub body: String,
}

/// Every way asking an endpoint can fail.
///
/// Each variant carries a stable [`reason`](Error::reason) code as well as a sentence for a person.
/// The sentence is free to be reworded; the code is an interface, and a runbook that branches on
/// "the service is not running" versus "the service is not answering" reads the code.
#[derive(Debug)]
pub enum Error {
    /// The client side of TLS is misconfigured.
    Tls { source: tls::Error },
    /// The endpoint refused the handshake, or is not who it says it is.
    Handshake { address: String, detail: String },
    /// The endpoint demands a client certificate, and none was presented.
    ClientCertificateRequired { address: String },
    /// The server's certificate does not name the identifier expected (`TlsOptions::expect_identifier`):
    /// another Plane answered, refused in the handshake before anything was sent.
    IdentityMismatch { address: String, detail: String },
    /// The endpoint has no host, or no name that resolves.
    Resolve { address: String, source: io::Error },
    /// Nothing is listening: the port refused the connection.
    Refused { address: String },
    /// The endpoint neither answered nor refused within the deadline.
    Timeout { address: String, after: Duration },
    /// The connection could not be established, for some other reason.
    Connect { address: String, source: io::Error },
    /// The connection was established and then failed.
    Transport { source: io::Error },
    /// The endpoint closed the connection before answering, and said nothing more: over TLS, what
    /// a listener that requires a client certificate does when none is presented and its alert is
    /// lost with the connection.
    Closed {
        address: String,
        tls: bool,
        source: io::Error,
    },
    /// Something answered with TLS where plain HTTP was asked for.
    PlaintextToTls { endpoint: String },
    /// Something answered in plain HTTP where TLS was asked for (BUG-0253).
    TlsToPlaintext { endpoint: String },
    /// Something answered, but not with HTTP.
    Malformed { endpoint: String, detail: String },
    /// The client's credential gave nothing to send: no token, or no proof, with the code the
    /// Authority Plane or the client's own check gave.
    Credential { failure: crate::failure::Failure },
}

impl Error {
    /// The stable code for this failure.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Tls { source } => source.reason(),
            Self::Handshake { .. } => permguard_core::codes::client::TLS_HANDSHAKE_FAILED,
            Self::IdentityMismatch { .. } => permguard_core::codes::client::IDENTITY_MISMATCH,
            Self::ClientCertificateRequired { .. } => {
                permguard_core::codes::client::TLS_CLIENT_CERTIFICATE_REQUIRED
            }
            Self::Resolve { .. } => permguard_core::codes::client::RESOLVE_FAILED,
            Self::Refused { .. } => permguard_core::codes::client::CONNECTION_REFUSED,
            Self::Timeout { .. } => permguard_core::codes::client::TIMEOUT,
            Self::Connect { .. } => permguard_core::codes::client::CONNECT_FAILED,
            Self::Transport { .. } | Self::Closed { .. } => {
                permguard_core::codes::client::TRANSPORT_FAILED
            }
            Self::PlaintextToTls { .. } => permguard_core::codes::client::TLS_EXPECTED,
            Self::TlsToPlaintext { .. } => permguard_core::codes::client::PLAINTEXT_EXPECTED,
            Self::Malformed { .. } => permguard_core::codes::client::MALFORMED_RESPONSE,
            Self::Credential { .. } => permguard_core::codes::common::UNAUTHENTICATED,
        }
    }

    /// Whether the operator has to fix this (DEC-0008 option A, BUG-0050): the client's TLS
    /// material, a certificate either side refused at the handshake, or a scheme that does not
    /// match the listener. Retrying changes none of them, so none is reported as the world's: the
    /// rest, a listener that did not answer, is.
    pub fn usage(&self) -> bool {
        matches!(
            self,
            Self::Tls { .. }
                | Self::Handshake { .. }
                | Self::IdentityMismatch { .. }
                | Self::ClientCertificateRequired { .. }
                | Self::PlaintextToTls { .. }
                | Self::TlsToPlaintext { .. }
        )
    }

    /// This failure as every client reports a transport failure: `validation` when the operator
    /// has to fix it, `unavailable` otherwise.
    pub fn failure(&self) -> crate::failure::Failure {
        if let Self::Credential { failure } = self {
            return failure.clone();
        }
        crate::failure::Failure {
            class: if self.usage() {
                "validation"
            } else {
                "unavailable"
            }
            .to_owned(),
            reason: self.reason().to_owned(),
            detail: self.to_string(),
            usage: self.usage(),
        }
    }

    /// How a narrated exchange spells this failure: the stable code, where an answer would have
    /// carried its status.
    ///
    /// The same slot a `200` occupies, so a `-v` transcript reads as one column of outcomes rather
    /// than as two vocabularies an operator has to hold at once.
    pub fn outcome(&self) -> String {
        self.reason().to_owned()
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tls { source } => write!(f, "{source}"),
            Self::Handshake { address, detail } => {
                write!(f, "the TLS handshake with `{address}` failed: {detail}")
            }
            Self::IdentityMismatch { address, detail } => {
                write!(f, "`{address}` is refused, nothing was sent: {detail}")
            }
            Self::ClientCertificateRequired { address } => write!(
                f,
                "`{address}` requires a client certificate: pass --credential-cert and --credential-key"
            ),
            Self::Resolve { address, source } => write!(f, "resolving `{address}`: {source}"),
            Self::Refused { address } => {
                write!(f, "nothing is listening on `{address}`: connection refused")
            }
            Self::Timeout { address, after } => write!(
                f,
                "`{address}` did not answer within {}s",
                after.as_secs_f32()
            ),
            Self::Connect { address, source } => write!(f, "connecting to `{address}`: {source}"),
            Self::Transport { source } => write!(f, "the connection failed: {source}"),
            Self::Closed {
                address,
                tls: true,
                source,
            } => write!(
                f,
                "`{address}` closed the connection before answering ({source}): a listener that \
                 requires a client certificate does so when none is presented — pass \
                 --credential-cert and --credential-key if it does"
            ),
            Self::Closed {
                address, source, ..
            } => write!(
                f,
                "`{address}` closed the connection before answering: {source}"
            ),
            Self::PlaintextToTls { endpoint } => write!(
                f,
                "`{endpoint}` answered with TLS, not plain HTTP: reach it as {}:// instead",
                if endpoint.starts_with("grpc://") {
                    "grpcs"
                } else {
                    "https"
                }
            ),
            Self::TlsToPlaintext { endpoint } => write!(
                f,
                "`{endpoint}` answered in plain HTTP, not TLS: reach it as {}:// instead",
                if endpoint.starts_with("grpcs://") {
                    "grpc"
                } else {
                    "http"
                }
            ),
            Self::Malformed { endpoint, detail } => {
                write!(f, "`{endpoint}` did not answer with HTTP: {detail}")
            }
            Self::Credential { failure } => write!(f, "{}", failure.detail),
        }
    }
}

impl std::error::Error for Error {}

/// What a request is made with: the deadline, and the TLS material if any is needed.
pub struct Client {
    timeout: Duration,
    tls: TlsOptions,
    /// Built once, because reading the material and parsing it is per-process work, not per-request.
    config: Option<Arc<ClientConfig>>,
    /// The `Authorization` header line the operator's token makes, when there is one (TC-1).
    /// The one copy outside a `Secret`: `Client` is not `Debug`, and must not become so
    /// without masking this.
    authorization: String,
    /// Told once per JSON exchange. Silent unless a caller asks — the CLI's
    /// `-v` — so every surface riding this client narrates the same way
    /// instead of each command growing (or forgetting) its own.
    narrator: Box<dyn crate::narrate::Narrator>,
    /// The most bytes one answer may carry: [`crate::MAX_RESPONSE_BYTES`] unless the caller
    /// bounds it lower ([`Client::background`]).
    max_response: u64,
}

impl Client {
    /// Prepares a client, reading TLS material only if a TLS endpoint will actually be reached.
    ///
    /// Material is read eagerly, before any request: a missing certificate file is a mistake in what
    /// the operator typed, and reporting it as one failed endpoint among several would bury it.
    pub fn new(timeout: Duration, tls: TlsOptions, needs_tls: bool) -> Result<Self, Error> {
        tls.token_allowed(needs_tls).map_err(|detail| Error::Tls {
            source: crate::tls::Error::Config { detail },
        })?;
        let config = if needs_tls {
            Some(
                tls.client_config()
                    .map_err(|source| Error::Tls { source })?,
            )
        } else {
            None
        };

        let authorization = tls
            .bearer()
            .map_err(|detail| Error::Tls {
                source: crate::tls::Error::Config { detail },
            })?
            .map(|value| format!("Authorization: {value}\r\n"))
            .unwrap_or_default();

        Ok(Self {
            timeout,
            tls,
            config,
            authorization,
            narrator: Box::new(crate::narrate::Silent),
            max_response: crate::MAX_RESPONSE_BYTES,
        })
    }

    /// A client for one of a Host's own background exchanges, which take at most
    /// [`crate::MAX_BACKGROUND_RESPONSE_BYTES`] in an answer (req5 P3): the revocations watch,
    /// the registration, report and audit-ship pass, and every delivery at a shared Plane.
    pub fn background(timeout: Duration, tls: TlsOptions, needs_tls: bool) -> Result<Self, Error> {
        let mut client = Self::new(timeout, tls, needs_tls)?;
        client.max_response = crate::MAX_BACKGROUND_RESPONSE_BYTES;
        Ok(client)
    }

    /// Sends `value` as the `Authorization` header instead of the bearer the TLS options carry:
    /// a client's own proof at a token endpoint (TC-7). Refused over a connection in the clear,
    /// or when the value could break out of its header.
    pub fn with_authorization(mut self, value: &str, needs_tls: bool) -> Result<Self, Error> {
        let config = |detail: &str| Error::Tls {
            source: crate::tls::Error::Config {
                detail: detail.to_owned(),
            },
        };
        if !needs_tls {
            return Err(config(
                "a client's proof is sent only over verified TLS: use https://",
            ));
        }
        if self.tls.skip_verify {
            return Err(config(
                "a client's proof is sent only over verified TLS: --tls-skip-verify would hand it \
                 to whoever answered",
            ));
        }
        if value.is_empty() || !value.bytes().all(|byte| (0x20..0x7f).contains(&byte)) {
            return Err(config("the proof is not one printable header value"));
        }
        self.authorization = format!("Authorization: {value}\r\n");
        Ok(self)
    }

    /// The same client, narrating each exchange to `narrator`.
    pub fn with_narrator(mut self, narrator: Box<dyn crate::narrate::Narrator>) -> Self {
        self.narrator = narrator;

        self
    }

    /// Asks one endpoint for one path, and closes the connection.
    pub fn get(&self, endpoint: &Endpoint, path: &str) -> Result<Response, Error> {
        self.request(endpoint, "GET", path, None)
    }

    /// Sends one request with a method and, when there is one, a JSON body.
    ///
    /// Still the smallest client that can do the job: one exchange, `Connection: close`, every wait
    /// bounded. The body is always JSON because that is the only thing these APIs speak.
    pub fn request(
        &self,
        endpoint: &Endpoint,
        method: &str,
        path: &str,
        body: Option<&str>,
    ) -> Result<Response, Error> {
        self.request_keyed(endpoint, method, path, body, "")
    }

    /// The same, a change that names `idempotency_key` in its `Idempotency-Key` header, none when
    /// empty (`req1-iam-community.md` Management APIs, Retry): sent again after a timeout, it is
    /// applied once.
    pub fn request_keyed(
        &self,
        endpoint: &Endpoint,
        method: &str,
        path: &str,
        body: Option<&str>,
        idempotency_key: &str,
    ) -> Result<Response, Error> {
        let answered = self.exchange(endpoint, method, path, body, idempotency_key);
        // An exchange that failed is still an exchange, and it is the one an operator turns `-v` on
        // for: "refused" and "timed out" send them to different places, and the trace above this
        // line says only which endpoint was going to be tried. Narrated here rather than at each
        // failure inside, so a path added later cannot forget.
        if let Err(error) = &answered {
            self.narrator
                .exchange(method, path, body.map_or(0, str::len), &error.outcome(), 0);
        }

        answered
    }

    /// The exchange itself.
    fn exchange(
        &self,
        endpoint: &Endpoint,
        method: &str,
        path: &str,
        body: Option<&str>,
        idempotency_key: &str,
    ) -> Result<Response, Error> {
        // A key is printable text, as the server bounds it: anything else is not sent as a header.
        let mut lines = if idempotency_key.is_empty()
            || !idempotency_key
                .bytes()
                .all(|byte| (0x20..0x7f).contains(&byte))
        {
            String::new()
        } else {
            format!("Idempotency-Key: {idempotency_key}\r\n")
        };
        lines.push_str("Accept: application/json\r\n");
        if body.is_some() {
            lines.push_str("Content-Type: application/json\r\n");
        }
        let response = self.round_trip(endpoint, method, path, &lines, body.map(str::as_bytes))?;
        let parsed = parse(endpoint, &response)?;
        self.narrator.exchange(
            method,
            path,
            body.map_or(0, str::len),
            &parsed.status.to_string(),
            parsed.body.len(),
        );

        Ok(parsed)
    }

    /// Sends one request with an arbitrary content type and a binary body,
    /// answering the raw bytes — what the CBOR-speaking NOTP endpoints need.
    /// The same smallest-client discipline: one exchange, `Connection:
    /// close`, every wait bounded.
    pub fn request_raw(
        &self,
        endpoint: &Endpoint,
        method: &str,
        path: &str,
        content_type: &str,
        body: Option<&[u8]>,
    ) -> Result<RawResponse, Error> {
        let lines = if body.is_some() {
            format!("Content-Type: {content_type}\r\n")
        } else {
            String::new()
        };
        let response = self.round_trip(endpoint, method, path, &lines, body)?;
        parse_raw(endpoint, &response)
    }

    /// One request and its answer's bytes. With the client's own credential, a request whose token
    /// the server refused, `401`, revoked by a change of permissions or expired, was served nothing: the
    /// token is dropped and the request sent once more with a new one, on a new connection; a
    /// second refusal is the answer, never a loop.
    fn round_trip(
        &self,
        endpoint: &Endpoint,
        method: &str,
        path: &str,
        lines: &str,
        body: Option<&[u8]>,
    ) -> Result<Vec<u8>, Error> {
        let (response, token_refused) =
            self.round_trip_once(endpoint, method, path, lines, body)?;
        if token_refused {
            return Ok(self.round_trip_once(endpoint, method, path, lines, body)?.0);
        }
        Ok(response)
    }

    /// One request on one connection, and its answer's bytes: the client's credential, when it has
    /// one, gives what the connection shows and what each request carries (`credentials.rs`). A
    /// request with a DPoP proof and no nonce yet keeps the connection open for its answer: refused
    /// `use_dpop_nonce`, it is signed again with the nonce the answer gives and sent once more on
    /// the same connection, to the same replica; a second refusal is the answer, never a loop.
    /// Beside the answer, whether it refused a token the credential obtained, which is dropped.
    fn round_trip_once(
        &self,
        endpoint: &Endpoint,
        method: &str,
        path: &str,
        lines: &str,
        body: Option<&[u8]>,
    ) -> Result<(Vec<u8>, bool), Error> {
        // One client may serve several endpoints (`inspect`): the token goes to none in the clear.
        self.tls
            .token_allowed(endpoint.is_tls())
            .map_err(|detail| Error::Tls {
                source: crate::tls::Error::Config { detail },
            })?;
        let authorizer = self.tls.authorizer.as_ref();
        let certificate = authorizer
            .map(|authorizer| authorizer.certificate())
            .transpose()
            .map_err(|failure| Error::Credential { failure })?
            .flatten();
        let address = endpoint.authority();
        let tcp = connect(endpoint, &address, self.timeout)?;
        tcp.set_write_timeout(Some(self.timeout))
            .map_err(|source| Error::Transport { source })?;
        tcp.set_read_timeout(Some(self.timeout))
            .map_err(|source| Error::Transport { source })?;
        // From here one deadline bounds the whole exchange on this connection (req5 P3).
        let tcp = Deadlined {
            tcp,
            deadline: Instant::now() + self.timeout,
            sooner: None,
        };

        let (mut stream, listener) = self.wrap(endpoint, &address, tcp, certificate.as_ref())?;
        // What a proof's `htu` names: the URL called, without query.
        let url = format!(
            "https://{}{}",
            endpoint.authority(),
            path.split(['?', '#']).next().unwrap_or(path)
        );
        let mut nonce: Option<String> = None;
        loop {
            let mut credential = self.authorization.clone();
            let mut proving = false;
            let mut carried_token = false;
            if let Some(authorizer) = authorizer {
                for (name, value) in authorizer
                    .headers(
                        listener,
                        certificate.as_ref(),
                        method,
                        &url,
                        nonce.as_deref(),
                    )
                    .map_err(|failure| Error::Credential {
                        failure: crate::credentials::at_address(failure, &address),
                    })?
                {
                    if value.is_empty() || !value.bytes().all(|byte| (0x20..0x7f).contains(&byte)) {
                        return Err(Error::Tls {
                            source: crate::tls::Error::Config {
                                detail: format!("the {name} header is not one printable value"),
                            },
                        });
                    }
                    proving |= name.eq_ignore_ascii_case("dpop");
                    carried_token |= name.eq_ignore_ascii_case("authorization")
                        && (value.starts_with("Bearer ") || value.starts_with("DPoP "));
                    credential.push_str(&format!("{name}: {value}\r\n"));
                }
            }
            let retry = proving && nonce.is_none();
            let length = body.map_or_else(String::new, |body| {
                format!("Content-Length: {}\r\n", body.len())
            });
            let head = format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\n{credential}{lines}{length}Connection: {}\r\n\r\n",
                endpoint.host_header(),
                if retry { "keep-alive" } else { "close" }
            );
            let (response, sent) = ask(
                &mut stream,
                head,
                body.unwrap_or_default(),
                retry,
                endpoint,
                &address,
                self.timeout,
                self.max_response,
            )?;
            if response.len() as u64 > self.max_response {
                return Err(Error::Malformed {
                    endpoint: endpoint.to_string(),
                    detail: format!(
                        "its answer exceeds {} bytes, which nothing this call carries does",
                        self.max_response
                    ),
                });
            }
            if retry
                && sent
                && let Some(given) = nonce_asked(&response)
            {
                nonce = Some(given);
                continue;
            }
            let refused = status_of(&response) == Some(401);
            if let Some(authorizer) = authorizer
                && refused
            {
                authorizer.refused();
            }
            // A second nonce refusal is the answer, never a reason for a new token.
            let renew = refused && carried_token && nonce_asked(&response).is_none();
            return Ok((response, renew));
        }
    }

    /// Hands back the stream the request is written to: the socket, or TLS over it, and the
    /// listener's profile its handshake told: with the client's own credential the connection
    /// shows its credential, or no certificate, and tells whether the listener asked for one.
    fn wrap(
        &self,
        endpoint: &Endpoint,
        address: &str,
        mut tcp: Deadlined,
        certificate: Option<&Arc<crate::credentials::Certificate>>,
    ) -> Result<(Box<dyn ReadWrite>, crate::credentials::Listener), Error> {
        if !endpoint.is_tls() {
            return Ok((Box::new(tcp), crate::credentials::Listener::Tls));
        }

        let Some(config) = self.config.as_ref() else {
            // Unreachable in practice: the client is built knowing whether TLS will be needed.
            return Err(Error::Tls {
                source: tls::Error::Config {
                    detail: "this client was built without TLS".to_owned(),
                },
            });
        };
        let name = tls::server_name(self.tls.name_for(endpoint.host()))
            .map_err(|source| Error::Tls { source })?;
        // With the client's own credential, the connection shows its credential, or nothing, and
        // tells the listener's profile; otherwise the configured client certificate, if any.
        let (config, showing) =
            match &self.tls.authorizer {
                Some(_) => {
                    let (config, showing) = crate::credentials::showing(config, certificate)
                        .map_err(|detail| Error::Tls {
                            source: tls::Error::Config { detail },
                        })?;
                    (config, Some(showing))
                }
                None => (Arc::clone(config), None),
            };
        let mut connection =
            ClientConnection::new(config, name).map_err(|error| Error::Handshake {
                address: address.to_owned(),
                detail: error.to_string(),
            })?;

        // The handshake is completed here rather than lazily on first write, so that a refused
        // certificate is reported as a refused certificate.
        connection
            .complete_io(&mut tcp)
            .map_err(|error| handshake_error(endpoint, address, self.timeout, error))?;

        Ok((
            Box::new(StreamOwned::new(connection, tcp)),
            showing.map_or(crate::credentials::Listener::Tls, |showing| {
                showing.listener()
            }),
        ))
    }
}

/// A connection whose every read and write ends by one deadline, the exchange's (req5 P3): each
/// system call is given what is left of it, and none starts once it has passed, so a peer that
/// sends a byte every few seconds cannot stretch one call past it. A deadline passed is a
/// timeout, as a read that waited out its bound is.
struct Deadlined {
    tcp: TcpStream,
    deadline: Instant,
    /// An instant that ends the reads before the deadline does, while it is set.
    sooner: Option<Instant>,
}

impl Deadlined {
    /// What is left until `until`, or the timeout that ends the wait.
    fn left(until: Instant) -> io::Result<Duration> {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the exchange's deadline passed",
            ));
        }
        Ok(left)
    }
}

impl Read for Deadlined {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let left = Self::left(
            self.sooner
                .map_or(self.deadline, |sooner| sooner.min(self.deadline)),
        )?;
        // A connection its peer has reset refuses the option itself on macOS (EINVAL): the read
        // then says what happened to the connection, the failure to report, within the bound
        // set before, never longer than the whole timeout.
        let _ = self.tcp.set_read_timeout(Some(left));
        self.tcp.read(buffer)
    }
}

impl Write for Deadlined {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let left = Self::left(self.deadline)?;
        // As for a read: the write says what happened to a connection that refuses the option.
        let _ = self.tcp.set_write_timeout(Some(left));
        self.tcp.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

/// A stream a request can be written to and a response read from.
trait ReadWrite: Read + Write {
    /// Ends the reads at `sooner`, as timeouts, where that is before the exchange's deadline;
    /// none gives them the deadline back.
    fn within(&mut self, sooner: Option<Instant>);
}

impl ReadWrite for Deadlined {
    fn within(&mut self, sooner: Option<Instant>) {
        self.sooner = sooner;
    }
}

impl ReadWrite for StreamOwned<ClientConnection, Deadlined> {
    fn within(&mut self, sooner: Option<Instant>) {
        self.sock.within(sooner);
    }
}

/// Connects to `endpoint`, written `address` in a failure, within the deadline, trying every
/// address its host resolves to as [`permguard_core::resolve`] says: the system's answer, and the
/// loopback for a `localhost` name the system has no address for.
///
/// A host with several addresses — a name with both an A and a AAAA record, most commonly — is a
/// host where the first address can be the unreachable one. Giving up there would report a plane as
/// down while it is answering perfectly well on its other address.
fn connect(endpoint: &Endpoint, address: &str, timeout: Duration) -> Result<TcpStream, Error> {
    // Never from a decision (TS-4): refused before the name is resolved, so nothing leaves the
    // process.
    permguard_core::egress::check(permguard_core::egress::Target::Server).map_err(|source| {
        Error::Connect {
            address: address.to_owned(),
            source,
        }
    })?;
    let resolved =
        permguard_core::resolve::addresses(endpoint.host(), endpoint.port()).map_err(|source| {
            Error::Resolve {
                address: address.to_owned(),
                source,
            }
        })?;

    if resolved.is_empty() {
        return Err(Error::Resolve {
            address: address.to_owned(),
            source: io::Error::new(io::ErrorKind::NotFound, "the name resolved to no address"),
        });
    }

    let mut last = None;

    for candidate in &resolved {
        match TcpStream::connect_timeout(candidate, timeout) {
            Ok(stream) => return Ok(stream),
            Err(error) => last = Some(error),
        }
    }

    Err(match last {
        Some(error) if error.kind() == io::ErrorKind::ConnectionRefused => Error::Refused {
            address: address.to_owned(),
        },
        Some(error) if is_timeout(&error) => Error::Timeout {
            address: address.to_owned(),
            after: timeout,
        },
        Some(source) => Error::Connect {
            address: address.to_owned(),
            source,
        },
        // Unreachable: `resolved` is not empty, so the loop ran at least once.
        None => Error::Resolve {
            address: address.to_owned(),
            source: io::Error::new(io::ErrorKind::NotFound, "the name resolved to no address"),
        },
    })
}

/// A handshake that failed. A deadline that expired during it is still a timeout, a listener that
/// answered in plain HTTP is said so (BUG-0253), and a failure TLS did not name is the transport's.
fn handshake_error(
    endpoint: &Endpoint,
    address: &str,
    timeout: Duration,
    error: io::Error,
) -> Error {
    if is_timeout(&error) {
        return Error::Timeout {
            address: address.to_owned(),
            after: timeout,
        };
    }
    if closed(&error) {
        return Error::Closed {
            address: address.to_owned(),
            tls: true,
            source: error,
        };
    }

    // The interesting part of a rustls failure is the alert, which is in the source chain.
    match error
        .get_ref()
        .and_then(|source| source.downcast_ref::<rustls::Error>())
    {
        // A record that is no TLS content type: the listener speaks plain HTTP.
        Some(rustls::Error::InvalidMessage(rustls::InvalidMessage::InvalidContentType)) => {
            Error::TlsToPlaintext {
                endpoint: endpoint.to_string(),
            }
        }
        Some(refused) => match crate::tls::not_expected(refused) {
            Some(detail) => Error::IdentityMismatch {
                address: address.to_owned(),
                detail,
            },
            None => Error::Handshake {
                address: address.to_owned(),
                detail: refused.to_string(),
            },
        },
        None => Error::Transport { source: error },
    }
}

/// A read or write that failed.
///
/// A deadline that expired is a timeout, and a TLS alert is a TLS failure — which is not pedantry:
/// under TLS 1.3 a client finishes its handshake before the server has judged its certificate, so
/// the rejection of a client identity arrives here, on the first read, rather than during the
/// handshake. Reporting it as a transport failure would describe the most common mutual-TLS
/// misconfiguration there is as a network problem.
fn transport_error(address: &str, timeout: Duration, source: io::Error) -> Error {
    if is_timeout(&source) {
        return Error::Timeout {
            address: address.to_owned(),
            after: timeout,
        };
    }

    if let Some(alert) = source
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        if matches!(
            alert,
            rustls::Error::AlertReceived(rustls::AlertDescription::CertificateRequired)
        ) {
            return Error::ClientCertificateRequired {
                address: address.to_owned(),
            };
        }

        return Error::Handshake {
            address: address.to_owned(),
            detail: alert.to_string(),
        };
    }

    Error::Transport { source }
}

/// Whether the endpoint closed the connection under this process's feet.
fn closed(source: &io::Error) -> bool {
    matches!(
        source.kind(),
        io::ErrorKind::BrokenPipe
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
    )
}

/// A response that could not be read. Under TLS a write buffers the request and the read sends
/// it, so a listener that refused a missing client certificate and closed can fail the read on
/// that send, before its alert is read: a connection closed before answering is said so.
fn read_error(address: &str, timeout: Duration, tls: bool, source: io::Error) -> Error {
    if closed(&source) {
        return Error::Closed {
            address: address.to_owned(),
            tls,
            source,
        };
    }
    transport_error(address, timeout, source)
}

/// The largest body sent with its head. A Permguard surface reads a body this large before it
/// refuses it (BUG-0395); a larger one it refuses from its head alone and closes on, and a client
/// still sending would read a connection reset, an outage, where the answer was `body_too_large`.
const UNASKED_BODY: usize = 4 * 1024 * 1024;

/// How long a server is waited for to ask for a body past [`UNASKED_BODY`] or to refuse it: one
/// that does not know the expectation says nothing, and is sent the body (RFC 9110, 10.1.1).
const ASKED_WITHIN: Duration = Duration::from_secs(1);

/// Writes one request, its `head` and its `body`, and reads the answer's bytes: for a body past
/// [`UNASKED_BODY`] the head alone first, then the body once the server asks for it, or nothing
/// more when what it answers is its refusal. Beside the answer, whether the body was sent: one
/// that was not leaves the connection to no other request.
#[allow(clippy::too_many_arguments)]
fn ask(
    stream: &mut Box<dyn ReadWrite>,
    head: String,
    body: &[u8],
    kept: bool,
    endpoint: &Endpoint,
    address: &str,
    timeout: Duration,
    max: u64,
) -> Result<(Vec<u8>, bool), Error> {
    let mut request = head.into_bytes();
    let mut begun = Vec::new();
    let mut sent = true;
    if body.len() <= UNASKED_BODY {
        // The request in one write: a listener that refused its first bytes, a TLS listener
        // reached in plain HTTP, closes once its client stops sending, and a second write
        // made after that close is reset, the refusal it answered with lost with it.
        request.extend_from_slice(body);
        send(stream, &request, endpoint, address, timeout)?;
    } else {
        request.truncate(request.len() - 2);
        request.extend_from_slice(b"Expect: 100-continue\r\n\r\n");
        send(stream, &request, endpoint, address, timeout)?;
        stream.within(Some(Instant::now() + ASKED_WITHIN));
        let asked = asked_for(stream, &mut begun, max);
        stream.within(None);
        sent = match asked {
            Ok(asked) => asked,
            Err(source) if is_timeout(&source) => true,
            Err(source) => return Err(unread(&begun, endpoint, address, timeout, source)),
        };
        if sent {
            send(stream, body, endpoint, address, timeout)?;
        }
    }
    let answered = answer(stream, begun, kept, endpoint, address, timeout, max)?;
    Ok((answered, sent))
}

/// Whether the server asks, `100 Continue`, for the body of a request whose head it has; when not,
/// what it answers instead is begun in `begun`, or it ended the connection.
fn asked_for(stream: &mut Box<dyn ReadWrite>, begun: &mut Vec<u8>, max: u64) -> io::Result<bool> {
    let mut buffer = [0u8; 8 * 1024];
    loop {
        if drop_interim(begun) {
            return Ok(true);
        }
        if begun.windows(4).any(|window| window == b"\r\n\r\n") || begun.len() as u64 > max {
            return Ok(false);
        }
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            return Ok(false);
        }
        begun.extend_from_slice(&buffer[..read]);
    }
}

/// Takes the interim answers, `1xx`, off the front of `message`: each says how the request goes
/// and none is its answer. Whether `100 Continue` was one of them.
fn drop_interim(message: &mut Vec<u8>) -> bool {
    let mut asked = false;
    while let Some(status @ 100..=199) = status_of(message)
        && let Some(split) = message.windows(4).position(|window| window == b"\r\n\r\n")
    {
        asked |= status == 100;
        message.drain(..split + 4);
    }
    asked
}

/// Why an answer could not be read, after `read` of it arrived: that is judged first, and the alert
/// of a TLS listener reached in plain HTTP is the operator's to fix, never a network failure.
fn unread(
    read: &[u8],
    endpoint: &Endpoint,
    address: &str,
    timeout: Duration,
    source: io::Error,
) -> Error {
    if !endpoint.is_tls()
        && let Err(alert) = tls_answered(endpoint, read)
    {
        return alert;
    }
    read_error(address, timeout, endpoint.is_tls(), source)
}

/// The answer's bytes: one whole message on a connection kept open for a retry, else everything
/// to the end, bounded as every read is. What arrived before a read failed is judged first: a TLS
/// listener reached in plain HTTP answers with its alert and may reset the connection before the
/// alert is read to its end, and its refusal is the operator's to fix, never a network failure.
/// `response` is what of it was read already.
fn answer(
    stream: &mut Box<dyn ReadWrite>,
    mut response: Vec<u8>,
    kept: bool,
    endpoint: &Endpoint,
    address: &str,
    timeout: Duration,
    max: u64,
) -> Result<Vec<u8>, Error> {
    let read = if kept {
        read_message(stream, &mut response, max)
    } else {
        // Bounded, so a server that streams forever costs a refusal and not this process's
        // memory: `Connection: close` means "read to the end", and the end is the server's to
        // place — this is the ceiling on where.
        stream.take(max + 1).read_to_end(&mut response).map(drop)
    };
    match read {
        Ok(()) => {
            drop_interim(&mut response);
            Ok(response)
        }
        Err(source) => Err(unread(&response, endpoint, address, timeout, source)),
    }
}

/// Writes a request, or says why it could not be.
///
/// Under TLS 1.3 a server that refuses the client's certificate sends its alert and closes, which
/// can reach this write before the alert is read: the write fails on the closed connection, and
/// the alert still waiting is read here, so the refusal is named as one. A TLS listener reached in
/// plain HTTP answers the same way, with an alert record its client reads here. When the refusal
/// is gone with the connection, the failure says the endpoint closed it.
fn send(
    stream: &mut Box<dyn ReadWrite>,
    bytes: &[u8],
    endpoint: &Endpoint,
    address: &str,
    timeout: Duration,
) -> Result<(), Error> {
    let source = match stream.write_all(bytes) {
        Ok(()) => return Ok(()),
        Err(source) => source,
    };
    if !closed(&source) {
        return Err(transport_error(address, timeout, source));
    }
    let mut waiting = [0u8; 8];
    match stream.read(&mut waiting) {
        Ok(read) if !endpoint.is_tls() => tls_answered(endpoint, &waiting[..read])?,
        Ok(_) => {}
        Err(read) => {
            let named = transport_error(address, timeout, read);
            if !matches!(named, Error::Transport { .. }) {
                return Err(named);
            }
        }
    }
    Err(Error::Closed {
        address: address.to_owned(),
        tls: endpoint.is_tls(),
        source,
    })
}

/// Whether an error is a deadline that expired.
///
/// Both kinds mean that on a socket carrying a timeout, and which one arrives is the platform's
/// choice rather than ours.
fn is_timeout(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
    )
}

/// Reads one whole answer from a connection kept open: its head, then the body its
/// `Content-Length` or its chunks delimit, or, with neither, to the end; bounded as every read is.
/// An interim answer before it is dropped.
fn read_message(
    stream: &mut Box<dyn ReadWrite>,
    message: &mut Vec<u8>,
    max: u64,
) -> io::Result<()> {
    let mut buffer = [0u8; 8 * 1024];
    loop {
        drop_interim(message);
        if let Some(split) = message.windows(4).position(|window| window == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&message[..split]).to_ascii_lowercase();
            let body = &message[split + 4..];
            let length = head.lines().find_map(|line| {
                line.strip_prefix("content-length:")
                    .and_then(|value| value.trim().parse::<usize>().ok())
            });
            let chunked = head
                .lines()
                .any(|line| line.starts_with("transfer-encoding:") && line.contains("chunked"));
            let whole = match (length, chunked) {
                (_, true) => body.ends_with(b"0\r\n\r\n") && dechunk(body).is_some(),
                (Some(length), false) => body.len() >= length,
                (None, false) => false,
            };
            if whole {
                return Ok(());
            }
        }
        if message.len() as u64 > max {
            return Ok(());
        }
        let read = stream.read(&mut buffer)?;
        if read == 0 {
            return Ok(());
        }
        message.extend_from_slice(&buffer[..read]);
    }
}

/// The status of an answer's bytes, when its status line reads.
fn status_of(response: &[u8]) -> Option<u16> {
    let line = response.split(|byte| *byte == b'\n').next()?;
    std::str::from_utf8(line)
        .ok()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

/// The nonce an answer gives when it refuses a DPoP proof for want of it (RFC 9449, section 8):
/// `401` with the `use_dpop_nonce` challenge from a Plane, `400` with the `use_dpop_nonce` error
/// from a token endpoint, each with its `DPoP-Nonce`.
fn nonce_asked(response: &[u8]) -> Option<String> {
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&response[..split]);
    let header = |name: &str| {
        head.lines().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    };
    let asked = match status_of(response)? {
        401 => header("www-authenticate").is_some_and(|value| crate::dpop::asks_nonce(&value)),
        400 => crate::dpop::asks_nonce(&String::from_utf8_lossy(&response[split + 4..])),
        _ => false,
    };
    asked
        .then(|| header(permguard_core::api::DPOP_NONCE_HEADER))
        .flatten()
        .filter(|nonce| !nonce.is_empty())
}

/// Reads the status line and the body out of a response.
///
/// The bytes are decoded leniently on purpose: what is needed from them is a status line and a JSON
/// body, both ASCII, and a response that is not text at all has a better explanation than a decoding
/// error — see the TLS check below.
/// Parses a response without ever treating the body as text.
/// A TLS record: a content type in 20..=24, then the protocol version. An endpoint serving TLS
/// that was asked for plain HTTP answers a handshake or an alert, and "malformed response" sends
/// the operator looking for a broken server instead of a missing `s`: both parsers say so.
fn tls_answered(endpoint: &Endpoint, response: &[u8]) -> Result<(), Error> {
    if matches!(response.first(), Some(0x14..=0x18)) && response.get(1) == Some(&0x03) {
        return Err(Error::PlaintextToTls {
            endpoint: endpoint.to_string(),
        });
    }
    Ok(())
}

fn parse_raw(endpoint: &Endpoint, response: &[u8]) -> Result<RawResponse, Error> {
    let malformed = |detail: &str| Error::Malformed {
        endpoint: endpoint.to_string(),
        detail: detail.to_owned(),
    };
    if response.is_empty() {
        return Err(malformed("it closed the connection without answering"));
    }
    tls_answered(endpoint, response)?;
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| malformed("the response has no header section"))?;
    let head = String::from_utf8_lossy(&response[..split]);
    let mut body = response[split + 4..].to_vec();
    let status = head
        .lines()
        .next()
        .unwrap_or_default()
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| malformed("its status line is unreadable"))?;
    // Minimal chunked decoding, for servers that answer that way.
    let chunked = head.lines().any(|line| {
        line.to_ascii_lowercase().starts_with("transfer-encoding:")
            && line.to_ascii_lowercase().contains("chunked")
    });
    if chunked {
        body = dechunk(&body).ok_or_else(|| malformed("its chunked body is unreadable"))?;
    }
    Ok(RawResponse { status, body })
}

/// Decodes a chunked body; `None` when it is not one — a size that is not hex, a chunk the body
/// ends inside, a chunk not followed by its CRLF, a size past the address space. Every index is
/// checked: the body is whatever the remote end sent (after the review).
fn dechunk(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    loop {
        let line_end = body
            .get(at..)?
            .windows(2)
            .position(|w| w == b"\r\n")?
            .checked_add(at)?;
        let size = usize::from_str_radix(
            std::str::from_utf8(body.get(at..line_end)?)
                .ok()?
                .trim()
                .split(';')
                .next()?,
            16,
        )
        .ok()?;
        at = line_end.checked_add(2)?;
        if size == 0 {
            return Some(out);
        }
        let end = at.checked_add(size)?;
        out.extend_from_slice(body.get(at..end)?);
        if body.get(end..end.checked_add(2)?)? != b"\r\n" {
            return None;
        }
        at = end.checked_add(2)?;
    }
}

fn parse(endpoint: &Endpoint, response: &[u8]) -> Result<Response, Error> {
    let malformed = |detail: &str| Error::Malformed {
        endpoint: endpoint.to_string(),
        detail: detail.to_owned(),
    };

    if response.is_empty() {
        return Err(malformed("it closed the connection without answering"));
    }

    tls_answered(endpoint, response)?;

    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| malformed("the response has no header section"))?;
    let head = String::from_utf8_lossy(&response[..split]);
    let status_line = head.lines().next().unwrap_or_default();
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| malformed(&format!("its status line reads `{status_line}`")))?;
    // A server may answer in chunks (the Kubernetes API does, TD-2): the body is what they carry.
    let chunked = head.lines().any(|line| {
        line.to_ascii_lowercase().starts_with("transfer-encoding:")
            && line.to_ascii_lowercase().contains("chunked")
    });
    let body = &response[split + 4..];
    let body = if chunked {
        String::from_utf8_lossy(
            &dechunk(body).ok_or_else(|| malformed("its chunked body is unreadable"))?,
        )
        .into_owned()
    } else {
        String::from_utf8_lossy(body).into_owned()
    };

    Ok(Response { status, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9449, section 8: a Plane's `401` with the `use_dpop_nonce` challenge and a token
    /// endpoint's `400` with the `use_dpop_nonce` error each give their `DPoP-Nonce`; another
    /// refusal, or one without a nonce, gives none, so no retry follows.
    #[test]
    fn a_nonce_is_asked_only_by_a_use_dpop_nonce_refusal_that_gives_one() {
        let plane = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: DPoP error=\"use_dpop_nonce\"\r\nDPoP-Nonce: n-1\r\nContent-Length: 0\r\n\r\n";
        assert_eq!(nonce_asked(plane).as_deref(), Some("n-1"));
        let endpoint =
            b"HTTP/1.1 400 Bad Request\r\ndpop-nonce: n-2\r\n\r\n{\"error\":\"use_dpop_nonce\"}";
        assert_eq!(nonce_asked(endpoint).as_deref(), Some("n-2"));
        let invalid = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: DPoP error=\"invalid_dpop_proof\"\r\nDPoP-Nonce: n-3\r\n\r\n";
        assert_eq!(nonce_asked(invalid), None);
        let without =
            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: DPoP error=\"use_dpop_nonce\"\r\n\r\n";
        assert_eq!(nonce_asked(without), None);
        assert_eq!(
            nonce_asked(b"HTTP/1.1 200 OK\r\nDPoP-Nonce: n-4\r\n\r\n"),
            None
        );
    }

    /// An answer on a connection kept open is read by its framing, so the retry that follows on
    /// the same connection starts at its own answer.
    #[test]
    fn an_answer_on_a_kept_connection_is_read_by_its_framing() {
        struct Script(std::io::Cursor<Vec<u8>>);
        impl Read for Script {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                // One byte at a time, as a slow peer delivers.
                self.0.read(&mut buffer[..1])
            }
        }
        impl ReadWrite for Script {
            fn within(&mut self, _: Option<Instant>) {}
        }
        impl Write for Script {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let first = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\n\r\n{}".to_vec();
        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n".to_vec();
        let next = b"HTTP/1.1 200 OK\r\n".to_vec();
        let mut stream: Box<dyn ReadWrite> = Box::new(Script(std::io::Cursor::new(
            [first.clone(), chunked.clone(), next].concat(),
        )));
        let mut read = Vec::new();
        read_message(&mut stream, &mut read, crate::MAX_RESPONSE_BYTES).expect("read");
        assert_eq!(read, first);
        let mut read = Vec::new();
        read_message(&mut stream, &mut read, crate::MAX_RESPONSE_BYTES).expect("read");
        assert_eq!(read, chunked);
    }

    /// A connection the server already closed: every write fails as the platform says, and a read
    /// answers what was left behind.
    struct Closed {
        left: Option<io::Error>,
    }

    impl Read for Closed {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            self.left.take().map_or(Ok(0), Err)
        }
    }

    impl ReadWrite for Closed {
        fn within(&mut self, _: Option<Instant>) {}
    }

    impl Write for Closed {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn sent(left: Option<io::Error>) -> Error {
        let mut stream: Box<dyn ReadWrite> = Box::new(Closed { left });
        let endpoint = Endpoint::parse("https://iam:5444").expect("an endpoint");
        match send(
            &mut stream,
            b"GET / HTTP/1.1\r\n\r\n",
            &endpoint,
            "iam:5444",
            Duration::from_secs(1),
        ) {
            Err(error) => error,
            Ok(()) => panic!("a closed connection takes no request"),
        }
    }

    /// TLS 1.3: the refusal of a missing client certificate can reach the write first; the alert
    /// still waiting names it, whichever arrives first.
    #[test]
    fn a_write_refused_for_a_missing_client_certificate_says_so() {
        let alert = io::Error::other(rustls::Error::AlertReceived(
            rustls::AlertDescription::CertificateRequired,
        ));
        let error = sent(Some(alert));
        assert!(
            matches!(error, Error::ClientCertificateRequired { .. }),
            "{error}"
        );
        assert_eq!(
            error.reason(),
            permguard_core::codes::client::TLS_CLIENT_CERTIFICATE_REQUIRED
        );
    }

    /// Its alert lost with the connection, the failure still names what a TLS listener closing
    /// before the request most often means.
    #[test]
    fn a_tls_connection_closed_before_the_request_points_at_the_client_certificate() {
        let error = sent(None);
        assert!(matches!(error, Error::Closed { tls: true, .. }), "{error}");
        assert!(error.to_string().contains("client certificate"), "{error}");
        assert_eq!(
            error.reason(),
            permguard_core::codes::client::TRANSPORT_FAILED
        );
    }

    /// The request buffered by TLS and sent by the read: the close is met there, and said the same.
    #[test]
    fn a_read_on_a_tls_connection_closed_before_answering_points_at_the_client_certificate() {
        let error = read_error(
            "iam:5444",
            Duration::from_secs(1),
            true,
            io::Error::from(io::ErrorKind::BrokenPipe),
        );
        assert!(matches!(error, Error::Closed { tls: true, .. }), "{error}");
        assert!(error.to_string().contains("client certificate"), "{error}");
        let plain = read_error(
            "iam:5444",
            Duration::from_secs(1),
            false,
            io::Error::from(io::ErrorKind::ConnectionReset),
        );
        assert!(!plain.to_string().contains("client certificate"), "{plain}");
    }

    /// A TLS alert record, as a TLS listener answers a client that spoke plain HTTP to it.
    const ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46];

    /// A connection that answered `answered`, then was reset.
    struct Reset {
        answered: Option<Vec<u8>>,
    }

    impl Read for Reset {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            match self.answered.take() {
                Some(bytes) => {
                    buffer[..bytes.len()].copy_from_slice(&bytes);
                    Ok(bytes.len())
                }
                None => Err(io::Error::from(io::ErrorKind::ConnectionReset)),
            }
        }
    }

    impl ReadWrite for Reset {
        fn within(&mut self, _: Option<Instant>) {}
    }

    impl Write for Reset {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A TLS listener reached in plain HTTP answers with its alert, and the reset that may follow
    /// it before the answer is read to its end loses nothing: the refusal is the scheme, the
    /// operator's to fix, whether the answer is read to its end or by its framing.
    #[test]
    fn a_tls_alert_read_before_a_reset_names_the_scheme() {
        let endpoint = Endpoint::parse("http://iam:5444").expect("an endpoint");
        for kept in [false, true] {
            let mut stream: Box<dyn ReadWrite> = Box::new(Reset {
                answered: Some(ALERT.to_vec()),
            });
            let error = answer(
                &mut stream,
                Vec::new(),
                kept,
                &endpoint,
                "iam:5444",
                Duration::from_secs(1),
                crate::MAX_RESPONSE_BYTES,
            )
            .expect_err("refused");
            assert!(matches!(error, Error::PlaintextToTls { .. }), "{error}");
            assert!(error.usage(), "{error}");
        }
        // Nothing answered before the reset: the endpoint closed the connection.
        let mut stream: Box<dyn ReadWrite> = Box::new(Reset { answered: None });
        let error = answer(
            &mut stream,
            Vec::new(),
            false,
            &endpoint,
            "iam:5444",
            Duration::from_secs(1),
            crate::MAX_RESPONSE_BYTES,
        )
        .expect_err("refused");
        assert!(matches!(error, Error::Closed { tls: false, .. }), "{error}");
    }

    /// The write met the close first: the alert still waiting names the scheme.
    #[test]
    fn a_write_to_a_tls_listener_in_plain_http_reads_its_alert() {
        struct Refused(Option<Vec<u8>>);
        impl Read for Refused {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let bytes = self.0.take().unwrap_or_default();
                let read = bytes.len().min(buffer.len());
                buffer[..read].copy_from_slice(&bytes[..read]);
                Ok(read)
            }
        }
        impl ReadWrite for Refused {
            fn within(&mut self, _: Option<Instant>) {}
        }
        impl Write for Refused {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::ConnectionReset))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let endpoint = Endpoint::parse("http://iam:5444").expect("an endpoint");
        let mut stream: Box<dyn ReadWrite> = Box::new(Refused(Some(ALERT.to_vec())));
        let error = send(
            &mut stream,
            b"POST / HTTP/1.1\r\n\r\n",
            &endpoint,
            "iam:5444",
            Duration::from_secs(1),
        )
        .expect_err("refused");
        assert!(matches!(error, Error::PlaintextToTls { .. }), "{error}");
    }

    /// A server that answers a request's head before its body is written: with `first`, then, the
    /// body asked for and read whole, with `then`. A body written before it is asked for resets
    /// the connection, and what was answered is lost with it, as a server that closes on a body it
    /// does not read does.
    struct Judging {
        first: Vec<u8>,
        then: Vec<u8>,
        /// How many bytes of body the client announced.
        body: usize,
        written: Arc<std::sync::Mutex<Vec<u8>>>,
        /// Whether `first` is its refusal: the connection ends after it.
        refuses: bool,
        reset: bool,
    }

    impl Judging {
        /// How many bytes of the body are written, none while the head is not.
        fn written_of_body(&self) -> usize {
            let written = self.written.lock().expect("lock");
            written
                .windows(4)
                .position(|window| window == b"\r\n\r\n")
                .map_or(0, |at| written.len() - at - 4)
        }
    }

    impl Read for Judging {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.reset {
                return Err(io::Error::from(io::ErrorKind::ConnectionReset));
            }
            let said = if !self.first.is_empty() {
                &mut self.first
            } else if self.refuses || self.written_of_body() == self.body {
                &mut self.then
            } else {
                return Err(io::Error::from(io::ErrorKind::WouldBlock));
            };
            let read = said.len().min(buffer.len());
            buffer[..read].copy_from_slice(&said[..read]);
            said.drain(..read);
            Ok(read)
        }
    }

    impl ReadWrite for Judging {
        fn within(&mut self, _: Option<Instant>) {}
    }

    impl Write for Judging {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self.reset {
                return Err(io::Error::from(io::ErrorKind::ConnectionReset));
            }
            let taken = bytes.len().min(64 * 1024);
            self.written
                .lock()
                .expect("lock")
                .extend_from_slice(&bytes[..taken]);
            self.reset = self.refuses && self.written_of_body() > 0;
            Ok(taken)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// What [`ask`] gives: the answer, and whether the body was sent.
    type Exchanged = (Vec<u8>, bool);

    /// The answer to a body of `body` bytes of a server that says `first` once it has the head and
    /// `then` once it has the body; the head, and how much of the body, it was sent.
    fn judged(
        first: &[u8],
        then: &[u8],
        body: usize,
        kept: bool,
    ) -> (Result<Exchanged, Error>, String, usize) {
        let written = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut stream: Box<dyn ReadWrite> = Box::new(Judging {
            first: first.to_vec(),
            then: then.to_vec(),
            body,
            written: Arc::clone(&written),
            refuses: !first.is_empty() && !first.starts_with(b"HTTP/1.1 100"),
            reset: false,
        });
        let answered = ask(
            &mut stream,
            format!("POST / HTTP/1.1\r\nContent-Length: {body}\r\n\r\n"),
            &vec![b'-'; body],
            kept,
            &Endpoint::parse("http://iam:5444").expect("an endpoint"),
            "iam:5444",
            Duration::from_secs(1),
            crate::MAX_RESPONSE_BYTES,
        );
        let written = written.lock().expect("lock").clone();
        let head = written
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("a head")
            + 4;
        (
            answered,
            String::from_utf8_lossy(&written[..head]).into_owned(),
            written.len() - head,
        )
    }

    /// D-050: a server that refuses a large body from its head alone closes without reading it. The
    /// client sends the head first, so the refusal is read, `limits.body_bytes` named in it, and
    /// no byte of the body is sent: not an outage.
    #[test]
    fn a_body_refused_from_its_head_is_answered_what_refused_it() {
        let refusal = b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 27\r\n\r\n{\"code\":\"body_too_large\"}\r\n";
        for kept in [false, true] {
            let (answered, head, sent) = judged(refusal, b"", UNASKED_BODY + 1, kept);
            let (answered, body_sent) = answered.expect("the refusal");
            assert_eq!(answered, refusal, "kept: {kept}");
            assert!(!body_sent);
            assert!(head.contains("\r\nExpect: 100-continue\r\n"), "{head}");
            assert_eq!(sent, 0);
        }
    }

    /// The body goes as soon as the server asks for it, and, when it says nothing, after a moment:
    /// what it says of the wait, before the body or after it, is never taken for its answer.
    #[test]
    fn a_large_body_is_sent_once_asked_for_or_after_a_moment() {
        let asks = &b"HTTP/1.1 100 Continue\r\n\r\n"[..];
        let answer = &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"[..];
        for kept in [false, true] {
            for (first, then) in [
                (asks.to_vec(), answer.to_vec()),
                (Vec::new(), answer.to_vec()),
                (Vec::new(), [asks, answer].concat()),
            ] {
                let (answered, _, sent) = judged(&first, &then, UNASKED_BODY + 1, kept);
                assert_eq!(
                    answered.expect("answered"),
                    (answer.to_vec(), true),
                    "kept: {kept}"
                );
                assert_eq!(sent, UNASKED_BODY + 1);
            }
        }
    }

    /// A smaller body goes with its head in one write, nothing asked: a server reads it before it
    /// refuses it.
    #[test]
    fn a_body_a_server_reads_before_refusing_it_is_sent_with_its_head() {
        let answer = &b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"[..];
        let (answered, head, sent) = judged(b"", answer, UNASKED_BODY, false);
        assert_eq!(answered.expect("answered"), (answer.to_vec(), true));
        assert!(!head.contains("Expect"), "{head}");
        assert_eq!(sent, UNASKED_BODY);
    }
    /// A listener on the loopback that serves each connection it accepts with `serve`, on a
    /// thread of its own, after reading the request's head.
    fn serving(
        connections: usize,
        serve: impl Fn(&mut TcpStream) + Send + 'static,
    ) -> (Endpoint, std::thread::JoinHandle<()>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let served = std::thread::spawn(move || {
            for _ in 0..connections {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut head = Vec::new();
                let mut byte = [0_u8; 1];
                while !head.ends_with(b"\r\n\r\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
                    head.push(byte[0]);
                }
                serve(&mut stream);
            }
        });
        let endpoint = Endpoint::parse(&format!("http://127.0.0.1:{port}")).expect("an endpoint");
        (endpoint, served)
    }

    /// req5 P3: a peer that sends its answer a byte at a time, each well within the bound of one
    /// read, still fails the call at its deadline, as a timeout.
    #[test]
    #[allow(clippy::expect_used)]
    fn a_peer_that_trickles_its_answer_fails_the_call_at_its_deadline() {
        let (endpoint, served) = serving(1, |stream| {
            let trickled = Instant::now();
            for byte in b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
                .iter()
                .cycle()
            {
                if trickled.elapsed() > Duration::from_secs(8)
                    || stream.write_all(&[*byte]).is_err()
                {
                    return;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        });
        let bound = Duration::from_secs(2);
        let client = Client::new(bound, TlsOptions::default(), false).expect("a client");
        let asked = Instant::now();
        let failed = client.get(&endpoint, "/").err().expect("the call fails");
        let took = asked.elapsed();
        assert!(
            matches!(failed, Error::Timeout { .. }),
            "a timeout: {failed}"
        );
        assert_eq!(failed.reason(), permguard_core::codes::client::TIMEOUT);
        assert!(
            took >= bound && took < bound + Duration::from_millis(1_500),
            "failed at its deadline, {bound:?}, not later: {took:?}"
        );
        served.join().expect("the peer ends");
    }

    /// req5 P3: a background exchange refuses an answer past 1 MiB; any other client still reads
    /// one larger, up to its own 64 MiB.
    #[test]
    #[allow(clippy::expect_used)]
    fn an_answer_past_one_mib_is_refused_to_a_background_call_and_read_by_others() {
        let size = 3 * 1024 * 1024 / 2;
        let (endpoint, served) = serving(2, move |stream| {
            let body = vec![b'a'; size];
            let _ = stream.write_all(
                format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
            let _ = stream.write_all(&body);
        });
        let timeout = Duration::from_secs(10);
        let refused = Client::background(timeout, TlsOptions::default(), false)
            .expect("a client")
            .get(&endpoint, "/")
            .err()
            .expect("refused past its bound");
        assert!(
            matches!(&refused, Error::Malformed { detail, .. } if detail.contains("exceeds 1048576 bytes")),
            "{refused}"
        );
        let read = Client::new(timeout, TlsOptions::default(), false)
            .expect("a client")
            .get(&endpoint, "/")
            .expect("read whole");
        assert_eq!(read.status, 200);
        assert_eq!(read.body.len(), size);
        served.join().expect("the peer ends");
    }
}
