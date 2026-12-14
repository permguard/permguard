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

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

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
}

impl Error {
    /// The stable code for this failure.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Tls { source } => source.reason(),
            Self::Handshake { .. } => permguard_core::codes::client::TLS_HANDSHAKE_FAILED,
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
                | Self::ClientCertificateRequired { .. }
                | Self::PlaintextToTls { .. }
                | Self::TlsToPlaintext { .. }
        )
    }

    /// This failure as every client reports a transport failure: `validation` when the operator
    /// has to fix it, `unavailable` otherwise.
    pub fn failure(&self) -> crate::failure::Failure {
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
            Self::ClientCertificateRequired { address } => write!(
                f,
                "`{address}` requires a client certificate: pass --tls-cert-file and --tls-key-file"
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
                 --tls-cert-file and --tls-key-file if it does"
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
    /// The one copy outside a `Credential`: `Client` is not `Debug`, and must not become so
    /// without masking this.
    authorization: String,
    /// Told once per JSON exchange. Silent unless a caller asks — the CLI's
    /// `-v` — so every surface riding this client narrates the same way
    /// instead of each command growing (or forgetting) its own.
    narrator: Box<dyn crate::narrate::Narrator>,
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
        })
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
        // One client may serve several endpoints (`inspect`): the token goes to none in the clear.
        self.tls
            .token_allowed(endpoint.is_tls())
            .map_err(|detail| Error::Tls {
                source: crate::tls::Error::Config { detail },
            })?;
        let address = endpoint.authority();
        let tcp = connect(&address, self.timeout)?;

        tcp.set_write_timeout(Some(self.timeout))
            .map_err(|source| Error::Transport { source })?;
        tcp.set_read_timeout(Some(self.timeout))
            .map_err(|source| Error::Transport { source })?;

        let mut stream = self.wrap(endpoint, &address, tcp)?;
        // A key is printable text, as the server bounds it: anything else is not sent as a header.
        let keyed = if idempotency_key.is_empty()
            || !idempotency_key
                .bytes()
                .all(|byte| (0x20..0x7f).contains(&byte))
        {
            String::new()
        } else {
            format!("Idempotency-Key: {idempotency_key}\r\n")
        };
        let request = match body {
            Some(body) => format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\n{}{keyed}Accept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                endpoint.host_header(),
                self.authorization,
                body.len()
            ),
            None => format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\n{}{keyed}Accept: application/json\r\nConnection: close\r\n\r\n",
                endpoint.host_header(),
                self.authorization
            ),
        };

        send(
            &mut stream,
            request.as_bytes(),
            &address,
            self.timeout,
            endpoint.is_tls(),
        )?;

        let mut response = Vec::new();

        // Bounded, so a server that streams forever costs a refusal and not
        // this process's memory: `Connection: close` means "read to the end",
        // and the end is the server's to place — this is the ceiling on where.
        stream
            .take(crate::MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut response)
            .map_err(|source| read_error(&address, self.timeout, endpoint.is_tls(), source))?;

        if response.len() as u64 > crate::MAX_RESPONSE_BYTES {
            return Err(Error::Malformed {
                endpoint: endpoint.to_string(),
                detail: format!(
                    "its answer exceeds {} bytes, which nothing this protocol carries does",
                    crate::MAX_RESPONSE_BYTES
                ),
            });
        }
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
        // One client may serve several endpoints (`inspect`): the token goes to none in the clear.
        self.tls
            .token_allowed(endpoint.is_tls())
            .map_err(|detail| Error::Tls {
                source: crate::tls::Error::Config { detail },
            })?;
        let address = endpoint.authority();
        let tcp = connect(&address, self.timeout)?;
        tcp.set_write_timeout(Some(self.timeout))
            .map_err(|source| Error::Transport { source })?;
        tcp.set_read_timeout(Some(self.timeout))
            .map_err(|source| Error::Transport { source })?;

        let mut stream = self.wrap(endpoint, &address, tcp)?;
        let head = match body {
            Some(body) => format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\n{}Content-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                endpoint.host_header(),
                self.authorization,
                body.len()
            ),
            None => format!(
                "{method} {path} HTTP/1.1\r\nHost: {}\r\n{}Connection: close\r\n\r\n",
                endpoint.host_header(),
                self.authorization
            ),
        };
        send(
            &mut stream,
            head.as_bytes(),
            &address,
            self.timeout,
            endpoint.is_tls(),
        )?;
        if let Some(body) = body {
            send(&mut stream, body, &address, self.timeout, endpoint.is_tls())?;
        }
        let mut response = Vec::new();
        // Bounded, so a server that streams forever costs a refusal and not
        // this process's memory: `Connection: close` means "read to the end",
        // and the end is the server's to place — this is the ceiling on where.
        stream
            .take(crate::MAX_RESPONSE_BYTES + 1)
            .read_to_end(&mut response)
            .map_err(|source| read_error(&address, self.timeout, endpoint.is_tls(), source))?;
        if response.len() as u64 > crate::MAX_RESPONSE_BYTES {
            return Err(Error::Malformed {
                endpoint: endpoint.to_string(),
                detail: format!(
                    "its answer exceeds {} bytes, which nothing this protocol carries does",
                    crate::MAX_RESPONSE_BYTES
                ),
            });
        }

        parse_raw(endpoint, &response)
    }

    /// Hands back the stream the request is written to: the socket, or TLS over it.
    fn wrap(
        &self,
        endpoint: &Endpoint,
        address: &str,
        mut tcp: TcpStream,
    ) -> Result<Box<dyn ReadWrite>, Error> {
        if !endpoint.is_tls() {
            return Ok(Box::new(tcp));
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
        let mut connection =
            ClientConnection::new(Arc::clone(config), name).map_err(|error| Error::Handshake {
                address: address.to_owned(),
                detail: error.to_string(),
            })?;

        // The handshake is completed here rather than lazily on first write, so that a refused
        // certificate is reported as a refused certificate.
        connection
            .complete_io(&mut tcp)
            .map_err(|error| handshake_error(endpoint, address, self.timeout, error))?;

        Ok(Box::new(StreamOwned::new(connection, tcp)))
    }
}

/// A stream a request can be written to and a response read from.
trait ReadWrite: Read + Write {}

impl<T: Read + Write> ReadWrite for T {}

/// Connects within the deadline, trying every address the name resolves to.
///
/// A host with several addresses — a name with both an A and a AAAA record, most commonly — is a
/// host where the first address can be the unreachable one. Giving up there would report a plane as
/// down while it is answering perfectly well on its other address.
fn connect(address: &str, timeout: Duration) -> Result<TcpStream, Error> {
    // Never from a decision (TS-4): refused before the name is resolved, so nothing leaves the
    // process.
    permguard_core::egress::check(permguard_core::egress::Target::ControlPlane).map_err(
        |source| Error::Connect {
            address: address.to_owned(),
            source,
        },
    )?;
    let resolved: Vec<SocketAddr> = address
        .to_socket_addrs()
        .map_err(|source| Error::Resolve {
            address: address.to_owned(),
            source,
        })?
        .collect();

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
        Some(refused) => Error::Handshake {
            address: address.to_owned(),
            detail: refused.to_string(),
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

/// Writes a request, or says why it could not be.
///
/// Under TLS 1.3 a server that refuses the client's certificate sends its alert and closes, which
/// can reach this write before the alert is read: the write fails on the closed connection, and
/// the alert still waiting is read here, so the refusal is named as one. When it is gone with the
/// connection, the failure says the endpoint closed it.
fn send(
    stream: &mut Box<dyn ReadWrite>,
    bytes: &[u8],
    address: &str,
    timeout: Duration,
    tls: bool,
) -> Result<(), Error> {
    let source = match stream.write_all(bytes) {
        Ok(()) => return Ok(()),
        Err(source) => source,
    };
    if !closed(&source) {
        return Err(transport_error(address, timeout, source));
    }
    if let Err(read) = stream.read(&mut [0u8; 1]) {
        let named = transport_error(address, timeout, read);
        if !matches!(named, Error::Transport { .. }) {
            return Err(named);
        }
    }
    Err(Error::Closed {
        address: address.to_owned(),
        tls,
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
        match send(
            &mut stream,
            b"GET / HTTP/1.1\r\n\r\n",
            "iam:5444",
            Duration::from_secs(1),
            true,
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
}
