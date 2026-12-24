// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The profile's side of the wire: one HTTP/1.1 exchange a connection, over TLS, its server
//! verified under the CA the profile was given or the platform's, its client certificate the
//! credential's when it shows one.
//!
//! It is not `permguard_client`'s transport on purpose: that client sends only what a conforming
//! client sends, a token it obtained, a proof after the nonce, never a secret, while the profile
//! must send what an Authority Plane is to refuse (a proof without a nonce, a client secret, an
//! `Authorization` header at `/token`, a connection with no certificate) and read every answer as
//! it came, status and headers included. A blocking exchange is enough for a command that asks one
//! thing at a time. The tests that ask the token endpoint with a certificate use it too: a client
//! certificate and its key, PEM files, are shown the same way on every platform, where the command
//! line HTTP client a platform ships may not read them.

use std::io::{Read as _, Write as _};
use std::net::{TcpStream, ToSocketAddrs as _};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

/// How long a connection, a write or a read may take.
const TIMEOUT: Duration = Duration::from_secs(30);
/// The most bytes an answer may take: the profile reads documents and tokens, nothing larger.
const MAX_ANSWER_BYTES: u64 = 8 * 1024 * 1024;

/// What an Authority Plane answered.
#[derive(Debug)]
pub struct Answer {
    pub status: u16,
    /// Each header, its name in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Answer {
    /// The value of the header `name`, written in lower case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
    }

    /// The body as JSON.
    pub fn json(&self) -> Result<serde_json::Value, String> {
        serde_json::from_slice(&self.body).map_err(|error| {
            format!(
                "{} answered no JSON ({error}): {}",
                self.status,
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    /// The OAuth error an answer refuses with, `error`.
    pub fn error(&self) -> Option<String> {
        self.json().ok()?.get("error")?.as_str().map(str::to_owned)
    }
}

/// The Authority Plane reached at one URL, by a connection that shows the credential and by one
/// that shows nothing.
pub struct Wire {
    host: String,
    port: u16,
    name: ServerName<'static>,
    credential: Arc<ClientConfig>,
    anonymous: Arc<ClientConfig>,
}

/// What a request carries.
pub struct Request<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub headers: Vec<(&'a str, String)>,
    /// A form, `application/x-www-form-urlencoded`.
    pub form: Option<String>,
    /// Whether the connection shows the credential's certificate.
    pub credential: bool,
}

impl<'a> Request<'a> {
    pub fn get(path: &'a str) -> Self {
        Self {
            method: "GET",
            path,
            headers: Vec::new(),
            form: None,
            credential: false,
        }
    }
}

impl Wire {
    /// The Authority Plane at `url`, `https://host[:port]`, its certificate checked under `ca`, the
    /// platform's roots when `None`, and against `server_name` in place of the URL's host when
    /// given; the credential `certificate`, `chain` and `key` shown by the connections that ask
    /// it.
    pub fn new(
        url: &str,
        ca: Option<&Path>,
        server_name: Option<&str>,
        certificate: &Path,
        chain: Option<&Path>,
        key: &Path,
    ) -> Result<Self, String> {
        let authority = url
            .strip_prefix("https://")
            .ok_or_else(|| format!("`{url}` is not an https:// URL"))?
            .trim_end_matches('/');
        if authority.contains('/') {
            return Err(format!(
                "`{url}` names a path: give the Authority Plane's origin, https://host[:port]"
            ));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => (
                host.trim_matches(['[', ']']).to_owned(),
                port.parse()
                    .map_err(|_| format!("`{url}` names a port that is no number"))?,
            ),
            _ => (authority.trim_matches(['[', ']']).to_owned(), 443),
        };
        let name = ServerName::try_from(server_name.unwrap_or(&host).to_owned())
            .map_err(|error| format!("`{host}` is no server name: {error}"))?;
        let roots = Arc::new(roots(ca)?);
        let mut shown = certificates(certificate)?;
        if let Some(chain) = chain {
            shown.extend(certificates(chain)?);
        }
        let key = PrivateKeyDer::from_pem_file(key)
            .map_err(|error| format!("{}: {error}", key.display()))?;
        let credential = config(&roots)?
            .with_client_auth_cert(shown, key)
            .map_err(|error| format!("the credential: {error}"))?;
        let anonymous = config(&roots)?.with_no_client_auth();
        Ok(Self {
            host,
            port,
            name,
            credential: Arc::new(credential),
            anonymous: Arc::new(anonymous),
        })
    }

    /// One exchange on a connection of its own.
    pub fn send(&self, request: &Request<'_>) -> Result<Answer, String> {
        // Each address the name resolves to, in turn, until one connects.
        let mut refused = format!("{}:{} resolves to no address", self.host, self.port);
        let mut connected = None;
        for address in (self.host.as_str(), self.port)
            .to_socket_addrs()
            .map_err(|error| format!("{}:{}: {error}", self.host, self.port))?
        {
            match TcpStream::connect_timeout(&address, TIMEOUT) {
                Ok(tcp) => {
                    connected = Some(tcp);
                    break;
                }
                Err(error) => refused = format!("{address}: {error}"),
            }
        }
        let tcp = connected.ok_or(refused)?;
        tcp.set_read_timeout(Some(TIMEOUT))
            .and_then(|()| tcp.set_write_timeout(Some(TIMEOUT)))
            .map_err(|error| format!("{}:{}: {error}", self.host, self.port))?;
        let config = if request.credential {
            &self.credential
        } else {
            &self.anonymous
        };
        let connection = ClientConnection::new(Arc::clone(config), self.name.clone())
            .map_err(|error| format!("TLS: {error}"))?;
        let mut stream = StreamOwned::new(connection, tcp);
        let mut head = format!(
            "{} {} HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nAccept: application/json\r\n",
            request.method, request.path, self.host, self.port
        );
        for (name, value) in &request.headers {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
        let body = request.form.as_deref().unwrap_or_default();
        if request.form.is_some() {
            head.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
        stream
            .write_all(head.as_bytes())
            .and_then(|()| stream.write_all(body.as_bytes()))
            .and_then(|()| stream.flush())
            .map_err(|error| format!("{} {}: {error}", request.method, request.path))?;
        let mut read = Vec::new();
        // A server may close without TLS's close notification once it has answered whole: what
        // was read is judged by its length below.
        if let Err(error) = (&mut stream).take(MAX_ANSWER_BYTES).read_to_end(&mut read)
            && error.kind() != std::io::ErrorKind::UnexpectedEof
        {
            return Err(format!("{} {}: {error}", request.method, request.path));
        }
        parse(&read).map_err(|why| format!("{} {}: {why}", request.method, request.path))
    }
}

/// The CA a server is checked under: the file's certificates, or the platform's.
fn roots(ca: Option<&Path>) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    match ca {
        Some(ca) => {
            for certificate in certificates(ca)? {
                roots
                    .add(certificate)
                    .map_err(|error| format!("{}: {error}", ca.display()))?;
            }
        }
        None => {
            for certificate in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(certificate);
            }
        }
    }
    if roots.is_empty() {
        return Err("no CA to check the Authority Plane's certificate under".to_owned());
    }
    Ok(roots)
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let read = CertificateDer::pem_file_iter(path)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|error| format!("{}: {error}", path.display()))?;
    if read.is_empty() {
        return Err(format!("{}: holds no certificate", path.display()));
    }
    Ok(read)
}

fn config(
    roots: &Arc<RootCertStore>,
) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>, String> {
    // The same provider every Permguard endpoint uses.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("TLS: {error}"))?
        .with_root_certificates(Arc::clone(roots)))
}

/// An HTTP/1.1 answer read whole: its status line, its headers and its body, by its length or its
/// chunks.
fn parse(read: &[u8]) -> Result<Answer, String> {
    let end = read
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or("the answer has no end of its headers")?;
    let head = std::str::from_utf8(&read[..end]).map_err(|_| "the headers are not text")?;
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or("the status line does not read")?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_ascii_lowercase(), value.trim().to_owned()))
        .collect();
    let rest = &read[end + 4..];
    let header = |name: &str| {
        headers
            .iter()
            .find(|(header, _)| header == name)
            .map(|(_, value)| value.as_str())
    };
    let body = if header("transfer-encoding").is_some_and(|value| value.contains("chunked")) {
        unchunk(rest)?
    } else if let Some(length) = header("content-length") {
        let length: usize = length.parse().map_err(|_| "a length that is no number")?;
        rest.get(..length)
            .ok_or("the answer is shorter than its length")?
            .to_vec()
    } else {
        rest.to_vec()
    };
    Ok(Answer {
        status,
        headers,
        body,
    })
}

fn unchunk(mut rest: &[u8]) -> Result<Vec<u8>, String> {
    let mut body = Vec::new();
    loop {
        let line = rest
            .windows(2)
            .position(|window| window == b"\r\n")
            .ok_or("a chunk without its size")?;
        let size = std::str::from_utf8(&rest[..line])
            .ok()
            .and_then(|size| usize::from_str_radix(size.split(';').next()?.trim(), 16).ok())
            .ok_or("a chunk size that does not read")?;
        rest = &rest[line + 2..];
        if size == 0 {
            return Ok(body);
        }
        body.extend_from_slice(rest.get(..size).ok_or("a chunk cut short")?);
        rest = rest.get(size + 2..).ok_or("a chunk without its end")?;
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn an_answer_reads_by_its_length_or_its_chunks() {
        let sized =
            parse(b"HTTP/1.1 400 Bad Request\r\nDPoP-Nonce: n1\r\nContent-Length: 2\r\n\r\n{}")
                .expect("read");
        assert_eq!(
            (sized.status, sized.header("dpop-nonce")),
            (400, Some("n1"))
        );
        assert_eq!(sized.body, b"{}");
        let chunked = parse(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\n{\"a\r\n4\r\n\":1}\r\n0\r\n\r\n",
        )
        .expect("read");
        assert_eq!(chunked.json().expect("JSON")["a"], 1);
        assert!(parse(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}").is_err());
    }
}
