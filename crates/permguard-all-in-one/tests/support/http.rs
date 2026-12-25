// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One HTTP exchange a test makes of a listener, as a client would send it: the method, headers
//! and body it is given, over TLS under the CA file it names when the URL is `https`. The answer
//! is its status, its headers and its body, whatever the status.

#![allow(dead_code)]

use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use permguard_client::tls::TlsOptions;

/// How long a test waits for a connection, a write or a read.
const WAIT: Duration = Duration::from_secs(10);

/// What a listener answered.
pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl Answer {
    /// The value of the header `name`, matched without regard to case, when it was sent.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(sent, _)| sent.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Sends `method` to `url` with `headers` and `body`, on a connection of its own, and reads the
/// answer whole. An `https` URL is verified under `ca`; a connection or a read that fails is the
/// error, never an answer.
pub fn exchange(
    method: &str,
    url: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
    ca: Option<&Path>,
) -> Result<Answer, String> {
    let (tls, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(format!("{url}: neither http nor https"));
    };
    let (authority, path) = rest
        .find('/')
        .map_or((rest, "/"), |at| (&rest[..at], &rest[at..]));
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (
            host,
            port.parse::<u16>()
                .map_err(|error| format!("{url}: the port: {error}"))?,
        ),
        _ => (authority, if tls { 443 } else { 80 }),
    };
    let host = host.trim_start_matches('[').trim_end_matches(']');
    // Resolved as Permguard's own clients resolve: a name under `localhost` is the loopback on
    // every system, Windows' resolver included, which does not know it.
    let addresses = permguard_core::resolve::addresses(host, port)
        .map_err(|error| format!("{url}: {error}"))?;
    let tcp =
        TcpStream::connect(addresses.as_slice()).map_err(|error| format!("{url}: {error}"))?;
    tcp.set_read_timeout(Some(WAIT))
        .and_then(|()| tcp.set_write_timeout(Some(WAIT)))
        .map_err(|error| format!("{url}: {error}"))?;

    let mut request =
        format!("{method} {path} HTTP/1.1\r\nhost: {authority}\r\nconnection: close\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    let body = body.unwrap_or_default();
    request.push_str(&format!("content-length: {}\r\n\r\n{body}", body.len()));

    let answered = if tls {
        let config = TlsOptions {
            ca_file: ca.map(Path::to_path_buf),
            ..TlsOptions::default()
        }
        .client_config()
        .map_err(|error| format!("{url}: {error}"))?;
        let name = rustls::pki_types::ServerName::try_from(host.to_owned())
            .map_err(|error| format!("{url}: {error}"))?;
        let connection = rustls::ClientConnection::new(Arc::clone(&config), name)
            .map_err(|error| format!("{url}: {error}"))?;
        round_trip(rustls::StreamOwned::new(connection, tcp), &request)
    } else {
        round_trip(tcp, &request)
    }
    .map_err(|error| format!("{url}: {error}"))?;
    parse(&answered).ok_or_else(|| {
        format!(
            "{url}: the answer does not read: {}",
            String::from_utf8_lossy(&answered)
        )
    })
}

/// Writes `request` on `stream` and reads until the listener closes it. A TLS listener that
/// closes without its `close_notify` has still answered what it sent.
fn round_trip(
    mut stream: impl std::io::Read + std::io::Write,
    request: &str,
) -> std::io::Result<Vec<u8>> {
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    let mut answered = Vec::new();
    match stream.read_to_end(&mut answered) {
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof && !answered.is_empty() => {
            Ok(answered)
        }
        read => read.map(|_| answered),
    }
}

/// The status, headers and body of `answered`, its body dechunked when it was sent in chunks.
fn parse(answered: &[u8]) -> Option<Answer> {
    let split = answered
        .windows(4)
        .position(|window| window == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&answered[..split]).ok()?;
    let mut lines = head.split("\r\n");
    let status = lines.next()?.split_whitespace().nth(1)?.parse().ok()?;
    let headers: Vec<(String, String)> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_owned(), value.trim().to_owned()))
        .collect();
    let chunked = headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("transfer-encoding") && value.eq_ignore_ascii_case("chunked")
    });
    let body = &answered[split + 4..];
    let body = if chunked {
        dechunk(body)?
    } else {
        body.to_vec()
    };
    Some(Answer {
        status,
        headers,
        body: String::from_utf8_lossy(&body).into_owned(),
    })
}

/// The bytes a chunked body carries, its trailers left out.
fn dechunk(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut whole = Vec::new();
    loop {
        let end = body.windows(2).position(|window| window == b"\r\n")?;
        let size = std::str::from_utf8(&body[..end]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        body = &body[end + 2..];
        if size == 0 {
            return Some(whole);
        }
        whole.extend_from_slice(body.get(..size)?);
        body = body.get(size + 2..)?;
    }
}
