// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Who is on the other end of a mutually authenticated connection.
//!
//! What a client certificate proved, carried from the handshake to whatever reads it
//! (`req1-iam-community.md` Transport): the certificate's key, held by the client, and its
//! fingerprint, which a token's `cnf.x5t#S256` names. It never says who the caller is or what it
//! may do: that is in its token, and a listener names no list of the certificates it answers.

use std::fmt;
use std::str::FromStr;

use anyhow::{Result, bail};

/// What the certificate at the other end of a connection said about its holder.
///
/// Produced by whatever terminates TLS, read by whatever authorises. It holds only what the
/// certificate itself asserted: nothing here is a decision, and nothing here is secret — a client
/// certificate is presented in the clear on every connection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerIdentity {
    subject: String,
    common_name: Option<String>,
    fingerprint: String,
    serial: String,
    /// The URI subject alternative names, in certificate order: what an authorization principal
    /// is read from (WP-2.4); the subject and common name above are labels.
    san_uris: Vec<String>,
    /// The SHA-256 of the subject public key info, lowercase hex: the other identifier a mapper
    /// rule may pin, surviving a renewal that keeps the key.
    spki_sha256: Option<String>,
    /// The chain the peer presented, its certificate first, as DER: what the Authority Plane's
    /// token endpoint verifies an attestation from (RFC 8705). The handshake proved its first
    /// certificate's key; whether it chains to a trusted authority is the endpoint's to decide.
    chain: Vec<Vec<u8>>,
}

impl PeerIdentity {
    /// Records what a certificate asserted.
    ///
    /// `fingerprint` is the SHA-256 of the certificate as presented, lowercase hex — the value every
    /// other tool prints, so an allowlist entry can be copied from `openssl x509 -fingerprint`
    /// without being reformatted by hand.
    pub fn new(
        subject: impl Into<String>,
        common_name: Option<String>,
        fingerprint: impl Into<String>,
        serial: impl Into<String>,
    ) -> Self {
        Self {
            subject: subject.into(),
            common_name,
            fingerprint: fingerprint.into(),
            serial: serial.into(),
            san_uris: Vec::new(),
            spki_sha256: None,
            chain: Vec::new(),
        }
    }

    /// Adds the chain the peer presented, its certificate first, as DER.
    pub fn with_chain(mut self, chain: Vec<Vec<u8>>) -> Self {
        self.chain = chain;
        self
    }

    /// The chain the peer presented, its certificate first, as DER; empty when not recorded.
    pub fn chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// Adds the URI subject alternative names the certificate carries.
    pub fn with_san_uris(mut self, uris: Vec<String>) -> Self {
        self.san_uris = uris;
        self
    }

    /// Adds the SHA-256 of the certificate's subject public key info, lowercase hex.
    pub fn with_spki_sha256(mut self, digest: impl Into<String>) -> Self {
        self.spki_sha256 = Some(digest.into());
        self
    }

    /// The URI subject alternative names, in certificate order.
    pub fn san_uris(&self) -> &[String] {
        &self.san_uris
    }

    /// The SHA-256 of the subject public key info, when the acceptor computed it.
    pub fn spki_sha256(&self) -> Option<&str> {
        self.spki_sha256.as_deref()
    }

    /// Returns the distinguished name the certificate carried, in RFC 4514 form.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// Returns the common name, when the subject has one.
    pub fn common_name(&self) -> Option<&str> {
        self.common_name.as_deref()
    }

    /// Returns the SHA-256 of the presented certificate, lowercase hex.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Returns the certificate's serial number as the authority issued it.
    pub fn serial(&self) -> &str {
        &self.serial
    }

    /// Returns the shortest thing that still identifies this peer to a human.
    ///
    /// The common name when there is one, the whole subject when there is not, and the fingerprint
    /// when the subject is empty — which is legal, and is what a certificate that identifies itself
    /// only by its SANs looks like.
    pub fn label(&self) -> &str {
        self.common_name
            .as_deref()
            .filter(|name| !name.is_empty())
            .or(Some(self.subject.as_str()))
            .filter(|subject| !subject.is_empty())
            .unwrap_or(&self.fingerprint)
    }
}

impl fmt::Display for PeerIdentity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.label())
    }
}

/// The RFC 9266 `tls-exporter` channel binding of one TLS 1.3 connection (WP-2.3):
/// `TLS-Exporter("EXPORTER-Channel-Binding", "", 32)`, computed by whatever terminated that
/// connection and handed to every request on it. A peer Host session signs it, so a proof made on
/// one connection never verifies on another; it is never read from a request, a header or a
/// frame, which is what makes a forwarded value no substitute.
///
/// One proof exchange authenticates one connection: the first session [`ChannelBinding::claim`]s
/// the binding, and every request of the connection shares that claim.
#[derive(Clone)]
pub struct ChannelBinding {
    exporter: [u8; 32],
    claimed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl ChannelBinding {
    /// The binding of a connection whose exporter is `exporter`, not yet claimed.
    pub fn new(exporter: [u8; 32]) -> Self {
        Self {
            exporter,
            claimed: std::sync::Arc::default(),
        }
    }

    /// The exporter value.
    pub fn exporter(&self) -> &[u8; 32] {
        &self.exporter
    }

    /// Claims the binding for one proof exchange: `true` the first time on this connection,
    /// `false` ever after.
    pub fn claim(&self) -> bool {
        !self.claimed.swap(true, std::sync::atomic::Ordering::SeqCst)
    }
}

impl PartialEq for ChannelBinding {
    fn eq(&self, other: &Self) -> bool {
        self.exporter == other.exporter
    }
}

impl Eq for ChannelBinding {}

impl fmt::Debug for ChannelBinding {
    /// Keyed by the connection's secrets: never written out.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ChannelBinding(..)")
    }
}

/// One `host.peers[]` entry (WP-2.3): a peer Host this one opens sessions with, by its `host_id`
/// and its first identity fingerprint, pinned out of band. Written `<host_id> sha256:<hex>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedPeer {
    host_id: [u8; 16],
    fingerprint: String,
}

impl PinnedPeer {
    /// The peer's `host_id`.
    pub fn host_id(&self) -> [u8; 16] {
        self.host_id
    }

    /// The peer's first identity fingerprint, `sha256:<hex>`.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }
}

impl FromStr for PinnedPeer {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let Some((host_id, fingerprint)) = value.trim().split_once(char::is_whitespace) else {
            bail!("a pinned peer is `<host_id> sha256:<hex>`");
        };
        let bytes = host_id_of(host_id)?;
        let fingerprint = fingerprint.trim();
        let digest = fingerprint.strip_prefix("sha256:").unwrap_or_default();
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            bail!(
                "`{fingerprint}` is not an identity fingerprint: `sha256:` and 64 lowercase hex \
                 characters"
            );
        }
        Ok(Self {
            host_id: bytes,
            fingerprint: fingerprint.to_owned(),
        })
    }
}

impl fmt::Display for PinnedPeer {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{} {}",
            host_id_text(&self.host_id),
            self.fingerprint
        )
    }
}

/// A Host id as configuration writes it: a lowercase UUIDv7.
fn host_id_of(text: &str) -> Result<[u8; 16]> {
    let hex: String = text.chars().filter(|c| *c != '-').collect();
    let canonical = text.len() == 36
        && [8, 13, 18, 23]
            .iter()
            .all(|at| text.as_bytes().get(*at) == Some(&b'-'))
        && hex.len() == 32
        && hex
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase());
    let mut bytes = [0u8; 16];
    for (at, byte) in bytes.iter_mut().enumerate() {
        *byte = canonical
            .then(|| u8::from_str_radix(hex.get(at * 2..at * 2 + 2)?, 16).ok())
            .flatten()
            .unwrap_or_default();
    }
    // A UUIDv7: version 7, the RFC 9562 variant.
    if !canonical || bytes[6] >> 4 != 7 || bytes[8] >> 6 != 0b10 {
        bail!("`{text}` is not a Host id: a lowercase UUIDv7");
    }
    Ok(bytes)
}

/// `host_id` as configuration writes it.
fn host_id_text(host_id: &[u8; 16]) -> String {
    let hex: String = host_id.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// Where a member reaches its coordinator, in its one canonical form, `https://<host>:<port>`,
/// or what is wrong with `address` (BUG-0290, DEC-0017): a `grpcs://` endpoint is the same
/// listener; an empty host, a missing port, a path, a query, a fragment or user info names no
/// listener a member could join, and is refused before an invitation's handoff carries it.
pub fn peer_address(address: &str) -> Result<String, String> {
    let refused = |why: &str| {
        format!(
            "`{address}` is not where a member reaches a coordinator ({why}): https://<host>:<port>"
        )
    };
    let rest = address
        .strip_prefix("https://")
        .or_else(|| address.strip_prefix("grpcs://"))
        .ok_or_else(|| refused("the scheme is https or grpcs"))?;
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains(['/', '?', '#', '@']) {
        return Err(refused(
            "a path, a query, a fragment or user info names no listener",
        ));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && host != "[" => (host, port),
        _ => return Err(refused("the host and its port are both needed")),
    };
    if port.is_empty()
        || !port.bytes().all(|byte| byte.is_ascii_digit())
        || port.parse::<u16>().map_or(true, |port| port == 0)
    {
        return Err(refused("the port is a number from 1 to 65535"));
    }
    match host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
    {
        Some(inner) => {
            if inner.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(refused("the bracketed host is an IPv6 address"));
            }
        }
        None if host.contains(':') => {
            return Err(refused("an IPv6 host is written in brackets"));
        }
        // An IPv4 address, or a DNS name as the member's TLS client reads one: labels of 1 to 63
        // letters, digits and inner hyphens, the last not all digits. `999.1.1.1`, `127.1` or
        // `1.2.3.4.5` is neither, and is refused here, where the invitation is written, rather
        // than at the join it could never complete (BUG-0370).
        None if host.parse::<std::net::Ipv4Addr>().is_ok() => {}
        None => {
            let label = |label: &str| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            };
            let numeric = host
                .rsplit('.')
                .next()
                .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()));
            if host.len() > 253 || !host.split('.').all(label) || numeric {
                return Err(refused("the host is a DNS name or an IP address"));
            }
        }
    }
    Ok(format!("https://{host}:{port}"))
}

/// The most endpoints one coordinator is named with (WP-28.7).
pub const MAX_COORDINATOR_ENDPOINTS: usize = 16;

/// One `host.coordinator_endpoints[]` entry (iteration 03, WP-28.7): where the coordinator
/// `host_id` is reached besides the address its memberships name, the instances of one Control
/// Plane, each `https://<host>:<port>`. A session opens on one and moves to the next when it
/// cannot connect; whichever answers proves the coordinator's identity, pinned as before.
/// Written `<host_id> <endpoint> [<endpoint> ...]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorEndpoints {
    host_id: [u8; 16],
    endpoints: Vec<String>,
}

impl CoordinatorEndpoints {
    /// The coordinator's `host_id`.
    pub fn host_id(&self) -> [u8; 16] {
        self.host_id
    }

    /// Its endpoints, in the order written, each in the canonical form [`peer_address`] gives.
    pub fn endpoints(&self) -> &[String] {
        &self.endpoints
    }
}

impl FromStr for CoordinatorEndpoints {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let words: Vec<&str> = value.split_whitespace().collect();
        let [host_id, named @ ..] = words.as_slice() else {
            bail!("a coordinator's endpoints are `<host_id> <https://host:port> ...`");
        };
        if named.is_empty() {
            bail!("a coordinator's endpoints are `<host_id> <https://host:port> ...`");
        }
        let host_id = host_id_of(host_id)?;
        let mut endpoints: Vec<String> = Vec::new();
        for word in named {
            let endpoint = peer_address(word).map_err(anyhow::Error::msg)?;
            if endpoints.contains(&endpoint) {
                bail!("`{endpoint}` is named twice: each endpoint once");
            }
            endpoints.push(endpoint);
        }
        if endpoints.len() > MAX_COORDINATOR_ENDPOINTS {
            bail!(
                "{} endpoints for one coordinator: at most {MAX_COORDINATOR_ENDPOINTS}",
                endpoints.len()
            );
        }
        Ok(Self { host_id, endpoints })
    }
}

impl fmt::Display for CoordinatorEndpoints {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", host_id_text(&self.host_id))?;
        for endpoint in &self.endpoints {
            write!(formatter, " {endpoint}")?;
        }
        Ok(())
    }
}

/// Whether the Host listener serves peer Host sessions, as the deployment states it with
/// `admin.peer_sessions` (WP-2.3). A TLS-terminating proxy or sidecar is invisible to the
/// process, so a deployment behind one says `disabled`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerSessions {
    /// The listener's TLS connections are end to end with the peers.
    EndToEnd,
    /// Peer sessions are not served.
    Disabled,
}

impl PeerSessions {
    /// The word the setting is written as.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EndToEnd => "end_to_end",
            Self::Disabled => "disabled",
        }
    }
}

impl FromStr for PeerSessions {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim() {
            "end_to_end" => Ok(Self::EndToEnd),
            "disabled" => Ok(Self::Disabled),
            other => bail!("`{other}` is not a peer-session mode: `end_to_end` or `disabled`"),
        }
    }
}

/// What discovery publishes about peer sessions: whether they are served and, when they are not
/// or are with a limit, why (WP-2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
pub struct PeerSessionsReport {
    /// Whether the PeerChannel serves sessions on this listener.
    pub served: bool,
    /// Why not, or the limit it serves them under.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

impl PeerSessionsReport {
    /// No Host listener is configured.
    pub const NO_LISTENER: &'static str = "no_listener";
    /// `admin.peer_sessions` is `disabled`.
    pub const DISABLED: &'static str = "disabled";
    /// The listener demands no client certificate.
    pub const NO_CLIENT_CERTIFICATE: &'static str = "no_client_certificate";
    /// Served, and a connection the listener accepts at TLS 1.2 is refused a session: the
    /// RFC 9266 exporter is used only on TLS 1.3.
    pub const TLS_1_2_REFUSED: &'static str = "tls_1_2_refused";
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    const FINGERPRINT: &str = "3f9a0c2e5b71d84a6c0f1e2d3a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d";

    fn operator() -> PeerIdentity {
        PeerIdentity::new(
            "CN=local-operator,O=Permguard",
            Some("local-operator".to_owned()),
            FINGERPRINT,
            "01",
        )
    }

    #[test]
    fn test_a_peer_falls_back_to_something_a_human_can_read() {
        assert_eq!(operator().label(), "local-operator");

        let no_name = PeerIdentity::new("O=Permguard", None, FINGERPRINT, "01");
        assert_eq!(no_name.label(), "O=Permguard");

        let nothing = PeerIdentity::new("", None, FINGERPRINT, "01");
        assert_eq!(nothing.label(), FINGERPRINT);
    }
}
