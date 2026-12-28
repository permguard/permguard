// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The trust fetcher (`req1-iam-community.md` The bundle: an endpoint or a fixed root, The JWKS:
//! fetched and refreshed): the one component of the Authority Plane that reads trust material over
//! the network, a `spiffe` Identity Source's bundle from its endpoint, each CRL of an `x509` one
//! from its `url`, and an `oidc` one's JWKS, from its URL or the one its issuer's discovery
//! document names. Those addresses may come from a customer, so a source is never a way into the
//! operator's network.
//!
//! | Control     | Rule                                                                             |
//! | ----------- | -------------------------------------------------------------------------------- |
//! | Scheme      | `https` only, but in `development`                                               |
//! | Destination | refused when an address it resolves to is not a public unicast address: loopback, private (RFC 1918, `fc00::/7`), shared (`100.64.0.0/10`), link-local (`169.254.0.0/16`, the cloud metadata address, `fe80::/10`), unspecified, multicast, reserved or of the special-purpose registries, an IPv6 address that carries an IPv4 one judged by it; unless `authorityPlane.egress.allow` lists it ([`Egress`], [`refused_range`]) |
//! | DNS         | resolved once, every address checked, and the connection made to the address checked; through an egress proxy with `resolve: proxy`, a name is the proxy's to resolve |
//! | Proxy       | `authorityPlane.egress.proxy`, optional: `CONNECT` through it, the egress rules checked before, the destination's TLS verified inside the tunnel as without it; `bypass` reaches a destination directly, still under the rules (`req4-egress-proxy-otlp-tls.md` Part 2, the server package's `fetch`) |
//! | Redirects   | refused                                                                          |
//! | Limits      | [`FETCH_TIMEOUT`] a fetch, [`MAX_ANSWER_BYTES`] an answer, 100 certificates or keys a bundle or a JWKS |
//! | Refresh     | on the bundle's hint, before the CRL's `nextUpdate`, on the JWKS's `Cache-Control` `max-age` held between [`MIN_JWKS_REFRESH`] and [`MAX_JWKS_REFRESH`], with backoff and jitter; one fetch at a time a source, [`PER_TENANT`] a tenant, [`PER_PLANE`] an Authority Plane ([`run`]) |
//! | A `kid` not yet held | one fetch of the source's JWKS, at most once a minute a source (`Authority::want_jwks`) |
//! | A create or an update | one fetch of an `oidc` source's JWKS after the commit when it holds none, within [`FETCH_TIMEOUT`], answered with what it read or why it read nothing, never failing the change ([`answer_jwks`]) |
//! | Credentials | none sent to a destination: no client certificate, no token, no cookie; the proxy's `Proxy-Authorization` on `CONNECT` alone |
//! | Lock        | the network fetch never runs under the tokens' revision row: storing what it read is a change of the sources (`Authority::keep_fetched`) |
//! | Failure     | touches its own source only: its last good material serves until `bundle.max_age`, the CRL's `nextUpdate` or `jwks.max_age`; the source keeps it, `fetch_failed` of that address, once for each reason, and [`FETCH_FAILURES`] counts it by material (SEC-072, `Authority::keep_failed`); the reason names the address and what failed by its kind, never the egress proxy, an address a name resolved to or an internal error, which the warning `authority.fetch_failed` alone carries ([`Refused`]) |
//! | One CA, one source | a bundle whose roots another source holds, or of whose chain another tenant's holds a CA, is a failing fetch: the bundle held serves, and the source keeps why (`Authority::keep_fetched`) |
//!
//! | Trust       | the platform's roots; a `spiffe` source's bundle, for `https_spiffe`; an `oidc` source's `tls.anchor` alone, when it names one ([`Endpoint`]) |
//!
//! A bundle endpoint is trusted by its profile: `https_web`, a public TLS certificate under the
//! platform's roots; `https_spiffe`, an SVID of its own trust domain, `endpoint_spiffe_id`, under
//! the bundle the source holds. An `oidc` source's issuer, its discovery document and its JWKS, is
//! trusted under the platform's roots, or under the CA certificates its `tls.anchor` names and no
//! other, which trust no other source's fetch (`req3-oidc-private-issuers.md`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_core::network::Network;
use permguard_host::spiffe::{self, SpiffeId};
use permguard_host::x509;

use crate::identity_sources::settings::{
    self, Material as Held, OidcSettings, Profile, SpiffeSettings, X509Settings,
};
use crate::identity_sources::{IdentitySource, OIDC, SPIFFE, X509, oidc};

/// The shortest wait before a JWKS is read again, whatever its `Cache-Control` says: 5 minutes.
pub const MIN_JWKS_REFRESH: u64 = 300;
/// The longest wait before a JWKS is read again, and the wait without a `Cache-Control`
/// `max-age`: one hour.
pub const MAX_JWKS_REFRESH: u64 = 3_600;

/// How long one fetch takes at most, the resolution, the connection and the answer together.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest answer read.
pub const MAX_ANSWER_BYTES: usize = 1 << 20;
/// How many fetches run at once for one tenant.
pub const PER_TENANT: usize = 4;
/// How many fetches run at once on one Authority Plane.
pub const PER_PLANE: usize = 32;
/// How often a bundle is read again when it hints no refresh.
pub const DEFAULT_REFRESH: u64 = 300;
/// The shortest refresh a bundle's hint, or a CRL's `nextUpdate`, asks: a hint of nothing never
/// makes the fetcher read an endpoint without pause.
pub const MIN_REFRESH: u64 = 30;
/// The longest wait after failures, before jitter.
const MAX_BACKOFF: u64 = 3_600;
/// How often the sources are looked at for material due.
const TICK: Duration = Duration::from_secs(1);

/// Fetches that failed, by `material` (SEC-072).
pub const FETCH_FAILURES: permguard_core::Metric = permguard_core::Metric::counter(
    "permguard_authority_fetch_failures_total",
    "Fetches of an Identity Source's trust material that failed, by material; its last good material serves meanwhile.",
);

/// Why a fetch read nothing (SEC-072): the address the source gives, what failed by its kind, and
/// everything the operator reads of it, made where the fetch failed.
///
/// Its `Display` is the reason a tenant reads, in `fetch_failed` and in the answer of a create or
/// an update that fetched: built from the address and the kind alone, so it never names the
/// operator's egress proxy, an address a name resolved to or an internal error. What the
/// destination itself answered, its status, its TLS or what it sent, is the tenant's own server's
/// and stays in it. [`Refused::detail`] carries everything, for the warning
/// `authority.fetch_failed` in the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    url: String,
    failure: Failure,
    detail: String,
}

/// What failed, by its kind: the closed list a tenant's reason is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// The egress rules refuse the address or its scheme: nothing was sent.
    Egress(Rule),
    /// Its host was not resolved, or resolves to no address.
    Unresolved,
    /// No address of its host accepted a connection.
    NoConnection,
    /// No complete answer within [`FETCH_TIMEOUT`].
    Timeout,
    /// Its TLS failed, what the destination's handshake or the trust it is read under says.
    Tls(String),
    /// It answered a status but 200, `redirect` when it is a redirect, never followed.
    Status { status: String, redirect: bool },
    /// What it answered is refused: unread, past the limits, or no material of its kind.
    Answer(String),
    /// The platform's egress, its forward proxy, did not carry the fetch: the operator's side.
    Proxy(Proxied),
    /// A fault of the platform's own, not of the destination.
    Platform,
}

/// Which egress rule refused a fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// Not `https`, outside `development`.
    NotHttps,
    /// It names a user or a fragment.
    UserOrFragment,
    /// It names a port that is not one.
    Port,
    /// It names no host.
    Host,
    /// An address its host is, or resolves to, is not a public unicast address the rules admit.
    Address,
    /// It makes no valid HTTP request.
    Request,
}

/// How the platform's egress proxy did not carry a fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proxied {
    /// It was not resolved or reached, its TLS or its credentials failed, or it answered nothing
    /// in time or a status but 2xx, 403, 502, 503 and 504.
    Failed,
    /// It answered `CONNECT` 403: its own rules refuse the destination.
    Refused,
    /// It answered 502, 503 or 504 for every address `CONNECT` named: it reached none.
    NoAddress,
}

impl std::fmt::Display for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::NotHttps => {
                "it is not https: trust material is read over https only, but in development"
            }
            Self::UserOrFragment => "it names a user or a fragment",
            Self::Port => "it names no valid port",
            Self::Host => "it names no host",
            Self::Address => "an address of its host is not one they admit",
            Self::Request => "it makes no valid request",
        })
    }
}

impl Refused {
    /// `url` failed by `failure`, its detail what the reason says.
    pub fn new(url: impl Into<String>, failure: Failure) -> Self {
        let mut refused = Self {
            url: url.into(),
            failure,
            detail: String::new(),
        };
        refused.detail = refused.to_string();
        refused
    }

    /// `url` failed by `failure`, `detail` everything the operator reads of it, in the log alone:
    /// the proxy, the addresses tried and the errors that are not the destination's.
    pub fn detailed(url: impl Into<String>, failure: Failure, detail: impl Into<String>) -> Self {
        Self {
            url: url.into(),
            failure,
            detail: detail.into(),
        }
    }

    /// The address the source gives that failed.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// What failed, by its kind.
    pub fn failure(&self) -> &Failure {
        &self.failure
    }

    /// What the operator reads of the failure, in the log alone: never on a wire a tenant reads.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl std::fmt::Display for Refused {
    /// The reason a tenant reads: the address and what failed, by its kind.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let url = &self.url;
        match &self.failure {
            Failure::Egress(rule) => write!(f, "{url}: refused by the egress rules: {rule}"),
            Failure::Unresolved => write!(f, "{url}: its host was not resolved"),
            Failure::NoConnection => {
                write!(f, "{url}: no address of its host accepted a connection")
            }
            Failure::Timeout => write!(
                f,
                "{url}: no complete answer within {}s",
                FETCH_TIMEOUT.as_secs()
            ),
            Failure::Tls(why) => write!(f, "{url}: its TLS: {why}"),
            Failure::Status {
                status,
                redirect: false,
            } => write!(f, "{url} answered {status}"),
            Failure::Status {
                status,
                redirect: true,
            } => write!(f, "{url} answered {status}: a redirect is never followed"),
            Failure::Answer(why) => write!(f, "{url}: its answer: {why}"),
            Failure::Proxy(Proxied::Failed) => {
                write!(f, "{url}: not read: the platform's egress failed")
            }
            Failure::Proxy(Proxied::Refused) => {
                write!(f, "{url}: refused by the platform's egress")
            }
            Failure::Proxy(Proxied::NoAddress) => write!(
                f,
                "{url}: the platform's egress reached no address of its host"
            ),
            Failure::Platform => write!(f, "{url}: not read: the platform failed"),
        }
    }
}

/// The egress rules: which scheme a fetch takes, and which addresses it may reach.
#[derive(Debug, Clone, Default)]
pub struct Egress {
    allow: Vec<Network>,
    plain: bool,
}

impl Egress {
    /// The rules of `allow`, `authorityPlane.egress.allow`; `plain` lets a fetch take `http`, in
    /// `development` only.
    pub fn new(allow: Vec<Network>, plain: bool) -> Self {
        Self { allow, plain }
    }

    /// The rules `config` states.
    pub fn of(config: &permguard_core::Config) -> anyhow::Result<Self> {
        Ok(Self::new(
            permguard_core::planes::settings::authority_egress_allow(config)?,
            config.assurance().profile()
                == permguard_core::assurance::AssuranceProfile::Development,
        ))
    }

    /// Whether a fetch of `url` may reach `address`, one its host is or resolves to: refused when
    /// it is not a public unicast address ([`refused_range`]), unless `authorityPlane.egress.allow`
    /// lists it, as written or as the IPv4 address an IPv4-mapped one carries. The address and its
    /// range are the detail, never the reason: a name's addresses are the operator's network.
    pub fn admits(&self, url: &str, address: IpAddr) -> Result<(), Refused> {
        let Some(range) = refused_range(address) else {
            return Ok(());
        };
        if self
            .allow
            .iter()
            .any(|network| network.contains(address) || network.contains(address.to_canonical()))
        {
            return Ok(());
        }
        Err(Refused::detailed(
            url,
            Failure::Egress(Rule::Address),
            format!(
                "{url}: refused by the egress rules: {address} is {range}: list it in \
                 authorityPlane.egress.allow to reach it"
            ),
        ))
    }

    /// The parts of `url` a fetch reaches: its scheme allowed, a host, no user.
    pub fn target(&self, url: &str) -> Result<Target, Refused> {
        let (secure, rest) = match url.split_once("://") {
            Some(("https", rest)) => (true, rest),
            Some(("http", rest)) if self.plain => (false, rest),
            _ => return Err(Refused::new(url, Failure::Egress(Rule::NotHttps))),
        };
        let (authority, path) = match rest.find(['/', '?']) {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, "/"),
        };
        if authority.contains('@') || url.contains('#') {
            return Err(Refused::new(url, Failure::Egress(Rule::UserOrFragment)));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => (
                host,
                port.parse::<u16>()
                    .map_err(|_| Refused::new(url, Failure::Egress(Rule::Port)))?,
            ),
            _ => (authority, if secure { 443 } else { 80 }),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err(Refused::new(url, Failure::Egress(Rule::Host)));
        }
        let path = if path.starts_with('?') {
            format!("/{path}")
        } else {
            path.to_owned()
        };
        Ok(Target {
            secure,
            host: host.to_owned(),
            authority: authority.to_owned(),
            port,
            path,
        })
    }
}

/// The range a fetch never reaches by itself that `address` is in, when it is in one: every
/// address that is not a public unicast address (the IANA special-purpose registries), an IPv6
/// address that carries an IPv4 one, IPv4-mapped, IPv4-compatible, NAT64 or 6to4, judged by the
/// IPv4 address it carries.
pub fn refused_range(address: IpAddr) -> Option<&'static str> {
    match address {
        IpAddr::V4(v4) => refused_v4(v4),
        IpAddr::V6(v6) => refused_v6(v6),
    }
}

fn refused_v4(address: std::net::Ipv4Addr) -> Option<&'static str> {
    let [a, b, c, _] = address.octets();
    Some(match (a, b, c) {
        (0, _, _) => "unspecified, \"this network\" (0.0.0.0/8)",
        (10, _, _) | (172, 16..=31, _) | (192, 168, _) => "private (RFC 1918)",
        (100, 64..=127, _) => "shared address space (100.64.0.0/10)",
        (127, _, _) => "loopback",
        (169, 254, _) => "link-local, where the cloud metadata address is",
        (192, 0, 0) => "an IETF protocol assignment (192.0.0.0/24)",
        (192, 0, 2) | (198, 51, 100) | (203, 0, 113) => "for documentation",
        (192, 88, 99) => "a 6to4 relay (192.88.99.0/24)",
        (198, 18..=19, _) => "for benchmarking (198.18.0.0/15)",
        (224..=239, _, _) => "multicast",
        (240..=255, _, _) => "reserved, or broadcast (240.0.0.0/4)",
        _ => return None,
    })
}

fn refused_v6(address: std::net::Ipv6Addr) -> Option<&'static str> {
    let segments = address.segments();
    let carried = |high: u16, low: u16| {
        let [a, b] = high.to_be_bytes();
        let [c, d] = low.to_be_bytes();
        std::net::Ipv4Addr::new(a, b, c, d)
    };
    if address.is_unspecified() {
        return Some("unspecified");
    }
    if address.is_loopback() {
        return Some("loopback");
    }
    // IPv4-mapped `::ffff:0:0/96` and IPv4-compatible `::/96`: the IPv4 address they carry.
    if segments[..5] == [0; 5] && matches!(segments[5], 0 | 0xffff) {
        let ipv4 = refused_v4(carried(segments[6], segments[7]));
        return match segments[5] {
            0xffff => ipv4,
            _ => Some(ipv4.unwrap_or("an IPv4-compatible address (::/96), deprecated")),
        };
    }
    // NAT64, `64:ff9b::/96`: the IPv4 address it carries; `64:ff9b:1::/48` is local.
    if segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
        return refused_v4(carried(segments[6], segments[7]));
    }
    if segments[0] == 0x64 && segments[1] == 0xff9b && segments[2] == 1 {
        return Some("a local-use NAT64 prefix (64:ff9b:1::/48)");
    }
    // 6to4, `2002::/16`: the IPv4 address in its next 32 bits.
    if segments[0] == 0x2002 {
        return refused_v4(carried(segments[1], segments[2]));
    }
    Some(match segments[0] {
        0xfc00..=0xfdff => "a unique local address (fc00::/7)",
        0xfe80..=0xfebf => "link-local (fe80::/10)",
        0xfec0..=0xfeff => "site-local (fec0::/10)",
        0xff00..=0xffff => "multicast",
        0x2001 if segments[1] < 0x0200 => "an IETF protocol assignment (2001::/23)",
        0x2001 if segments[1] == 0x0db8 => "for documentation (2001:db8::/32)",
        0x3fff if segments[1] < 0x1000 => "for documentation (3fff::/20)",
        0x2000..=0x3fff => return None,
        _ => "not a global unicast address (outside 2000::/3)",
    })
}

/// What a fetch reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// `https`, or `http` in `development`.
    pub secure: bool,
    pub host: String,
    /// The host and port as the URL writes them: the `Host` header.
    pub authority: String,
    pub port: u16,
    pub path: String,
}

/// How the endpoint a fetch reaches is trusted.
#[derive(Debug, Clone)]
pub enum Endpoint {
    /// By a public TLS certificate, under the platform's roots: `https_web`, every CRL, and an
    /// `oidc` source that names no `tls.anchor`.
    Web,
    /// By an SVID of its trust domain, `id`, under the bundle `roots`: `https_spiffe`.
    Spiffe { id: SpiffeId, roots: Vec<Vec<u8>> },
    /// By a TLS certificate for its host, verified as [`Self::Web`] is, but under the CA
    /// certificates `roots` alone, DER, never the platform's: an `oidc` source's `tls.anchor`.
    Anchored { roots: Vec<Vec<u8>> },
}

/// What one `GET` answered: its body, and the `max-age` of its `Cache-Control`, when it gave one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fetched {
    pub body: Vec<u8>,
    pub max_age: Option<u64>,
}

/// The `max-age` a `Cache-Control` header value gives, in seconds, when it gives one.
pub fn max_age_of(cache_control: &str) -> Option<u64> {
    cache_control.split(',').find_map(|directive| {
        let (name, value) = directive.trim().split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("max-age")
            .then(|| value.trim().trim_matches('"').parse().ok())
            .flatten()
    })
}

/// The network a fetch reads through: one `GET` of `url`, `accept` its media type, its endpoint
/// trusted as `endpoint` says, under the egress rules and the limits above. The Plane's domain
/// opens no connection: its server package gives the fetcher (`permguard-authority-plane-server`).
pub trait Fetch: Send + Sync {
    fn get<'a>(
        &'a self,
        url: &'a str,
        accept: &'a str,
        endpoint: &'a Endpoint,
    ) -> permguard_core::BoxFuture<'a, Result<Fetched, Refused>>;
}

/// `source` as its tenant states it now, keeping of `held`, the one it replaces, what the fetcher
/// read from the same addresses ([`addresses`]): a source whose addresses changed holds nothing
/// until the fetcher reads it again.
pub fn carried(mut source: IdentitySource, held: Option<&IdentitySource>) -> IdentitySource {
    let Some(held) = held else {
        return source;
    };
    if source.material.is_none()
        && held.material.is_some()
        && held.kind == source.kind
        && addresses(&source) == addresses(held)
    {
        source.material = held.material.clone();
    }
    source
}

/// Where the fetcher reads `source`'s material from, as its settings state it: a `spiffe` source's
/// bundle endpoint and how it is trusted, an `x509` source's CRLs, an `oidc` source's issuer, JWKS
/// URL, the algorithms its keys count for and the anchor its issuer is trusted under, so a JWKS
/// read under another trust is read again; never how long the material serves. A kind the
/// fetcher reads nothing of has no address.
fn addresses(source: &IdentitySource) -> Option<serde_json::Value> {
    let setting = |name: &str| source.settings.get(name).cloned();
    match source.kind.as_str() {
        SPIFFE => {
            let bundle = source.settings.get("bundle");
            let member = |name: &str| bundle.and_then(|bundle| bundle.get(name)).cloned();
            Some(serde_json::json!([
                member("url"),
                member("profile").unwrap_or_else(|| "https_web".into()),
                member("endpoint_spiffe_id"),
            ]))
        }
        X509 => Some(serde_json::json!([setting("crl")])),
        OIDC => Some(serde_json::json!([
            setting("issuer"),
            source
                .settings
                .get("jwks")
                .and_then(|jwks| jwks.get("url"))
                .cloned(),
            setting("algorithms"),
            setting("tls"),
        ])),
        _ => None,
    }
}

/// What one source's fetch reads, from where, and how its endpoint is trusted: taken from the
/// source as it stood, so what is kept is refused when the source changed meanwhile.
#[derive(Debug, Clone)]
pub struct Due {
    /// The source, as it stood when the fetch was planned.
    pub source: IdentitySource,
    pub url: String,
    pub kind: Material,
    pub endpoint: Endpoint,
}

/// The material a fetch reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Material {
    Bundle,
    Crl,
    /// An `oidc` source's JWKS, from the URL it names.
    Jwks,
    /// An `oidc` source's JWKS, from the `jwks_uri` its issuer's discovery document names, read
    /// first, at every fetch.
    Discovery,
}

impl Material {
    /// Its name, as [`FETCH_FAILURES`] labels it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bundle => "bundle",
            Self::Crl => "crl",
            Self::Jwks => "jwks",
            Self::Discovery => "discovery",
        }
    }

    /// The media type asked.
    pub fn accept(self) -> &'static str {
        match self {
            Self::Bundle | Self::Discovery => "application/json",
            Self::Crl => "application/pkix-crl",
            Self::Jwks => "application/jwk-set+json, application/json",
        }
    }
}

/// What a fetch read, parsed: what `Authority::keep_fetched` stores.
#[derive(Debug, Clone)]
pub enum Read {
    Bundle(spiffe::Bundle),
    /// The CRL, DER.
    Crl(Vec<u8>),
    /// A JWKS: the keys that count, the `max-age` its answer gave, and the URL its issuer's
    /// discovery document named when the source names none.
    Jwks {
        keys: Vec<serde_json::Value>,
        max_age: Option<u64>,
        discovered: Option<String>,
    },
}

impl Due {
    /// The fetches `source` asks, each of its material read from an address: a `spiffe` source's
    /// bundle endpoint, each CRL of an `x509` one given by its `url`, an `oidc` one's JWKS, under
    /// its `tls.anchor` when it names one.
    pub fn of(source: &IdentitySource) -> Result<Vec<Self>, String> {
        match source.kind.as_str() {
            SPIFFE => {
                let held: SpiffeSettings = settings::read(&source.settings)?;
                let Some(bundle) = held.bundle else {
                    return Ok(Vec::new());
                };
                let endpoint = match bundle.profile {
                    Profile::HttpsWeb => Endpoint::Web,
                    Profile::HttpsSpiffe => Endpoint::Spiffe {
                        id: SpiffeId::parse(
                            bundle.endpoint_spiffe_id.as_deref().unwrap_or_default(),
                        )?,
                        roots: Held::of(source)?.roots_der()?,
                    },
                };
                Ok(vec![Self {
                    source: source.clone(),
                    url: bundle.url,
                    kind: Material::Bundle,
                    endpoint,
                }])
            }
            X509 => {
                let held: X509Settings = settings::read(&source.settings)?;
                Ok(held
                    .crl
                    .into_iter()
                    .filter_map(|crl| crl.url)
                    .map(|url| Self {
                        source: source.clone(),
                        url,
                        kind: Material::Crl,
                        endpoint: Endpoint::Web,
                    })
                    .collect())
            }
            OIDC => {
                let held: OidcSettings = settings::read(&source.settings)?;
                let (url, kind) = match held.jwks_url() {
                    Some(url) => (url.to_owned(), Material::Jwks),
                    None => (oidc::discovery_url(&held.issuer), Material::Discovery),
                };
                // The discovery document and the JWKS it names, both under this one trust.
                let endpoint = match held.anchor() {
                    Some(anchor) => Endpoint::Anchored {
                        roots: anchor.der()?,
                    },
                    None => Endpoint::Web,
                };
                Ok(vec![Self {
                    source: source.clone(),
                    url,
                    kind,
                    endpoint,
                }])
            }
            _ => Ok(Vec::new()),
        }
    }

    /// What the schedule knows this fetch by: its source and its address.
    pub fn key(&self) -> String {
        format!("{} {}", self.source.reference().key(), self.url)
    }

    /// Reads it through `fetcher`, and parses what it read: a JWKS without a URL of its own after
    /// its issuer's discovery document, whose `issuer` must be the source's and `jwks_uri` `https`.
    pub async fn read(&self, fetcher: &dyn Fetch) -> Result<Read, Refused> {
        let fetched = fetcher
            .get(&self.url, self.kind.accept(), &self.endpoint)
            .await?;
        let failed = |url: &str, why: String| Refused::new(url, Failure::Answer(why));
        match self.kind {
            Material::Bundle => spiffe::Bundle::parse(&fetched.body)
                .map(Read::Bundle)
                .map_err(|why| failed(&self.url, why)),
            Material::Crl => x509::crl_of(&fetched.body)
                .map(Read::Crl)
                .map_err(|why| failed(&self.url, why)),
            Material::Jwks | Material::Discovery => {
                let held: OidcSettings = settings::read(&self.source.settings).map_err(|why| {
                    Refused::detailed(
                        &self.url,
                        Failure::Platform,
                        format!("{}: the source's settings do not read: {why}", self.url),
                    )
                })?;
                let (url, fetched, discovered) = if self.kind == Material::Discovery {
                    let uri = oidc::jwks_uri(&fetched.body, &held.issuer)
                        .map_err(|why| failed(&self.url, why))?;
                    let jwks = fetcher
                        .get(&uri, Material::Jwks.accept(), &self.endpoint)
                        .await?;
                    (uri.clone(), jwks, Some(uri))
                } else {
                    (self.url.clone(), fetched, None)
                };
                let keys = oidc::counted_keys(&fetched.body, &held.algorithms)
                    .map_err(|why| failed(&url, why))?;
                Ok(Read::Jwks {
                    keys,
                    max_age: fetched.max_age,
                    discovered,
                })
            }
        }
    }
}

/// Reads `due` once, through `fetcher`, the discovery document and the JWKS together within
/// [`FETCH_TIMEOUT`]: what it read, or the reason a tenant reads why it read nothing, its detail
/// said in the log ([`said`]).
pub async fn read_once(due: &Due, fetcher: &dyn Fetch) -> Result<Read, String> {
    let refused = match tokio::time::timeout(FETCH_TIMEOUT, due.read(fetcher)).await {
        Ok(Ok(read)) => return Ok(read),
        Ok(Err(refused)) => refused,
        Err(_) => Refused::new(&due.url, Failure::Timeout),
    };
    said(&due.key(), &refused.to_string(), refused.detail());
    Err(refused.to_string())
}

/// The warning `authority.fetch_failed` of the fetch `key`: `reason`, what its tenant reads, and
/// `detail`, everything the operator reads, the proxy and the addresses tried included (SEC-072).
fn said(key: &str, reason: &str, detail: &str) {
    tracing::warn!(
        event.name = "authority.fetch_failed",
        component = crate::COMPONENT,
        fetch = %key,
        reason = %reason,
        error = %detail,
        "the trust material of an Identity Source was not read: its last good material serves \
         until its bound, then no token is issued under it"
    );
}

/// `answer`, a create or an update of a source of `tenant` committed, with its JWKS when it is
/// an `oidc` source (`req1-iam-community.md` Register an `oidc` issuer as an Identity Source,
/// `create`): one fetch through `fetcher`, the trust fetcher's network once it runs, bounded,
/// when the source holds none, kept as the fetcher keeps one;
/// the JWKS then in force, `fresh` with its keys, or why none was read. The network never fails
/// the change, which is committed already, and the fetcher's loop reads the JWKS on its schedule.
pub async fn answer_jwks(
    authority: Arc<crate::authority::Authority>,
    fetcher: Option<Arc<dyn Fetch>>,
    tenant: String,
    mut answer: crate::authority::IdentitySourceAnswer,
) -> crate::authority::IdentitySourceAnswer {
    use crate::authority::FirstJwks;
    let first = {
        let (authority, answer) = (Arc::clone(&authority), answer.clone());
        tokio::task::spawn_blocking(move || authority.first_jwks(&tenant, &answer)).await
    };
    answer.jwks = match first {
        Ok(FirstJwks::Answered(jwks)) => jwks,
        Ok(FirstJwks::Read(due)) => {
            let read = match &fetcher {
                Some(fetcher) => read_once(&due, fetcher.as_ref()).await,
                None => Err(
                    "the trust fetcher is not running yet: it reads the JWKS once it runs"
                        .to_owned(),
                ),
            };
            tokio::task::spawn_blocking(move || authority.kept_first_jwks(&due, read))
                .await
                .ok()
                .flatten()
        }
        Err(_) => None,
    };
    answer
}

/// When `due`'s material is next read, given the last time this replica read it: at once when
/// its source holds none; a bundle on its hint, between [`MIN_REFRESH`] and half its `max_age`; a
/// CRL halfway to its `nextUpdate`, at least [`MIN_REFRESH`] on; a JWKS on its answer's `max-age`,
/// between [`MIN_JWKS_REFRESH`] and [`MAX_JWKS_REFRESH`], and at most half its `max_age` when that
/// is longer than [`MIN_JWKS_REFRESH`], so the one held is read again before it goes stale.
pub fn next_read(due: &Due, last_read: Option<u64>) -> u64 {
    let Ok(held) = Held::of(&due.source) else {
        return 0;
    };
    match due.kind {
        Material::Bundle => {
            let (Some(at), false) = (held.bundle_at, held.roots.is_empty()) else {
                return 0;
            };
            let max_age = settings::read::<SpiffeSettings>(&due.source.settings)
                .ok()
                .and_then(|settings| settings.bundle)
                .map_or(settings::BUNDLE_MAX_AGE, |bundle| bundle.max_age());
            let last = last_read.unwrap_or(0).max(at);
            let ceiling = (max_age / 2).max(MIN_REFRESH);
            let hint = held
                .refresh_hint
                .unwrap_or(DEFAULT_REFRESH)
                .clamp(MIN_REFRESH, ceiling);
            last.saturating_add(hint)
        }
        Material::Crl => {
            let Some((issued, Some(next_update))) = held
                .crls
                .get(&due.url)
                .and_then(|pem| x509::pem_crl(pem).ok())
                .and_then(|der| x509::crl_times(&der))
            else {
                return 0;
            };
            let last = last_read.unwrap_or(0).max(issued);
            last.saturating_add((next_update.saturating_sub(last) / 2).max(MIN_REFRESH))
        }
        Material::Jwks | Material::Discovery => {
            let Some(at) = held.jwks_at else {
                return 0;
            };
            let max_age = settings::read::<OidcSettings>(&due.source.settings)
                .ok()
                .and_then(|settings| settings.max_age().ok())
                .unwrap_or(settings::JWKS_MAX_AGE);
            let ceiling = (max_age / 2).clamp(MIN_JWKS_REFRESH, MAX_JWKS_REFRESH);
            let wait = held
                .jwks_max_age
                .unwrap_or(MAX_JWKS_REFRESH)
                .clamp(MIN_JWKS_REFRESH, ceiling);
            last_read.unwrap_or(0).max(at).saturating_add(wait)
        }
    }
}

/// What this replica knows of each fetch, by its source and its address: when it last read its
/// material, and its failures since.
#[derive(Debug, Default)]
pub struct Schedule {
    held: Mutex<BTreeMap<String, Attempts>>,
    running: Mutex<BTreeSet<String>>,
}

#[derive(Debug, Default, Clone, Copy)]
struct Attempts {
    read_at: Option<u64>,
    failures: u32,
    retry_at: u64,
}

impl Schedule {
    /// Whether `due` is to be read at `now`, and it does not run already.
    pub fn due(&self, due: &Due, now: u64) -> bool {
        let key = due.key();
        if self.lock_running().contains(&key) {
            return false;
        }
        let attempts = self.lock_held().get(&key).copied().unwrap_or_default();
        now >= attempts.retry_at && now >= next_read(due, attempts.read_at)
    }

    /// Marks `key` running: `false` when it already is, so one fetch at a time an address.
    fn start(&self, key: &str) -> bool {
        self.lock_running().insert(key.to_owned())
    }

    /// `key` read at `now`.
    fn read(&self, key: &str, now: u64) {
        self.lock_running().remove(key);
        self.lock_held().insert(
            key.to_owned(),
            Attempts {
                read_at: Some(now),
                failures: 0,
                retry_at: 0,
            },
        );
    }

    /// `due` failed at `now` by `fault`: tried again after a wait that doubles with each failure,
    /// give or take a fifth, so sources that fail together do not retry together. While its
    /// source holds no material for it, as [`next_read`] finds it, from [`TICK`] up to
    /// [`MIN_REFRESH`], so a source just created is read as soon as its endpoint answers; once
    /// it holds some, or when `fault` is a refusal that trying again does not change, from a
    /// minute up to an hour, so a held source never hammers its endpoint and a refusal does not
    /// fill the log.
    pub(crate) fn failed(&self, due: &Due, fault: Fault, now: u64) {
        let key = due.key();
        let first = fault == Fault::Failed && next_read(due, None) == 0;
        self.lock_running().remove(&key);
        let mut held = self.lock_held();
        let attempts = held.entry(key).or_default();
        attempts.failures = attempts.failures.saturating_add(1);
        let wait = if first {
            TICK.as_secs()
                .saturating_mul(1 << (attempts.failures - 1).min(16))
                .min(MIN_REFRESH)
        } else {
            MIN_REFRESH
                .saturating_mul(1 << attempts.failures.min(16))
                .min(MAX_BACKOFF)
        };
        attempts.retry_at = now.saturating_add(jittered(wait));
    }

    fn lock_held(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Attempts>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_running(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `wait`, give or take a fifth.
fn jittered(wait: u64) -> u64 {
    use ring::rand::SecureRandom as _;
    let mut byte = [0_u8; 1];
    let _ = ring::rand::SystemRandom::new().fill(&mut byte);
    let fifth = wait / 5;
    wait - fifth + (fifth * 2 * u64::from(byte[0])) / 255
}

/// How many fetches run at once: [`PER_TENANT`] a tenant, [`PER_PLANE`] in all. A fetch runs only
/// while it holds both permits, given back when it ends.
#[derive(Debug)]
pub(crate) struct Limits {
    plane: Arc<tokio::sync::Semaphore>,
    tenants: BTreeMap<String, Arc<tokio::sync::Semaphore>>,
}

/// What one fetch holds while it runs: its share of the Authority Plane and of its tenant.
pub(crate) type Permits = (
    tokio::sync::OwnedSemaphorePermit,
    tokio::sync::OwnedSemaphorePermit,
);

/// Why no fetch could start now.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Full {
    /// The Authority Plane runs [`PER_PLANE`] already: no other fetch starts this tick.
    Plane,
    /// This tenant runs [`PER_TENANT`] already: another tenant's may start.
    Tenant,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            plane: Arc::new(tokio::sync::Semaphore::new(PER_PLANE)),
            tenants: BTreeMap::new(),
        }
    }
}

impl Limits {
    /// The permits of one more fetch of a source of `tenant`, when both limits leave room.
    pub(crate) fn admit(&mut self, tenant: &str) -> Result<Permits, Full> {
        let plane = Arc::clone(&self.plane)
            .try_acquire_owned()
            .map_err(|_| Full::Plane)?;
        let tenant = self
            .tenants
            .entry(tenant.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(PER_TENANT)));
        let tenant = Arc::clone(tenant)
            .try_acquire_owned()
            .map_err(|_| Full::Tenant)?;
        Ok((plane, tenant))
    }
}

/// What a failed fetch is, for when it is tried again ([`Schedule::failed`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// The egress rules refused it, or its answer was refused when kept, by the rule One CA, one
    /// source ([`Kept::Refused`]) or by the answer's own checks ([`NotKept::Refused`]): trying
    /// again soon changes nothing.
    ///
    /// [`Kept::Refused`]: crate::authority::Kept::Refused
    /// [`NotKept::Refused`]: crate::authority::NotKept::Refused
    Refused,
    /// Anything else: the destination, the way to it or the platform failed, and may answer the
    /// next time.
    Failed,
}

impl Fault {
    /// The fault of a fetch that read nothing: a refusal of the egress rules, else a failure. The
    /// platform's egress proxy is the operator's, not the egress rules: what it did not carry
    /// may carry the next time.
    fn of(refused: &Refused) -> Self {
        match refused.failure() {
            Failure::Egress(_) => Self::Refused,
            _ => Self::Failed,
        }
    }
}

/// Why a fetch failed, and whether its source is still to record it.
pub(crate) struct Failed {
    /// What its tenant reads.
    pub(crate) reason: String,
    /// What the operator reads of it, in the log alone.
    detail: String,
    /// `false` when it is recorded already, a refused bundle, or when it is not the fetch's own
    /// failure: the task storing it did not end.
    record: bool,
    /// What it is, for when it is tried again.
    pub(crate) fault: Fault,
}

/// Reads `due` through `fetcher` and keeps what it read on its source, in `authority`: why it
/// failed, when it did.
pub(crate) async fn fetched<A>(authority: &A, fetcher: &dyn Fetch, due: &Due) -> Result<(), Failed>
where
    A: AsRef<crate::authority::Authority> + Clone + Send + Sync + 'static,
{
    match due.read(fetcher).await {
        Ok(read) => {
            let (authority, fetched) = (authority.clone(), due.clone());
            match tokio::task::spawn_blocking(move || {
                authority
                    .as_ref()
                    .keep_fetched(&fetched.source, &fetched.url, read)
            })
            .await
            {
                Ok(Ok(crate::authority::Kept::Refused(why))) => Err(Failed {
                    detail: why.clone(),
                    reason: why,
                    record: false,
                    fault: Fault::Refused,
                }),
                Ok(Ok(_)) => Ok(()),
                Ok(Err(not_kept)) => Err(Failed {
                    fault: match not_kept {
                        crate::authority::NotKept::Refused(_) => Fault::Refused,
                        crate::authority::NotKept::Failed(_) => Fault::Failed,
                    },
                    detail: not_kept.to_string(),
                    reason: not_kept.to_string(),
                    record: true,
                }),
                Err(error) => Err(Failed {
                    reason: format!("{}: not kept: the platform failed", due.url),
                    detail: error.to_string(),
                    record: false,
                    fault: Fault::Failed,
                }),
            }
        }
        Err(refused) => Err(Failed {
            reason: refused.to_string(),
            detail: refused.detail().to_owned(),
            record: true,
            fault: Fault::of(&refused),
        }),
    }
}

/// The fetcher's loop: every second, the material due of every `active` source is read, one fetch
/// at a time an address, [`PER_TENANT`] a tenant and [`PER_PLANE`] in all; what is read is stored
/// as a change of the sources, and a failure touches its own source only: kept on it, once for
/// each reason, counted by [`FETCH_FAILURES`] in `metrics`, and logged (SEC-072).
pub async fn run<A>(authority: A, fetcher: Arc<dyn Fetch>, metrics: permguard_core::Metrics)
where
    A: AsRef<crate::authority::Authority> + Clone + Send + Sync + 'static,
{
    let schedule = Arc::new(Schedule::default());
    let mut limits = Limits::default();
    loop {
        tokio::time::sleep(TICK).await;
        let wanted = authority.as_ref().wanted_jwks();
        let planning = authority.clone();
        let due = match tokio::task::spawn_blocking(move || planning.as_ref().fetch_due()).await {
            Ok(Ok(due)) => due,
            Ok(Err(error)) => {
                tracing::warn!(
                    event.name = "authority.fetch_unplanned",
                    component = crate::COMPONENT,
                    error = %error,
                    "the Identity Sources could not be read for the material to fetch"
                );
                continue;
            }
            Err(_) => continue,
        };
        let now = permguard_core::time::unix_now();
        for due in due {
            let key = due.key();
            // A JWT named a `kid` its source's JWKS lacks: read it now, whatever its schedule.
            let asked = matches!(due.kind, Material::Jwks | Material::Discovery)
                && wanted.contains(&due.source.reference().key());
            if !asked && !schedule.due(&due, now) {
                continue;
            }
            let permits = match limits.admit(&due.source.tenant.to_string()) {
                Ok(permits) => permits,
                Err(Full::Plane) => break,
                Err(Full::Tenant) => continue,
            };
            if !schedule.start(&key) {
                continue;
            }
            let (authority, fetcher, schedule, metrics) = (
                authority.clone(),
                Arc::clone(&fetcher),
                Arc::clone(&schedule),
                metrics.clone(),
            );
            tokio::spawn(async move {
                let _permits = permits;
                let outcome = fetched(&authority, fetcher.as_ref(), &due).await;
                match outcome {
                    Ok(()) => schedule.read(&key, permguard_core::time::unix_now()),
                    Err(failed) => {
                        metrics.count(
                            &FETCH_FAILURES,
                            &[(permguard_core::metrics::labels::MATERIAL, due.kind.as_str())],
                        );
                        said(&key, &failed.reason, &failed.detail);
                        if failed.record {
                            let (authority, due) = (authority.clone(), due.clone());
                            let reason = failed.reason.clone();
                            let recorded = tokio::task::spawn_blocking(move || {
                                authority
                                    .as_ref()
                                    .keep_failed(&due.source, &due.url, &reason)
                            })
                            .await
                            .map_err(|error| error.to_string())
                            .and_then(|recorded| recorded);
                            if let Err(error) = recorded {
                                tracing::warn!(
                                    event.name = "authority.fetch_failure_unrecorded",
                                    component = crate::COMPONENT,
                                    fetch = %key,
                                    error = %error,
                                    "a failed fetch could not be recorded on its Identity Source: \
                                     the log and the metric alone tell it"
                                );
                            }
                        }
                        schedule.failed(&due, failed.fault, permguard_core::time::unix_now());
                    }
                }
            });
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
