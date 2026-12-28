// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The forward proxy the Authority Plane's trust fetcher reaches what lies outside its network
//! through (`req4-egress-proxy-otlp-tls.md` Part 2): `authorityPlane.egress.proxy`, read once and
//! refused at the start with its own message. Nothing else of Permguard goes through it, and
//! `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY` are never read: only these settings choose a proxy.
//!
//! | Setting        | Environment                                     | Read as                                                     |
//! | -------------- | ----------------------------------------------- | ----------------------------------------------------------- |
//! | `url`          | [`SETTING_AUTHORITY_EGRESS_PROXY_URL`]          | `http://host:port` or `https://host:port`, no user, no path |
//! | `ca`           | [`SETTING_AUTHORITY_EGRESS_PROXY_CA`]           | the CA certificates of an `https://` proxy, a PEM file      |
//! | `user`         | [`SETTING_AUTHORITY_EGRESS_PROXY_USER`]         | the user of `Proxy-Authorization: Basic`, with the password |
//! | `password_ref` | [`SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF`] | a secret reference, as PostgreSQL's `password_ref`          |
//! | `bypass`       | [`SETTING_AUTHORITY_EGRESS_PROXY_BYPASS`]       | names, `.suffix`es and ranges reached directly              |
//! | `resolve`      | [`SETTING_AUTHORITY_EGRESS_PROXY_RESOLVE`]      | `local`, the default, or `proxy`                            |
//!
//! A setting stated blank is a setting not stated, as a credential's are. A refusal names the
//! setting by its place in the file and its variable, never the proxy's password.

use std::net::IpAddr;
use std::path::PathBuf;

use anyhow::{Context as _, Result, anyhow, bail};
use zeroize::Zeroizing;

use crate::Config;
use crate::network::Network;
use crate::secrets::{SecretRef, SecretStore};

/// The proxy every fetch of trust material goes through, unless `bypass` names its destination.
pub const SETTING_AUTHORITY_EGRESS_PROXY_URL: &str = "PERMGUARD_AUTHORITY_EGRESS_PROXY_URL";
/// The CA certificates an `https://` proxy is verified under, in place of the platform's roots.
pub const SETTING_AUTHORITY_EGRESS_PROXY_CA: &str = "PERMGUARD_AUTHORITY_EGRESS_PROXY_CA";
/// The user of the proxy's Basic credentials.
pub const SETTING_AUTHORITY_EGRESS_PROXY_USER: &str = "PERMGUARD_AUTHORITY_EGRESS_PROXY_USER";
/// The secret reference the password of the proxy's Basic credentials resolves from.
pub const SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF: &str =
    "PERMGUARD_AUTHORITY_EGRESS_PROXY_PASSWORD_REF";
/// The destinations reached directly: names, `.suffix`es and ranges, comma, space or line
/// separated.
pub const SETTING_AUTHORITY_EGRESS_PROXY_BYPASS: &str = "PERMGUARD_AUTHORITY_EGRESS_PROXY_BYPASS";
/// Who resolves a destination's name: `local`, the Host, or `proxy`.
pub const SETTING_AUTHORITY_EGRESS_PROXY_RESOLVE: &str = "PERMGUARD_AUTHORITY_EGRESS_PROXY_RESOLVE";

/// Every setting of the proxy, with the member of `authorityPlane.egress.proxy` that writes it.
pub(super) const SETTINGS: [(&str, &str); 6] = [
    (SETTING_AUTHORITY_EGRESS_PROXY_URL, "url"),
    (SETTING_AUTHORITY_EGRESS_PROXY_CA, "ca"),
    (SETTING_AUTHORITY_EGRESS_PROXY_USER, "user"),
    (SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF, "password_ref"),
    (SETTING_AUTHORITY_EGRESS_PROXY_BYPASS, "bypass"),
    (SETTING_AUTHORITY_EGRESS_PROXY_RESOLVE, "resolve"),
];

/// The forward proxy of `authorityPlane.egress.proxy`, checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressProxy {
    /// The URL as written, which holds no credential: what a log names the proxy by.
    pub url: String,
    /// `https://`: TLS to the proxy, before the tunnel.
    pub secure: bool,
    /// The proxy's host, a name or an address, without brackets.
    pub host: String,
    pub port: u16,
    /// The CA certificates an `https://` proxy is verified under; the platform's roots without.
    pub ca: Option<PathBuf>,
    /// The Basic credentials' user, given with [`Self::password_ref`] or not at all.
    pub user: Option<String>,
    pub password_ref: Option<SecretRef>,
    pub bypass: Vec<Bypass>,
    pub resolve: Resolve,
}

/// One destination `bypass` reaches directly, still under the egress rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bypass {
    /// A host name, equal to the URL's host, in lower case.
    Name(String),
    /// `.suffix`, in lower case, its dot kept: every name that ends with it.
    Suffix(String),
    /// A range: a name every address of which lies in it.
    Range(Network),
}

/// Who resolves the name of a destination reached through the proxy.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Resolve {
    /// The Host, every address checked by the egress rules before `CONNECT`: the default.
    #[default]
    Local,
    /// The proxy: `CONNECT` carries the name, and the proxy's own allow list judges it (O1).
    Proxy,
}

impl EgressProxy {
    /// Whether a destination whose URL names `host` is reached directly by its name: a
    /// [`Bypass::Name`] equal to it, or a [`Bypass::Suffix`] it ends with, as DNS compares names,
    /// without regard to case.
    pub fn bypasses_name(&self, host: &str) -> bool {
        let host = host.to_ascii_lowercase();
        self.bypass.iter().any(|entry| match entry {
            Bypass::Name(name) => *name == host,
            Bypass::Suffix(suffix) => host.ends_with(suffix.as_str()),
            Bypass::Range(_) => false,
        })
    }

    /// Whether a destination that resolved to `addresses` is reached directly: one range of
    /// `bypass` holds every one of them, so a name never goes partly direct and partly through
    /// the proxy. No address, no match.
    pub fn bypasses_addresses(&self, addresses: &[IpAddr]) -> bool {
        !addresses.is_empty()
            && self.bypass.iter().any(|entry| match entry {
                Bypass::Range(range) => addresses.iter().all(|address| range.contains(*address)),
                Bypass::Name(_) | Bypass::Suffix(_) => false,
            })
    }
}

/// The password of the proxy's Basic credentials, resolved from `password_ref` once, at the start,
/// and held zeroized. It has no `Display`, and its `Debug` shows nothing of it.
pub struct EgressProxyPassword(Zeroizing<String>);

impl EgressProxyPassword {
    /// The password `password` holds.
    pub fn new(password: Zeroizing<String>) -> Self {
        Self(password)
    }

    /// The password itself: for the `Proxy-Authorization` header of `CONNECT`, and nothing else.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for EgressProxyPassword {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("EgressProxyPassword(..)")
    }
}

/// The proxy `config` names, `None` when it names none; its `ca` resolved against the working
/// directory.
pub fn authority_egress_proxy(config: &Config) -> Result<Option<EgressProxy>> {
    Ok(stated(|key| config.setting(key))?.map(|mut proxy| {
        proxy.ca = proxy.ca.map(|ca| config.resolve(ca));
        proxy
    }))
}

/// The password `authorityPlane.egress.proxy.password_ref` resolves to in `secrets`, `None` when
/// the configuration names none: read once, as a storage password is, its text trimmed. A
/// reference that does not resolve is refused, naming the reference and never a value.
pub fn authority_egress_proxy_password(
    config: &Config,
    secrets: Option<&dyn SecretStore>,
) -> Result<Option<EgressProxyPassword>> {
    let Some(name) = config
        .setting(SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF)
        .map(str::trim)
        .filter(|name| !name.is_empty())
    else {
        return Ok(None);
    };
    let what = format!(
        "the egress proxy's password `{name}`, named by \
         `authorityPlane.egress.proxy.password_ref` ({SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF})"
    );
    let secrets = secrets.with_context(|| {
        format!(
            "{what} is resolved from the secret store, and this build resolved none: set \
             `operations.secrets.provider`"
        )
    })?;
    let secret = secrets
        .resolve(&SecretRef::new(name))
        .with_context(|| format!("resolving {what}"))?;
    let text = std::str::from_utf8(secret.expose()).map_err(|_| anyhow!("{what} is not text"))?;
    Ok(Some(EgressProxyPassword(Zeroizing::new(
        text.trim().to_owned(),
    ))))
}

/// The proxy the settings `setting` reads state, checked: `None` when none is stated.
pub(super) fn stated<'a>(setting: impl Fn(&str) -> Option<&'a str>) -> Result<Option<EgressProxy>> {
    let value = |key: &str| setting(key).map(str::trim).filter(|text| !text.is_empty());
    let [url, ca, user, password_ref, bypass, resolve] = SETTINGS.map(|(key, _)| value(key));
    let Some(url) = url else {
        if let Some((key, member)) = SETTINGS.iter().find(|(key, _)| value(key).is_some()) {
            let what = if *member == "resolve" {
                "says who resolves a destination's name for the proxy"
            } else {
                "belongs to a proxy"
            };
            bail!(
                "{} {what}, and no proxy is named: set {}, or remove it",
                named(key, member),
                named(SETTING_AUTHORITY_EGRESS_PROXY_URL, "url")
            );
        }
        return Ok(None);
    };
    let (secure, host, port) = proxy_url(url)
        .map_err(|why| anyhow!("{} {why}", named(SETTING_AUTHORITY_EGRESS_PROXY_URL, "url")))?;
    if ca.is_some() && !secure {
        bail!(
            "{} names the CA of an `https://` proxy, and `{url}` is spoken to in the clear: name \
             an `https://` proxy, or remove `ca`",
            named(SETTING_AUTHORITY_EGRESS_PROXY_CA, "ca")
        );
    }
    let user = match (user, password_ref) {
        (None, None) => None,
        (Some(user), Some(password_ref)) => {
            if user.contains(':') || user.chars().any(char::is_control) {
                bail!(
                    "{} holds a `:` or a control character, which Basic credentials cannot carry",
                    named(SETTING_AUTHORITY_EGRESS_PROXY_USER, "user")
                );
            }
            Some((user.to_owned(), SecretRef::new(password_ref)))
        }
        _ => bail!(
            "the proxy's Basic credentials are {} and {}, both or neither",
            named(SETTING_AUTHORITY_EGRESS_PROXY_USER, "user"),
            named(SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF, "password_ref")
        ),
    };
    let resolve = match resolve {
        None | Some("local") => Resolve::Local,
        Some("proxy") => Resolve::Proxy,
        Some(other) => bail!(
            "{} is `{other}`: a destination's name is resolved by `local`, the Host, or by \
             `proxy`",
            named(SETTING_AUTHORITY_EGRESS_PROXY_RESOLVE, "resolve")
        ),
    };
    let bypass = bypass
        .unwrap_or_default()
        .split(|character: char| character == ',' || character.is_whitespace())
        .filter(|entry| !entry.is_empty())
        .map(bypass_entry)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|why| {
            anyhow!(
                "{} {why}",
                named(SETTING_AUTHORITY_EGRESS_PROXY_BYPASS, "bypass")
            )
        })?;
    if resolve == Resolve::Proxy
        && let Some(Bypass::Range(range)) = bypass
            .iter()
            .find(|entry| matches!(entry, Bypass::Range(_)))
    {
        bail!(
            "{} names the range `{range}`, and with `resolve: proxy` the Host resolves no name to \
             match it against: `bypass` takes names and `.suffix`es only",
            named(SETTING_AUTHORITY_EGRESS_PROXY_BYPASS, "bypass")
        );
    }
    let (user, password_ref) = user.unzip();
    Ok(Some(EgressProxy {
        url: url.to_owned(),
        secure,
        host,
        port,
        ca: ca.map(PathBuf::from),
        user,
        password_ref,
        bypass,
        resolve,
    }))
}

/// A setting as a refusal names it: its place in the file, then its variable.
fn named(key: &str, member: &str) -> String {
    format!("`authorityPlane.egress.proxy.{member}` ({key})")
}

/// The scheme, host and port of a proxy's URL: `http://` or `https://`, a host, an optional port,
/// nothing else. A URL that names a user is refused without being repeated: it may hold a password.
fn proxy_url(url: &str) -> std::result::Result<(bool, String, u16), String> {
    if url.contains('@') {
        return Err(
            "names a user: the proxy's credentials are `user` and `password_ref`, never \
                    part of its URL"
                .to_owned(),
        );
    }
    let (secure, rest) = match url.split_once("://") {
        Some(("http", rest)) => (false, rest),
        Some(("https", rest)) => (true, rest),
        Some((scheme, _)) => {
            return Err(format!(
                "is `{url}`, a `{scheme}` URL: a proxy is spoken to over `http://` or `https://`"
            ));
        }
        None => {
            return Err(format!(
                "is `{url}`, not a URL: a proxy is named `http://host:port` or `https://host:port`"
            ));
        }
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.contains(['/', '?', '#']) {
        return Err(format!(
            "is `{url}`: a proxy is named by its scheme, host and port, never a path, a query or \
             a fragment"
        ));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => {
            let port = port
                .parse::<u16>()
                .ok()
                .filter(|port| *port != 0)
                .ok_or_else(|| format!("is `{url}`, which names no valid port"))?;
            (host, port)
        }
        _ => (authority, if secure { 443 } else { 80 }),
    };
    let host = match host.strip_prefix('[') {
        Some(bracketed) => bracketed
            .strip_suffix(']')
            .filter(|inner| inner.parse::<std::net::Ipv6Addr>().is_ok())
            .ok_or_else(|| format!("is `{url}`, whose host is no IPv6 address"))?,
        None if host.parse::<std::net::Ipv4Addr>().is_ok() || is_name(host) => host,
        None => return Err(format!("is `{url}`, whose host is no name or address")),
    };
    Ok((secure, host.to_ascii_lowercase(), port))
}

/// One entry of `bypass`: a range, as `authorityPlane.egress.allow` writes one; a `.suffix`; or a
/// name.
fn bypass_entry(entry: &str) -> std::result::Result<Bypass, String> {
    let refused = || {
        format!(
            "holds `{entry}`, which is none of a name (`keycloak.internal`), a `.suffix` \
             (`.svc.cluster.local`) or a range (`10.20.0.0/16`)"
        )
    };
    if let Some(suffix) = entry.strip_prefix('.') {
        return is_name(suffix)
            .then(|| Bypass::Suffix(entry.to_ascii_lowercase()))
            .ok_or_else(refused);
    }
    if entry.contains(['/', ':']) || entry.parse::<IpAddr>().is_ok() {
        return entry
            .parse::<Network>()
            .map(Bypass::Range)
            .map_err(|why| format!("{}: {why}", refused()));
    }
    is_name(entry)
        .then(|| Bypass::Name(entry.to_ascii_lowercase()))
        .ok_or_else(refused)
}

/// Whether `text` is a host name: dot-separated labels of letters, digits and hyphens, none empty,
/// none longer than 63, none starting or ending with a hyphen, at most 253 in all, the last not
/// all digits, so a mistyped address is not read as a name.
fn is_name(text: &str) -> bool {
    text.len() <= 253
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        && !text
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().all(|byte| byte.is_ascii_digit()))
}

#[cfg(test)]
mod tests;
