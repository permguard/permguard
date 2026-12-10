// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The client of a request that came through the deployment's own proxies (Iteration 06, D12).
//!
//! Resolved once, here, for every request a listener answers: a handler reads [`PeerAddress`] and
//! never a forwarding header, so no surface can trust one the list does not vouch for.
//!
//! A proxy writes `Forwarded` (RFC 7239) or `X-Forwarded-For`, and which one is not stated. A client
//! can send the other one itself, written whole, and preferring either header would then let it
//! name any address it likes. Each header is therefore read on its own: when the request carries
//! one, its client is the client; when it carries both and they name different clients, somebody
//! wrote one of them who should not have, and the request is the proxy's own.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use axum::body::Body;
use http::HeaderMap;

use permguard_core::proxies::TrustedProxies;

use crate::identity::PeerAddress;

/// Replaces the connection's address with the client its trusted proxies name.
pub(crate) async fn resolve(
    proxies: Arc<TrustedProxies>,
    mut request: http::Request<Body>,
    next: axum::middleware::Next,
) -> axum::response::Response {
    if let Some(peer) = request
        .extensions()
        .get::<Arc<PeerAddress>>()
        .map(|peer| peer.0)
        && proxies.trusts(peer)
    {
        let client = client_of(&proxies, peer, request.headers());
        request
            .extensions_mut()
            .insert(Arc::new(PeerAddress(client)));
    }

    next.run(request).await
}

/// The client of a request from `peer`, the proxies its headers name read as the module says.
pub(crate) fn client_of(proxies: &TrustedProxies, peer: IpAddr, headers: &HeaderMap) -> IpAddr {
    let forwarded =
        hops(headers, "forwarded", forwarded_for).map(|hops| proxies.client(peer, &hops));
    let legacy = hops(headers, "x-forwarded-for", address).map(|hops| proxies.client(peer, &hops));
    match (forwarded, legacy) {
        (Some(one), Some(other)) if one != other => peer.to_canonical(),
        (Some(client), _) | (None, Some(client)) => client,
        (None, None) => peer.to_canonical(),
    }
}

/// The hops header `name` lists across all its fields, oldest first, or nothing when the request
/// does not carry it; `None` for a hop that names no address.
fn hops(
    headers: &HeaderMap,
    name: &str,
    read: fn(&str) -> Option<IpAddr>,
) -> Option<Vec<Option<IpAddr>>> {
    let fields: Vec<&http::HeaderValue> = headers.get_all(name).iter().collect();
    (!fields.is_empty()).then(|| {
        fields
            .into_iter()
            .flat_map(|value| match value.to_str() {
                Ok(text) => text.split(',').map(read).collect::<Vec<_>>(),
                Err(_) => vec![None],
            })
            .collect()
    })
}

/// The `for=` of one `Forwarded` element; `None` when it has none or names no address.
fn forwarded_for(element: &str) -> Option<IpAddr> {
    element.split(';').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        name.trim()
            .eq_ignore_ascii_case("for")
            .then(|| address(value.trim().trim_matches('"')))
            .flatten()
    })
}

/// One hop: an address, an address and a port, or an IPv6 address in brackets with or without one.
fn address(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    if let Ok(address) = text.parse::<IpAddr>() {
        return Some(address);
    }
    if let Ok(socket) = text.parse::<SocketAddr>() {
        return Some(socket.ip());
    }
    text.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .and_then(|inner| inner.parse::<IpAddr>().ok())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.append(*name, http::HeaderValue::from_static(value));
        }
        headers
    }

    fn ip(text: &str) -> Option<IpAddr> {
        Some(text.parse().expect("an address"))
    }

    fn proxies() -> TrustedProxies {
        TrustedProxies::parse("10.0.0.0/8").expect("a list")
    }

    fn peer() -> IpAddr {
        "10.0.0.9".parse().expect("an address")
    }

    #[test]
    fn forwarded_is_read_in_every_spelling_rfc_7239_gives() {
        let read = hops(
            &headers(&[(
                "forwarded",
                "for=192.0.2.43, for=\"[2001:db8:cafe::17]:4711\";proto=https, For=\"198.51.100.1:80\"",
            )]),
            "forwarded",
            forwarded_for,
        );
        assert_eq!(
            read,
            Some(vec![
                ip("192.0.2.43"),
                ip("2001:db8:cafe::17"),
                ip("198.51.100.1")
            ])
        );
        let opaque = hops(
            &headers(&[("forwarded", "for=unknown, for=_hidden, by=10.0.0.1")]),
            "forwarded",
            forwarded_for,
        );
        assert_eq!(opaque, Some(vec![None, None, None]));
    }

    #[test]
    fn x_forwarded_for_is_read_across_every_field_in_order() {
        let read = hops(
            &headers(&[
                ("x-forwarded-for", "203.0.113.7, 10.0.0.4"),
                ("x-forwarded-for", "10.0.0.5"),
            ]),
            "x-forwarded-for",
            address,
        );
        assert_eq!(
            read,
            Some(vec![ip("203.0.113.7"), ip("10.0.0.4"), ip("10.0.0.5")])
        );
        assert_eq!(
            client_of(
                &proxies(),
                peer(),
                &headers(&[("x-forwarded-for", "not-an-ip")])
            ),
            peer()
        );
    }

    #[test]
    fn a_header_the_proxy_did_not_write_cannot_name_another_client() {
        // The proxy appends to `X-Forwarded-For`; the client wrote a `Forwarded` of its own.
        let forged = headers(&[
            ("x-forwarded-for", "198.51.100.9"),
            ("forwarded", "for=1.2.3.4"),
        ]);
        assert_eq!(client_of(&proxies(), peer(), &forged), peer());
        // Both written by proxies that agree.
        let agreed = headers(&[
            ("x-forwarded-for", "198.51.100.9"),
            ("forwarded", "for=198.51.100.9"),
        ]);
        assert_eq!(
            client_of(&proxies(), peer(), &agreed),
            ip("198.51.100.9").expect("ip")
        );
        assert_eq!(
            client_of(
                &proxies(),
                peer(),
                &headers(&[("forwarded", "for=198.51.100.9")])
            ),
            ip("198.51.100.9").expect("ip")
        );
    }

    #[test]
    fn no_header_leaves_the_peer() {
        assert_eq!(client_of(&proxies(), peer(), &HeaderMap::new()), peer());
    }
}
