// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The proxies a deployment says stand in front of its public surface (Iteration 06, D12 to D14).
//!
//! A listener behind an ingress or a sidecar sees one address for every client: the proxy's. What a
//! per-source bound keys on is then the proxy, and every client shares its bucket. A forwarding
//! header names the client, but anyone can write one: it is read only when the connection comes
//! from an address this list names, and only as far back as the hops it names.
//!
//! The list is networks in CIDR notation, `10.0.0.0/8` or `2001:db8::/32`; a bare address is the
//! network of that address alone. A sidecar on the same pod is `127.0.0.1/32` and `::1/128`.

use std::fmt;
use std::net::IpAddr;

use crate::network::Network;

/// The list: empty unless the deployment states it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies(Vec<Network>);

impl TrustedProxies {
    /// Reads the list as a setting writes it: networks separated by commas or white space.
    pub fn parse(text: &str) -> Result<Self, String> {
        text.split(|character: char| character == ',' || character.is_whitespace())
            .filter(|entry| !entry.is_empty())
            .map(str::parse)
            .collect::<Result<Vec<_>, _>>()
            .map(Self)
    }

    /// Whether the deployment named no proxy.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether `address` is one of the proxies.
    pub fn trusts(&self, address: IpAddr) -> bool {
        self.0.iter().any(|network| network.contains(address))
    }

    /// The networks, in the order they were written.
    pub fn networks(&self) -> &[Network] {
        &self.0
    }

    /// The client of a connection from `peer` whose forwarding header lists `hops`, oldest first.
    ///
    /// The peer is the client unless the list names it. Then the hops are read from the right,
    /// the one the peer itself appended: the first that the list does not name is the client. A
    /// hop that cannot be read (`unknown`, an obfuscated name, a typo) stops the walk at the last
    /// proxy read, because what is to the left of it was written by somebody nobody vouches for.
    /// When every hop is a proxy, the oldest one is the client.
    pub fn client(&self, peer: IpAddr, hops: &[Option<IpAddr>]) -> IpAddr {
        let peer = peer.to_canonical();
        if !self.trusts(peer) {
            return peer;
        }
        let mut client = peer;
        for hop in hops.iter().rev() {
            let Some(hop) = hop.map(|hop| hop.to_canonical()) else {
                return client;
            };
            client = hop;
            if !self.trusts(hop) {
                return hop;
            }
        }

        client
    }
}

impl fmt::Display for TrustedProxies {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let networks: Vec<String> = self.0.iter().map(ToString::to_string).collect();
        formatter.write_str(&networks.join(","))
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    #[test]
    fn a_list_reads_commas_and_white_space() {
        let list = TrustedProxies::parse("127.0.0.1/32, ::1/128\n10.0.0.0/8").expect("a list");
        assert_eq!(list.networks().len(), 3);
        assert_eq!(list.to_string(), "127.0.0.1/32,::1/128,10.0.0.0/8");
        assert!(TrustedProxies::parse("").expect("empty").is_empty());
        assert!(TrustedProxies::parse("127.0.0.1/32, nope").is_err());
    }

    #[test]
    fn a_peer_the_list_does_not_name_is_the_client_whatever_it_forwards() {
        let list = TrustedProxies::parse("10.0.0.0/8").expect("a list");
        assert_eq!(
            list.client(ip("203.0.113.9"), &[Some(ip("198.51.100.1"))]),
            ip("203.0.113.9")
        );
        assert_eq!(
            TrustedProxies::default().client(ip("10.0.0.1"), &[Some(ip("198.51.100.1"))]),
            ip("10.0.0.1"),
            "an empty list trusts nobody"
        );
    }

    #[test]
    fn the_client_is_the_right_most_hop_no_proxy_wrote() {
        let list = TrustedProxies::parse("10.0.0.0/8").expect("a list");
        // The client forged the first hop; the ingress appended the real one, then a second proxy.
        let hops = [
            Some(ip("1.2.3.4")),
            Some(ip("198.51.100.20")),
            Some(ip("10.0.0.5")),
        ];
        assert_eq!(list.client(ip("10.0.0.9"), &hops), ip("198.51.100.20"));
    }

    #[test]
    fn a_hop_that_cannot_be_read_stops_at_the_last_proxy() {
        let list = TrustedProxies::parse("10.0.0.0/8").expect("a list");
        assert_eq!(
            list.client(ip("10.0.0.9"), &[Some(ip("198.51.100.20")), None]),
            ip("10.0.0.9")
        );
        assert_eq!(
            list.client(ip("10.0.0.9"), &[None, Some(ip("10.0.0.5"))]),
            ip("10.0.0.5")
        );
    }

    #[test]
    fn when_every_hop_is_a_proxy_the_oldest_is_the_client() {
        let list = TrustedProxies::parse("10.0.0.0/8").expect("a list");
        assert_eq!(
            list.client(
                ip("10.0.0.9"),
                &[Some(ip("10.0.0.1")), Some(ip("10.0.0.2"))]
            ),
            ip("10.0.0.1")
        );
        assert_eq!(list.client(ip("10.0.0.9"), &[]), ip("10.0.0.9"));
    }
}
