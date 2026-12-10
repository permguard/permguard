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
use std::str::FromStr;

/// One network of the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyNetwork {
    address: IpAddr,
    prefix: u8,
}

impl ProxyNetwork {
    /// Whether `address` is inside this network. An IPv4 address carried as IPv6 (`::ffff:a.b.c.d`)
    /// is read as the IPv4 address it is, on both sides.
    pub fn contains(&self, address: IpAddr) -> bool {
        match (self.address, address.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(address)) => {
                let mask = u32::MAX
                    .checked_shl(32 - u32::from(self.prefix))
                    .unwrap_or(0);
                u32::from(network) & mask == u32::from(address) & mask
            }
            (IpAddr::V6(network), IpAddr::V6(address)) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(self.prefix))
                    .unwrap_or(0);
                u128::from(network) & mask == u128::from(address) & mask
            }
            _ => false,
        }
    }
}

impl FromStr for ProxyNetwork {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.trim();
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address
            .parse()
            .map_err(|_| format!("`{text}` is not an address or a network in CIDR notation"))?;
        let address = address.to_canonical();
        let width = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix
                .parse::<u8>()
                .ok()
                .filter(|prefix| *prefix <= width)
                .ok_or_else(|| format!("`{text}` has a prefix that is not 0 to {width}"))?,
            None => width,
        };
        // `0.0.0.0/0` or `::/0` trusts every peer to name its client, which is the forged header
        // this list exists to refuse.
        if prefix == 0 {
            return Err(format!(
                "`{text}` names every address: a trusted proxy is a network the deployment runs"
            ));
        }

        Ok(Self { address, prefix })
    }
}

impl fmt::Display for ProxyNetwork {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix)
    }
}

/// The list: empty unless the deployment states it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedProxies(Vec<ProxyNetwork>);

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
    pub fn networks(&self) -> &[ProxyNetwork] {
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
    fn a_network_holds_its_addresses_and_no_other() {
        let network: ProxyNetwork = "10.1.0.0/16".parse().expect("a network");
        assert!(network.contains(ip("10.1.200.3")));
        assert!(!network.contains(ip("10.2.0.1")));
        assert!(!network.contains(ip("::1")));
        assert!(
            network.contains(ip("::ffff:10.1.0.9")),
            "an IPv4 address carried as IPv6"
        );

        let single: ProxyNetwork = "192.0.2.7".parse().expect("an address");
        assert_eq!(single.to_string(), "192.0.2.7/32");
        assert!(single.contains(ip("192.0.2.7")));
        assert!(!single.contains(ip("192.0.2.8")));

        let six: ProxyNetwork = "2001:db8::/32".parse().expect("a network");
        assert!(six.contains(ip("2001:db8:1::5")));
        assert!(!six.contains(ip("2001:db9::5")));
    }

    #[test]
    fn a_network_that_cannot_be_read_or_names_everyone_is_refused() {
        for bad in [
            "10.0.0.0/33",
            "::/129",
            "proxy.internal",
            "10.0.0.0/x",
            "0.0.0.0/0",
            "::/0",
        ] {
            assert!(bad.parse::<ProxyNetwork>().is_err(), "{bad}");
        }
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
