// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An IP network a deployment names in its configuration: the proxies in front of its public
//! surface (`public.trusted_proxies`), and the private destinations the Authority Plane's trust
//! fetcher may reach (`authorityPlane.egress.allow`).
//!
//! A network is written in CIDR notation, `10.0.0.0/8` or `2001:db8::/32`; a bare address is the
//! network of that address alone. A network of every address, `0.0.0.0/0` or `::/0`, is refused:
//! each list exists to name a part of the network the deployment runs, never all of it.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

/// One network, in CIDR notation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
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

impl FromStr for Network {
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
        // A trusted proxy of every address lets every peer name its client, the forged header the
        // proxy list exists to refuse; an egress rule of every address lifts the fetcher's rules.
        if prefix == 0 {
            return Err(format!(
                "`{text}` names every address: list the networks the deployment runs"
            ));
        }

        Ok(Self { address, prefix })
    }
}

impl fmt::Display for Network {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.address, self.prefix)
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
        let network: Network = "10.1.0.0/16".parse().expect("a network");
        assert!(network.contains(ip("10.1.200.3")));
        assert!(!network.contains(ip("10.2.0.1")));
        assert!(!network.contains(ip("::1")));
        assert!(
            network.contains(ip("::ffff:10.1.0.9")),
            "an IPv4 address carried as IPv6"
        );

        let single: Network = "192.0.2.7".parse().expect("an address");
        assert_eq!(single.to_string(), "192.0.2.7/32");
        assert!(single.contains(ip("192.0.2.7")));
        assert!(!single.contains(ip("192.0.2.8")));

        let six: Network = "2001:db8::/32".parse().expect("a network");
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
            assert!(bad.parse::<Network>().is_err(), "{bad}");
        }
    }
}
