// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The addresses a host name stands for, for every connection Permguard opens.
//!
//! `localhost` and every name under it, `audit-plane.localhost` among them, are the local host by
//! definition (RFC 6761 §6.3): they are answered here with the loopback addresses and never asked
//! of the system's resolver, which does not answer them everywhere (Windows' resolves `localhost`
//! and no name under it). Every other name is the system's to resolve.
//!
//! | Name                                      | Addresses                                       |
//! | ----------------------------------------- | ----------------------------------------------- |
//! | `localhost`, `*.localhost`, any case, a trailing dot or none | `127.0.0.1`, then `::1`, never asked of the system |
//! | an IP address, `[::1]` as a URL writes it | that address                                    |
//! | any other name                            | the system resolver's answer                    |
//!
//! Only the addresses are decided here: a TLS connection still names the host it was asked for and
//! checks the server's certificate against it. `127.0.0.1` comes first because a listener bound to
//! the loopback is bound to it, and a client that tried `::1` alone would find nothing there.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

/// The loopback addresses a `localhost` name stands for, in the order they are tried.
pub const LOOPBACK: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];

/// The loopback addresses when `host` is `localhost` or a name under it, compared without regard
/// to case and with or without its trailing dot; nothing for any other host.
pub fn loopback(host: &str) -> Option<[IpAddr; 2]> {
    let name = host.strip_suffix('.').unwrap_or(host).as_bytes();
    let suffix = b".localhost";
    let local = name.eq_ignore_ascii_case(&suffix[1..])
        || name.len() > suffix.len()
            && name[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix);
    local.then_some(LOOPBACK)
}

/// Every address of `host` at `port`, in the order a connection tries them: the loopback
/// addresses for a `localhost` name, the address itself for an IP address, written bare or in
/// brackets, and the system resolver's answer for any other name. Blocking while the system
/// resolves: an asynchronous caller runs it on a blocking thread.
pub fn addresses(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let host = host
        .strip_prefix('[')
        .and_then(|bracketed| bracketed.strip_suffix(']'))
        .unwrap_or(host);
    match loopback(host) {
        Some(loopback) => Ok(loopback
            .into_iter()
            .map(|address| SocketAddr::new(address, port))
            .collect()),
        None => Ok((host, port).to_socket_addrs()?.collect()),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn at(port: u16) -> Vec<SocketAddr> {
        LOOPBACK
            .into_iter()
            .map(|address| SocketAddr::new(address, port))
            .collect()
    }

    #[test]
    fn a_localhost_name_is_the_loopback_in_any_case_with_or_without_its_dot() {
        for host in [
            "localhost",
            "LocalHost",
            "localhost.",
            "audit-plane.localhost",
            "Audit-Plane.LOCALHOST",
            "inventory-plane.localhost.",
            "a.b.c.localhost",
        ] {
            assert_eq!(loopback(host), Some(LOOPBACK), "{host}");
        }
        assert_eq!(
            LOOPBACK,
            [
                "127.0.0.1".parse::<IpAddr>().expect("an address"),
                "::1".parse::<IpAddr>().expect("an address"),
            ],
            "the IPv4 loopback is tried first"
        );
    }

    #[test]
    fn a_name_that_only_looks_local_is_not_the_loopback() {
        for host in [
            "",
            ".",
            ".localhost",
            "localhost.com",
            "localhost.example",
            "audit-plane.localhost.example",
            "mylocalhost",
            "my-localhost",
            "localhost-plane",
            "localhost..",
            "127.0.0.1",
            "::1",
            "example.com",
        ] {
            assert_eq!(loopback(host), None, "{host}");
        }
    }

    /// The name is never asked of the system: a name under `localhost` no resolver knows is the
    /// loopback here, and a listener on `127.0.0.1` is reached through it.
    #[test]
    fn a_localhost_name_reaches_a_loopback_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let port = listener.local_addr().expect("its address").port();
        for host in [
            "audit-plane.localhost",
            "never-registered.anywhere.localhost",
        ] {
            let resolved = addresses(host, port).expect("the loopback");
            assert_eq!(resolved, at(port), "{host}");
            let connected = resolved
                .iter()
                .find_map(|address| std::net::TcpStream::connect(address).ok())
                .expect("the listener reached");
            assert_eq!(
                connected.peer_addr().expect("the server"),
                listener.local_addr().expect("the listener")
            );
            listener.accept().expect("the connection accepted");
        }
    }

    #[test]
    fn an_address_is_itself_bare_or_in_brackets() {
        assert_eq!(
            addresses("192.0.2.7", 443).expect("an address"),
            vec![SocketAddr::from(([192, 0, 2, 7], 443))]
        );
        assert_eq!(
            addresses("[2001:db8::7]", 443).expect("an address"),
            vec![
                "[2001:db8::7]:443"
                    .parse::<SocketAddr>()
                    .expect("an address")
            ]
        );
        assert_eq!(addresses("[::1]", 80).expect("an address"), at(80)[1..]);
    }

    /// Any other name is the system's: what it answers, addresses or a failure, is the answer.
    #[test]
    fn another_name_is_the_system_resolver_s() {
        for host in ["localhost.invalid", "permguard-resolve-test.invalid"] {
            let ours = addresses(host, 443).map_err(|error| error.kind());
            let system = (host, 443)
                .to_socket_addrs()
                .map(Iterator::collect::<Vec<_>>)
                .map_err(|error| error.kind());
            assert_eq!(ours, system, "{host}");
            assert_ne!(ours, Ok(at(443)), "{host} is not the loopback");
        }
    }
}
