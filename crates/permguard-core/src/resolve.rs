// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The addresses a host name stands for, for every connection Permguard opens.
//!
//! Every name is the system resolver's first, `localhost` and the names under it included: a
//! network that names its containers `<plane>.localhost`, as a lab cluster's Docker network does,
//! answers with that container, and that answer is the one dialled. A `localhost` name the system
//! has no address for is still the local host by definition (RFC 6761 §6.3), and is answered with
//! the loopback addresses: Windows' resolver, which resolves `localhost` and no name under it, is
//! one such system.
//!
//! | Name                                      | Addresses                                       |
//! | ----------------------------------------- | ----------------------------------------------- |
//! | `localhost`, `*.localhost`, any case, a trailing dot or none | the system resolver's answer; `127.0.0.1`, then `::1`, when it has none |
//! | an IP address, `[::1]` as a URL writes it | that address                                    |
//! | any other name                            | the system resolver's answer                    |
//!
//! Only the addresses are decided here: a TLS connection still names the host it was asked for and
//! checks the server's certificate against it. `127.0.0.1` comes first among the loopback
//! addresses because a listener bound to the loopback is bound to it, and a client that tried
//! `::1` alone would find nothing there.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};

/// The loopback addresses a `localhost` name the system cannot resolve stands for, in the order
/// they are tried.
pub const LOOPBACK: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::LOCALHOST),
    IpAddr::V6(Ipv6Addr::LOCALHOST),
];

/// Every address of `host` at `port`, in the order a connection tries them: the address itself
/// for an IP address, written bare or in brackets; the system resolver's answer for a name; the
/// loopback addresses for a `localhost` name the system has no address for. Blocking while the
/// system resolves: an asynchronous caller runs it on a blocking thread.
pub fn addresses(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(pinned) = testing::pinned(host) {
        return Ok(pinned);
    }
    answer(host, port, system).addresses(port)
}

/// Names a test answers itself, so a caller can be given a first address that drops packets
/// (req5 P6). Tests only.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use std::collections::HashMap;
    use std::net::SocketAddr;
    use std::sync::{Mutex, OnceLock, PoisonError};

    fn pins() -> &'static Mutex<HashMap<String, Vec<SocketAddr>>> {
        static PINS: OnceLock<Mutex<HashMap<String, Vec<SocketAddr>>>> = OnceLock::new();
        PINS.get_or_init(Mutex::default)
    }

    /// Answers `host` with `addresses`, in their order and whatever port is asked, for the rest of
    /// this process. A test pins a name of its own, so no other test's name is touched.
    pub fn pin(host: &str, addresses: Vec<SocketAddr>) {
        pins()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(host.to_ascii_lowercase(), addresses);
    }

    pub(super) fn pinned(host: &str) -> Option<Vec<SocketAddr>> {
        pins()
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&host.to_ascii_lowercase())
            .cloned()
    }
}

/// The loopback addresses `host` is dialled on in place of the system's answer: some for a
/// `localhost` name the system resolver has no address for at `port`, none for any other host,
/// which is dialled as the system resolves it. Blocking while the system resolves.
pub fn loopback(host: &str, port: u16) -> Option<[IpAddr; 2]> {
    match answer(host, port, system) {
        Answer::Loopback => Some(LOOPBACK),
        Answer::System(_) => None,
    }
}

/// Where the addresses of a host come from.
#[derive(Debug)]
enum Answer {
    /// The system resolver's answer, or its failure, as it gave it.
    System(io::Result<Vec<SocketAddr>>),
    /// The loopback addresses, for a `localhost` name the system has no address for.
    Loopback,
}

impl Answer {
    fn addresses(self, port: u16) -> io::Result<Vec<SocketAddr>> {
        match self {
            Self::System(answer) => answer,
            Self::Loopback => Ok(LOOPBACK
                .into_iter()
                .map(|address| SocketAddr::new(address, port))
                .collect()),
        }
    }
}

/// The answer for `host` at `port`, `system` the resolver asked: its brackets of an IPv6 address
/// removed, the system's answer when it has an address, the loopback for a `localhost` name when
/// it has none, the system's answer, empty or failed, for any other name.
fn answer(
    host: &str,
    port: u16,
    system: impl FnOnce(&str, u16) -> io::Result<Vec<SocketAddr>>,
) -> Answer {
    let host = host
        .strip_prefix('[')
        .and_then(|bracketed| bracketed.strip_suffix(']'))
        .unwrap_or(host);
    match system(host, port) {
        Ok(found) if !found.is_empty() => Answer::System(Ok(found)),
        _ if local(host) => Answer::Loopback,
        failed_or_empty => Answer::System(failed_or_empty),
    }
}

/// The system resolver's addresses of `host` at `port`; an IP address is itself.
fn system(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    Ok((host, port).to_socket_addrs()?.collect())
}

/// Whether `host` is `localhost` or a name under it, compared without regard to case and with or
/// without its trailing dot.
fn local(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host).as_bytes();
    let suffix = b".localhost";
    name.eq_ignore_ascii_case(&suffix[1..])
        || name.len() > suffix.len()
            && name[name.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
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

    fn no_such_host() -> io::Error {
        io::Error::other("no such host is known")
    }

    #[test]
    fn a_pinned_name_answers_its_addresses_in_order_whatever_the_port() {
        let pinned: Vec<SocketAddr> = vec![
            "127.0.0.1:9".parse().expect("an address"),
            "127.0.0.1:10".parse().expect("an address"),
        ];
        testing::pin("Pinned.resolve.test", pinned.clone());
        assert_eq!(
            addresses("pinned.resolve.test", 443).expect("answered"),
            pinned
        );
    }

    #[test]
    fn a_localhost_name_is_local_in_any_case_with_or_without_its_dot() {
        for host in [
            "localhost",
            "LocalHost",
            "localhost.",
            "audit-plane.localhost",
            "Audit-Plane.LOCALHOST",
            "inventory-plane.localhost.",
            "a.b.c.localhost",
        ] {
            assert!(local(host), "{host}");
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
    fn a_name_that_only_looks_local_is_not_local() {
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
            assert!(!local(host), "{host}");
        }
    }

    /// A network that names a container `platform-plane.localhost` is answered: its address is
    /// the one dialled, never the loopback.
    #[test]
    fn a_localhost_name_the_system_resolves_is_the_system_s() {
        let container = vec![SocketAddr::from(([172, 18, 0, 5], 11443))];
        for host in [
            "platform-plane.localhost",
            "Platform-Plane.LOCALHOST.",
            "localhost",
        ] {
            let mut asked = None;
            let answered = answer(host, 11443, |name, port| {
                asked = Some((name.to_owned(), port));
                Ok(container.clone())
            });
            assert_eq!(asked, Some((host.to_owned(), 11443)), "{host} asked");
            assert!(
                matches!(answered, Answer::System(_)),
                "{host}: {answered:?}"
            );
            assert_eq!(answered.addresses(11443).expect("the container"), container);
        }
    }

    /// A `localhost` name the system has no address for, whether it fails or answers nothing, is
    /// the loopback, `127.0.0.1` first.
    #[test]
    fn a_localhost_name_the_system_cannot_resolve_is_the_loopback() {
        for host in [
            "audit-plane.localhost",
            "never-registered.anywhere.localhost.",
            "LOCALHOST",
        ] {
            for unresolved in [Err(no_such_host()), Ok(Vec::new())] {
                let answered = answer(host, 8443, |_, _| unresolved);
                assert!(matches!(answered, Answer::Loopback), "{host}: {answered:?}");
                assert_eq!(answered.addresses(8443).expect("the loopback"), at(8443));
            }
        }
    }

    /// Any other name the system cannot resolve keeps the system's answer: its failure, or nothing.
    #[test]
    fn another_name_the_system_cannot_resolve_is_never_the_loopback() {
        for host in ["localhost.example", "audit-plane.localhost.example"] {
            let failed = answer(host, 443, |_, _| Err(no_such_host())).addresses(443);
            assert_eq!(
                failed.map_err(|error| error.to_string()),
                Err("no such host is known".to_owned()),
                "{host}"
            );
            let empty = answer(host, 443, |_, _| Ok(Vec::new())).addresses(443);
            assert_eq!(empty.expect("an empty answer"), Vec::new(), "{host}");
        }
    }

    /// On this system, a name under `localhost` is answered with loopback addresses, the system's
    /// or the rule's, and a listener on `127.0.0.1` is reached through it.
    #[test]
    fn a_localhost_name_reaches_a_loopback_listener() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let port = listener.local_addr().expect("its address").port();
        for host in [
            "audit-plane.localhost",
            "never-registered.anywhere.localhost",
        ] {
            let resolved = addresses(host, port).expect("the loopback");
            assert!(
                !resolved.is_empty()
                    && resolved
                        .iter()
                        .all(|address| address.ip().is_loopback() && address.port() == port),
                "{host}: {resolved:?}"
            );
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
        assert_eq!(loopback("127.0.0.1", 80), None);
        assert_eq!(loopback("[::1]", 80), None);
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
            assert_eq!(loopback(host, 443), None, "{host}");
        }
    }
}
