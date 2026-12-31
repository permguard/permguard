// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A connection to the first of a name's addresses that accepts one, each given a bound of its own
//! (req5 P6).
//!
//! A name with several addresses, an A and a AAAA record, a Service or a round-robin of a few
//! instances, is a name whose first address can be the one that drops packets. Connecting to all
//! of them under one bound spent that bound on the first, and the caller failed while the next
//! address was answering. Here each address has [`ADDRESS_BOUND`] to accept a connection, and the
//! next is tried when it does not, as the peer client does for the Peer API and the trust fetcher
//! for an Identity Source.
//!
//! | Caller                | Crate                |
//! | --------------------- | -------------------- |
//! | the Authority refresh | `permguard-outbound` |
//! | S3                    | `permguard-s3`       |
//! | Vault Transit custody | `permguard-offline`  |
//!
//! It opens a TCP connection and speaks nothing on it: the TLS and the protocol are the caller's. It
//! is a package of its own because its callers share no other below them that may hold it:
//! `permguard-core` starts no runtime and opens no socket, and `permguard-transport` is the listener,
//! which no client and no offline tool links.

#![forbid(unsafe_code)]

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

/// How long one address may take to accept a connection before the next is tried.
pub const ADDRESS_BOUND: Duration = Duration::from_secs(5);

/// A connection to the first of `addresses` that accepts one, in their order, each within
/// [`ADDRESS_BOUND`]. When none does, the failure names each address and why; its kind is the last
/// address's, `TimedOut` when that one did not answer in time.
pub async fn connect(addresses: &[SocketAddr]) -> io::Result<tokio::net::TcpStream> {
    connect_within(addresses, ADDRESS_BOUND).await
}

/// [`connect`], each address within `bound`.
pub async fn connect_within(
    addresses: &[SocketAddr],
    bound: Duration,
) -> io::Result<tokio::net::TcpStream> {
    let mut tried = Vec::with_capacity(addresses.len());
    let mut kind = io::ErrorKind::NotFound;
    for address in addresses {
        match tokio::time::timeout(bound, tokio::net::TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(error)) => {
                kind = error.kind();
                tried.push(format!("{address}: {error}"));
            }
            Err(_) => {
                kind = io::ErrorKind::TimedOut;
                tried.push(format!("{address}: no connection within {bound:?}"));
            }
        }
    }
    if tried.is_empty() {
        return Err(io::Error::new(kind, "the name resolved to no address"));
    }
    Err(io::Error::new(
        kind,
        format!("no address accepted a connection: {}", tried.join("; ")),
    ))
}

/// An address that drops every connection asked of it, for the tests of every caller (req5 P6).
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    use std::io;
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;

    /// An address on the loopback that drops the first packet of every connection asked of it,
    /// as a firewall that blackholes does, so a connection neither opens nor is refused. Linux
    /// drops past the queue of a listener that accepts nothing, so there it is such a listener,
    /// its queue full; macOS resets past the queue and drops what is sent to a loopback address
    /// it does not hold, so there it is such an address. Held, it holds what it made.
    /// Windows drops neither: it refuses both, but only once its SYN retries end, about 2 s
    /// later, so there it is an address that answers nothing within a bound shorter than that,
    /// and a test of a longer bound does not run on Windows.
    #[derive(Debug)]
    pub struct Blackhole {
        address: SocketAddr,
        _listener: Option<tokio::net::TcpListener>,
        _queued: Vec<TcpStream>,
    }

    /// How long a connection waits to show it is dropped.
    const PROBE: Duration = Duration::from_millis(300);

    impl Blackhole {
        /// Makes one, proving it drops; called within a Tokio runtime.
        pub fn new() -> io::Result<Self> {
            if let Some(full) = Self::full_queue()? {
                return Ok(full);
            }
            let address = SocketAddr::from(([127, 0, 0, 2], 9));
            match TcpStream::connect_timeout(&address, PROBE) {
                Err(error) if error.kind() == io::ErrorKind::TimedOut => Ok(Self {
                    address,
                    _listener: None,
                    _queued: Vec::new(),
                }),
                answered => Err(io::Error::other(format!(
                    "this system answers a full queue and {address} alike ({answered:?}): no \
                     address here drops a connection"
                ))),
            }
        }

        /// A listener that accepts nothing, its queue filled, when the system drops past it.
        fn full_queue() -> io::Result<Option<Self>> {
            let socket = tokio::net::TcpSocket::new_v4()?;
            socket.bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
            let listener = socket.listen(1)?;
            let address = listener.local_addr()?;
            let mut queued = Vec::new();
            // The system queues a few beyond the backlog; past them it drops, or resets.
            for _ in 0..64 {
                match TcpStream::connect_timeout(&address, PROBE) {
                    Ok(stream) => queued.push(stream),
                    Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                        return Ok(Some(Self {
                            address,
                            _listener: Some(listener),
                            _queued: queued,
                        }));
                    }
                    Err(_) => return Ok(None),
                }
            }
            Ok(None)
        }

        /// Where it drops.
        pub fn address(&self) -> SocketAddr {
            self.address
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    use std::time::Instant;

    /// A first address that drops packets costs its own bound and no more: the next one is
    /// connected to within it.
    #[tokio::test]
    async fn a_first_address_that_drops_packets_costs_its_bound_and_the_next_is_used() {
        let blackhole = testing::Blackhole::new().expect("a blackhole");
        let live = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a listener");
        let live_address = live.local_addr().expect("its address");
        let bound = Duration::from_secs(1);

        let asked = Instant::now();
        let stream = connect_within(&[blackhole.address(), live_address], bound)
            .await
            .expect("the next address is connected to");
        let took = asked.elapsed();
        assert_eq!(stream.peer_addr().expect("a peer"), live_address);
        assert!(
            took >= bound && took < bound + Duration::from_millis(900),
            "the first address cost its bound, {bound:?}, and no more: {took:?}"
        );

        // Alone, it fails as a timeout, naming the address.
        let failed = connect_within(&[blackhole.address()], bound)
            .await
            .expect_err("nothing answers");
        assert_eq!(failed.kind(), io::ErrorKind::TimedOut);
        assert!(
            failed
                .to_string()
                .contains(&blackhole.address().to_string()),
            "{failed}"
        );
    }

    #[tokio::test]
    async fn no_address_is_said_so() {
        let failed = connect(&[]).await.expect_err("no address");
        assert_eq!(failed.kind(), io::ErrorKind::NotFound);
    }
}
