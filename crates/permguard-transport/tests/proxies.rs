// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The client a request came from, behind the deployment's proxies and not (Iteration 06, D12).
//!
//! A cleartext listener in front of which an ingress terminates TLS: the test client stands in for
//! the ingress on loopback and writes the forwarding header the ingress would.

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::routing::get;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use permguard_core::proxies::TrustedProxies;
use permguard_transport::{PeerAddress, Surface};

fn router() -> Router {
    Router::new().route(
        "/",
        get(
            |address: Option<axum::Extension<Arc<PeerAddress>>>| async move {
                address.map_or_else(
                    || "address=none".to_owned(),
                    |address| format!("address={}", address.0.0),
                )
            },
        ),
    )
}

async fn ask(address: std::net::SocketAddr, headers: &str) -> String {
    let mut stream = TcpStream::connect(address)
        .await
        .expect("the surface accepts a connection");
    let request = format!("GET / HTTP/1.1\r\nHost: test\r\n{headers}Connection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .expect("the request is sent");
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut answer)).await;
    let answer = String::from_utf8_lossy(&answer).into_owned();

    answer
        .lines()
        .find(|line| line.starts_with("address="))
        .unwrap_or("no answer")
        .to_owned()
}

async fn surface(proxies: &str) -> Surface {
    Surface::listener("test", "127.0.0.1:0", router())
        .upstream_tls(true)
        .trusted_proxies(TrustedProxies::parse(proxies).expect("a list"))
        .start()
        .await
        .expect("the listener binds")
}

/// A cleartext connection carries its own address, and a forwarding header from a peer the list
/// does not name is not read.
#[tokio::test]
async fn test_a_forged_header_from_a_peer_nobody_trusts_is_ignored() {
    for proxies in ["", "10.0.0.0/8"] {
        let surface = surface(proxies).await;
        assert_eq!(ask(surface.address(), "").await, "address=127.0.0.1");
        assert_eq!(
            ask(
                surface.address(),
                "X-Forwarded-For: 198.51.100.7\r\nForwarded: for=198.51.100.7\r\n"
            )
            .await,
            "address=127.0.0.1",
            "{proxies}"
        );
        surface
            .stop(Duration::from_secs(5))
            .await
            .expect("the listener stops");
    }
}

/// Through a chain of trusted proxies, the client is the right-most hop no proxy of the list wrote,
/// and whatever the client wrote to the left of it is not read.
#[tokio::test]
async fn test_a_chain_of_trusted_proxies_names_the_client_they_saw() {
    let surface = surface("127.0.0.1/32,10.0.0.0/8").await;
    assert_eq!(
        ask(
            surface.address(),
            "X-Forwarded-For: 1.2.3.4, 198.51.100.20, 10.0.0.5\r\n"
        )
        .await,
        "address=198.51.100.20"
    );
    assert_eq!(
        ask(
            surface.address(),
            "Forwarded: for=1.2.3.4, for=\"[2001:db8::20]:443\", for=10.0.0.5\r\n"
        )
        .await,
        "address=2001:db8::20"
    );
    // A header the proxy did not write, disagreeing with the one it did: the proxy's own request.
    assert_eq!(
        ask(
            surface.address(),
            "X-Forwarded-For: 198.51.100.20\r\nForwarded: for=1.2.3.4\r\n"
        )
        .await,
        "address=127.0.0.1"
    );
    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

/// Two clients behind one ingress are two sources, which is what a per-source bound keys on.
#[tokio::test]
async fn test_two_clients_behind_one_ingress_are_two_sources() {
    let surface = surface("127.0.0.1/32,::1/128").await;
    let one = ask(surface.address(), "X-Forwarded-For: 198.51.100.1\r\n").await;
    let other = ask(surface.address(), "X-Forwarded-For: 198.51.100.2\r\n").await;
    assert_eq!(one, "address=198.51.100.1");
    assert_eq!(other, "address=198.51.100.2");
    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}
