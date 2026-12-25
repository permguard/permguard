// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The addresses an asynchronous connection of this client is opened to, as
//! [`permguard_core::resolve`] says: a name is the system's, and a `localhost` name it has no
//! address for the loopback, resolved on a blocking thread and never on the runtime's workers.
//!
//! | Caller                                  | Through        |
//! | --------------------------------------- | -------------- |
//! | the gRPC channel's TCP connector        | [`Resolver`]   |
//! | the Host peer client                    | [`addresses`]  |
//! | the Authority Plane's trust refresh     | [`addresses`]  |

use std::io;
use std::net::SocketAddr;

/// Every address of `host` at `port`, in the order a connection tries them.
pub(crate) async fn addresses(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let host = host.to_owned();
    tokio::task::spawn_blocking(move || permguard_core::resolve::addresses(&host, port))
        .await
        .map_err(io::Error::other)?
}

/// The name resolution of the gRPC channel's TCP connector, which sets the port it dials.
#[cfg(feature = "grpc")]
#[derive(Debug, Clone, Copy)]
pub(crate) struct Resolver;

#[cfg(feature = "grpc")]
impl tower::Service<hyper_util::client::legacy::connect::dns::Name> for Resolver {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = io::Error;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = io::Result<Self::Response>> + Send + 'static>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: hyper_util::client::legacy::connect::dns::Name) -> Self::Future {
        let host = name.as_str().to_owned();
        Box::pin(async move { addresses(&host, 0).await.map(Vec::into_iter) })
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_localhost_name_resolves_as_the_core_says_off_the_runtime() {
        assert_eq!(
            addresses("audit-plane.localhost", 8443)
                .await
                .expect("the loopback"),
            permguard_core::resolve::addresses("audit-plane.localhost", 8443)
                .expect("the loopback")
        );
    }

    /// The connector's resolver answers a `localhost` name as the core does, the loopback on this
    /// system, at port 0, which the connector replaces with the URI's.
    #[cfg(feature = "grpc")]
    #[tokio::test]
    async fn the_grpc_connector_resolves_a_localhost_name_as_the_core_says() {
        use std::str::FromStr as _;
        use tower::Service as _;
        let name =
            hyper_util::client::legacy::connect::dns::Name::from_str("inventory-plane.localhost")
                .expect("a name");
        let resolved: Vec<SocketAddr> = Resolver.call(name).await.expect("the loopback").collect();
        assert_eq!(
            resolved,
            permguard_core::resolve::addresses("inventory-plane.localhost", 0)
                .expect("the loopback")
        );
        assert!(
            !resolved.is_empty()
                && resolved
                    .iter()
                    .all(|address| address.ip().is_loopback() && address.port() == 0),
            "{resolved:?}"
        );
    }

    /// A connection through the connector reaches a listener on `127.0.0.1` named by a name under
    /// `localhost`.
    #[cfg(feature = "grpc")]
    #[tokio::test]
    async fn the_grpc_connector_dials_a_localhost_name_on_the_loopback() {
        use tower::Service as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a loopback listener");
        let port = listener.local_addr().expect("its address").port();
        let mut connector =
            hyper_util::client::legacy::connect::HttpConnector::new_with_resolver(Resolver);
        let uri: http::Uri = format!("http://control-plane.localhost:{port}")
            .parse()
            .expect("a URI");
        let (connected, accepted) = tokio::join!(connector.call(uri), listener.accept());
        let connected = connected.expect("the listener reached");
        accepted.expect("the connection accepted");
        assert_eq!(
            connected.inner().peer_addr().expect("the server"),
            listener.local_addr().expect("the listener")
        );
    }
}
