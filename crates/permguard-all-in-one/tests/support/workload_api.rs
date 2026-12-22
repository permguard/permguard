// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A SPIFFE Workload API served on a loopback port, as SPIRE's agent serves it on its socket: the
//! X.509-SVIDs it gives, and how many times it was asked (`req1-iam-community.md` Authority Plane
//! and SPIFFE). Included by the tests that read an SVID, `#[path]` and not through `support`, so
//! no other test compiles it.

use std::sync::Arc;

/// A SPIFFE Workload API answering `svids`, counting the requests it was asked.
#[derive(Clone)]
struct Workload {
    svids: Vec<permguard_client::workload_api::X509Svid>,
    asked: Arc<std::sync::atomic::AtomicUsize>,
}

impl tonic::server::NamedService for Workload {
    const NAME: &'static str = "SpiffeWorkloadAPI";
}

type Answers = std::pin::Pin<
    Box<
        dyn futures_core::Stream<
                Item = Result<permguard_client::workload_api::X509SvidResponse, tonic::Status>,
            > + Send,
    >,
>;

struct Fetch(Vec<permguard_client::workload_api::X509Svid>);

impl tonic::server::ServerStreamingService<permguard_client::workload_api::X509SvidRequest>
    for Fetch
{
    type Response = permguard_client::workload_api::X509SvidResponse;
    type ResponseStream = Answers;
    type Future = std::pin::Pin<
        Box<
            dyn std::future::Future<Output = Result<tonic::Response<Answers>, tonic::Status>>
                + Send,
        >,
    >;

    fn call(
        &mut self,
        _: tonic::Request<permguard_client::workload_api::X509SvidRequest>,
    ) -> Self::Future {
        let svids = self.0.clone();
        Box::pin(async move {
            let answers: Answers = Box::pin(async_stream::stream! {
                yield Ok(permguard_client::workload_api::X509SvidResponse { svids });
            });
            Ok(tonic::Response::new(answers))
        })
    }
}

impl tower::Service<http::Request<tonic::body::Body>> for Workload {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let fetch = Fetch(self.svids.clone());
        Box::pin(async move {
            let codec = tonic_prost::ProstCodec::<
                permguard_client::workload_api::X509SvidResponse,
                permguard_client::workload_api::X509SvidRequest,
            >::default();
            Ok(tonic::server::Grpc::new(codec)
                .server_streaming(fetch, request)
                .await)
        })
    }
}

/// Serves the SVID of `id`, signed by `ca`, on a loopback port: the `tcp://` address of the
/// Workload API, and how many times it was asked.
pub fn workload_api(
    ca: &permguard_host::x509::testing::Ca,
    id: &str,
) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    let (der, key) = ca.attest(id);
    let service = Workload {
        svids: vec![permguard_client::workload_api::X509Svid {
            spiffe_id: id.to_owned(),
            x509_svid: [der, ca.der()].concat(),
            x509_svid_key: key.serialize_der(),
            bundle: ca.der(),
            hint: String::new(),
        }],
        asked: Arc::default(),
    };
    let asked = Arc::clone(&service.asked);
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = listener.local_addr().expect("bound");
    listener.set_nonblocking(true).expect("nonblocking");
    std::thread::spawn(move || {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("a runtime")
            .block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).expect("a listener");
                let incoming = async_stream::stream! {
                    loop {
                        yield listener.accept().await.map(|(stream, _)| stream);
                    }
                };
                tonic::transport::Server::builder()
                    .add_service(service)
                    .serve_with_incoming(incoming)
                    .await
                    .expect("served");
            });
    });
    (format!("tcp://{address}"), asked)
}
