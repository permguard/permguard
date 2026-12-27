// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The SVID from the SPIFFE Workload API (`req1-iam-community.md` CLI, SDKs, Authority Plane and
//! SPIFFE): `FetchX509SVID` asked with its security header, the SVID the client names taken, or
//! the only one, and read as the credential a connection shows and a token is asked with; the
//! first one waited for, a renewal never (`req1-iam-community.md` One SVID per space, At start).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use permguard_client::credentials::CertificateCredential;
use permguard_client::workload_api::{WorkloadApi, X509Svid, X509SvidRequest, X509SvidResponse};
use permguard_host::x509::testing::Ca;

const CHECKOUT: &str = "spiffe://acme.com/ns/checkout/sa/checkout";
const OTHER: &str = "spiffe://acme.com/ns/checkout/sa/other";

/// What one `FetchX509SVID` call answers.
#[derive(Clone)]
enum Call {
    /// A refusal, as an agent answers before it has synced any entry of the workload.
    Refused(tonic::Code, &'static str),
    /// These messages, the stream then ended, or kept open as an agent keeps it.
    Messages(Vec<Vec<X509Svid>>, Open),
}

#[derive(Clone, Copy, PartialEq)]
enum Open {
    Ended,
    Kept,
}

/// A Workload API answering its `n`th call as `calls[n]`, and every call past the last as the
/// last, recording the security header of every request.
#[derive(Clone)]
struct Workload {
    calls: Arc<Vec<Call>>,
    headers: Arc<Mutex<Vec<Option<String>>>>,
}

impl tonic::server::NamedService for Workload {
    const NAME: &'static str = "SpiffeWorkloadAPI";
}

type Answers =
    Pin<Box<dyn futures_core::Stream<Item = Result<X509SvidResponse, tonic::Status>> + Send>>;

struct Fetch(Arc<Vec<Call>>, Arc<Mutex<Vec<Option<String>>>>);

impl tonic::server::ServerStreamingService<X509SvidRequest> for Fetch {
    type Response = X509SvidResponse;
    type ResponseStream = Answers;
    type Future = Pin<
        Box<
            dyn std::future::Future<Output = Result<tonic::Response<Answers>, tonic::Status>>
                + Send,
        >,
    >;

    fn call(&mut self, request: tonic::Request<X509SvidRequest>) -> Self::Future {
        let mut headers = self.1.lock().unwrap();
        let call = self.0[headers.len().min(self.0.len() - 1)].clone();
        headers.push(
            request
                .metadata()
                .get("workload.spiffe.io")
                .and_then(|value| value.to_str().ok())
                .map(ToOwned::to_owned),
        );
        Box::pin(async move {
            let (messages, open) = match call {
                Call::Refused(code, message) => return Err(tonic::Status::new(code, message)),
                Call::Messages(messages, open) => (messages, open),
            };
            let answers: Answers = Box::pin(async_stream::stream! {
                for svids in messages {
                    yield Ok(X509SvidResponse { svids });
                }
                if open == Open::Kept {
                    std::future::pending::<()>().await;
                }
            });
            Ok(tonic::Response::new(answers))
        })
    }
}

impl tower::Service<http::Request<tonic::body::Body>> for Workload {
    type Response = http::Response<tonic::body::Body>;
    type Error = std::convert::Infallible;
    type Future =
        Pin<Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
        let fetch = Fetch(Arc::clone(&self.calls), Arc::clone(&self.headers));
        Box::pin(async move {
            let codec = tonic_prost::ProstCodec::<X509SvidResponse, X509SvidRequest>::default();
            Ok(tonic::server::Grpc::new(codec)
                .server_streaming(fetch, request)
                .await)
        })
    }
}

/// Serves `svids` on a loopback port, one message a call: the `tcp://` address of the Workload
/// API.
fn serve(svids: Vec<X509Svid>) -> (String, Arc<Mutex<Vec<Option<String>>>>) {
    serve_calls(vec![Call::Messages(vec![svids], Open::Ended)])
}

/// Serves `calls` on a loopback port: the `tcp://` address of the Workload API, and the security
/// header of every call made.
fn serve_calls(calls: Vec<Call>) -> (String, Arc<Mutex<Vec<Option<String>>>>) {
    let headers = Arc::new(Mutex::new(Vec::new()));
    let service = Workload {
        calls: Arc::new(calls),
        headers: Arc::clone(&headers),
    };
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
    (format!("tcp://{address}"), headers)
}

/// An SVID of `id`: its certificate, DER, and its key, PKCS#8 DER.
fn svid(ca: &Ca, id: &str) -> X509Svid {
    let (der, key) = ca.issue(id);
    X509Svid {
        spiffe_id: id.to_owned(),
        x509_svid: [der, ca.der()].concat(),
        x509_svid_key: key.serialize_der(),
        bundle: ca.der(),
        hint: String::new(),
    }
}

/// The SVID named is the credential: its SPIFFE ID its identifier, its chain whole; every
/// request carries the security header.
#[test]
fn the_svid_named_is_the_credential() {
    let ca = Ca::new("acme", None);
    let (socket, headers) = serve(vec![svid(&ca, OTHER), svid(&ca, CHECKOUT)]);
    let certificate = CertificateCredential::svid(&socket, Some(CHECKOUT))
        .expect("a Workload API")
        .current()
        .expect("the SVID");
    assert_eq!(certificate.client_id.as_deref(), Some(CHECKOUT));
    assert_eq!(certificate.chain().len(), 2, "the SVID and its chain");
    assert!(certificate.not_after > permguard_core::time::unix_now());
    assert_eq!(
        headers.lock().unwrap().as_slice(),
        [Some("true".to_owned())]
    );
}

/// A caller on an asynchronous runtime, as a Host's registration pass is, reads its SVID: the
/// Workload API is asked on a thread of its own, never by nesting a runtime in the caller's.
#[test]
fn the_svid_is_read_from_a_task_of_an_asynchronous_runtime() {
    let ca = Ca::new("acme", None);
    let (socket, _) = serve(vec![svid(&ca, CHECKOUT)]);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let identifier = runtime.block_on(async {
        CertificateCredential::svid(&socket, Some(CHECKOUT))
            .expect("a Workload API")
            .current()
            .expect("the SVID, read inside the runtime")
            .client_id
            .clone()
    });
    assert_eq!(identifier.as_deref(), Some(CHECKOUT));
}

/// Without an id the only SVID is taken; when the socket gives several, the id is required, and
/// an id the socket does not give is refused.
#[test]
fn several_svids_need_the_id_and_an_unknown_one_is_refused() {
    let ca = Ca::new("acme", None);
    let (one, _) = serve(vec![svid(&ca, CHECKOUT)]);
    let certificate = CertificateCredential::svid(&one, None)
        .expect("a Workload API")
        .current()
        .expect("the only SVID");
    assert_eq!(certificate.client_id.as_deref(), Some(CHECKOUT));

    let (several, _) = serve(vec![svid(&ca, OTHER), svid(&ca, CHECKOUT)]);
    let refused = CertificateCredential::svid(&several, None)
        .expect("a Workload API")
        .current()
        .expect_err("two SVIDs and no id");
    assert!(refused.contains("credential.spiffe.id"), "{refused}");
    let refused = WorkloadApi::new(&several, Some("spiffe://acme.com/ns/x/sa/y"))
        .expect("a Workload API")
        .fetch_within(Duration::from_secs(1))
        .expect_err("no such SVID");
    assert!(refused.contains("gives no SVID"), "{refused}");
}

/// The socket and the id are read as the configuration reads them: a socket of another form, or
/// an id that is no workload's, is refused before anything is asked.
#[test]
fn a_malformed_socket_or_id_is_refused() {
    let refused = CertificateCredential::svid("/run/spire/agent.sock", None)
        .expect_err("a path without its scheme");
    assert_eq!(
        refused,
        "`/run/spire/agent.sock` is not the address of a Workload API: `unix://` and an absolute \
         path, or `tcp://` and an IP address with its port"
    );
    let refused =
        CertificateCredential::svid("unix:///run/spire/agent.sock", Some("spiffe://acme.com"))
            .expect_err("a trust domain");
    assert_eq!(
        refused,
        "`spiffe://acme.com` names a trust domain, not a workload: a workload's SPIFFE ID has a \
         path"
    );
    assert!(CertificateCredential::svid("tcp://127.0.0.1:1", Some(CHECKOUT)).is_ok());
}

/// An SVID of `id` past half its validity, so read anew at every fetch: issued in 2000, valid to
/// 2030.
fn svid_due(ca: &Ca, id: &str) -> X509Svid {
    let mut params = rcgen::CertificateParams::default();
    params.subject_alt_names = vec![rcgen::SanType::URI(id.try_into().expect("a URI"))];
    params.not_before = rcgen::date_time_ymd(2000, 1, 1);
    params.not_after = rcgen::date_time_ymd(2030, 1, 1);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let issuer = rcgen::Issuer::from_params(&ca.params, &ca.key);
    let certificate = params.signed_by(&key, &issuer).expect("signed");
    X509Svid {
        spiffe_id: id.to_owned(),
        x509_svid: [certificate.der().to_vec(), ca.der()].concat(),
        x509_svid_key: key.serialize_der(),
        bundle: ca.der(),
        hint: String::new(),
    }
}

/// At start, the SVID named is taken from the stream's second message, when the agent has synced
/// it, the first giving another workload's only: one call, read on.
#[test]
fn at_start_the_svid_named_is_taken_from_a_later_message() {
    let ca = Ca::new("acme", None);
    let (socket, headers) = serve_calls(vec![Call::Messages(
        vec![
            vec![svid(&ca, OTHER)],
            vec![svid(&ca, OTHER), svid(&ca, CHECKOUT)],
        ],
        Open::Kept,
    )]);
    let certificate = CertificateCredential::svid(&socket, Some(CHECKOUT))
        .expect("a Workload API")
        .current()
        .expect("the SVID of the second message");
    assert_eq!(certificate.client_id.as_deref(), Some(CHECKOUT));
    assert_eq!(headers.lock().unwrap().len(), 1, "one call, read on");

    // Without an id, the first message that gives one SVID.
    let (socket, _) = serve_calls(vec![Call::Messages(
        vec![vec![], vec![svid(&ca, CHECKOUT)]],
        Open::Kept,
    )]);
    let certificate = CertificateCredential::svid(&socket, None)
        .expect("a Workload API")
        .current()
        .expect("the only SVID, of the second message");
    assert_eq!(certificate.client_id.as_deref(), Some(CHECKOUT));
}

/// At start, a refusal, `no identity issued` as SPIRE answers before it has synced the entry, is
/// asked again after a short pause, and the SVID the next call gives is taken.
#[test]
fn at_start_a_refusal_is_asked_again() {
    let ca = Ca::new("acme", None);
    let (socket, headers) = serve_calls(vec![
        Call::Refused(tonic::Code::PermissionDenied, "no identity issued"),
        Call::Messages(vec![vec![svid(&ca, CHECKOUT)]], Open::Kept),
    ]);
    let started = Instant::now();
    let certificate = CertificateCredential::svid(&socket, Some(CHECKOUT))
        .expect("a Workload API")
        .current()
        .expect("the SVID of the second call");
    assert_eq!(certificate.client_id.as_deref(), Some(CHECKOUT));
    assert_eq!(
        headers.lock().unwrap().as_slice(),
        [Some("true".to_owned()), Some("true".to_owned())],
        "asked twice, each with the security header"
    );
    assert!(started.elapsed() < Duration::from_secs(5), "a short pause");
}

/// At start, an SVID never given is refused once the wait ends, naming the SPIFFE ID and the last
/// answer: the stream giving another workload's only, or the agent refusing every call.
#[test]
fn at_start_an_svid_never_given_is_refused_within_the_bound() {
    let ca = Ca::new("acme", None);
    let bound = Duration::from_secs(1);
    let (open, _) = serve_calls(vec![Call::Messages(
        vec![vec![svid(&ca, OTHER)]],
        Open::Kept,
    )]);
    let (refusing, calls) = serve_calls(vec![Call::Refused(
        tonic::Code::PermissionDenied,
        "no identity issued",
    )]);
    for (socket, last) in [
        (&open, format!("gives no SVID {CHECKOUT}")),
        (&refusing, "FetchX509SVID: no identity issued".to_owned()),
    ] {
        let started = Instant::now();
        let refused = WorkloadApi::new(socket, Some(CHECKOUT))
            .expect("a Workload API")
            .fetch_within(bound)
            .expect_err("never given");
        let waited = started.elapsed();
        assert!(
            refused.starts_with(&format!(
                "the SVID {CHECKOUT} of the Workload API at {socket} was not given within 1s; \
                 its last answer: the Workload API at {socket}"
            )),
            "{refused}"
        );
        assert!(refused.ends_with(&last), "{refused}");
        assert!(
            waited >= Duration::from_millis(500) && waited < bound + Duration::from_secs(1),
            "waited {waited:?}"
        );
    }
    assert!(calls.lock().unwrap().len() > 2, "asked again and again");
}

/// A renewal never waits: an SVID held past half its validity is read anew from one call, and a
/// refusal is the renewal's answer at once, as before.
#[test]
fn a_renewal_never_waits() {
    let ca = Ca::new("acme", None);
    let (socket, calls) = serve_calls(vec![
        Call::Messages(vec![vec![svid_due(&ca, CHECKOUT)]], Open::Ended),
        Call::Refused(tonic::Code::PermissionDenied, "no identity issued"),
    ]);
    let api = WorkloadApi::new(&socket, Some(CHECKOUT)).expect("a Workload API");
    api.fetch().expect("the first SVID");
    let started = Instant::now();
    let refused = api.fetch().expect_err("the renewal refused");
    assert_eq!(
        refused,
        format!("the Workload API at {socket}: FetchX509SVID: no identity issued")
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "never waited: {:?}",
        started.elapsed()
    );
    assert_eq!(calls.lock().unwrap().len(), 2);
}
