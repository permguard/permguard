// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The SVID from the SPIFFE Workload API (`req1-iam-community.md` CLI, SDKs, Authority Plane and
//! SPIFFE): `FetchX509SVID` asked with its security header, the SVID the client names taken, or
//! the only one, and read as the credential a connection shows and a token is asked with; the
//! first one waited for (`req1-iam-community.md` One SVID per space, At start); renewed in the
//! background on the open stream, the SVID held served until its end while a renewal fails, and
//! the renewal stopped with its last holder (Renewal; `req5-startup-and-lab-robustness.md` F7).

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use permguard_host_core::x509::testing::Ca;
use permguard_peer_client::credentials::CertificateCredential;
use permguard_peer_client::workload_api::{
    WorkloadApi, X509Svid, X509SvidRequest, X509SvidResponse,
};

const CHECKOUT: &str = "spiffe://acme.com/ns/checkout/sa/checkout";
const OTHER: &str = "spiffe://acme.com/ns/checkout/sa/other";

/// What one `FetchX509SVID` call answers.
#[derive(Clone)]
enum Call {
    /// A refusal, as an agent answers before it has synced any entry of the workload.
    Refused(tonic::Code, &'static str),
    /// These messages, the stream then ended, or kept open as an agent keeps it.
    Messages(Vec<Vec<X509Svid>>, Open),
    /// The SVIDs the channel holds, then each the test sends, as an agent pushes each rotation on
    /// the open stream; the stream ends once the test drops its sender.
    Pushed(tokio::sync::watch::Receiver<Vec<X509Svid>>),
    /// Nothing at all, as an agent that hangs.
    Stalled,
}

#[derive(Clone, Copy, PartialEq)]
enum Open {
    Ended,
    Kept,
}

/// A Workload API answering its `n`th call as `calls[n]`, and every call past the last as the
/// last, recording the security header of every request and counting the calls under way.
#[derive(Clone)]
struct Workload {
    calls: Arc<Vec<Call>>,
    headers: Arc<Mutex<Vec<Option<String>>>>,
    open: Arc<AtomicUsize>,
}

/// One call under way, counted until its stream, or its stalled answer, is dropped: by the client
/// that ends it, or with the connection.
struct UnderWay(Arc<AtomicUsize>);

impl UnderWay {
    fn new(open: &Arc<AtomicUsize>) -> Self {
        open.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(open))
    }
}

impl Drop for UnderWay {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl tonic::server::NamedService for Workload {
    const NAME: &'static str = "SpiffeWorkloadAPI";
}

type Answers =
    Pin<Box<dyn futures_core::Stream<Item = Result<X509SvidResponse, tonic::Status>> + Send>>;

struct Fetch(Workload);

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
        let mut headers = self.0.headers.lock().unwrap();
        let calls = &self.0.calls;
        let call = calls[headers.len().min(calls.len() - 1)].clone();
        headers.push(
            request
                .metadata()
                .get("workload.spiffe.io")
                .and_then(|value| value.to_str().ok())
                .map(ToOwned::to_owned),
        );
        let under_way = UnderWay::new(&self.0.open);
        Box::pin(async move {
            let answers: Answers = match call {
                Call::Refused(code, message) => return Err(tonic::Status::new(code, message)),
                Call::Stalled => {
                    let _under_way = under_way;
                    std::future::pending::<()>().await;
                    unreachable!("a stalled agent never answers")
                }
                Call::Messages(messages, open) => Box::pin(async_stream::stream! {
                    let _under_way = under_way;
                    for svids in messages {
                        yield Ok(X509SvidResponse { svids });
                    }
                    if open == Open::Kept {
                        std::future::pending::<()>().await;
                    }
                }),
                Call::Pushed(mut pushed) => Box::pin(async_stream::stream! {
                    let _under_way = under_way;
                    loop {
                        let svids = pushed.borrow_and_update().clone();
                        yield Ok(X509SvidResponse { svids });
                        if pushed.changed().await.is_err() {
                            break;
                        }
                    }
                }),
            };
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
        let fetch = Fetch(self.clone());
        Box::pin(async move {
            let codec = tonic_prost::ProstCodec::<X509SvidResponse, X509SvidRequest>::default();
            Ok(tonic::server::Grpc::new(codec)
                .server_streaming(fetch, request)
                .await)
        })
    }
}

/// A Workload API served on a loopback port: its `tcp://` address, the security header of every
/// call made, and the calls under way.
struct Agent {
    socket: String,
    headers: Arc<Mutex<Vec<Option<String>>>>,
    open: Arc<AtomicUsize>,
}

impl Agent {
    fn calls(&self) -> usize {
        self.headers.lock().unwrap().len()
    }

    fn under_way(&self) -> usize {
        self.open.load(Ordering::SeqCst)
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
    let agent = serve_agent(calls);
    (agent.socket, agent.headers)
}

/// Serves `calls` on a loopback port.
fn serve_agent(calls: Vec<Call>) -> Agent {
    let headers = Arc::new(Mutex::new(Vec::new()));
    let open = Arc::new(AtomicUsize::new(0));
    let service = Workload {
        calls: Arc::new(calls),
        headers: Arc::clone(&headers),
        open: Arc::clone(&open),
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
    Agent {
        socket: format!("tcp://{address}"),
        headers,
        open,
    }
}

/// Waits up to five seconds for `done`.
fn eventually(what: &str, done: impl Fn() -> bool) {
    let until = Instant::now() + Duration::from_secs(5);
    while !done() {
        assert!(Instant::now() < until, "not within 5s: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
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

/// An SVID of `id` valid from now for `seconds`.
fn svid_for(ca: &Ca, id: &str, seconds: u64) -> X509Svid {
    let now = permguard_core::time::unix_now();
    let mut params = rcgen::CertificateParams::default();
    params.subject_alt_names = vec![rcgen::SanType::URI(id.try_into().expect("a URI"))];
    params.not_before = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now);
    params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now + seconds);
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

/// Renewal: the stream stays open, and each SVID the agent pushes on it is the one read next,
/// with no new ask.
#[test]
fn a_rotation_pushed_on_the_open_stream_is_taken() {
    let ca = Ca::new("acme", None);
    let (push, pushed) = tokio::sync::watch::channel(vec![svid_for(&ca, CHECKOUT, 3600)]);
    let agent = serve_agent(vec![Call::Pushed(pushed)]);
    let api = WorkloadApi::new(&agent.socket, Some(CHECKOUT)).expect("a Workload API");
    let (first, _) = api.fetch().expect("the first SVID");
    assert_eq!(api.fetch().expect("held").0, first, "read again, not asked");
    let rotated = svid_for(&ca, CHECKOUT, 3600);
    push.send(vec![svid(&ca, OTHER), rotated.clone()])
        .expect("pushed");
    eventually("the rotation taken", || {
        api.fetch().expect("an SVID").0 != first
    });
    let (chain, _) = api.fetch().expect("the rotated SVID");
    let shown = permguard_host_core::x509::pem_certificates(std::str::from_utf8(&chain).unwrap())
        .expect("PEM");
    assert_eq!(
        shown[0],
        rotated.x509_svid[..shown[0].len()],
        "the SVID pushed"
    );
    assert_eq!(agent.calls(), 1, "one stream, never asked again");
}

/// Kept while valid: a renewal that fails, the stream ended and every new ask refused, serves the
/// SVID held at once to every read until its `not_after`; past it, with no new one, every read
/// fails, naming its end and the last answer. The stream is asked again meanwhile, from 1 s.
#[test]
fn a_failed_renewal_serves_the_svid_held_until_its_end() {
    let ca = Ca::new("acme", None);
    let agent = serve_agent(vec![
        Call::Messages(vec![vec![svid_for(&ca, CHECKOUT, 4)]], Open::Ended),
        Call::Refused(tonic::Code::PermissionDenied, "no identity issued"),
    ]);
    let api = WorkloadApi::new(&agent.socket, Some(CHECKOUT)).expect("a Workload API");
    let (held, _) = api.fetch().expect("the first SVID");
    eventually("the renewal refused", || agent.calls() >= 2);
    let started = Instant::now();
    for _ in 0..100 {
        assert_eq!(api.fetch().expect("the SVID held").0, held);
    }
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "never waited: {:?}",
        started.elapsed()
    );
    eventually("the SVID held past its end", || api.fetch().is_err());
    let refused = api.fetch().expect_err("past its end");
    assert!(
        refused.starts_with(&format!(
            "the SVID {CHECKOUT} of the Workload API at {} ended at ",
            agent.socket
        )),
        "{refused}"
    );
    assert!(
        refused.ends_with(&format!(
            "its last answer: the Workload API at {}: FetchX509SVID: no identity issued",
            agent.socket
        )),
        "{refused}"
    );
    eventually("asked again and again", || agent.calls() >= 3);
}

/// Renewal apart from use: an agent that hangs once the SVID is held, its stream ended and the
/// next ask never answered, holds no read: each returns the SVID held at once.
#[test]
fn a_stalled_agent_never_holds_a_read() {
    let ca = Ca::new("acme", None);
    let agent = serve_agent(vec![
        Call::Messages(vec![vec![svid(&ca, CHECKOUT)]], Open::Ended),
        Call::Stalled,
    ]);
    let api = WorkloadApi::new(&agent.socket, Some(CHECKOUT)).expect("a Workload API");
    let (held, _) = api.fetch().expect("the first SVID");
    eventually("the agent asked again, and hanging", || {
        agent.calls() >= 2 && agent.under_way() == 1
    });
    for _ in 0..100 {
        let started = Instant::now();
        assert_eq!(api.fetch().expect("the SVID held").0, held);
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "a read waited {:?}",
            started.elapsed()
        );
    }
}

/// One per socket and ID, stopped with its owner: every holder of the same socket and SPIFFE ID
/// reads one Workload API, asked once; once the last holder drops it, its stream ends with its
/// thread, and a new holder starts a new one.
#[test]
fn one_workload_api_per_socket_and_id_stopped_with_its_last_holder() {
    let ca = Ca::new("acme", None);
    let (push, pushed) = tokio::sync::watch::channel(vec![svid(&ca, CHECKOUT)]);
    let agent = serve_agent(vec![Call::Pushed(pushed)]);
    let first = WorkloadApi::shared(&agent.socket, Some(CHECKOUT)).expect("a Workload API");
    let second = WorkloadApi::shared(&agent.socket, Some(CHECKOUT)).expect("a Workload API");
    assert!(Arc::ptr_eq(&first, &second), "one per socket and ID");
    let credential =
        CertificateCredential::svid(&agent.socket, Some(CHECKOUT)).expect("a Workload API");
    credential.current().expect("the SVID");
    first.fetch().expect("the SVID");
    let other = WorkloadApi::shared(&agent.socket, None).expect("another ID, another one");
    assert!(!Arc::ptr_eq(&first, &other));
    other.fetch().expect("the only SVID");
    drop(other);
    eventually("the other's stream ended", || agent.under_way() == 1);
    assert_eq!(agent.calls(), 2, "one stream each");

    drop((first, second));
    assert_eq!(agent.under_way(), 1, "the credential still holds it");
    drop(credential);
    eventually("the stream ended with its last holder", || {
        agent.under_way() == 0
    });
    let again = WorkloadApi::shared(&agent.socket, Some(CHECKOUT)).expect("a Workload API");
    again.fetch().expect("the SVID");
    assert_eq!(agent.calls(), 3, "a new one, asked anew");
    drop(push);
}

/// Stopped with its owner: dropping a Workload API whose agent hangs ends its thread at once, its
/// stream with it.
#[test]
fn a_dropped_workload_api_leaves_no_renewal_behind() {
    let agent = serve_agent(vec![Call::Stalled]);
    let api = WorkloadApi::new(&agent.socket, Some(CHECKOUT)).expect("a Workload API");
    eventually("asked", || agent.under_way() == 1);
    let started = Instant::now();
    drop(api);
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "the drop waited {:?}",
        started.elapsed()
    );
    eventually("the call ended", || agent.under_way() == 0);
}

/// The guard (`req5-startup-and-lab-robustness.md` O3, its fallback): an agent that gives one SVID
/// and then keeps its stream open in silence, pushing no rotation, has the stream dropped once the
/// SVID held is past two thirds of its validity and opened again; the SVID the new stream gives is
/// served before the old one ends, and every read meanwhile served the one held.
#[test]
fn a_silent_stream_is_opened_again_past_the_renewal_point() {
    let ca = Ca::new("acme", None);
    let renewed = svid_for(&ca, CHECKOUT, 3600);
    let agent = serve_agent(vec![
        Call::Messages(vec![vec![svid_for(&ca, CHECKOUT, 12)]], Open::Kept),
        Call::Messages(vec![vec![renewed.clone()]], Open::Kept),
    ]);
    let api = WorkloadApi::new(&agent.socket, Some(CHECKOUT)).expect("a Workload API");
    let (held, _) = api.fetch().expect("the first SVID");
    let started = Instant::now();
    let until = started + Duration::from_secs(15);
    loop {
        let (chain, _) = api.fetch().expect("an SVID before the one held ends");
        if chain != held {
            let shown =
                permguard_host_core::x509::pem_certificates(std::str::from_utf8(&chain).unwrap())
                    .expect("PEM");
            assert_eq!(
                shown[0],
                renewed.x509_svid[..shown[0].len()],
                "the new stream's SVID"
            );
            break;
        }
        assert!(Instant::now() < until, "no new stream within 15s");
        std::thread::sleep(Duration::from_millis(50));
    }
    let waited = started.elapsed();
    assert!(
        waited >= Duration::from_secs(5),
        "asked again only past the renewal point, after {waited:?}"
    );
    assert_eq!(
        agent.calls(),
        2,
        "the silent stream dropped, one new stream"
    );
    eventually("the silent stream ended", || agent.under_way() == 1);
}
