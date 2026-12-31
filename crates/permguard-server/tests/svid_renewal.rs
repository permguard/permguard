// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One Workload API per space, shared by the three readers of its SVID (`req1-iam-community.md`
//! Authority Plane and SPIFFE, Renewal; `req5-startup-and-lab-robustness.md` F7): the Peer API's
//! TLS handshake, the first-contact proofs (`SvidReader`) and the Host's outbound connections
//! (`CertificateCredential`, as the registration builds it) read the one stream, each rotation
//! the agent pushes taken once; while the agent hangs every read returns the SVID held at once;
//! past its `not_after` every one refuses it, the handshake included; once the three drop it, its
//! stream ends.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use permguard_core::identifier::PermguardId;
use permguard_host::credential::{PeerApiSpaces, Source, SpaceCredential};
use permguard_host::first_contact::SvidKeys as _;
use permguard_host_core::x509::testing::Ca;
use permguard_peer_client::credentials::CertificateCredential;
use permguard_peer_client::workload_api::{X509Svid, X509SvidRequest, X509SvidResponse};

const BILLING: &str = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
const SPIFFE_ID: &str = "spiffe://acme.com/ns/billing/sa/control-plane";
const NAME: &str = "cp.billing.acme.internal";

/// What one `FetchX509SVID` call answers.
#[derive(Clone)]
enum Call {
    /// The SVIDs the channel holds, then each the test sends, on the open stream; the stream ends
    /// once the test drops its sender.
    Pushed(tokio::sync::watch::Receiver<Vec<X509Svid>>),
    /// Nothing at all, as an agent that hangs.
    Stalled,
}

/// A Workload API answering its `n`th call as `calls[n]`, and every call past the last as the
/// last, counting the calls made and those under way.
#[derive(Clone)]
struct Workload {
    calls: Arc<Vec<Call>>,
    made: Arc<AtomicUsize>,
    open: Arc<AtomicUsize>,
}

/// One call under way, counted until its stream, or its stalled answer, is dropped.
struct UnderWay(Arc<AtomicUsize>);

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

    fn call(&mut self, _: tonic::Request<X509SvidRequest>) -> Self::Future {
        let made = self.0.made.fetch_add(1, Ordering::SeqCst);
        let call = self.0.calls[made.min(self.0.calls.len() - 1)].clone();
        self.0.open.fetch_add(1, Ordering::SeqCst);
        let under_way = UnderWay(Arc::clone(&self.0.open));
        Box::pin(async move {
            let answers: Answers = match call {
                Call::Stalled => {
                    let _under_way = under_way;
                    std::future::pending::<()>().await;
                    unreachable!("a stalled agent never answers")
                }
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

/// Serves `calls` on a loopback port: the `tcp://` address of the Workload API, the calls made and
/// the calls under way.
fn serve(calls: Vec<Call>) -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let service = Workload {
        calls: Arc::new(calls),
        made: Arc::new(AtomicUsize::new(0)),
        open: Arc::new(AtomicUsize::new(0)),
    };
    let (made, open) = (Arc::clone(&service.made), Arc::clone(&service.open));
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
    (format!("tcp://{address}"), made, open)
}

/// An SVID of [`SPIFFE_ID`] with the DNS name [`NAME`], signed by `ca`, valid from now for
/// `seconds`: the space's credential as SPIRE issues it.
fn svid(ca: &Ca, seconds: u64) -> X509Svid {
    svid_named(ca, &[NAME], seconds)
}

/// [`svid`], with the DNS names `names`.
fn svid_named(ca: &Ca, names: &[&str], seconds: u64) -> X509Svid {
    let now = permguard_core::time::unix_now();
    let mut params = rcgen::CertificateParams::new(
        names
            .iter()
            .map(|name| (*name).to_owned())
            .collect::<Vec<_>>(),
    )
    .expect("params");
    params
        .subject_alt_names
        .push(rcgen::SanType::URI(SPIFFE_ID.try_into().expect("a URI")));
    params.not_before = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now);
    params.not_after = rcgen::date_time_ymd(1970, 1, 1) + Duration::from_secs(now + seconds);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let issuer = rcgen::Issuer::from_params(&ca.params, &ca.key);
    let certificate = params.signed_by(&key, &issuer).expect("signed");
    X509Svid {
        spiffe_id: SPIFFE_ID.to_owned(),
        x509_svid: [certificate.der().to_vec(), ca.der()].concat(),
        x509_svid_key: key.serialize_der(),
        bundle: ca.der(),
        hint: String::new(),
    }
}

/// Waits up to `bound` for `done`.
fn eventually(what: &str, bound: Duration, done: impl Fn() -> bool) {
    let until = Instant::now() + bound;
    while !done() {
        assert!(Instant::now() < until, "not within {bound:?}: {what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// One per socket and ID, Renewal apart from use, Kept while valid, Never past its end, Stopped
/// with its owner: the rules of `req5-startup-and-lab-robustness.md` F7, on the readers the Host
/// builds.
#[test]
fn one_workload_api_per_space_serves_its_three_readers() {
    let ca = Ca::new("acme", None);
    let first = svid(&ca, 3600);
    let (push, pushed) = tokio::sync::watch::channel(vec![first.clone()]);
    let (socket, made, open) = serve(vec![Call::Pushed(pushed), Call::Stalled]);

    // The three readers, built as the Host builds them.
    let handshake =
        permguard_server::host_api::peer_service::served(&PeerApiSpaces(vec![SpaceCredential {
            space: Some(permguard_host_core::ids::PlaneId::from_bytes([1; 16])),
            identifier: PermguardId::parse(BILLING).expect("an identifier"),
            source: Source::Svid {
                socket: socket.clone(),
                id: SPIFFE_ID.to_owned(),
            },
        }]))
        .expect("the Peer API's credentials");
    let proofs = permguard_server::svid::SvidReader::default();
    let outbound = CertificateCredential::svid(&socket, Some(SPIFFE_ID)).expect("a Workload API");
    // The SVID's certificate each reader holds now, or why it has none.
    let shown = || -> [Result<Vec<u8>, String>; 3] {
        [
            handshake
                .pick(NAME)
                .map(|(_, certified)| certified.cert[0].as_ref().to_vec())
                .ok_or_else(|| "no credential shown".to_owned()),
            proofs.read(&socket, SPIFFE_ID).map(|(chain, _)| {
                permguard_host_core::x509::pem_certificates(std::str::from_utf8(&chain).unwrap())
                    .expect("PEM")
                    .remove(0)
            }),
            outbound
                .current()
                .map(|certificate| certificate.chain()[0].as_ref().to_vec()),
        ]
    };
    let leaf = |svid: &X509Svid| svid.x509_svid[..svid.x509_svid.len() - ca.der().len()].to_vec();
    assert_eq!(
        shown(),
        [Ok(leaf(&first)), Ok(leaf(&first)), Ok(leaf(&first))]
    );
    assert_eq!(made.load(Ordering::SeqCst), 1, "one stream for the three");

    // A rotation the agent pushes is what the three read next, with no new ask.
    let rotated = svid(&ca, 8);
    push.send(vec![rotated.clone()]).expect("pushed");
    eventually(
        "the rotation read by the three",
        Duration::from_secs(5),
        || shown() == [Ok(leaf(&rotated)), Ok(leaf(&rotated)), Ok(leaf(&rotated))],
    );
    assert_eq!(made.load(Ordering::SeqCst), 1, "still one stream");

    // The stream ends and the agent hangs on the next ask: the renewal fails, and each reader is
    // served the SVID held at once.
    drop(push);
    eventually(
        "the renewal asking a hanging agent",
        Duration::from_secs(5),
        || made.load(Ordering::SeqCst) == 2 && open.load(Ordering::SeqCst) == 1,
    );
    for _ in 0..20 {
        let started = Instant::now();
        assert_eq!(
            shown(),
            [Ok(leaf(&rotated)), Ok(leaf(&rotated)), Ok(leaf(&rotated))]
        );
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "the three reads took {:?}",
            started.elapsed()
        );
    }

    // Past its end, with no new one, every reader refuses it, the handshake included.
    eventually("the SVID past its end", Duration::from_secs(15), || {
        shown().iter().all(Result::is_err)
    });
    let [handshake_refused, proof_refused, outbound_refused] = shown();
    assert_eq!(handshake_refused, Err("no credential shown".to_owned()));
    for refused in [proof_refused, outbound_refused] {
        let refused = refused.expect_err("past its end");
        assert!(refused.contains("ended at"), "{refused}");
    }

    // Dropped by the three, the renewal ends, and its ask with it.
    drop((handshake, proofs, outbound));
    eventually("the renewal's ask ended", Duration::from_secs(5), || {
        open.load(Ordering::SeqCst) == 0
    });
}

/// A rotation the agent pushes with a DNS name the SVID did not hold is served under that name to
/// the first handshake asking it, with no handshake asking the old name first.
#[test]
fn a_dns_name_gained_at_rotation_is_served_at_once() {
    const NEW_NAME: &str = "cp-2.billing.acme.internal";
    let ca = Ca::new("acme", None);
    let (push, pushed) = tokio::sync::watch::channel(vec![svid(&ca, 3600)]);
    let (socket, made, _) = serve(vec![Call::Pushed(pushed)]);
    let handshake =
        permguard_server::host_api::peer_service::served(&PeerApiSpaces(vec![SpaceCredential {
            space: Some(permguard_host_core::ids::PlaneId::from_bytes([2; 16])),
            identifier: PermguardId::parse(BILLING).expect("an identifier"),
            source: Source::Svid {
                socket,
                id: SPIFFE_ID.to_owned(),
            },
        }]))
        .expect("the Peer API's credentials");
    assert!(
        handshake.pick(NEW_NAME).is_none(),
        "not a name it holds yet"
    );
    push.send(vec![svid_named(&ca, &[NAME, NEW_NAME], 3600)])
        .expect("pushed");
    eventually("the new name served", Duration::from_secs(5), || {
        handshake.pick(NEW_NAME).is_some()
    });
    assert_eq!(made.load(Ordering::SeqCst), 1, "one stream");
}
