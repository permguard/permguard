// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A caller nobody knows never takes what the known ones are served with (D-052), proved against
//! a running listener over HTTP/1.1 and HTTP/2.
//!
//! Each is written as the attack: requests that say how long their body is, or that they do not
//! know, and then send none of it or a part, beside one of a caller the listener knows.
//!
//! | The token          | The caller is                                             |
//! | ------------------ | --------------------------------------------------------- |
//! | `known`            | authenticated                                             |
//! | none               | anonymous: let through, and refused by `/guarded`         |
//! | any other          | refused, `401`                                            |

#![allow(clippy::expect_used)]

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::routing::post;
use http::{Method, Request, Response, StatusCode};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use permguard_core::authz::{
    Actor, ActorContext, Admission, Authentication, Authenticator, Presented, Principal, Resource,
};
use permguard_core::{AccessDenial, Limits};
use permguard_transport::{AdmissionLayer, AdmittedRoute, Requirement, Surface};

const MIB: usize = 1024 * 1024;
/// One body, and half of what the surface holds of them.
const BODY: usize = 8 * MIB;

/// Knows one token, and lets a request with none through as nobody's.
struct Rules;

impl Authenticator for Rules {
    fn authenticate(&self, presented: &Presented<'_>) -> Result<Actor, AccessDenial> {
        match presented.bearer {
            None => Ok(Actor::Anonymous),
            Some("known") => Ok(Actor::Authenticated(ActorContext::new(
                Principal::bootstrap(&"bb".repeat(32)).expect("a principal"),
                Authentication::Certificate,
                None,
            ))),
            Some(_) => Err(AccessDenial::unauthenticated("the token does not verify")),
        }
    }

    fn verifies_bearer_tokens(&self) -> bool {
        true
    }
}

/// Admits whoever is authenticated.
struct Known;

impl Admission for Known {
    fn may_act_under(
        &self,
        actor: &Actor,
        _operation: &str,
        _scope: &Resource,
    ) -> Result<(), AccessDenial> {
        match actor {
            Actor::Authenticated(_) => Ok(()),
            _ => Err(AccessDenial::unauthenticated("nobody")),
        }
    }
}

/// A surface of two routes that answer how long their body was: `/open` to anybody, `/guarded` to
/// the callers it knows.
async fn surface(limits: Limits) -> Surface {
    let length = || post(|body: Bytes| async move { body.len().to_string() });
    let guarded = AdmissionLayer::new(
        Arc::new(Known),
        vec![AdmittedRoute {
            method: Some(Method::POST),
            path: "/guarded".to_owned(),
            requires: Requirement::of("zones.create"),
            scopes: vec![Resource::plane("control")],
            own_token: false,
        }],
        Vec::new(),
    );
    let router = Router::new()
        .route("/guarded", length())
        .layer(guarded)
        .route("/open", length());
    Surface::listener("unknown", "127.0.0.1:0", router)
        .limits(limits)
        .authenticator(Some(Arc::new(Rules)))
        .start()
        .await
        .expect("the listener binds")
}

/// Two bodies in flight, and everything else as it is unless it is set.
fn two_bodies() -> Limits {
    Limits::default()
        .with_body_bytes(BODY)
        .with_inflight_body_bytes(2 * BODY)
}

/// A head over HTTP/1.1, with what it says of its body.
fn head(path: &str, token: Option<&str>, body: &str) -> String {
    let token = token.map_or_else(String::new, |token| {
        format!("Authorization: Bearer {token}\r\n")
    });
    format!("POST {path} HTTP/1.1\r\nHost: localhost\r\n{token}{body}\r\n\r\n")
}

/// Opens a request over HTTP/1.1 that says what `body` says and sends `bytes` of it, no more.
async fn stall(
    address: SocketAddr,
    path: &str,
    token: Option<&str>,
    body: &str,
    bytes: &[u8],
) -> TcpStream {
    let mut stream = TcpStream::connect(address).await.expect("connects");
    stream
        .write_all(head(path, token, body).as_bytes())
        .await
        .expect("the head is sent");
    stream.write_all(bytes).await.expect("a part is sent");
    stream
}

/// The head of the answer on `stream`, within `within`.
async fn answer(stream: &mut TcpStream, within: Duration) -> String {
    let mut read = Vec::new();
    let mut piece = [0u8; 1024];
    let ended = tokio::time::timeout(within, async {
        while !read.windows(4).any(|four| four == b"\r\n\r\n") {
            match stream.read(&mut piece).await {
                Ok(0) | Err(_) => break,
                Ok(count) => read.extend_from_slice(&piece[..count]),
            }
        }
    })
    .await;
    let read = String::from_utf8_lossy(&read).into_owned();
    assert!(ended.is_ok(), "no answer within {within:?}: {read:?}");
    read
}

/// What a request over HTTP/1.1 whose body is sent whole before anything is read is answered, its
/// status and its body, or the error the client has in its place.
async fn whole(
    address: SocketAddr,
    path: &str,
    token: Option<&str>,
    bytes: usize,
) -> (String, String) {
    let mut stream = TcpStream::connect(address).await.expect("connects");
    let said = format!("Connection: close\r\nContent-Length: {bytes}");
    let mut request = head(path, token, &said).into_bytes();
    request.resize(request.len() + bytes, b'x');
    let mut read = Vec::new();
    let exchanged = tokio::time::timeout(Duration::from_secs(20), async {
        stream.write_all(&request).await?;
        stream.read_to_end(&mut read).await
    })
    .await
    .expect("an end");
    if let Err(error) = exchanged {
        return (error.to_string(), String::new());
    }
    let read = String::from_utf8_lossy(&read).into_owned();
    let (head, body) = read.split_once("\r\n\r\n").unwrap_or((read.as_str(), ""));
    let status = head.split(' ').nth(1).unwrap_or_default().to_owned();
    (status, body.to_owned())
}

/// The body of a request over HTTP/2, sent frame by frame by whoever holds its other end.
struct ByHand(mpsc::Receiver<Bytes>);

impl http_body::Body for ByHand {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        self.0
            .poll_recv(context)
            .map(|sent| sent.map(|bytes| Ok(http_body::Frame::data(bytes))))
    }
}

/// One connection over HTTP/2.
async fn h2(address: SocketAddr) -> SendRequest<Body> {
    let stream = TcpStream::connect(address).await.expect("connects");
    let (sender, connection) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .handshake(TokioIo::new(stream))
        .await
        .expect("the HTTP/2 handshake");
    tokio::spawn(connection);
    sender
}

/// Opens a request on `connection` declaring a body of `declared` bytes and sends none of it: its
/// answer when it comes, and what sends the body.
fn stall_h2(
    connection: &mut SendRequest<Body>,
    address: SocketAddr,
    path: &str,
    token: Option<&str>,
    declared: usize,
) -> (
    impl Future<Output = hyper::Result<Response<Incoming>>> + Send + 'static,
    mpsc::Sender<Bytes>,
) {
    let (send, body) = mpsc::channel(1);
    let mut request = Request::post(format!("http://{address}{path}"))
        .header(http::header::CONTENT_LENGTH, declared);
    if let Some(token) = token {
        request = request.header(http::header::AUTHORIZATION, format!("Bearer {token}"));
    }
    let answer = connection.send_request(
        request
            .body(Body::new(ByHand(body)))
            .expect("the request builds"),
    );
    (answer, send)
}

/// A known caller with a body of half of what the surface holds is served.
async fn the_known_is_served(address: SocketAddr, what: &str) {
    let (status, answered) = whole(address, "/guarded", Some("known"), BODY).await;
    assert_eq!(
        (status.as_str(), answered.as_str()),
        ("200", BODY.to_string().as_str()),
        "{what}"
    );
}

/// How a request that is refused arrives: with a token that does not verify, or with none where a
/// route asks who calls.
const REFUSED: [(&str, Option<&str>); 2] = [("/open", Some("bad")), ("/guarded", None)];

/// Two callers that are refused and declare the whole budget take none of it, whether their bodies
/// come or not, and hear the refusal without sending them.
#[tokio::test(flavor = "multi_thread")]
async fn refused_callers_that_stall_leave_the_known_served_over_http_1() {
    for (path, token) in REFUSED {
        let surface = surface(two_bodies()).await;
        let address = surface.address();
        let declared = format!("Content-Length: {BODY}");
        let mut stalled = [
            stall(address, path, token, &declared, b"{").await,
            stall(address, path, token, &declared, b"{").await,
        ];
        // Whatever the surface takes for them, it has taken.
        tokio::time::sleep(Duration::from_millis(300)).await;
        the_known_is_served(address, "beside two refused bodies that stall").await;
        for stream in &mut stalled {
            let refused = answer(stream, Duration::from_secs(2)).await;
            assert!(refused.starts_with("HTTP/1.1 401 "), "{refused}");
        }
    }
}

/// The same over one HTTP/2 connection.
#[tokio::test(flavor = "multi_thread")]
async fn refused_callers_that_stall_leave_the_known_served_over_http_2() {
    for (path, token) in REFUSED {
        let surface = surface(two_bodies()).await;
        let address = surface.address();
        let mut connection = h2(address).await;
        let (first, _sends_first) = stall_h2(&mut connection, address, path, token, BODY);
        let (second, _sends_second) = stall_h2(&mut connection, address, path, token, BODY);
        let stalled = [tokio::spawn(first), tokio::spawn(second)];
        tokio::time::sleep(Duration::from_millis(300)).await;
        the_known_is_served(address, "beside two refused streams that stall").await;
        for refused in stalled {
            let refused = tokio::time::timeout(Duration::from_secs(2), refused)
                .await
                .expect("answered while its body stalls")
                .expect("joined")
                .expect("an answer");
            assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
        }
    }
}

/// A refused body of no declared length is not charged as it is read.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_body_in_chunks_is_charged_to_nobody() {
    let surface = surface(two_bodies()).await;
    let address = surface.address();
    let most = vec![b'x'; BODY - 1];
    let mut sent = format!("{:x}\r\n", BODY - 1).into_bytes();
    sent.extend_from_slice(&most);
    let chunked = "Transfer-Encoding: chunked";
    let _first = stall(address, "/open", Some("bad"), chunked, &sent).await;
    let _second = stall(address, "/open", Some("bad"), chunked, &sent).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    the_known_is_served(address, "beside two refused bodies read in chunks").await;
}

/// Callers let through and not known, as at a token endpoint, hold nothing by what they declare,
/// and what they send is taken from a share of theirs: the others like them are served beside a
/// stall, and the known beside as many bytes as they can send.
#[tokio::test(flavor = "multi_thread")]
async fn callers_nobody_knows_have_a_share_apart() {
    let surface = surface(two_bodies()).await;
    let address = surface.address();
    let declared = format!("Content-Length: {BODY}");
    let mut stalled = Vec::new();
    for _ in 0..3 {
        stalled.push(stall(address, "/open", None, &declared, b"").await);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (status, answered) = whole(address, "/open", None, 5).await;
    assert_eq!(
        (status.as_str(), answered.as_str()),
        ("200", "5"),
        "one nobody knows either, beside those that only declare"
    );

    // What they send now is the whole budget and half again, less a byte each.
    let most = Arc::new(vec![b'x'; BODY - 1]);
    let mut sending = Vec::new();
    for mut stream in stalled {
        let most = Arc::clone(&most);
        sending.push(tokio::spawn(async move {
            let _ = stream.write_all(&most).await;
            stream
        }));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    the_known_is_served(address, "beside three unknown bodies almost whole").await;
    for sending in sending {
        sending.abort();
    }
}

/// A client that sends its whole body before it reads is told why it is refused, not reset.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_is_heard_by_a_client_that_sends_its_whole_body_first() {
    let surface = surface(two_bodies()).await;
    for (path, token) in REFUSED {
        for bytes in [0, 5, MIB, BODY] {
            let (status, body) = whole(surface.address(), path, token, bytes).await;
            assert_eq!(status, "401", "{bytes} bytes to {path}");
            assert!(body.contains("unauthenticated"), "{body}");
        }
    }
}

/// A connection over HTTP/1.1 whose refused request sent its whole body serves the next one.
#[tokio::test(flavor = "multi_thread")]
async fn a_connection_goes_on_after_a_refusal_whose_body_came() {
    let surface = surface(two_bodies()).await;
    let mut stream = stall(
        surface.address(),
        "/open",
        Some("bad"),
        "Content-Length: 5",
        b"01234",
    )
    .await;
    let refused = answer(&mut stream, Duration::from_secs(5)).await;
    assert!(refused.starts_with("HTTP/1.1 401 "), "{refused}");
    stream
        .write_all(head("/open", Some("known"), "Content-Length: 3").as_bytes())
        .await
        .expect("sent on the same connection");
    stream.write_all(b"abc").await.expect("sent");
    let served = answer(&mut stream, Duration::from_secs(5)).await;
    assert!(served.contains("HTTP/1.1 200 "), "{served}");
}

/// A refused request gives its place in `limits.concurrent_requests` back with the answer, not
/// with the end of a body that does not come.
#[tokio::test(flavor = "multi_thread")]
async fn a_refusal_gives_its_slot_back_at_once() {
    let surface = surface(two_bodies().with_concurrent_requests(1)).await;
    let address = surface.address();
    let declared = format!("Content-Length: {BODY}");
    let mut stalled = stall(address, "/open", Some("bad"), &declared, b"{").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    the_known_is_served(address, "the one slot is free").await;
    let refused = answer(&mut stalled, Duration::from_secs(2)).await;
    assert!(refused.starts_with("HTTP/1.1 401 "), "{refused}");
}

/// How many refused bodies a surface reads to their end at once.
const READ_AT_ONCE: usize = 64;

/// One HTTP/2 connection that opens more refused streams than the surface reads at once: each is
/// answered, those past the bound are ended with their answer, and a connection over HTTP/1.1
/// refused then is closed after it.
#[tokio::test(flavor = "multi_thread")]
async fn refused_bodies_past_the_bound_are_not_read() {
    const PAST: usize = 36;
    let surface = surface(two_bodies()).await;
    let address = surface.address();
    let mut connection = h2(address).await;
    let mut bodies = Vec::new();
    for at in 0..READ_AT_ONCE + PAST {
        let (answered, body) = stall_h2(&mut connection, address, "/open", Some("bad"), BODY);
        let refused = tokio::time::timeout(Duration::from_secs(2), answered)
            .await
            .unwrap_or_else(|_| panic!("the stream {at} is answered"))
            .expect("an answer");
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
        let text = refused.into_body().collect().await.expect("a whole answer");
        assert!(
            String::from_utf8_lossy(&text.to_bytes()).contains("unauthenticated"),
            "the stream {at} says why"
        );
        bodies.push(body);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let ended = bodies.iter().filter(|body| body.is_closed()).count();
    assert_eq!(ended, PAST, "streams ended with their answer");

    let declared = format!("Content-Length: {BODY}");
    let mut stream = stall(address, "/open", Some("bad"), &declared, b"{").await;
    let mut read = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut read))
        .await
        .expect("closed after the answer, its body not waited for")
        .expect("read");
    assert!(read.starts_with(b"HTTP/1.1 401 "));

    the_known_is_served(address, "beside them").await;

    // A body that stalls is read for a time, and its place goes to another.
    tokio::time::timeout(Duration::from_secs(20), async {
        for body in &bodies {
            body.closed().await;
        }
    })
    .await
    .expect("every refused stream ends");
}

/// With the whole budget held by callers the surface knows, another one is told the surface is
/// full, and a caller it refuses is told why it is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_surface_answers_each_caller_as_its_own() {
    let surface = surface(two_bodies()).await;
    let address = surface.address();
    let declared = format!("Content-Length: {BODY}");
    let _first = stall(address, "/open", Some("known"), &declared, b"").await;
    let _second = stall(address, "/open", Some("known"), &declared, b"").await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    for (path, token, expected, said) in [
        ("/open", Some("known"), "503", "request bytes in flight"),
        ("/open", Some("bad"), "401", "unauthenticated"),
        ("/guarded", None, "401", "unauthenticated"),
    ] {
        let (status, body) = whole(address, path, token, MIB).await;
        assert_eq!(status, expected, "{path} with {token:?}: {body}");
        assert!(body.contains(said), "{body}");
    }
}

/// A refused gRPC call is answered while its body goes on, as a streaming call's always does, and
/// the answer ends its stream.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_call_over_grpc_ends_with_its_answer() {
    let surface = surface(two_bodies()).await;
    let address = surface.address();
    let mut connection = h2(address).await;
    let (send, body) = mpsc::channel(1);
    let request = Request::post(format!("http://{address}/open"))
        .header(http::header::CONTENT_TYPE, "application/grpc")
        .header(http::header::AUTHORIZATION, "Bearer bad")
        .body(Body::new(ByHand(body)))
        .expect("the request builds");
    let refused = tokio::time::timeout(Duration::from_secs(2), connection.send_request(request))
        .await
        .expect("answered before the body ends")
        .expect("an answer");
    let status = refused.headers().get("grpc-status");
    assert_eq!(status.and_then(|value| value.to_str().ok()), Some("16"));
    drop(refused);
    tokio::time::timeout(Duration::from_secs(2), send.closed())
        .await
        .expect("the stream ends with the answer");
}

/// A client that waits to be asked for its body (`Expect: 100-continue`) is refused without being
/// asked, and nothing is waited for.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_client_that_waits_is_not_asked_for_its_body() {
    let surface = surface(two_bodies()).await;
    let said = format!("Content-Length: {BODY}\r\nExpect: 100-continue");
    let mut stream = stall(surface.address(), "/open", Some("bad"), &said, b"").await;
    let mut read = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut read))
        .await
        .expect("closed after the answer, its body not waited for")
        .expect("read");
    let read = String::from_utf8_lossy(&read).into_owned();
    assert!(read.starts_with("HTTP/1.1 401 "), "{read}");
}

/// What bounds the slot of a caller nobody knows: a body that gives a byte before each
/// `limits.header_timeout` still ends with its request, at `limits.request_timeout`.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_that_trickles_ends_with_its_request() {
    let surface = surface(
        two_bodies()
            .with_concurrent_requests(1)
            .with_header_timeout(Duration::from_secs(1))
            .with_request_timeout(Duration::from_secs(3)),
    )
    .await;
    let address = surface.address();
    let started = std::time::Instant::now();
    let stream = stall(address, "/open", None, "Content-Length: 1000", b"x").await;
    let (mut reading, mut writing) = stream.into_split();
    let trickle = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(200)).await;
            if writing.write_all(b"x").await.is_err() {
                return;
            }
        }
    });
    let mut read = vec![0u8; 1024];
    let count = tokio::time::timeout(Duration::from_secs(20), reading.read(&mut read))
        .await
        .expect("the request ends")
        .expect("an answer");
    let lasted = started.elapsed();
    let read = String::from_utf8_lossy(&read[..count]).into_owned();
    assert!(read.starts_with("HTTP/1.1 408 "), "{read}");
    assert!(
        lasted >= Duration::from_millis(2_800),
        "the bytes kept it past `header_timeout`: {lasted:?}"
    );
    the_known_is_served(address, "its slot is free").await;
    trickle.abort();
}
