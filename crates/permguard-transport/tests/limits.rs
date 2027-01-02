// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a listener refuses, proved against a running one.
//!
//! Each of these is a way to take a server down without sending it a single valid request, so each is
//! written as the attack rather than as a call to a getter: a body larger than the limit, a request
//! that never finishes, more sockets than the surface will hold. A limit that is configured but not
//! wired reads exactly like a limit that works, right up to the day it matters.
//!
//! Plain HTTP throughout. Whether the bytes arrived over TLS makes no difference to any of these, and
//! doing it in the clear means the request can be written by hand and the answer read back literally.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::routing::{get, post};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use permguard_core::metrics::{Label, Metric, Recorder, Sample};
use permguard_core::{Limits, Metrics};
use permguard_transport::{ACCEPTED, CONNECTIONS, Surface, bound_body};

/// A handler that reads its whole body, and one that takes longer than any timeout under test.
fn router() -> Router {
    Router::new()
        .route("/", get(|| async { "served\n" }))
        .route(
            "/echo",
            post(|body: String| async move { body.len().to_string() }),
        )
        .route("/panic", get(panicking))
        .route(
            "/slow",
            get(|| async {
                tokio::time::sleep(Duration::from_secs(30)).await;

                "eventually\n"
            }),
        )
}

/// A count something under test moves, and a wake-up for whoever waits for it to reach a value.
///
/// What these tests wait for is an event the surface reports, never a span of time: a sleep long
/// enough on a quiet machine is too short on a loaded one, and the test then fails for the wrong
/// reason.
#[derive(Debug, Default)]
struct Tally {
    count: AtomicUsize,
    changed: Notify,
}

impl Tally {
    fn add(&self) {
        self.count.fetch_add(1, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    fn get(&self) -> usize {
        self.count.load(Ordering::SeqCst)
    }

    /// Waits until the count is at least `count`, for at most ten seconds.
    async fn reached(&self, count: usize, what: &str) {
        let waited = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                let changed = self.changed.notified();
                let mut changed = std::pin::pin!(changed);
                // Registered before the count is read, so a change between the two is not missed.
                changed.as_mut().enable();
                if self.get() >= count {
                    return;
                }
                changed.await;
            }
        })
        .await;
        assert!(waited.is_ok(), "{what}: {} of {count}", self.get());
    }
}

/// What a surface records about its connections: each one it accepts, and each move of the count
/// it holds, up at an accept and down once a connection has given back everything it held.
#[derive(Debug, Default)]
struct Connections {
    accepted: Tally,
    moves: Tally,
}

impl Recorder for Connections {
    fn record(&self, metric: &Metric, _labels: &[Label<'_>], _value: f64) {
        if metric.name() == ACCEPTED.name() {
            self.accepted.add();
        } else if metric.name() == CONNECTIONS.name() {
            self.moves.add();
        }
    }

    fn snapshot(&self) -> Vec<Sample> {
        Vec::new()
    }
}

/// A recorder for a surface's connections, and the handle that records into it.
fn connections() -> (Arc<Connections>, Metrics) {
    let recorded = Arc::new(Connections::default());

    (Arc::clone(&recorded), Metrics::new(recorded))
}

/// A route whose requests count themselves in as they reach it, holding a slot of the request
/// budget, and then read their body, which a caller withholding it never finishes, or wait until
/// `release` is notified.
fn holding(entered: Arc<Tally>, release: Arc<Notify>) -> axum::routing::MethodRouter {
    axum::routing::any(move |body: axum::body::Body| {
        let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
        async move {
            entered.add();
            let read = axum::body::to_bytes(body, usize::MAX).await;
            if read.is_ok() {
                release.notified().await;
            }

            "released\n"
        }
    })
}

/// A handler that does not survive its own arithmetic.
///
/// A named function rather than a closure because a body that only diverges leaves axum nothing to
/// infer a response type from, and the return type is the whole of what it needs.
async fn panicking() -> &'static str {
    panic!("a handler that did not survive its own arithmetic")
}

/// Sends `request` verbatim and reads back whatever the surface says, to the end of the connection.
///
/// Written by hand rather than with a client library because two of these tests are about malformed
/// or oversized requests, and a client library's job is to stop those from being sent.
async fn exchange(address: std::net::SocketAddr, request: &[u8]) -> String {
    let mut stream = TcpStream::connect(address)
        .await
        .expect("the surface accepts a connection");
    stream
        .write_all(request)
        .await
        .expect("the request is sent");
    stream.flush().await.expect("the request is flushed");

    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut answer)).await;

    String::from_utf8_lossy(&answer).into_owned()
}

/// The first line of an answer, which is the status.
fn status(answer: &str) -> &str {
    answer.lines().next().unwrap_or_default()
}

/// The value of `header` in an answer, if it is there.
fn header<'a>(answer: &'a str, header: &str) -> Option<&'a str> {
    answer
        .lines()
        .take_while(|line| !line.is_empty())
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;

            name.eq_ignore_ascii_case(header).then(|| value.trim())
        })
}

#[tokio::test]
async fn test_a_body_over_the_limit_is_refused_rather_than_read() {
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .limits(Limits::default().with_body_bytes(64))
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    let oversized = "x".repeat(4096);
    let answer = exchange(
        address,
        format!(
            "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{oversized}",
            oversized.len()
        )
        .as_bytes(),
    )
    .await;

    assert!(
        status(&answer).contains("413"),
        "a body sixty-four times the limit was not refused: {}",
        status(&answer)
    );
    // Refused as every other refusal of the surface is: a JSON error body, not the limit's line
    // of text (BUG-0160).
    assert_eq!(
        header(&answer, "content-type"),
        Some("application/json"),
        "{answer}"
    );
    assert!(
        answer.contains("\"code\":\"body_too_large\"")
            && answer.contains("\"class\":\"validation\""),
        "{answer}"
    );

    // And the limit is a limit, not a ban: something under it still goes through.
    let small = "x".repeat(16);
    let answer = exchange(
        address,
        format!(
            "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{small}",
            small.len()
        )
        .as_bytes(),
    )
    .await;

    assert!(
        status(&answer).contains("200"),
        "a body well under the limit was refused: {}",
        status(&answer)
    );

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

/// BUG-0395: a body that overshoots the limit by a little is read off the connection before the
/// refusal, so a client still sending it hears `body_too_large` rather than a reset connection.
#[tokio::test]
async fn test_a_body_a_little_over_the_limit_is_heard_refused_not_reset() {
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .start()
        .await
        .expect("the listener binds");

    // The default limit is 1 MiB; this is the operator's 1.1 MB request.
    let oversized = "x".repeat(1_100_000);
    let answer = exchange(
        surface.address(),
        format!(
            "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{oversized}",
            oversized.len()
        )
        .as_bytes(),
    )
    .await;

    assert!(status(&answer).contains("413"), "{}", status(&answer));
    assert!(
        answer.contains("\"code\":\"body_too_large\"") && answer.contains("1048576 bytes"),
        "{answer}"
    );

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

/// BUG-0395: a gRPC body, which declares no length, past the limit is answered `INVALID_ARGUMENT`
/// `body_too_large` in the trailers, not with whatever the service made of a body that broke off.
#[tokio::test]
async fn test_a_grpc_body_over_the_limit_is_refused_as_body_too_large() {
    // What tonic does with a body that breaks off: `200`, and `UNKNOWN` with the error's text in
    // the trailers.
    let grpc = Router::new().route(
        "/echo",
        post(|body: axum::body::Body| async move {
            match axum::body::to_bytes(body, usize::MAX).await {
                Ok(_) => ([("grpc-status", "0")], ""),
                Err(_) => ([("grpc-status", "2")], ""),
            }
        }),
    );
    let surface = Surface::listener("test", "127.0.0.1:0", grpc)
        .limits(Limits::default().with_body_bytes(64))
        .start()
        .await
        .expect("the listener binds");

    let chunk = "x".repeat(1024);
    let mut request = String::from(
        "POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/grpc\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
    );
    for _ in 0..4 {
        request.push_str(&format!("{:x}\r\n{chunk}\r\n", chunk.len()));
    }
    request.push_str("0\r\n\r\n");
    let answer = exchange(surface.address(), request.as_bytes()).await;

    assert_eq!(header(&answer, "grpc-status"), Some("3"), "{answer}");
    assert_eq!(
        header(&answer, "permguard-error-code"),
        Some(permguard_core::codes::common::BODY_TOO_LARGE),
        "{answer}"
    );
    assert!(
        header(&answer, "grpc-message").is_some_and(|message| message.contains("64 bytes")),
        "{answer}"
    );

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

/// BUG-0482: sockets that send nothing fill the pool only until the header timeout, after which
/// they are closed and a new client is served.
#[tokio::test]
async fn test_sockets_that_send_nothing_do_not_hold_the_pool() {
    let (recorded, metrics) = connections();
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .limits(
            Limits::default()
                .with_connections(4)
                .with_connections_per_peer(0)
                .with_header_timeout(Duration::from_millis(300)),
        )
        .metrics(metrics)
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    let mut silent = Vec::new();
    for _ in 0..4 {
        silent.push(
            TcpStream::connect(address)
                .await
                .expect("the surface accepts a connection"),
        );
    }
    // The pool full, then emptied by the header timeout: four accepts and four releases.
    recorded
        .moves
        .reached(8, "the silent sockets accepted and released")
        .await;

    let answer = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&answer), "HTTP/1.1 200 OK", "{answer}");

    // And the silent ones were closed, not left open beside it.
    for mut socket in silent {
        let mut byte = [0_u8; 1];
        let read = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut byte)).await;
        assert!(
            matches!(read, Ok(Ok(0)) | Ok(Err(_))),
            "a silent socket is still open: {read:?}"
        );
    }

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

#[tokio::test]
async fn test_a_request_that_outlasts_the_timeout_is_given_up_on() {
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .limits(Limits::default().with_request_timeout(Duration::from_millis(200)))
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    // The handler sleeps for thirty seconds. Without the timeout this test would take thirty seconds
    // and pass; with it, the answer arrives in a fraction of one and says so.
    let started = std::time::Instant::now();
    let answer = exchange(
        address,
        b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert!(
        status(&answer).contains("408"),
        "a request that ran long was not cut off: {}",
        status(&answer)
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the answer took {:?}, which is the handler finishing rather than the timeout firing",
        started.elapsed()
    );

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

#[tokio::test]
async fn test_a_handler_that_panics_answers_and_the_connection_survives() {
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    // Keep-alive on purpose: the claim is not only that the panic becomes an answer, but that the
    // connection it happened on is still usable afterwards. A panic that silently costs a connection
    // is a client that reconnects and an operator who sees a network fault.
    let mut stream = TcpStream::connect(address)
        .await
        .expect("the surface accepts a connection");
    stream
        .write_all(b"GET /panic HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .expect("the request is sent");

    let mut buffer = [0_u8; 1024];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
        .await
        .expect("the surface answers rather than hanging up")
        .expect("the answer is readable");
    let answer = String::from_utf8_lossy(&buffer[..read]).into_owned();

    assert!(
        status(&answer).contains("500"),
        "a panic did not become an answer: {}",
        status(&answer)
    );
    // The panic message names internals. The client is not the audience for those.
    assert!(
        !answer.contains("arithmetic"),
        "the panic message was sent to the client: {answer}"
    );

    // And the same connection still serves.
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("the connection is still open");
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    assert!(
        String::from_utf8_lossy(&rest).contains("200"),
        "the connection did not survive the panic: {}",
        String::from_utf8_lossy(&rest)
    );

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

#[tokio::test]
async fn test_a_client_that_never_finishes_its_request_head_is_hung_up_on() {
    // Slowloris. Not an idle connection — a busy one, sending a valid header every fifty milliseconds
    // and never the blank line that ends the head. Nothing a request is wrapped in ever sees it,
    // because there is no request yet: the timeout, the body limit and the concurrency ceiling all
    // begin once the protocol has something to hand over. Only this stops it.
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .limits(Limits::default().with_header_timeout(Duration::from_millis(300)))
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    let stream = TcpStream::connect(address)
        .await
        .expect("the surface accepts a connection");
    let (mut reader, mut writer) = stream.into_split();

    let dribbling = tokio::spawn(async move {
        if writer
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .is_err()
        {
            return;
        }

        while writer.write_all(b"X-Padding: x\r\n").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });

    let started = std::time::Instant::now();
    let mut answer = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(5), reader.read_to_end(&mut answer)).await;
    dribbling.abort();

    assert!(
        ended.is_ok(),
        "the connection was still open after five seconds of an unfinished request head"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the head was tolerated for {:?}, which is not the configured 300ms",
        started.elapsed()
    );

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

#[tokio::test]
async fn test_sockets_beyond_the_limit_are_refused_and_a_released_one_is_reusable() {
    let (recorded, metrics) = connections();
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        // A header timeout longer than the test, so only the client closing one frees a slot.
        .limits(
            Limits::default()
                .with_connections(2)
                .with_header_timeout(Duration::from_secs(60)),
        )
        .metrics(metrics)
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    // Two connections opened and left idle — the attack this bounds is exactly this, at scale: sockets
    // held open with nothing sent on them, costing the server everything and the client nothing.
    let mut held = Vec::new();
    for _ in 0..2 {
        held.push(
            TcpStream::connect(address)
                .await
                .expect("a connection under the limit is accepted"),
        );
    }
    recorded.accepted.reached(2, "both held connections").await;

    // The kernel completes a third TCP handshake regardless — the backlog is not ours to refuse from.
    // What we control is whether it is ever served, so the proof is that a request on it gets nothing
    // back rather than that connecting fails.
    let refused = tokio::time::timeout(
        Duration::from_secs(3),
        exchange(
            address,
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        ),
    )
    .await;

    assert!(
        matches!(&refused, Ok(answer) if answer.is_empty()),
        "a connection over the limit was served: {refused:?}"
    );

    // Releasing one lets the next in. This is the half that matters in production: a limit that never
    // recovers is an outage with extra steps.
    held.pop();
    // Two accepts, then the release of the closed one; the refused third was never counted.
    recorded
        .moves
        .reached(3, "the closed connection released")
        .await;

    let answer = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        status(&answer).contains("200"),
        "the slot freed by a closed connection was not reused: {}",
        status(&answer)
    );

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

#[tokio::test]
async fn test_every_answer_names_the_request_it_answers() {
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    // Nothing sent: the surface names it.
    let answer = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    let generated = header(&answer, "x-request-id").expect("the answer names the request");
    assert_eq!(
        generated.len(),
        16,
        "a generated name reads oddly: {generated}"
    );

    // A second request gets a different one, or the name is not a name.
    let answer = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_ne!(
        header(&answer, "x-request-id"),
        Some(generated),
        "two requests were given the same name"
    );

    // With nothing sent, the echoed name and the logged name are the same drawn one.
    let answer = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        header(&answer, "x-request-id"),
        header(&answer, "x-permguard-request-id"),
        "a request the client did not name is named once"
    );

    // A name the client brought is echoed, so a trace that started upstream stays one trace; the
    // logs name the request by a name this surface drew, never by one the client chose.
    let answer = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: upstream-42\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(
        header(&answer, "x-request-id"),
        Some("upstream-42"),
        "a client-supplied name was not echoed"
    );
    let logged = header(&answer, "x-permguard-request-id").expect("the logs' name is told");
    assert_ne!(logged, "upstream-42", "the logs took the client's name");
    assert_eq!(logged.len(), 16, "the logs' name was not drawn: {logged}");

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

#[tokio::test]
async fn test_a_name_a_client_could_forge_a_log_line_with_is_replaced() {
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    // Not rejected — replaced. A request is not worth failing over a bad label, but the label must not
    // survive into the log or into the header, which is what this proves.
    let answer = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Request-Id: forged\" event.name=\"audit.appended\r\nConnection: close\r\n\r\n",
    )
    .await;

    let named = header(&answer, "x-request-id").expect("the answer still names the request");
    assert_ne!(named, "forged\" event.name=\"audit.appended");
    assert_eq!(named.len(), 16, "the forged name was not replaced: {named}");

    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

/// One address may not hold the pool. The pool has room for ten; a single address gets two, and its
/// third socket is refused while the pool's numbers still read as healthy — which is exactly the
/// attack the bound exists for.
#[tokio::test]
async fn test_one_address_cannot_hold_the_pool() {
    let (recorded, metrics) = connections();
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .limits(
            Limits::new()
                .with_connections(10)
                .with_connections_per_peer(2),
        )
        .metrics(metrics)
        .start()
        .await
        .expect("the surface starts");
    let address = surface.address();

    // Two held open — everything this address is entitled to. Nothing is sent on either, because an
    // attacker would not bother.
    let _first = TcpStream::connect(address).await.expect("the first socket");
    let _second = TcpStream::connect(address)
        .await
        .expect("the second socket");
    recorded
        .accepted
        .reached(2, "both of the address's sockets")
        .await;

    // The third is over this address's share. The refusal arrives as an immediate close: connect
    // itself may succeed (the backlog accepts), so what proves the refusal is the read.
    let mut third = TcpStream::connect(address).await.expect("the socket opens");
    let mut buffer = Vec::new();
    let outcome =
        tokio::time::timeout(Duration::from_secs(5), third.read_to_end(&mut buffer)).await;

    assert!(
        matches!(outcome, Ok(Ok(0)) | Ok(Err(_))),
        "the third connection from one address was served: {outcome:?}"
    );

    surface
        .stop(Duration::from_secs(1))
        .await
        .expect("the surface stops");
}

/// An exempt address — a load balancer, a health checker — skips the per-address bound. It still
/// occupies pool slots: exemption means "not suspicious", never "unlimited".
#[tokio::test]
async fn test_an_exempt_address_is_not_bounded_per_peer() {
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .limits(
            Limits::new()
                .with_connections(10)
                .with_connections_per_peer(1)
                .with_peer_exempt(vec!["127.0.0.0/8".parse().expect("a valid block")]),
        )
        .start()
        .await
        .expect("the surface starts");
    let address = surface.address();

    let _first = TcpStream::connect(address).await.expect("the first socket");
    let _second = TcpStream::connect(address)
        .await
        .expect("the second socket");

    // Well past a per-peer bound of one, and still served.
    let answer = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert_eq!(status(&answer), "HTTP/1.1 200 OK", "{answer}");

    surface
        .stop(Duration::from_secs(1))
        .await
        .expect("the surface stops");
}

/// A share released by one connection ending is a share the same address can use again: the bound is
/// on what is held, not a strike count.
#[tokio::test]
async fn test_a_released_peer_share_is_usable_again() {
    let (recorded, metrics) = connections();
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .limits(
            Limits::new()
                .with_connections(10)
                .with_connections_per_peer(1),
        )
        .metrics(metrics)
        .start()
        .await
        .expect("the surface starts");
    let address = surface.address();

    // The share is taken and released by a completed exchange...
    let first = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert_eq!(status(&first), "HTTP/1.1 200 OK", "{first}");
    // The client hears the close before the surface has given the share back.
    recorded
        .moves
        .reached(2, "the first connection released")
        .await;

    // ...so the next connection from the same address gets it.
    let second = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert_eq!(status(&second), "HTTP/1.1 200 OK", "{second}");

    surface
        .stop(Duration::from_secs(1))
        .await
        .expect("the surface stops");
}

/// A connection past its configured lifetime is ended, however politely it has behaved. The bound is
/// what lets a deployment rotate connections instead of watching one live for a week.
#[tokio::test]
async fn test_a_connection_past_its_lifetime_is_ended() {
    // Long enough that no runner takes it to serve the first request.
    const LIFETIME: Duration = Duration::from_secs(1);
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .limits(Limits::new().with_connection_lifetime(Some(LIFETIME)))
        .start()
        .await
        .expect("the surface starts");
    let address = surface.address();

    let mut stream = TcpStream::connect(address).await.expect("the socket opens");

    // Young: served.
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .expect("the first request is sent");

    let mut buffer = [0_u8; 512];
    let read = tokio::time::timeout(Duration::from_secs(5), stream.read(&mut buffer))
        .await
        .expect("an answer arrives in time")
        .expect("the answer is readable");

    let answered_at = tokio::time::Instant::now();

    assert!(
        String::from_utf8_lossy(&buffer[..read]).starts_with("HTTP/1.1 200 OK"),
        "the first request on a young connection was not served"
    );

    // Old: the next request on the same connection finds it ended. The connection was accepted
    // before its first answer, so past that answer by the lifetime and a margin it is past its
    // lifetime by construction.
    tokio::time::sleep_until(answered_at + LIFETIME + Duration::from_millis(200)).await;

    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
        .await
        .ok();

    let mut rest = Vec::new();
    let outcome = tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut rest)).await;
    let answered = String::from_utf8_lossy(&rest);

    assert!(
        matches!(outcome, Ok(Ok(_)) | Ok(Err(_))) && !answered.contains("200 OK"),
        "a request past the connection's lifetime was served: {answered}"
    );

    surface
        .stop(Duration::from_secs(1))
        .await
        .expect("the surface stops");
}

/// A head larger than the bound is refused, however fast it arrives. The header *timeout* answers
/// the slow sender; this answers the fast one, who would otherwise choose how much memory one
/// connection's head may buffer.
#[tokio::test]
async fn test_a_request_head_over_the_byte_bound_is_refused() {
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .limits(Limits::new().with_header_bytes(16 * 1024))
        .start()
        .await
        .expect("the surface starts");

    // A single 64KiB header, sent in one piece.
    let stuffing = "x".repeat(64 * 1024);
    let request = format!(
        "GET / HTTP/1.1\r\nHost: test\r\nX-Stuffing: {stuffing}\r\nConnection: close\r\n\r\n"
    );
    let answer = exchange(surface.address(), request.as_bytes()).await;

    assert!(
        !answer.contains("200 OK"),
        "an oversized head was served: {}",
        status(&answer)
    );

    // And a normal head on a fresh connection is still served: the bound refused a request, not
    // the surface.
    let normal = exchange(
        surface.address(),
        b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;

    assert_eq!(status(&normal), "HTTP/1.1 200 OK", "{normal}");

    surface
        .stop(Duration::from_secs(1))
        .await
        .expect("the surface stops");
}

/// BUG-0495: a head bound below hyper's 8k floor, set in code where the configuration cannot
/// refuse it, serves with the floor instead of panicking on every connection.
#[tokio::test]
async fn test_a_head_bound_below_the_floor_serves_with_the_floor() {
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .limits(Limits::new().with_header_bytes(1024))
        .start()
        .await
        .expect("the surface starts");

    let normal = exchange(
        surface.address(),
        b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(status(&normal), "HTTP/1.1 200 OK", "{normal}");

    surface
        .stop(Duration::from_secs(1))
        .await
        .expect("the surface stops");
}

/// The first step of a drain (WP-2.7): once the intake stops, a new connection is not served,
/// while one already carrying a request finishes it before `finish` returns.
#[tokio::test(flavor = "multi_thread")]
async fn test_a_stopped_intake_serves_no_new_connection_and_finishes_the_open_one() {
    let entered = Arc::new(Tally::default());
    let release = Arc::new(Notify::new());
    let router = axum::Router::new().route(
        "/slow",
        axum::routing::get({
            let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
            move || {
                let (entered, release) = (Arc::clone(&entered), Arc::clone(&release));
                async move {
                    entered.add();
                    release.notified().await;
                    "done"
                }
            }
        }),
    );
    let surface = permguard_transport::Surface::listener("test", "127.0.0.1:0", router)
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();
    let ask = move || async move {
        let mut stream = tokio::net::TcpStream::connect(address).await?;
        stream
            .write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut said = Vec::new();
        stream.read_to_end(&mut said).await?;
        Ok::<_, std::io::Error>(String::from_utf8_lossy(&said).into_owned())
    };

    let open = tokio::spawn(ask());
    // The open request is in its handler, and stays there until it is released.
    entered.reached(1, "the open request").await;
    surface.stop_intake();

    // Every connection that comes after the intake stopped is refused or closed unserved, however
    // soon after: the listener answers none once its shutdown is signalled.
    let late = tokio::time::timeout(std::time::Duration::from_secs(10), ask())
        .await
        .expect("a late connection is turned away, not left waiting");
    assert!(
        late.as_ref().map_or(true, |said| !said.contains("done")),
        "a connection after the intake stopped is not served: {late:?}"
    );
    assert_eq!(entered.get(), 1, "the late request reached no handler");

    let finishing = tokio::spawn(
        surface.finish(tokio::time::Instant::now() + std::time::Duration::from_secs(10)),
    );
    release.notify_one();
    let (_, complete) = finishing
        .await
        .expect("joined")
        .expect("the listener finishes");
    assert!(complete, "the open request finished within the deadline");
    let answered = open.await.expect("joined").expect("answered");
    assert!(answered.ends_with("done"), "{answered}");
}

/// TS-4, P5 "overload is a typed 503": past the request bound the surface answers at once, in the
/// caller's protocol, with the class and code every refusal carries — the shared body over HTTP, a
/// trailers-only `UNAVAILABLE` with `permguard-error-class` and `permguard-error-code` over gRPC —
/// so a client can tell "come back" from a fault without reading a sentence.
#[tokio::test]
async fn test_a_request_past_the_bound_is_refused_typed_in_its_own_protocol() {
    let entered = Arc::new(Tally::default());
    let release = Arc::new(Notify::new());
    let router = router().route("/held", holding(Arc::clone(&entered), Arc::clone(&release)));
    let surface = Surface::listener("test", "127.0.0.1:0", router)
        .limits(Limits::default().with_concurrent_requests(1))
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    // The one slot, held by a request that does not finish while the others are asked.
    let held = tokio::spawn(exchange(
        address,
        b"GET /held HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    ));
    entered.reached(1, "the request holding the slot").await;

    // Another route: the bound is the surface's, not each route's.
    let started = std::time::Instant::now();
    let answer = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        status(&answer).contains("503"),
        "one slot for the whole surface: {answer}"
    );
    assert_eq!(header(&answer, "content-type"), Some("application/json"));
    let body = answer
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or_default();
    let refusal: serde_json::Value = serde_json::from_str(body).expect("the refusal is JSON");
    assert_eq!(refusal["class"], "unavailable", "{refusal}");
    assert_eq!(
        refusal["code"],
        permguard_core::codes::common::UNAVAILABLE,
        "{refusal}"
    );
    assert_eq!(refusal["message"], permguard_core::limits::OVERLOADED);
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "refused at once"
    );

    let answer = exchange(
        address,
        b"POST /permguard.data.v1.PolicyDecisionPoint/Evaluate HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/grpc\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        status(&answer).contains("200"),
        "gRPC answers in its trailers: {answer}"
    );
    assert_eq!(header(&answer, "content-type"), Some("application/grpc"));
    assert_eq!(
        header(&answer, "grpc-status"),
        Some("14"),
        "UNAVAILABLE: {answer}"
    );
    assert_eq!(
        header(&answer, "permguard-error-class"),
        Some("unavailable")
    );
    assert_eq!(
        header(&answer, "permguard-error-code"),
        Some(permguard_core::codes::common::UNAVAILABLE)
    );

    release.notify_one();
    let released = held.await.expect("the held exchange ends");
    assert!(
        status(&released).contains("200"),
        "the held request is answered once released: {released}"
    );
    surface
        .stop(Duration::from_secs(5))
        .await
        .expect("the listener stops");
}

/// BUG-0060: a connection that sends its head and withholds its body holds a slot of the budget
/// only until the body's own deadline, and the probes answer while every slot is held.
#[tokio::test]
async fn test_a_withheld_body_is_cut_and_the_probes_answer_while_the_budget_is_held() {
    let entered = Arc::new(Tally::default());
    let router = router()
        .route("/health", get(|| async { "alive\n" }))
        .route(
            "/withheld",
            holding(Arc::clone(&entered), Arc::new(Notify::new())),
        );
    let surface = Surface::listener("test", "127.0.0.1:0", router)
        .limits(
            Limits::default()
                .with_concurrent_requests(1)
                .with_header_timeout(Duration::from_secs(1)),
        )
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    // The one slot, held by a body that never comes.
    let started = std::time::Instant::now();
    let held = tokio::spawn(exchange(
        address,
        b"POST /withheld HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\nx",
    ));
    entered.reached(1, "the request holding the slot").await;

    let probe = exchange(
        address,
        b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(status(&probe).contains("200"), "the probe answers: {probe}");
    let other = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        status(&other).contains("503"),
        "the budget is held: {other}"
    );

    let answered = held.await.expect("the held exchange ends");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "the withheld body is cut by its deadline, not by the request's: {answered}"
    );
    let freed = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        status(&freed).contains("200"),
        "the slot is free again: {freed}"
    );
}

/// A body with one frame and no end of its own: a peer's watch, as far as the surface can tell.
struct Endless {
    first: Option<axum::body::Bytes>,
}

impl http_body::Body for Endless {
    type Data = axum::body::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match self.first.take() {
            Some(first) => std::task::Poll::Ready(Some(Ok(http_body::Frame::data(first)))),
            None => std::task::Poll::Pending,
        }
    }
}

/// BUG-0222: a streaming answer that never ends on its own ends when the drain starts, after what
/// it had already sent, so the drain completes in moments rather than at its deadline.
#[tokio::test(flavor = "multi_thread")]
async fn test_a_drain_ends_the_streaming_answers_and_completes_at_once() {
    let router = Router::new().route(
        "/stream",
        get(|| async {
            axum::body::Body::new(Endless {
                first: Some(axum::body::Bytes::from_static(b"first\n")),
            })
        }),
    );
    let surface = Surface::listener("test", "127.0.0.1:0", router)
        .streaming(["/stream".to_owned()])
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    let mut stream = TcpStream::connect(address).await.expect("connects");
    stream
        .write_all(b"GET /stream HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .expect("sends");
    let mut head = vec![0u8; 512];
    let read = stream.read(&mut head).await.expect("reads the first frame");
    assert!(
        String::from_utf8_lossy(&head[..read]).contains("first"),
        "the stream is open and has sent its first frame"
    );

    let started = std::time::Instant::now();
    let (_, complete) = surface
        .finish(tokio::time::Instant::now() + Duration::from_secs(10))
        .await
        .expect("the listener finishes");
    assert!(
        complete,
        "the drain completed rather than cutting the stream"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the drain did not wait for the stream: {:?}",
        started.elapsed()
    );
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut rest))
        .await
        .expect("the stream ends")
        .expect("reads the end");
    assert!(
        String::from_utf8_lossy(&rest).ends_with("0\r\n\r\n"),
        "the answer ended as a body ends, not as a reset: {:?}",
        String::from_utf8_lossy(&rest)
    );
}

/// An HTTP/2 request with `fields` small header fields besides the pseudo-headers: its status and
/// body.
async fn h2_with_fields(address: std::net::SocketAddr, fields: usize) -> (u16, String) {
    use http_body_util::BodyExt as _;

    let stream = TcpStream::connect(address).await.expect("connects");
    let (mut sender, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(stream),
    )
    .await
    .expect("the HTTP/2 handshake");
    tokio::spawn(connection);
    let mut request = http::Request::builder().uri(format!("http://{address}/"));
    for at in 0..fields {
        request = request.header(format!("x-f{at}"), "v");
    }
    let answer = sender
        .send_request(
            request
                .body(http_body_util::Empty::<axum::body::Bytes>::new())
                .expect("a request"),
        )
        .await
        .expect("answered");
    let status = answer.status().as_u16();
    let body = answer
        .into_body()
        .collect()
        .await
        .expect("a body")
        .to_bytes();
    (status, String::from_utf8_lossy(&body).into_owned())
}

/// BUG-0329: one bound, `limits.header_fields`, on a request head's fields over HTTP/1.1 and
/// HTTP/2 alike: a head within it is served, one past it refused `431`; HTTP/2's refusal carries
/// the surface's error body, HTTP/1.1's parser answers before a request exists.
#[tokio::test]
async fn test_a_head_of_too_many_fields_is_refused_on_both_protocols() {
    let surface = Surface::listener("test", "127.0.0.1:0", router())
        .limits(Limits::new().with_header_fields(10))
        .start()
        .await
        .expect("the surface starts");
    let address = surface.address();

    let fields =
        |count: usize| -> String { (0..count).map(|at| format!("X-F{at}: v\r\n")).collect() };
    // Host and Connection are two fields of the ten.
    let within = format!(
        "GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n{}\r\n",
        fields(8)
    );
    assert_eq!(
        status(&exchange(address, within.as_bytes()).await),
        "HTTP/1.1 200 OK"
    );
    let past = format!(
        "GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n{}\r\n",
        fields(9)
    );
    let answer = exchange(address, past.as_bytes()).await;
    assert!(status(&answer).starts_with("HTTP/1.1 431"), "{answer}");

    let (served, _) = h2_with_fields(address, 10).await;
    assert_eq!(served, 200);
    let (refused, body) = h2_with_fields(address, 11).await;
    assert_eq!(refused, 431, "{body}");
    assert!(
        body.contains("\"class\":\"validation\"")
            && body.contains("\"code\":\"header_fields_exceeded\""),
        "{body}"
    );

    surface
        .stop(Duration::from_secs(1))
        .await
        .expect("the surface stops");
}

/// BUG-0183: every request carries whether its listener can authenticate a caller at all: a
/// loopback listener in the clear without client certificates cannot, whatever its authenticator
/// verifies: a token is taken there on loopback alone, no command sends one, and the listener
/// publishes `authentication: none`. Under TLS a token authenticator can (`tls.rs`).
#[tokio::test]
async fn test_a_request_says_whether_its_listener_can_authenticate_a_caller() {
    use permguard_core::AccessDenial;
    use permguard_core::authz::{Actor, Authenticator, ListenerAuthenticates};

    struct Tokens;
    impl Authenticator for Tokens {
        fn authenticate(
            &self,
            _presented: &permguard_core::authz::Presented<'_>,
        ) -> Result<Actor, AccessDenial> {
            Ok(Actor::Anonymous)
        }
        fn verifies_bearer_tokens(&self) -> bool {
            true
        }
    }

    let reading = || {
        Router::new().route(
            "/",
            get(
                |axum::Extension(held): axum::Extension<ListenerAuthenticates>| async move {
                    if held.0 { "yes" } else { "no" }
                },
            ),
        )
    };
    for (authenticator, expected) in [
        (None, "no"),
        (
            Some(std::sync::Arc::new(Tokens) as std::sync::Arc<dyn Authenticator>),
            "no",
        ),
    ] {
        let surface = Surface::listener("test", "127.0.0.1:0", reading())
            .authenticator(authenticator)
            .start()
            .await
            .expect("the surface starts");
        let answer = exchange(
            surface.address(),
            b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(answer.ends_with(expected), "{answer}");
        surface
            .stop(Duration::from_secs(1))
            .await
            .expect("the surface stops");
    }
}

/// BUG-0060, with the limits a deployment gets by saying nothing: one address holding the whole
/// request budget, each request's body withheld, is still under its own connection bound, so its
/// next connection is answered: the probe `200`, any other request the coded `503`, never closed
/// unanswered.
#[tokio::test]
async fn test_one_address_holding_the_whole_budget_still_reaches_the_probes_by_default() {
    use tokio::io::AsyncWriteExt as _;

    let entered = Arc::new(Tally::default());
    let router = router()
        .route("/health", get(|| async { "alive\n" }))
        .route(
            "/withheld",
            holding(Arc::clone(&entered), Arc::new(Notify::new())),
        );
    let limits = Limits::default();
    let budget = limits.concurrent_requests() as usize;
    let surface = Surface::listener("test", "127.0.0.1:0", router)
        .limits(limits)
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();

    let mut held = Vec::with_capacity(budget);
    for _ in 0..budget {
        let mut stream = tokio::net::TcpStream::connect(address)
            .await
            .expect("connects");
        stream
            .write_all(
                b"POST /withheld HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\nx",
            )
            .await
            .expect("the head is sent");
        held.push(stream);
    }
    entered
        .reached(budget, "the requests holding the whole budget")
        .await;

    let probe = exchange(
        address,
        b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(status(&probe).contains("200"), "the probe answers: {probe}");
    let other = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        status(&other).contains("503"),
        "the budget is held, and said so: {other}"
    );
    drop(held);
}

/// What a test's subscriber is given, as text.
#[derive(Clone, Default)]
struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("not poisoned")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Captured {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().expect("not poisoned")).into_owned()
    }
}

/// req5 P9: a flood of requests past the bound is said once when the surface starts refusing and
/// once when it stops, with how many it refused, never once a request.
#[tokio::test(flavor = "current_thread")]
async fn test_a_flood_is_logged_once_at_its_start_and_once_at_its_end_with_its_count() {
    let logs = Captured::default();
    let writer = logs.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);
    // A second dispatcher, alive while this one is. With one alone, tracing caches whether an
    // event is wanted by the default of the thread that reaches it first: the shedding thread
    // of another test of this process, which has no subscriber, would leave the end unsaid.
    let _beside = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());

    let entered = Arc::new(Tally::default());
    let release = Arc::new(Notify::new());
    let router = router().route("/held", holding(Arc::clone(&entered), Arc::clone(&release)));
    let surface = Surface::listener("flooded", "127.0.0.1:0", router)
        .limits(Limits::default().with_concurrent_requests(1))
        .start()
        .await
        .expect("the listener binds");
    let address = surface.address();
    let held = tokio::spawn(exchange(
        address,
        b"GET /held HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    ));
    entered.reached(1, "the request holding the slot").await;

    const FLOOD: usize = 200;
    for _ in 0..FLOOD {
        let answer = exchange(
            address,
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(status(&answer).contains("503"), "shed: {answer}");
    }
    release.notify_one();
    held.await.expect("the held exchange ends");

    // The end is said once the surface has refused nothing for the quiet time.
    let deadline = std::time::Instant::now() + permguard_core::shedding::QUIET * 10;
    while !logs.text().contains("surface.shed_ended") && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let text = logs.text();
    let started: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("\"surface.shed\""))
        .collect();
    let ended: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("\"surface.shed_ended\""))
        .collect();
    assert_eq!(started.len(), 1, "said once at its start: {text}");
    assert!(started[0].contains("surface=\"flooded\""), "{}", started[0]);
    assert!(started[0].contains("bound=\"requests\""), "{}", started[0]);
    assert_eq!(ended.len(), 1, "said once at its end: {text}");
    assert!(
        ended[0].contains(&format!("shed={FLOOD}")),
        "with its count: {}",
        ended[0]
    );
    surface
        .stop(Duration::from_secs(1))
        .await
        .expect("the listener stops");
}

/// What a body of `bytes` bytes, declared and not yet sent, is answered by a surface that takes
/// `limit`: the bytes the server says from the head alone, then, the body sent when it asked for
/// it, those it says after. In memory, no port: what the client of every Permguard command relies
/// on (`permguard-peer-client`, `http.rs`).
async fn answered_to_a_waiting_body(limit: usize, bytes: usize) -> (String, String) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let router = bound_body(
        Router::new().route(
            "/",
            post(|body: axum::body::Bytes| async move { body.len().to_string() }),
        ),
        limit,
    );
    let (mut client, server) = tokio::io::duplex(64 * 1024);
    let served = tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(
        hyper_util::rt::TokioIo::new(server),
        hyper_util::service::TowerToHyperService::new(router),
    ));
    let head = format!(
        "POST / HTTP/1.1\r\nHost: iam\r\nContent-Length: {bytes}\r\nConnection: close\r\n\
         Expect: 100-continue\r\n\r\n"
    );
    client.write_all(head.as_bytes()).await.expect("the head");
    let mut first = vec![0_u8; 4096];
    let read = client.read(&mut first).await.expect("an answer");
    let first = String::from_utf8_lossy(&first[..read]).into_owned();
    let mut then = String::new();
    if first.starts_with("HTTP/1.1 100") {
        client
            .write_all(&vec![b'-'; bytes])
            .await
            .expect("the body");
    }
    client.read_to_string(&mut then).await.expect("the answer");
    served.await.expect("served").expect("the connection");
    (first, then)
}

/// D-050: a body declared past the limit by more than the surface lingers for is refused from its
/// head, the limit and the setting that holds it named, with no `100 Continue` before it, so a
/// client that waits for one reads the refusal; any other body is asked for and then judged.
#[tokio::test]
async fn a_client_that_waits_is_told_of_a_body_too_large_before_it_sends_it() {
    const LIMIT: usize = 1024 * 1024;
    const LINGERED: usize = 4 * 1024 * 1024;
    let refusal = "the request body is larger than 1048576 bytes (`limits.body_bytes`)";

    let (first, then) = answered_to_a_waiting_body(LIMIT, LINGERED + 1).await;
    assert!(first.starts_with("HTTP/1.1 413"), "{first}");
    let whole = first + &then;
    assert!(
        whole.contains(refusal) && whole.contains("body_too_large"),
        "{whole}"
    );

    let (first, then) = answered_to_a_waiting_body(LIMIT, LINGERED).await;
    assert!(first.starts_with("HTTP/1.1 100 Continue"), "{first}");
    assert!(
        then.starts_with("HTTP/1.1 413") && then.contains(refusal),
        "{then}"
    );

    let (first, then) = answered_to_a_waiting_body(LIMIT, LIMIT).await;
    assert!(first.starts_with("HTTP/1.1 100 Continue"), "{first}");
    assert!(
        then.starts_with("HTTP/1.1 200") && then.ends_with("1048576"),
        "{then}"
    );
}
