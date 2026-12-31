// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How a surface serves its connections: the accept loop, each connection's protocol, and the
//! bounds that hold on a connection rather than on a request.
//!
//! | Bound                      | Here                                                                   |
//! | -------------------------- | ---------------------------------------------------------------------- |
//! | an idle HTTP/2 connection  | closed with GOAWAY once no stream has been open for [`IDLE`] (req5 P5) |
//! | an idle HTTP/1 connection  | as hyper bounds it, unchanged                                          |
//! | a long-lived stream        | an open stream, a watch among them: never idle                         |
//! | the stop                   | [`Control`]: intake stopped, then each connection gracefully, or cut   |
//!
//! The loop is `axum-server`'s, kept to what a surface uses. It is here because the connection is
//! out of its reach: hyper has no idle timer for HTTP/2, and GOAWAY is the connection's own
//! graceful shutdown, which `axum-server` starts only when the whole server stops, or when a
//! request asks, which a connection that never opens a stream never does.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Body;
use axum::body::Bytes;
use axum_server::accept::Accept;
use axum_server::service::SendService;
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder;
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tower::BoxError;

/// How long an HTTP/2 connection may have no stream open before it is closed with GOAWAY: fixed,
/// never a setting (req5 P5, O4). A client so closed reconnects, as it does past
/// `connection_lifetime`.
pub(crate) const IDLE: Duration = Duration::from_secs(5 * 60);

/// The first bytes every HTTP/2 connection sends, whether ALPN chose it or the client knew.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// How a surface's serving is stopped: its intake and then each connection gracefully, within a
/// grace when one is given, or every connection cut at once.
#[derive(Clone)]
pub(crate) struct Control {
    inner: Arc<Inner>,
}

struct Inner {
    graceful: watch::Sender<bool>,
    abort: watch::Sender<bool>,
    grace: Mutex<Option<Duration>>,
    connections: watch::Sender<usize>,
}

impl Control {
    pub(crate) fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                graceful: watch::Sender::new(false),
                abort: watch::Sender::new(false),
                grace: Mutex::new(None),
                connections: watch::Sender::new(0),
            }),
        }
    }

    /// Stops accepting, and has each connection finish what it carries and close: HTTP/2 with
    /// GOAWAY. Past `grace`, when one is given, what is still open is cut.
    pub(crate) fn graceful_shutdown(&self, grace: Option<Duration>) {
        *self
            .inner
            .grace
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = grace;
        self.inner.graceful.send_replace(true);
    }

    /// Cuts every connection, and the intake, at once.
    pub(crate) fn shutdown(&self) {
        self.inner.abort.send_replace(true);
    }

    async fn graceful_asked(&self) {
        let _ = self
            .inner
            .graceful
            .subscribe()
            .wait_for(|asked| *asked)
            .await;
    }

    async fn abort_asked(&self) {
        let _ = self.inner.abort.subscribe().wait_for(|asked| *asked).await;
    }

    /// Counts a connection until the guard is dropped.
    fn counted(&self) -> Counted {
        self.inner.connections.send_modify(|open| *open += 1);
        Counted(self.clone())
    }

    /// Waits for every connection to end, cutting them past the grace given, if any.
    async fn connections_end(&self) {
        let grace = *self
            .inner
            .grace
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut connections = self.inner.connections.subscribe();
        let ended = connections.wait_for(|open| *open == 0);
        match grace {
            Some(grace) => {
                tokio::select! {
                    biased;
                    _ = ended => {}
                    () = tokio::time::sleep(grace) => self.shutdown(),
                }
            }
            None => {
                let _ = ended.await;
            }
        }
    }
}

/// A connection counted by its [`Control`] while it lives.
struct Counted(Control);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0
            .inner
            .connections
            .send_modify(|open| *open = open.saturating_sub(1));
    }
}

/// Serves `router` on `listener`, each connection through `acceptor` and spoken as `builder`
/// says, until `control` stops it; an HTTP/2 connection with no stream open for `idle` is closed
/// with GOAWAY. Returns once the intake is stopped and every connection has ended.
pub(crate) async fn serve<A, R>(
    listener: TcpListener,
    acceptor: A,
    router: R,
    builder: Arc<Builder<TokioExecutor>>,
    control: Control,
    idle: Duration,
) where
    R: Clone + Send + 'static,
    A: Accept<TcpStream, R> + Clone + Send + Sync + 'static,
    A::Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    A::Service: SendService<http::Request<Incoming>, BodyData = Bytes> + Send,
    <A::Service as SendService<http::Request<Incoming>>>::Error: Send + 'static,
    A::Future: Send,
{
    let accepting = async {
        loop {
            let stream = tokio::select! {
                biased;
                () = control.graceful_asked() => return,
                stream = accept(&listener) => stream,
            };
            let counted = control.counted();
            let (acceptor, router, builder, control) = (
                acceptor.clone(),
                router.clone(),
                Arc::clone(&builder),
                control.clone(),
            );
            tokio::spawn(async move {
                connection(stream, acceptor, router, &builder, &control, idle).await;
                drop(counted);
            });
        }
    };
    tokio::select! {
        biased;
        () = control.abort_asked() => return,
        () = accepting => {}
    }
    // Refused at once from here, rather than left waiting in the kernel's queue.
    drop(listener);
    control.connections_end().await;
}

/// The next connection; an error, such as no descriptor left, waited out briefly rather than
/// retried in a hot loop.
async fn accept(listener: &TcpListener) -> TcpStream {
    loop {
        match listener.accept().await {
            Ok((stream, _)) => return stream,
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

/// One connection, from its handshake to its end.
async fn connection<A, R>(
    stream: TcpStream,
    acceptor: A,
    router: R,
    builder: &Builder<TokioExecutor>,
    control: &Control,
    idle: Duration,
) where
    A: Accept<TcpStream, R>,
    A::Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    A::Service: SendService<http::Request<Incoming>, BodyData = Bytes> + Send,
    <A::Service as SendService<http::Request<Incoming>>>::Error: Send + 'static,
{
    // A connection still in its handshake keeps no task past the stop.
    let accepted = tokio::select! {
        biased;
        () = control.abort_asked() => return,
        () = control.graceful_asked() => return,
        accepted = acceptor.accept(stream, router) => accepted,
    };
    let Ok((stream, service)) = accepted else {
        return;
    };
    let (protocol, sniffed) = watch::channel(None);
    let stream = Sniffed {
        inner: stream,
        seen: 0,
        protocol: Some(protocol),
    };
    let streams = watch::Sender::new(Streams::default());
    let watching = streams.subscribe();
    let service = TowerToHyperService::new(StreamCounting {
        inner: service.into_service(),
        streams: Arc::new(streams),
    });
    let serving = builder.serve_connection_with_upgrades(TokioIo::new(stream), service);
    tokio::pin!(serving);
    let idled = idle_http2(sniffed, watching, idle);
    tokio::pin!(idled);
    let mut graceful = false;
    loop {
        tokio::select! {
            biased;
            () = control.abort_asked() => return,
            () = control.graceful_asked(), if !graceful => {
                graceful = true;
                serving.as_mut().graceful_shutdown();
            }
            () = &mut idled, if !graceful => {
                graceful = true;
                tracing::debug!(
                    event.name = "surface.connection_idle",
                    idle_ms = u64::try_from(idle.as_millis()).unwrap_or(u64::MAX),
                    "an HTTP/2 connection with no stream open is closed with GOAWAY"
                );
                serving.as_mut().graceful_shutdown();
            }
            _ = &mut serving => return,
        }
    }
}

/// Resolves once an HTTP/2 connection has had no stream open for `idle`; never for HTTP/1.
async fn idle_http2(
    mut protocol: watch::Receiver<Option<bool>>,
    mut streams: watch::Receiver<Streams>,
    idle: Duration,
) {
    let http2 = protocol
        .wait_for(Option::is_some)
        .await
        .is_ok_and(|spoken| *spoken == Some(true));
    if !http2 {
        return std::future::pending().await;
    }
    loop {
        if streams.wait_for(|now| now.open == 0).await.is_err() {
            return std::future::pending().await;
        }
        let opened = streams.borrow_and_update().opened;
        tokio::select! {
            () = tokio::time::sleep(idle) => {
                let now = *streams.borrow();
                if now.open == 0 && now.opened == opened {
                    return;
                }
            }
            changed = streams.changed() => {
                if changed.is_err() {
                    return std::future::pending().await;
                }
            }
        }
    }
}

/// A connection's streams: how many are open now, and how many were ever opened, so a stream
/// opened and closed between two looks still restarts the idle bound.
#[derive(Clone, Copy, Default)]
struct Streams {
    open: usize,
    opened: u64,
}

/// Counts each request as an open stream until its answer's body has ended or been dropped: a
/// watch's answer is open for as long as it streams.
#[derive(Clone)]
struct StreamCounting<S> {
    inner: S,
    streams: Arc<watch::Sender<Streams>>,
}

impl<S, B> tower_service::Service<http::Request<Incoming>> for StreamCounting<S>
where
    S: tower_service::Service<http::Request<Incoming>, Response = http::Response<B>>,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    type Response = http::Response<Body>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, request: http::Request<Incoming>) -> Self::Future {
        let open = Open::new(Arc::clone(&self.streams));
        let answer = self.inner.call(request);
        Box::pin(async move {
            let response = answer.await?;
            Ok(response.map(|body| {
                Body::new(Answering {
                    body: Body::new(body),
                    _open: open,
                })
            }))
        })
    }
}

/// One open stream, closed when dropped.
struct Open(Arc<watch::Sender<Streams>>);

impl Open {
    fn new(streams: Arc<watch::Sender<Streams>>) -> Self {
        streams.send_modify(|now| {
            now.open += 1;
            now.opened = now.opened.wrapping_add(1);
        });
        Self(streams)
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0
            .send_modify(|now| now.open = now.open.saturating_sub(1));
    }
}

/// An answer's body, its stream open until it ends or is dropped.
struct Answering {
    body: Body,
    _open: Open,
}

impl http_body::Body for Answering {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        Pin::new(&mut self.body).poll_frame(context)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.body.size_hint()
    }
}

/// A connection's stream, telling from its first bytes whether it speaks HTTP/2.
struct Sniffed<S> {
    inner: S,
    seen: usize,
    protocol: Option<watch::Sender<Option<bool>>>,
}

impl<S> Sniffed<S> {
    /// Compares what was just read with the preface, and says the protocol once it can.
    fn observe(&mut self, read: &[u8]) {
        let Some(protocol) = &self.protocol else {
            return;
        };
        let rest = &PREFACE[self.seen..];
        let compared = read.len().min(rest.len());
        let spoken = if read.is_empty() || read[..compared] != rest[..compared] {
            Some(false)
        } else {
            self.seen += compared;
            (self.seen == PREFACE.len()).then_some(true)
        };
        if let Some(spoken) = spoken {
            protocol.send_replace(Some(spoken));
            self.protocol = None;
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Sniffed<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let polled = Pin::new(&mut self.inner).poll_read(context, buffer);
        if let Poll::Ready(Ok(())) = polled {
            let read = buffer.filled()[before..].to_vec();
            self.observe(&read);
        }
        polled
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Sniffed<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(context, bytes)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffers: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(context, buffers)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    use std::net::SocketAddr;
    use std::time::Instant;

    use axum::routing::get;
    use axum_server::accept::DefaultAcceptor;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// The idle bound of these tests, in place of [`IDLE`].
    const BOUND: Duration = Duration::from_millis(400);
    /// How far past the bound a close may come and still be the bound's.
    const SLACK: Duration = Duration::from_secs(2);

    /// An answer whose body never ends: a watch.
    struct Watching;

    impl http_body::Body for Watching {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            Poll::Pending
        }
    }

    /// Serves `/` and the watch `/watch` with the surfaces' own connection settings and an idle
    /// bound of [`BOUND`].
    async fn serving() -> (SocketAddr, Control) {
        let router = axum::Router::new()
            .route("/", get(|| async { "answered" }))
            .route("/watch", get(|| async { Body::new(Watching) }));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let address = listener.local_addr().expect("its address");
        let control = Control::new();
        let builder = crate::surface::connection_builder(&permguard_core::Limits::default());
        tokio::spawn(serve(
            listener,
            DefaultAcceptor::new(),
            router,
            Arc::new(builder),
            control.clone(),
            BOUND,
        ));
        (address, control)
    }

    /// An HTTP/2 client that speaks only the connection's own frames, answering its settings and
    /// its pings, and never opens a stream: the frames it is sent, by type and when, until the
    /// server closes the connection.
    async fn never_a_stream(address: SocketAddr) -> Vec<(u8, Duration)> {
        never_a_stream_on(TcpStream::connect(address).await.expect("connected")).await
    }

    /// [`never_a_stream`] on a connection already made: in the clear or over TLS.
    async fn never_a_stream_on<S: AsyncRead + AsyncWrite + Unpin>(
        mut tcp: S,
    ) -> Vec<(u8, Duration)> {
        tcp.write_all(PREFACE).await.expect("the preface");
        tcp.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
            .await
            .expect("its settings");
        let opened = Instant::now();
        let mut frames = Vec::new();
        loop {
            let mut head = [0_u8; 9];
            if tcp.read_exact(&mut head).await.is_err() {
                return frames;
            }
            let length = usize::from(head[1]) << 8 | usize::from(head[2]);
            let mut payload = vec![0_u8; (usize::from(head[0]) << 16) | length];
            if tcp.read_exact(&mut payload).await.is_err() {
                return frames;
            }
            let (kind, acknowledged) = (head[3], head[4] & 1 == 1);
            if kind == 4 && !acknowledged {
                let _ = tcp.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await;
            }
            if kind == 6 && !acknowledged {
                let _ = tcp.write_all(&[0, 0, 8, 6, 1, 0, 0, 0, 0]).await;
                let _ = tcp.write_all(&payload).await;
            }
            frames.push((kind, opened.elapsed()));
        }
    }

    /// req5 P5: an HTTP/2 connection that answers its pings and never opens a stream is closed
    /// with GOAWAY once the bound has passed, and not before.
    #[tokio::test]
    async fn an_http2_connection_that_never_opens_a_stream_is_closed_with_goaway_after_the_bound() {
        let (address, _control) = serving().await;
        let frames = tokio::time::timeout(Duration::from_secs(10), never_a_stream(address))
            .await
            .expect("the server closed the connection");
        let goaway = frames
            .iter()
            .find(|(kind, _)| *kind == 7)
            .map(|(_, at)| *at)
            .unwrap_or_else(|| panic!("no GOAWAY was sent: {frames:?}"));
        assert!(
            goaway >= BOUND && goaway < BOUND + SLACK,
            "GOAWAY once the bound passed, {BOUND:?}: {goaway:?}"
        );
    }

    /// req5 P5: a watch is an open stream: its connection is kept past the bound for as long as
    /// it streams, and closed with GOAWAY a bound after it ends.
    #[tokio::test]
    async fn a_watch_keeps_its_connection_and_the_connection_is_closed_a_bound_after_it_ends() {
        let (address, _control) = serving().await;
        let tcp = TcpStream::connect(address).await.expect("connected");
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tcp))
                .await
                .expect("an HTTP/2 connection");
        let connection = tokio::spawn(connection);
        let watch = sender
            .send_request(
                http::Request::get("http://localhost/watch")
                    .body(http_body_util::Empty::<Bytes>::new())
                    .expect("a request"),
            )
            .await
            .expect("the watch answers");
        assert_eq!(watch.status(), http::StatusCode::OK);

        tokio::time::sleep(BOUND * 4).await;
        assert!(
            !connection.is_finished(),
            "a connection with a watch open is kept past the bound"
        );
        let answered = sender
            .send_request(
                http::Request::get("http://localhost/")
                    .body(http_body_util::Empty::<Bytes>::new())
                    .expect("a request"),
            )
            .await
            .expect("the connection still serves");
        assert_eq!(answered.status(), http::StatusCode::OK);
        drop(answered);

        drop(watch);
        let ended = Instant::now();
        tokio::time::timeout(Duration::from_secs(10), connection)
            .await
            .expect("closed once idle")
            .expect("joined")
            .expect("closed gracefully, with GOAWAY");
        let after = ended.elapsed();
        assert!(
            after >= BOUND && after < BOUND + SLACK,
            "closed a bound, {BOUND:?}, after the watch ended: {after:?}"
        );
    }

    /// One HTTP/1 answer of `/`, read whole.
    async fn answer(tcp: &mut TcpStream) -> String {
        let mut read = Vec::new();
        let mut chunk = [0_u8; 512];
        while !read.ends_with(b"answered") {
            let count = tcp.read(&mut chunk).await.expect("read");
            assert!(count > 0, "the connection was closed");
            read.extend_from_slice(&chunk[..count]);
        }
        String::from_utf8_lossy(&read).into_owned()
    }

    /// req5 P5: HTTP/1 keeps its idle bound as today: a keep-alive connection idle past the
    /// HTTP/2 bound is still served.
    #[tokio::test]
    async fn an_idle_http1_connection_is_not_closed_by_the_http2_bound() {
        let (address, _control) = serving().await;
        let mut tcp = TcpStream::connect(address).await.expect("connected");
        let ask = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
        tcp.write_all(ask).await.expect("asked");
        assert!(answer(&mut tcp).await.starts_with("HTTP/1.1 200"));

        tokio::time::sleep(BOUND * 4).await;
        tcp.write_all(ask).await.expect("asked again");
        let again = tokio::time::timeout(Duration::from_secs(5), answer(&mut tcp))
            .await
            .expect("answered");
        assert!(again.starts_with("HTTP/1.1 200"), "{again}");
    }

    /// The stop still closes an HTTP/2 connection with GOAWAY, and the loop ends once it has.
    #[tokio::test]
    async fn a_graceful_stop_closes_an_http2_connection_with_goaway() {
        let (address, control) = serving().await;
        let frames = tokio::spawn(never_a_stream(address));
        tokio::time::sleep(BOUND / 4).await;
        control.graceful_shutdown(None);
        let frames = tokio::time::timeout(Duration::from_secs(5), frames)
            .await
            .expect("closed at the stop")
            .expect("joined");
        assert!(
            frames.iter().any(|(kind, at)| *kind == 7 && *at < BOUND),
            "GOAWAY at the stop, before the idle bound: {frames:?}"
        );
    }

    /// A stop with no grace, what a Plane that failed to start gives its listeners, ends whatever
    /// is open: a request nobody answers, and a connection that never says anything.
    #[tokio::test]
    async fn a_stop_with_no_grace_ends_over_a_request_never_answered() {
        let asked = Arc::new(tokio::sync::Notify::new());
        let reached = Arc::clone(&asked);
        let router = axum::Router::new().route(
            "/",
            get(move || {
                let reached = Arc::clone(&reached);
                async move {
                    reached.notify_one();
                    std::future::pending::<&'static str>().await
                }
            }),
        );
        let surface = crate::surface::Surface::listener("test", "127.0.0.1:0", router)
            .start()
            .await
            .expect("listens");
        let _silent = TcpStream::connect(surface.address())
            .await
            .expect("connected");
        let mut asking = TcpStream::connect(surface.address())
            .await
            .expect("connected");
        asking
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("asked");
        asked.notified().await;
        tokio::time::timeout(Duration::from_secs(5), surface.stop(Duration::ZERO))
            .await
            .expect("the stop ends")
            .expect("the listener stopped");
        let mut left = Vec::new();
        let _ = asking.read_to_end(&mut left).await;
        assert_eq!(left, b"", "the request was cut, not answered");
    }

    /// A surface served over TLS, through the listener the Hosts start, its certificate one this
    /// test made for `localhost`, its idle bound [`BOUND`]; and a client config that trusts it and
    /// asks for HTTP/2.
    struct OverTls {
        surface: crate::Surface,
        client: Arc<rustls::ClientConfig>,
        directory: std::path::PathBuf,
    }

    impl OverTls {
        async fn start(name: &str) -> Self {
            let directory = std::env::temp_dir()
                .join(format!("permguard-serve-tls-{name}-{}", std::process::id()));
            std::fs::create_dir_all(&directory).expect("the fixture directory");
            let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
                .expect("a certificate");
            let certificate = directory.join("server.pem");
            let key = directory.join("server.key");
            std::fs::write(&certificate, issued.cert.pem()).expect("written");
            std::fs::write(&key, issued.signing_key.serialize_pem()).expect("written");
            let settings = permguard_core::TlsSettings::new(&certificate, &key);
            let router = axum::Router::new()
                .route("/", get(|| async { "answered" }))
                .route("/watch", get(|| async { Body::new(Watching) }));
            let surface = crate::Surface::listener("idle-tls", "127.0.0.1:0", router)
                .tls(Some(&settings))
                .idle_http2(BOUND)
                .start()
                .await
                .expect("the listener binds");
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(issued.cert.der().clone())
                .expect("the certificate is a root");
            // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let mut client = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("the ring provider's versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
            client.alpn_protocols = vec![b"h2".to_vec()];
            Self {
                surface,
                client: Arc::new(client),
                directory,
            }
        }

        /// A TLS connection to the surface, its handshake done and HTTP/2 agreed.
        async fn connect(&self) -> tokio_rustls::client::TlsStream<TcpStream> {
            let tcp = TcpStream::connect(self.surface.address())
                .await
                .expect("connected");
            let tls = tokio_rustls::TlsConnector::from(Arc::clone(&self.client))
                .connect(
                    rustls::pki_types::ServerName::try_from("localhost").expect("a name"),
                    tcp,
                )
                .await
                .expect("the handshake");
            assert_eq!(
                tls.get_ref().1.alpn_protocol(),
                Some(&b"h2"[..]),
                "HTTP/2 agreed"
            );
            tls
        }

        async fn stop(self) {
            self.surface
                .stop(Duration::from_secs(1))
                .await
                .expect("the listener stops");
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }

    /// req5 P5 over TLS: through the surface's own TLS acceptor, an HTTP/2 connection that answers
    /// its pings and never opens a stream is closed with GOAWAY once the bound has passed: the
    /// protocol is read from the stream the acceptor decrypted.
    #[tokio::test]
    async fn over_tls_an_http2_connection_that_never_opens_a_stream_is_closed_with_goaway() {
        let served = OverTls::start("never").await;
        let tls = served.connect().await;
        let frames = tokio::time::timeout(Duration::from_secs(10), never_a_stream_on(tls))
            .await
            .expect("the server closed the connection");
        let goaway = frames
            .iter()
            .find(|(kind, _)| *kind == 7)
            .map(|(_, at)| *at)
            .unwrap_or_else(|| panic!("no GOAWAY was sent: {frames:?}"));
        assert!(
            goaway >= BOUND && goaway < BOUND + SLACK,
            "GOAWAY once the bound passed, {BOUND:?}: {goaway:?}"
        );
        served.stop().await;
    }

    /// req5 P5 over TLS: a watch keeps its connection past the bound, through the surface's own
    /// TLS acceptor, and the connection is closed a bound after the watch ends.
    #[tokio::test]
    async fn over_tls_a_watch_keeps_its_connection_past_the_bound() {
        let served = OverTls::start("watch").await;
        let tls = served.connect().await;
        let (mut sender, connection) =
            hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .expect("an HTTP/2 connection");
        let connection = tokio::spawn(connection);
        let watch = sender
            .send_request(
                http::Request::get("https://localhost/watch")
                    .body(http_body_util::Empty::<Bytes>::new())
                    .expect("a request"),
            )
            .await
            .expect("the watch answers");
        assert_eq!(watch.status(), http::StatusCode::OK);

        tokio::time::sleep(BOUND * 4).await;
        assert!(
            !connection.is_finished(),
            "a connection with a watch open is kept past the bound"
        );
        let answered = sender
            .send_request(
                http::Request::get("https://localhost/")
                    .body(http_body_util::Empty::<Bytes>::new())
                    .expect("a request"),
            )
            .await
            .expect("the connection still serves");
        assert_eq!(answered.status(), http::StatusCode::OK);
        drop(answered);

        drop(watch);
        let ended = Instant::now();
        tokio::time::timeout(Duration::from_secs(10), connection)
            .await
            .expect("closed once idle")
            .expect("joined")
            .expect("closed gracefully, with GOAWAY");
        let after = ended.elapsed();
        assert!(
            after >= BOUND && after < BOUND + SLACK,
            "closed a bound, {BOUND:?}, after the watch ended: {after:?}"
        );
        served.stop().await;
    }
}
