// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The request bytes a surface holds in flight (BUG-0056), and for whom (D-052).
//!
//! `body_bytes` bounds one body and `concurrent_requests` how many are served at once, and nothing
//! bounds their product, while parsing a body costs many times its bytes. This budget does: a
//! request is charged the bytes of its body until its answer is given, and the surface holds a
//! bounded number of them at once.
//!
//! Who the caller is decides what it is charged to, so that one nobody knows never takes what the
//! known ones are served with:
//!
//! | The caller is                              | Charged to            | How                                                         |
//! | ------------------------------------------ | --------------------- | ----------------------------------------------------------- |
//! | authenticated                              | `inflight_body_bytes` | a declared length at once, past it refused `overloaded`     |
//! | authenticated, its body of no known length | the same              | each frame as it is read, waiting for room                  |
//! | let through and not known                  | a share apart         | each frame as it is read, whatever length is declared       |
//! | refused                                    | nothing               | its body is read and thrown away ([`Reservation::refused`]) |
//!
//! The share of those nobody knows, a token endpoint's callers, is [`UNKNOWN_SHARE`] of
//! `inflight_body_bytes`, beside it and never less than one body; the whole of it where the
//! surface can authenticate nobody, and there is no one to keep the rest for.
//!
//! A body whose frames wait is still bounded by the header timeout between two of its frames and
//! by the request's own, so a surface full of partial bodies sheds them rather than holding them.
//! The budget is never less than one body, so a single request of `body_bytes` always fits. The
//! probes and the streaming routes, whose body is a conversation, are exempt, as they are from the
//! request budget.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::middleware::Next;
use axum::response::Response;
use http_body::{Body as _, Frame};
use http_body_util::BodyExt as _;
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore};

/// The answer's message once the budget is spent.
pub(crate) const OVERLOADED_BODIES: &str =
    "the surface holds as many request bytes in flight as it is allowed to";

/// What part of `inflight_body_bytes` the callers nobody knows have, beside it: one in this many.
const UNKNOWN_SHARE: usize = 4;

/// How many bodies of refused requests a surface reads to their end at once. They are thrown away
/// as they are read and hold no memory: what is bounded is how many are waited for, which one
/// HTTP/2 connection could otherwise open without end.
const REFUSED_BODIES: usize = 64;

/// How long the rest of a refused request's body is read for, at most (BUG-0395).
///
/// An answer given before the body is read, on a connection then closed with the body still
/// arriving, makes the kernel reset the connection, and a client still sending, or a proxy in
/// front of it, sees the reset rather than the answer. Reading what is left lets the answer
/// through; a body that does not arrive in time is cut off.
const LINGER_TIME: Duration = Duration::from_secs(5);

/// A number of bytes requests are charged to.
#[derive(Clone)]
struct Share {
    semaphore: Arc<Semaphore>,
    /// Every permit it holds: what one charge is clamped to.
    total: u32,
}

impl Share {
    fn of(bytes: usize) -> Self {
        let total = bytes.clamp(1, Semaphore::MAX_PERMITS.min(u32::MAX as usize));
        let total = u32::try_from(total).unwrap_or(u32::MAX);
        Self {
            semaphore: Arc::new(Semaphore::new(total as usize)),
            total,
        }
    }

    fn weight(&self, bytes: u64) -> u32 {
        u32::try_from(bytes).unwrap_or(u32::MAX).min(self.total)
    }

    /// Room for `bytes`, when there is now.
    fn now(&self, bytes: u64) -> Option<OwnedSemaphorePermit> {
        Arc::clone(&self.semaphore)
            .try_acquire_many_owned(self.weight(bytes))
            .ok()
    }

    /// Room for `bytes`, once there is.
    fn later(&self, bytes: u64) -> Acquiring {
        Box::pin(Arc::clone(&self.semaphore).acquire_many_owned(self.weight(bytes)))
    }
}

/// One surface's budget of request bytes in flight.
pub(crate) struct Budget {
    known: Share,
    unknown: Share,
    /// The refused requests whose bodies are read now ([`REFUSED_BODIES`]).
    refused: Arc<Semaphore>,
    /// The paths outside it: the probes and the streaming routes.
    exempt: Arc<[String]>,
    /// The surface it bounds, as its refusals are said.
    surface: &'static str,
    /// Its refusals, said once when they start and once when they end (req5 P9).
    shedding: Arc<permguard_core::shedding::Episode>,
}

impl Budget {
    /// A budget of `inflight` bytes for the callers the surface knows, never less than one body of
    /// `body_bytes`, and of a share beside it for the others: a part of it where the surface
    /// `authenticates`, all of it where nobody can be known.
    pub(crate) fn new(
        surface: &'static str,
        inflight: usize,
        body_bytes: usize,
        authenticates: bool,
        exempt: Vec<String>,
    ) -> Arc<Self> {
        let share = if authenticates {
            inflight / UNKNOWN_SHARE
        } else {
            inflight
        };
        Arc::new(Self {
            known: Share::of(inflight.max(body_bytes)),
            unknown: Share::of(share.max(body_bytes)),
            refused: Arc::new(Semaphore::new(REFUSED_BODIES)),
            exempt: exempt.into(),
            surface,
            shedding: permguard_core::shedding::Episode::new(),
        })
    }
}

/// What a request is charged to, and what it holds of it.
struct Charge {
    /// Where its next frame is taken from; `None` when nothing more is charged.
    to: Option<Share>,
    held: Vec<OwnedSemaphorePermit>,
}

/// The reservation of one request with its surface's [`Budget`], an extension of the request: opened
/// as that of a caller nobody knows, which the boundary that knows its caller, or refuses it,
/// changes before the body is read.
#[derive(Clone)]
pub(crate) struct Reservation {
    budget: Arc<Budget>,
    charge: Arc<Mutex<Charge>>,
}

impl Reservation {
    fn open(budget: Arc<Budget>, exempt: bool) -> Self {
        let to = (!exempt).then(|| budget.unknown.clone());
        Self {
            budget,
            charge: Arc::new(Mutex::new(Charge {
                to,
                held: Vec::new(),
            })),
        }
    }

    fn charge(&self) -> MutexGuard<'_, Charge> {
        self.charge.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Nothing is held and nothing more is charged.
    fn close(&self) {
        let mut charge = self.charge();
        charge.to = None;
        charge.held.clear();
    }

    /// Whether `request`, whose caller is authenticated, has room among those of the callers the
    /// surface knows: its declared length, taken now, or its frames as they are read. Without room
    /// for the length it is to be refused `overloaded`.
    pub(crate) fn known(request: &http::Request<Body>) -> bool {
        let Some(reservation) = request.extensions().get::<Self>() else {
            return true;
        };
        let mut charge = reservation.charge();
        // Exempt: nothing is charged.
        if charge.to.is_none() {
            return true;
        }
        let share = &reservation.budget.known;
        let Some(length) = declared(request.headers()) else {
            charge.to = Some(share.clone());
            return true;
        };
        charge.to = None;
        if length == 0 {
            return true;
        }
        let Some(permit) = share.now(length) else {
            crate::shed(
                &reservation.budget.shedding,
                reservation.budget.surface,
                "request_bytes",
                "refusing requests: the surface holds as many request bytes in flight as it is \
                 allowed to",
            );
            return false;
        };
        charge.held.push(permit);
        true
    }

    /// Closes the reservation of `request`, which is refused, and reads what is left of its body
    /// beside the answer, which waits for nothing: thrown away, charged to nobody, for
    /// [`LINGER_TIME`] at most, and only while the surface reads fewer than [`REFUSED_BODIES`].
    /// A body not read is dropped: HTTP/2 ends its stream with the answer, and HTTP/1.1 closes the
    /// connection after it.
    pub(crate) fn refused(request: http::Request<Body>) {
        let (parts, mut body) = request.into_parts();
        let Some(reservation) = parts.extensions.get::<Self>() else {
            return;
        };
        reservation.close();
        // A client that waits to be asked for its body has sent none, and is not asked.
        let waits = parts
            .headers
            .get(http::header::EXPECT)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"100-continue"));
        if waits || body.is_end_stream() {
            return;
        }
        let Ok(reading) = Arc::clone(&reservation.budget.refused).try_acquire_owned() else {
            return;
        };
        tokio::spawn(async move {
            let _ = tokio::time::timeout(LINGER_TIME, async {
                while let Some(Ok(_)) = body.frame().await {}
            })
            .await;
            drop(body);
            drop(reading);
        });
    }
}

/// The length a request declares for its body, when it declares one.
fn declared(headers: &http::HeaderMap) -> Option<u64> {
    headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
}

/// Opens the reservation of `request` with `budget`, and closes it when its answer is given.
pub(crate) async fn charge(
    budget: Arc<Budget>,
    request: http::Request<Body>,
    next: Next,
) -> Response {
    let exempt = budget
        .exempt
        .iter()
        .any(|path| path == request.uri().path());
    let reservation = Reservation::open(budget, exempt);
    let (mut parts, body) = request.into_parts();
    parts.extensions.insert(reservation.clone());
    let body = if exempt {
        body
    } else {
        Body::new(Charged {
            inner: body,
            reservation: reservation.clone(),
            waiting: None,
            frame: None,
        })
    };
    let response = next.run(http::Request::from_parts(parts, body)).await;
    reservation.close();
    response
}

type Acquiring = Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, AcquireError>> + Send>>;

/// A body whose frames are charged to its request's reservation as they are read.
struct Charged {
    inner: Body,
    reservation: Reservation,
    /// The room a frame waits for, and the frame.
    waiting: Option<Acquiring>,
    frame: Option<Frame<Bytes>>,
}

impl http_body::Body for Charged {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        if let Some(waiting) = this.waiting.as_mut() {
            let acquired = ready!(waiting.as_mut().poll(context));
            this.waiting = None;
            let mut charge = this.reservation.charge();
            if let Ok(permit) = acquired
                && charge.to.is_some()
            {
                charge.held.push(permit);
            }
            drop(charge);
            return Poll::Ready(this.frame.take().map(Ok));
        }
        let frame = match ready!(Pin::new(&mut this.inner).poll_frame(context)) {
            Some(Ok(frame)) => frame,
            other => return Poll::Ready(other),
        };
        let bytes = frame.data_ref().map_or(0, Bytes::len) as u64;
        let mut charge = this.reservation.charge();
        let Some(share) = charge.to.clone().filter(|_| bytes > 0) else {
            return Poll::Ready(Some(Ok(frame)));
        };
        if let Some(permit) = share.now(bytes) {
            charge.held.push(permit);
            return Poll::Ready(Some(Ok(frame)));
        }
        drop(charge);
        this.frame = Some(frame);
        this.waiting = Some(share.later(bytes));
        // Polled once now, so its waker is registered.
        self.poll_frame(context)
    }

    fn is_end_stream(&self) -> bool {
        self.waiting.is_none() && self.frame.is_none() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use axum::Router;
    use axum::routing::post;
    use tower_service::Service as _;

    /// A surface whose one route holds its request until `release` is notified.
    fn surface(budget: Arc<Budget>, release: Arc<tokio::sync::Notify>) -> Router {
        Router::new()
            .route(
                "/decide",
                post(move |body: Bytes| {
                    let release = Arc::clone(&release);
                    async move {
                        release.notified().await;
                        body.len().to_string()
                    }
                }),
            )
            .route("/health", post(|| async { "ok" }))
            .layer(axum::middleware::from_fn(known))
            .layer(axum::middleware::from_fn(move |request, next| {
                charge(Arc::clone(&budget), request, next)
            }))
    }

    /// The boundary of a surface whose callers are all known.
    async fn known(request: http::Request<Body>, next: Next) -> Response {
        if Reservation::known(&request) {
            next.run(request).await
        } else {
            crate::gate::unavailable(OVERLOADED_BODIES, false)
        }
    }

    /// The bytes free now for the callers the surface knows.
    fn available(budget: &Budget) -> usize {
        budget.known.semaphore.available_permits()
    }

    fn declared(path: &str, bytes: usize) -> http::Request<Body> {
        http::Request::post(path)
            .header(http::header::CONTENT_LENGTH, bytes)
            .body(Body::from(vec![b'x'; bytes]))
            .expect("a request")
    }

    /// BUG-0056: a request declaring its length is charged it before its body is read and until
    /// its answer; past the budget it is refused `overloaded` at once, and the probes are exempt.
    #[tokio::test]
    async fn a_declared_body_is_charged_until_its_answer_and_refused_past_the_budget() {
        let budget = Budget::new("test", 1_000, 600, true, vec!["/health".to_owned()]);
        let release = Arc::new(tokio::sync::Notify::new());
        let mut router = surface(Arc::clone(&budget), Arc::clone(&release));

        let first = tokio::spawn(router.call(declared("/decide", 600)));
        while available(&budget) == 1_000 {
            tokio::task::yield_now().await;
        }
        assert_eq!(available(&budget), 400, "charged its declared length");

        let refused = router
            .call(declared("/decide", 500))
            .await
            .expect("an answer");
        assert_eq!(refused.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        let body = refused
            .into_body()
            .collect()
            .await
            .expect("read")
            .to_bytes();
        assert!(
            String::from_utf8_lossy(&body).contains(OVERLOADED_BODIES),
            "{}",
            String::from_utf8_lossy(&body)
        );
        let probe = router
            .call(declared("/health", 500))
            .await
            .expect("an answer");
        assert_eq!(probe.status(), http::StatusCode::OK, "the probe is exempt");

        release.notify_one();
        let answered = first.await.expect("joined").expect("an answer");
        assert_eq!(answered.status(), http::StatusCode::OK);
        assert_eq!(available(&budget), 1_000, "released with the answer");
    }

    /// BUG-0056: a body with no declared length is charged frame by frame, a frame past the
    /// budget waits for room, and everything is released with the answer.
    #[tokio::test]
    async fn an_undeclared_body_is_charged_frame_by_frame() {
        let budget = Budget::new("test", 100, 80, true, Vec::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let mut router = surface(Arc::clone(&budget), Arc::clone(&release));
        let undeclared = |bytes: usize| {
            http::Request::post("/decide")
                .body(Body::new(OneFrame(Some(Bytes::from(vec![b'y'; bytes])))))
                .expect("a request")
        };

        let first = tokio::spawn(router.call(undeclared(80)));
        while available(&budget) == 100 {
            tokio::task::yield_now().await;
        }
        assert_eq!(available(&budget), 20);
        let second = tokio::spawn(router.call(undeclared(50)));
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert!(!second.is_finished(), "its frame waits for room");
        release.notify_one();
        assert_eq!(
            first.await.expect("joined").expect("an answer").status(),
            http::StatusCode::OK
        );
        release.notify_one();
        let answered = second.await.expect("joined").expect("an answer");
        let body = answered
            .into_body()
            .collect()
            .await
            .expect("read")
            .to_bytes();
        assert_eq!(&body[..], b"50", "the whole body was read");
        assert_eq!(available(&budget), 100, "released with the answers");
    }

    /// A body of one frame, with no declared length.
    struct OneFrame(Option<Bytes>);

    impl http_body::Body for OneFrame {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _context: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
            Poll::Ready(self.0.take().map(|bytes| Ok(Frame::data(bytes))))
        }
    }

    /// The budget is never less than one body, for those the surface knows and for the others, who
    /// have a part of it, and all of it where nobody can be known.
    #[test]
    fn each_share_holds_one_body_at_least() {
        for (inflight, body, authenticates, known, unknown) in [
            (10, 600, true, 600, 600),
            (1_000, 600, true, 1_000, 600),
            (4_000, 600, true, 4_000, 1_000),
            (4_000, 600, false, 4_000, 4_000),
        ] {
            let budget = Budget::new("test", inflight, body, authenticates, Vec::new());
            assert_eq!(
                (budget.known.total, budget.unknown.total),
                (known, unknown),
                "{inflight} bytes, one body {body}, authenticates: {authenticates}"
            );
        }
    }

    /// What a test's subscriber is given, as text.
    #[derive(Clone, Default)]
    struct Captured(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Captured {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap_or_else(PoisonError::into_inner))
                .into_owned()
        }
    }

    /// req5 P9: a flood refused for want of request bytes in flight is said once when the surface
    /// starts refusing and once when it stops, with how many it refused, never once a request.
    #[tokio::test(flavor = "current_thread")]
    async fn a_flood_past_the_request_bytes_is_logged_once_at_its_start_and_once_at_its_end() {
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

        let budget = Budget::new("bytes", 1_000, 600, true, Vec::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let mut router = surface(Arc::clone(&budget), Arc::clone(&release));
        let first = tokio::spawn(router.call(declared("/decide", 600)));
        while available(&budget) == 1_000 {
            tokio::task::yield_now().await;
        }

        const FLOOD: usize = 200;
        for _ in 0..FLOOD {
            let refused = router
                .call(declared("/decide", 500))
                .await
                .expect("an answer");
            assert_eq!(refused.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        }
        release.notify_one();
        let answered = first.await.expect("joined").expect("an answer");
        assert_eq!(answered.status(), http::StatusCode::OK);

        // The end is said once the surface has refused nothing for the quiet time.
        let deadline = std::time::Instant::now() + permguard_core::shedding::QUIET * 10;
        while !logs.text().contains("surface.shed_ended") && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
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
        assert!(started[0].contains("surface=\"bytes\""), "{}", started[0]);
        assert!(
            started[0].contains("bound=\"request_bytes\""),
            "{}",
            started[0]
        );
        assert_eq!(ended.len(), 1, "said once at its end: {text}");
        assert!(
            ended[0].contains(&format!("shed={FLOOD}")),
            "with its count: {}",
            ended[0]
        );
        assert!(ended[0].contains("bound=\"request_bytes\""), "{}", ended[0]);
    }
}
