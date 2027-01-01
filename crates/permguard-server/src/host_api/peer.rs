// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The membership session, the coordinator's half (`req1-iam-community.md` Memberships): the
//! stream the Peer API listener serves for `permguard.host.v1.IdentityService/PeerChannel`. The
//! frames the member sends go to a [`Responder`] and its answers go back, until the session is
//! refused or the member closes.
//!
//! The member's half, how a member space reaches the Control Plane it follows, is the client
//! library's: a Host that only dials out links it and no listener. It is named here for the
//! server that composes both.
//!
//! # The Peer API's store pool
//!
//! What the responder does with a frame writes the membership store and appends the decisions
//! and audit records members ship, so each frame, and each abort, runs in the Peer API's store pool
//! (`req5-startup-and-lab-robustness.md`, P10), never on an async worker. A full pool answers the
//! frame `unavailable`, which a member takes as transient and asks again after its pause, and
//! ends the channel at whatever stage the session is: the frame was not read, so no answer to it
//! could follow, and the session's slot among its principal's is given back as when the member
//! closes. The shed is logged as a surface's shed is, not recorded on the trail.

use std::sync::{Arc, Mutex, PoisonError};

use tokio::sync::mpsc;
use tonic::Streaming;
use tonic::codegen::BoxStream;

use permguard_core::codes;
use permguard_host::blocking::{Blocking, Refused};
use permguard_host::session::{Frame, Responder};

pub use permguard_outbound::channel::{HANDSHAKE, IDLE, MAX_MESSAGE_BYTES, channel_path};
use permguard_outbound::channel::{QUEUE, Receiving, frame_of, refused, wire_of};
pub use permguard_outbound::peer::{Connection, PeerConnector, PeerError};

use super::v1;

/// The frames a stream of `receiver` yields, as a response body.
fn stream_of(
    receiver: mpsc::Receiver<Result<v1::PeerFrame, tonic::Status>>,
) -> BoxStream<v1::PeerFrame> {
    Box::pin(Receiving(receiver))
}

/// The responder a channel's frames are handed to, one at a time, on a thread of the pool.
type Shared = Arc<Mutex<Responder>>;

/// Runs `step` on the responder in `pool`: the frame's store calls on a thread of the pool, the
/// responder kept by the channel whether the pool ran it or not.
async fn in_pool<T: Send + 'static>(
    pool: &Blocking,
    responder: &Shared,
    step: impl FnOnce(&mut Responder) -> T + Send + 'static,
) -> Result<T, Refused> {
    let held = Arc::clone(responder);
    pool.run(&[], move || {
        step(&mut held.lock().unwrap_or_else(PoisonError::into_inner))
    })
    .await
}

/// The frame a channel the pool did not serve ends with: `unavailable`, logged as a shed, or
/// `internal` when the work did not finish.
fn shed(refused: Refused) -> v1::PeerFrame {
    let error = refused.refusal(super::PEER_COMPONENT);
    wire_of(Frame::Refusal {
        code: error.code().to_owned(),
    })
}

/// Ends a channel whose session was not established for `reason`, the refusal recorded in the
/// pool and sent; a full pool sends `unavailable`.
async fn aborted(
    pool: &Blocking,
    responder: &Shared,
    reason: &'static str,
    sender: &mpsc::Sender<Result<v1::PeerFrame, tonic::Status>>,
) {
    let frame = match in_pool(pool, responder, move |responder| responder.abort(reason)).await {
        Ok(refusal) => refused(&refusal),
        Err(refused) => shed(refused),
    };
    let _ = sender.send(Ok(frame)).await;
}

/// Serves one PeerChannel stream with `responder`, each frame handled in `pool`: the opening
/// bounded by [`HANDSHAKE`], the established session kept until the member closes. Any refusal
/// is sent as its code, then the stream ends.
pub(crate) fn respond(
    responder: Responder,
    mut inbound: Streaming<v1::PeerFrame>,
    pool: Blocking,
) -> BoxStream<v1::PeerFrame> {
    let (sender, receiver) = mpsc::channel(QUEUE);
    let responder: Shared = Arc::new(Mutex::new(responder));
    tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + HANDSHAKE;
        let established = |responder: &Shared| {
            responder
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .session()
                .is_some()
        };
        loop {
            // An answer that is gone, the listener's drain ended it (BUG-0222), ends the session
            // at once: the inbound stream is released and the connection can finish.
            let closed = sender.clone();
            let next = if established(&responder) {
                let read = tokio::select! {
                    () = closed.closed() => return,
                    read = tokio::time::timeout(IDLE, inbound.message()) => read,
                };
                match read {
                    Ok(next) => next,
                    Err(_) => {
                        tracing::info!(
                            event.name = "host.session_idle",
                            component = "host",
                            "a peer session stayed silent past its idle bound; the channel is closed"
                        );
                        return;
                    }
                }
            } else {
                let read = tokio::select! {
                    () = closed.closed() => return,
                    read = tokio::time::timeout_at(deadline, inbound.message()) => read,
                };
                match read {
                    Ok(next) => next,
                    Err(_) => {
                        aborted(&pool, &responder, "the opening took too long", &sender).await;
                        return;
                    }
                }
            };
            let frame = match next {
                Ok(Some(frame)) => frame,
                // The peer closed, or the connection went: nothing more to answer.
                Ok(None) | Err(_) => {
                    if !established(&responder) {
                        // Nobody reads an answer now: the refusal is recorded, and none is sent.
                        let _ = in_pool(&pool, &responder, |responder| {
                            responder.abort("the channel closed before the session was established")
                        })
                        .await;
                    }
                    return;
                }
            };
            let Some(frame) = frame_of(frame) else {
                aborted(&pool, &responder, "a frame carrying nothing", &sender).await;
                return;
            };
            let answered =
                match in_pool(&pool, &responder, move |responder| responder.receive(frame)).await {
                    Ok(answered) => answered,
                    Err(refused) => {
                        let _ = sender.send(Ok(shed(refused))).await;
                        return;
                    }
                };
            match answered {
                Ok(frames) => {
                    for frame in frames {
                        if sender.send(Ok(wire_of(frame))).await.is_err() {
                            return;
                        }
                    }
                }
                Err(refusal) => {
                    let _ = sender.send(Ok(refused(&refusal))).await;
                    return;
                }
            }
            // A task session that became a watch belongs to it from here (WP-4.4).
            let watch = responder
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take_watch();
            if let Some(watch) = watch {
                serve_watch(watch, &mut inbound, &sender).await;
                return;
            }
        }
    });
    stream_of(receiver)
}

/// Sends what `watch` yields until it ends: hints when queued, a heartbeat when quiet. Anything
/// the member sends, or its closing, ends the watch; a refusal is sent as its code.
async fn serve_watch(
    mut watch: Box<dyn permguard_host::session::Watching>,
    inbound: &mut Streaming<v1::PeerFrame>,
    sender: &mpsc::Sender<Result<v1::PeerFrame, tonic::Status>>,
) {
    let notify = Arc::new(tokio::sync::Notify::new());
    let waker = Arc::clone(&notify);
    watch.on_hint(Box::new(move || waker.notify_one()));
    loop {
        let frame = match watch.poll() {
            Ok(Some(frame)) => Some(frame),
            Ok(None) => {
                tokio::select! {
                    () = notify.notified() => None,
                    () = tokio::time::sleep(watch.interval()) => match watch.heartbeat() {
                        Ok(frame) => Some(frame),
                        Err(refusal) => {
                            let _ = sender.send(Ok(refused(&refusal))).await;
                            return;
                        }
                    },
                    // The answer is gone: the listener's drain ended it (BUG-0222).
                    () = sender.closed() => return,
                    // The session belongs to its watch: anything the member sends ends it, as
                    // the in-process session answers.
                    next = inbound.message() => {
                        if matches!(next, Ok(Some(_))) {
                            let _ = sender
                                .send(Ok(wire_of(Frame::Refusal {
                                    code: codes::common::INVALID_ARGUMENT.to_owned(),
                                })))
                                .await;
                        }
                        return;
                    }
                }
            }
            Err(refusal) => {
                let _ = sender.send(Ok(refused(&refusal))).await;
                return;
            }
        };
        if let Some(frame) = frame
            && sender.send(Ok(wire_of(Frame::Task(frame)))).await.is_err()
        {
            return;
        }
    }
}
