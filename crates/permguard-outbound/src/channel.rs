// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The PeerChannel between two Hosts, `permguard.membership.v1.PeerSessionService/PeerChannel`, as both of
//! its halves speak it: its path, its limits, and its frames between the session and the wire. Who
//! dials is `permguard_membership::dial`; who answers is the server.

use std::time::Duration;

use permguard_host::refusal::Refusal;
use permguard_host::session::Frame;
use tokio::sync::mpsc;

use permguard_contracts::membership::v1;
use permguard_contracts::membership::v1::peer_frame::Frame as Wire;

/// How long the opening may take: the connection, the `open` and the `proved` that answers it.
pub const HANDSHAKE: Duration = Duration::from_secs(60);
/// How long an established session may stay silent before the channel is closed: a stream nobody
/// speaks on is a stream held for nothing.
pub const IDLE: Duration = Duration::from_secs(15 * 60);
/// The largest message the PeerChannel decodes: a frame and its protobuf envelope.
pub const MAX_MESSAGE_BYTES: usize = permguard_host::session::record::MAX_FRAME_BYTES + 1024;

/// The HTTP/2 path of the PeerChannel, which the listener exempts from its cumulative body
/// limit.
pub fn channel_path() -> String {
    format!(
        "/{}/PeerChannel",
        permguard_core::domains::grpc::PEER_SESSION_SERVICE
    )
}
/// How many frames wait to be sent on one channel.
pub const QUEUE: usize = 8;

/// A frame as the session reads it; `None` for a frame that carries nothing.
pub fn frame_of(frame: v1::PeerFrame) -> Option<Frame> {
    Some(match frame.frame? {
        Wire::Open(bytes) => Frame::Open(bytes),
        Wire::Proved(bytes) => Frame::Proved(bytes),
        Wire::Task(bytes) => Frame::Task(bytes),
        Wire::Refusal(refusal) => Frame::Refusal { code: refusal.code },
    })
}

/// A frame as the wire carries it.
pub fn wire_of(frame: Frame) -> v1::PeerFrame {
    v1::PeerFrame {
        frame: Some(match frame {
            Frame::Open(bytes) => Wire::Open(bytes),
            Frame::Proved(bytes) => Wire::Proved(bytes),
            Frame::Task(bytes) => Wire::Task(bytes),
            Frame::Refusal { code } => Wire::Refusal(v1::PeerRefusal { code }),
        }),
    }
}

/// What a channel's receiver yields, as a stream: the response body of the served half, the
/// request body of the member's.
pub struct Receiving<T>(pub mpsc::Receiver<T>);

impl<T> futures_core::Stream for Receiving<T> {
    type Item = T;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<T>> {
        self.0.poll_recv(context)
    }
}

/// A refusal as the wire carries it: its code, and nothing else of it.
pub fn refused(refusal: &Refusal) -> v1::PeerFrame {
    wire_of(Frame::Refusal {
        code: refusal.code.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_channel_path_names_the_peer_session_service_method() {
        assert_eq!(
            channel_path(),
            format!(
                "/{}/PeerChannel",
                permguard_core::domains::grpc::PEER_SESSION_SERVICE
            )
        );
        const { assert!(MAX_MESSAGE_BYTES > permguard_host::session::record::MAX_FRAME_BYTES) };
    }
}
