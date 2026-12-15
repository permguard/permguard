// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;
use crate::api::testing::{facade, reopen, scratch};
use crate::membership::tests::protocol::Side;
use crate::session::testing::space_token;

fn refused_with(refusal: Refusal) -> &'static str {
    match refusal {
        Refusal::Api(error) | Refusal::Conflict { error, .. } => error.code(),
        Refusal::Denied(denial) => denial.code(),
    }
}

/// A connection that showed `certificate`.
fn peer(certificate: Vec<u8>) -> PeerIdentity {
    PeerIdentity::new("CN=peer", Some("peer".to_owned()), "00", "01").with_chain(vec![certificate])
}

fn now() -> u64 {
    permguard_core::time::unix_now()
}

#[test]
fn a_listener_that_serves_no_peer_sessions_refuses_the_channel_and_says_why() {
    let api = facade("sessions-none");
    assert_eq!(
        api.peer_sessions(),
        PeerSessionsView {
            served: false,
            reason: Some("no_listener".to_owned())
        }
    );
    let c = Side::new("sessions-none-c", true);
    let refused = api
        .peer_responder(
            &space_token(
                c.host.data_space().identifier(),
                &c.coordinating().identifier,
                now() + 600,
            ),
            Some(&peer(c.host.server_certificate())),
            Some(&ChannelBinding::new([1; 32])),
        )
        .err()
        .expect("refused");
    assert_eq!(
        refused_with(refused),
        codes::host::PEER_SESSIONS_UNSERVEABLE
    );
}

/// SEC-047 (memberships), APIs: a session reaches the Control Plane space of this Host its token's
/// `aud` names, and a token for no space that coordinates here, another Control Plane's or a
/// Data Plane's, is refused `forbidden` before any space reads a frame; the connection is mutual
/// TLS 1.3 with a client certificate, and carries one exchange.
#[test]
fn sec_047_a_session_reaches_only_the_coordinating_space_its_token_is_for() {
    let root = scratch("sessions-served");
    let (mut api, _, _volume) = reopen(&root, Vec::new());
    let c = Side::new("sessions-served-c", true);
    let member = crate::membership::tests::Host::new("sessions-served-m");
    let certificate = member.certificate("data");
    api.peer_sessions = PeerSessions {
        report: PeerSessionsReport {
            served: true,
            reason: None,
        },
        context: Some(c.context.clone()),
        spaces: vec![c.coordinating().clone()],
    };
    let token = |audience: &permguard_core::identifier::Identifier| {
        space_token(member.data_space().identifier(), audience, now() + 600)
    };
    let ours = token(&c.coordinating().identifier);
    let binding = ChannelBinding::new([1; 32]);
    api.peer_responder(&ours, Some(&peer(certificate.clone())), Some(&binding))
        .map(|_| ())
        .expect("a responder for the space the token is for");
    // One exchange per connection.
    assert_eq!(
        refused_with(
            api.peer_responder(&ours, Some(&peer(certificate.clone())), Some(&binding))
                .err()
                .expect("a second session on one connection")
        ),
        codes::host::PEER_SESSIONS_UNSERVEABLE
    );
    for audience in [
        "permguard://localhost/global/local/control-plane/payments",
        "permguard://localhost/global/local/data-plane/local",
    ] {
        let other = token(&permguard_core::identifier::Identifier::parse(audience).expect("an id"));
        assert_eq!(
            refused_with(
                api.peer_responder(
                    &other,
                    Some(&peer(certificate.clone())),
                    Some(&ChannelBinding::new([2; 32])),
                )
                .err()
                .expect("no coordinating space of this Host")
            ),
            codes::common::FORBIDDEN,
            "{audience}"
        );
    }
    assert_eq!(
        refused_with(
            api.peer_responder(
                &permguard_core::authz::Actor::Anonymous,
                Some(&peer(certificate.clone())),
                Some(&ChannelBinding::new([3; 32])),
            )
            .err()
            .expect("no token")
        ),
        codes::common::UNAUTHENTICATED
    );
    for refused in [
        api.peer_responder(&ours, None, Some(&ChannelBinding::new([4; 32])))
            .err(),
        api.peer_responder(&ours, Some(&peer(certificate)), None)
            .err(),
    ] {
        assert_eq!(
            refused_with(refused.expect("refused")),
            codes::host::PEER_SESSIONS_UNSERVEABLE
        );
    }
    api.peer_sessions.context = None;
    assert_eq!(
        refused_with(
            api.peer_responder(
                &ours,
                Some(&peer(c.host.server_certificate())),
                Some(&ChannelBinding::new([5; 32]))
            )
            .err()
            .expect("refused")
        ),
        codes::host::IDENTITY_UNAVAILABLE
    );
}

#[test]
fn the_rest_session_routes_are_refused() {
    assert_eq!(
        refused_with(facade("sessions-rest").session_over_rest()),
        codes::host::PEER_SESSIONS_UNSERVEABLE
    );
}
