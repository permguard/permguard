// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use permguard_host_core::operations::host::PeerSessionsView;
use std::sync::Arc;

use super::*;
use crate::api::members::testing::{facade, host_mut, reopen};
use crate::api::testing::scratch;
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
        api.host.peer_sessions(),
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
    host_mut(&mut api).peer_sessions = permguard_core::PeerSessionsReport {
        served: true,
        reason: None,
    };
    api.sessions = PeerSessions {
        context: Some(c.context.clone()),
        spaces: vec![c.coordinating().clone()],
    };
    let token = |audience: &permguard_core::identifier::PermguardId| {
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
        "permguard://cluster.local/global/local-region/platform/control-plane/payments",
        "permguard://cluster.local/global/local-region/platform/data-plane/local",
    ] {
        let other =
            token(&permguard_core::identifier::PermguardId::parse(audience).expect("an id"));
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
    api.sessions.context = None;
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

/// What a test counts of the sessions refused: each refusal by its code, and the saturations.
#[derive(Debug, Default)]
struct Counted {
    refused: std::sync::Mutex<Vec<String>>,
    saturated: std::sync::atomic::AtomicU64,
}

impl permguard_core::Recorder for Counted {
    fn record(
        &self,
        metric: &permguard_core::metrics::Metric,
        labels: &[permguard_core::Label<'_>],
        _value: f64,
    ) {
        if metric.name() == bounds::SATURATION.name() {
            self.saturated
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        if metric.name() == crate::session::SESSIONS.name() {
            self.refused.lock().expect("held").extend(
                labels
                    .iter()
                    .filter(|(name, _)| *name == permguard_core::metrics::labels::REASON)
                    .map(|(_, value)| (*value).to_owned()),
            );
        }
    }

    fn snapshot(&self) -> Vec<permguard_core::Sample> {
        Vec::new()
    }
}

/// A Host serving the coordinating space of `c`, its peer sessions bounded at `per_principal` a
/// principal and `capacity` in all, counting into `counted`.
fn bounded(
    tag: &str,
    c: &Side,
    per_principal: u32,
    capacity: u32,
    counted: &Arc<Counted>,
) -> (MembershipsApi, permguard_host_core::storage::volume::Volume) {
    let root = scratch(tag);
    let (mut api, _, volume) = reopen(&root, Vec::new());
    host_mut(&mut api).peer_sessions = permguard_core::PeerSessionsReport {
        served: true,
        reason: None,
    };
    api.sessions = PeerSessions {
        context: Some(Context {
            metrics: permguard_core::metrics::Metrics::new(
                Arc::clone(counted) as Arc<dyn permguard_core::Recorder>
            ),
            ..c.context.clone()
        }),
        spaces: vec![c.coordinating().clone()],
    };
    api.session_bounds = Arc::new(bounds::SessionBounds::new(per_principal, capacity));
    (api, volume)
}

/// SEC-009: no principal holds unbounded sessions: past its share a principal's next session is
/// refused `principal_bound_exceeded`, recorded and counted, before any frame is read; a session
/// that ends gives its place back.
#[test]
fn sec_009_a_principal_holds_at_most_its_share_of_the_sessions() {
    let c = Side::new("sessions-share-c", true);
    let counted = Arc::new(Counted::default());
    let (api, _volume) = bounded("sessions-share", &c, 2, 10, &counted);
    let member = crate::membership::tests::Host::new("sessions-share-m");
    let token = space_token(
        member.data_space().identifier(),
        &c.coordinating().identifier,
        now() + 600,
    );
    let principal = token.principal().expect("a principal").to_string();
    let open = |n: u8| {
        api.peer_responder(
            &token,
            Some(&peer(member.certificate("data"))),
            Some(&ChannelBinding::new([n; 32])),
        )
    };
    let first = open(1).map_err(refused_with).expect("first");
    let _second = open(2).map_err(refused_with).expect("second");
    assert_eq!(api.session_bounds.held_by(&principal), 2);
    assert_eq!(
        refused_with(open(3).err().expect("past its share")),
        codes::host::PRINCIPAL_BOUND_EXCEEDED
    );
    assert_eq!(
        counted.refused.lock().expect("held").as_slice(),
        [codes::host::PRINCIPAL_BOUND_EXCEEDED],
        "recorded and counted by its code"
    );
    drop(first);
    assert_eq!(api.session_bounds.held_by(&principal), 1, "given back");
    open(4)
        .map_err(refused_with)
        .expect("its place given back, admitted again");
}

/// SEC-014: one principal never spends another's share of the sessions: a principal at its share
/// leaves another's places open; once every principal together holds the Host's capacity, the next
/// session is refused `unavailable`, and the refusal is counted, never silent.
#[test]
fn sec_014_one_principal_never_spends_anothers_share_of_sessions_and_saturation_is_counted() {
    let c = Side::new("sessions-saturation-c", true);
    let counted = Arc::new(Counted::default());
    let (api, _volume) = bounded("sessions-saturation", &c, 2, 3, &counted);
    let member = crate::membership::tests::Host::new("sessions-saturation-m");
    // Three principals, three Data Planes' identifiers.
    let members: Vec<permguard_core::identifier::PermguardId> = ["dp-a", "dp-b", "dp-c"]
        .iter()
        .map(|name| {
            permguard_core::identifier::PermguardId::parse(&format!(
                "permguard://cluster.local/global/local-region/platform/data-plane/{name}"
            ))
            .expect("an identifier")
        })
        .collect();
    let mut binding = 0u8;
    let mut open = |subject: &permguard_core::identifier::PermguardId| {
        binding += 1;
        api.peer_responder(
            &space_token(subject, &c.coordinating().identifier, now() + 600),
            Some(&peer(member.certificate("data"))),
            Some(&ChannelBinding::new([binding; 32])),
        )
    };
    // A holds its whole share; its next is refused, and B's session still opens.
    let _a1 = open(&members[0]).map_err(refused_with).expect("a");
    let _a2 = open(&members[0]).map_err(refused_with).expect("a");
    assert_eq!(
        refused_with(open(&members[0]).err().expect("past a's share")),
        codes::host::PRINCIPAL_BOUND_EXCEEDED
    );
    let b1 = open(&members[1])
        .map_err(refused_with)
        .expect("b, beside a full share of a");
    assert_eq!(
        counted.saturated.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    // The capacity is held: C, below its share, is refused and the refusal counted.
    assert_eq!(
        refused_with(open(&members[2]).err().expect("saturated")),
        codes::common::UNAVAILABLE
    );
    assert_eq!(
        counted.saturated.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    assert_eq!(
        counted.refused.lock().expect("held").as_slice(),
        [
            codes::host::PRINCIPAL_BOUND_EXCEEDED,
            codes::common::UNAVAILABLE
        ]
    );
    // B's session ends: its place is free again, and C's session opens.
    drop(b1);
    open(&members[2])
        .map_err(refused_with)
        .expect("a place given back");
}

#[test]
fn the_rest_session_routes_are_refused() {
    assert_eq!(
        refused_with(facade("sessions-rest").session_over_rest()),
        codes::host::PEER_SESSIONS_UNSERVEABLE
    );
}
