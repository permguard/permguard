// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Membership sessions between in-process Hosts over loopback mutual TLS 1.3
//! (`req1-iam-community.md` Memberships, Transport, Who the server is): each Host's Peer API
//! serves its Control Plane's space by its credential, and a member space reaches it with its
//! own token, the server proved by its credential and its first-contact proof as the Control
//! Plane the space follows; nothing is pinned.

#![allow(clippy::expect_used)]

#[path = "support/peer.rs"]
mod peer;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use permguard_core::assurance::AssuranceProfile;
use permguard_core::{Health, PeerSessionsReport, codes};
use permguard_host::api::sessions::PeerSessions;
use permguard_host::api::{Assurance, Composition, Effective, HostApi};
use permguard_host::authz::Authorization;
use permguard_host::membership::member::{Connector as _, Target};
use permguard_host::session::record::Operation;
use permguard_host::session::{Context, Frame};
use permguard_host_core::storage::volume::Volume;
use permguard_server::host_api::peer::Connection;
use permguard_transport::Surface;

use peer::members::{self, Trusted};
use peer::{
    DecisionProducer, Registers, SERVED, Side, admin, decisions, embedded_connector, granted,
    registered, scratch, side, streaming_side, streaming_side_at,
};

/// `member`'s join at `coordinator`'s Control Plane, which its Data Plane follows, as its Host
/// makes it at start, its space registered there first: the membership made under `grant`.
async fn join_under(
    coordinator: &Side,
    member: &Side,
    grant: &permguard_host::api::members::GrantView,
) -> permguard_host::api::members::MemberView {
    registered(member, coordinator);
    member
        .api
        .join_followed(member.data.plane_id())
        .await
        .expect("joined")
        .into_iter()
        .find(|view| view.grant_id == grant.grant_id)
        .expect("a membership under the grant")
}

/// A membership session opened by hand from `member` to `coordinator`'s Control Plane, with
/// `bearer` as its token: the connection the member's client makes, its server proved by its
/// credential as that Control Plane.
async fn connection(member: &Side, coordinator: &Side, bearer: Option<&str>) -> Connection {
    opening(member, coordinator, bearer)
        .await
        .expect("the channel opens")
}

/// [`connection`], or why it did not open.
async fn opening(
    member: &Side,
    coordinator: &Side,
    bearer: Option<&str>,
) -> Result<Connection, permguard_server::host_api::peer::PeerError> {
    use permguard_host::authz::server::UnderPublished;

    let tls = rustls::ClientConfig::builder_with_provider(permguard_tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .expect("TLS 1.3")
        .dangerous()
        .with_custom_certificate_verifier(permguard_tls::TrustedServer::new(Arc::new(
            UnderPublished::new(
                member.trusted.trust(),
                coordinator.control.identifier().clone(),
            ),
        )))
        .with_client_auth_cert(
            permguard_transport::load_certificates(&member.data_credential.certificate)
                .expect("the certificate"),
            permguard_transport::load_key(&member.data_credential.key).expect("the key"),
        )
        .expect("a client configuration");
    Connection::open(
        coordinator.listener.address(),
        rustls::pki_types::ServerName::try_from("localhost").expect("a name"),
        &tls,
        bearer,
    )
    .await
}

/// The frames the coordinator answers to `frames`, until it has answered them all.
async fn exchange(connection: &mut Connection, frames: Vec<Frame>, answers: usize) -> Vec<Frame> {
    for frame in frames {
        connection.send(frame).await.expect("sent");
    }
    let mut received = Vec::new();
    while received.len() < answers {
        match tokio::time::timeout(Duration::from_secs(10), connection.receive())
            .await
            .expect("an answer in time")
            .expect("readable")
        {
            Some(frame) => received.push(frame),
            None => break,
        }
    }
    received
}

/// A side running a Control Plane and a Data Plane with no membership task of its own.
fn contracts() -> permguard_host::membership::contracts::Contracts {
    use permguard_host::membership::record::{Role, TaskType};

    permguard_host::membership::contracts::testing::acting([
        (TaskType::DECISIONS_SHIP, Role::Coordinator),
        (TaskType::DECISIONS_SHIP, Role::Member),
    ])
}

/// Two Hosts over loopback mutual TLS, both ways: each one's Host proves the other's Control
/// Plane with a `prove` session, its own token toward it, and learns the Host identity the
/// proof binds to that identifier; nothing is pinned or kept.
#[tokio::test]
async fn two_hosts_prove_each_others_control_plane_over_loopback_mutual_tls_both_ways() {
    let root = scratch("both-ways");
    let trusted = Trusted::new();
    let a = side(
        &root.join("a"),
        &trusted,
        "a",
        "host.operations",
        contracts(),
        None,
    )
    .await;
    let b = side(
        &root.join("b"),
        &trusted,
        "b",
        "host.operations",
        contracts(),
        None,
    )
    .await;
    for (from, to) in [(&a, &b), (&b, &a)] {
        let proved = from
            .peer_connector()
            .prove(to.target(None))
            .await
            .expect("proved");
        assert_eq!(proved.identifier, *to.control.identifier());
        assert_eq!(proved.host_id, to.host.identity.host_id());
        assert_eq!(
            proved.first_fingerprint,
            to.host.identity.first_fingerprint()
        );
    }
    for side in [a, b] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// req5 P10: a coordinator's peer handlers make their store calls in the Peer API's store pool, never
/// on an async worker. With the pool full, a session's first frame is answered at once
/// `unavailable`, which a member takes as transient, and the channel ends; once the pool has room
/// again, the next session is served through it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_peers_pool_answers_a_frame_unavailable_and_the_next_session_is_served() {
    let root = scratch("peers-pool");
    let trusted = Trusted::new();
    let mut coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        contracts(),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        "host.operations",
        contracts(),
        None,
    )
    .await;
    let pool = permguard_host::blocking::Blocking::store(
        permguard_host::blocking::Store::PeerApi,
        1,
        permguard_core::Metrics::none(),
    );
    coordinator
        .listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
    coordinator.listener = members::peer_api_in(
        Arc::clone(&coordinator.api),
        &trusted,
        &coordinator.control_credential,
        "127.0.0.1:0",
        pool.clone(),
    )
    .await;

    // Another session's store call, behind a slow store, holds the pool's one thread.
    let (release, held) = std::sync::mpsc::channel::<()>();
    let occupying = {
        let pool = pool.clone();
        tokio::spawn(async move {
            pool.run(&[], move || {
                held.recv().ok();
            })
            .await
        })
    };
    for _ in 0..200 {
        if pool.in_flight() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(pool.in_flight(), 1, "the slow call holds the pool");

    let started = std::time::Instant::now();
    match member
        .peer_connector()
        .prove(coordinator.target(None))
        .await
    {
        Err(refusal) => assert_eq!(
            refusal.code,
            codes::common::UNAVAILABLE,
            "{}",
            refusal.reason
        ),
        Ok(_) => panic!("a session was served past the pool's bound"),
    }
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "answered at once, never queued: {:?}",
        started.elapsed()
    );

    drop(release);
    occupying.await.expect("joins").expect("it ran");
    let proved = member
        .peer_connector()
        .prove(coordinator.target(None))
        .await
        .expect("served once the pool has room");
    assert_eq!(proved.identifier, *coordinator.control.identifier());
    assert_eq!(pool.in_flight(), 0, "every slot is given back");
    for side in [coordinator, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// H-11, in the session on tokens: a coordinator's proof answers the challenge its own session
/// opened with, on the connection that showed its credential; the same proof is refused for
/// another session's challenge, and a session carries one exchange.
#[tokio::test]
async fn a_proof_answers_only_the_challenge_of_the_session_it_was_given_on() {
    let root = scratch("challenge");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        contracts(),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        contracts(),
        Some(&coordinator),
    )
    .await;
    registered(&member, &coordinator);
    let token = trusted.token(
        &member.data_credential,
        coordinator.control.identifier(),
        members::TOKEN_LIFETIME,
    );
    let identifier = coordinator.control.identifier().clone();
    let trust =
        permguard_host::authz::server::UnderPublished::new(trusted.trust(), identifier.clone());
    let opened = |connection: &Connection| connection.server().to_vec();

    let mut first = connection(&member, &coordinator, Some(&token)).await;
    let (challenge, open) = permguard_host::session::open_frame(
        Operation::Membership,
        Some("0198f2aa-0000-7000-8000-000000000044".to_owned()),
        None,
        AssuranceProfile::Production,
    )
    .expect("an opening");
    let Some(Frame::Proved(proved)) = exchange(&mut first, vec![open.clone()], 1).await.pop()
    else {
        panic!("the coordinator proves its Control Plane");
    };
    let server = opened(&first);
    let now = permguard_core::time::unix_now();
    let (peer, _) = permguard_host::session::check_proved(
        &proved,
        &challenge,
        &identifier,
        &server,
        &trust,
        now,
    )
    .expect("the proof of this session");
    assert_eq!(peer.host_id, coordinator.host.identity.host_id());

    // A second session's challenge: the first proof answers none but its own.
    let mut second = connection(&member, &coordinator, Some(&token)).await;
    let (other, open_again) = permguard_host::session::open_frame(
        Operation::Membership,
        Some("0198f2aa-0000-7000-8000-000000000044".to_owned()),
        None,
        AssuranceProfile::Production,
    )
    .expect("an opening");
    assert_ne!(other, challenge);
    assert!(matches!(
        exchange(&mut second, vec![open_again], 1).await.as_slice(),
        [Frame::Proved(_)]
    ));
    let refused = permguard_host::session::check_proved(
        &proved,
        &other,
        &identifier,
        &opened(&second),
        &trust,
        now,
    )
    .expect_err("another session's challenge");
    assert_eq!(refused.code, codes::host::SESSION_REFUSED);

    // One exchange per connection: a second opening on an established session ends it.
    assert_eq!(
        exchange(&mut first, vec![open], 1).await,
        vec![Frame::Refusal {
            code: codes::host::SESSION_REFUSED.to_owned()
        }]
    );
    drop((first, second));
    coordinator
        .listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
}

/// SEC-047 (memberships), member half: a member refuses a coordinator whose credential names
/// another identifier than the Control Plane its space follows, at the handshake, before its
/// token is sent; and one whose credential is the right one but whose first-contact proof names
/// another, before its request is sent. Neither is passed over for the next endpoint.
#[tokio::test]
async fn sec_047_a_member_refuses_a_coordinator_whose_credential_or_proof_names_another_identifier()
{
    let root = scratch("sec-047-member");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        contracts(),
        None,
    )
    .await;
    let other = side(
        &root.join("other"),
        &trusted,
        "other",
        "host.operations",
        contracts(),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        contracts(),
        Some(&coordinator),
    )
    .await;
    registered(&member, &coordinator);

    // Another Control Plane's listener at the address: its credential proves `other`.
    let elsewhere = Target {
        address: other.peer_url(),
        ..coordinator.target(Some(member.data.plane_id()))
    };
    let refused = member
        .peer_connector()
        .prove(elsewhere)
        .await
        .expect_err("another Control Plane's credential");
    assert_eq!(
        refused.code,
        codes::host::SESSION_REFUSED,
        "{}",
        refused.reason
    );
    assert!(
        refused.reason.contains("did not prove the coordinator"),
        "{}",
        refused.reason
    );

    // The right credential at the handshake, and a proof signed for another Control Plane: a
    // Host whose Peer API shows `coordinator`'s credential and proves with `other`'s.
    let lying = peer_api_of(
        &root.join("lying"),
        &coordinator,
        proving_as(&coordinator, &other),
    )
    .await;
    let refused = member
        .peer_connector()
        .prove(Target {
            address: format!("https://localhost:{}", lying.address().port()),
            ..coordinator.target(None)
        })
        .await
        .expect_err("a proof of another identifier");
    assert_eq!(
        refused.code,
        codes::host::SESSION_REFUSED,
        "{}",
        refused.reason
    );
    assert!(
        refused
            .reason
            .contains(&format!("the proof names `{}`", other.control.identifier())),
        "{}",
        refused.reason
    );
    lying.stop(Duration::from_secs(5)).await.expect("stops");
    for side in [coordinator, other, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// A Peer API in front of `shown`'s Host, its Control Plane's credential shown and its
/// sessions answered as `sessions` says, its facade otherwise composed of nothing: a replay
/// journal of its own at `root`.
async fn peer_api_of(root: &Path, shown: &Side, sessions: PeerSessions) -> Surface {
    let volume = Volume::claim(root, AssuranceProfile::Development).expect("claimed");
    let (replay, _) = permguard_host::api::replay::files::FileReplay::open(
        &volume,
        permguard_core::time::unix_now(),
    )
    .expect("the replay");
    let api = Arc::new(HostApi::new(Composition {
        authorization: Arc::new(Authorization::closed()),
        replay: permguard_host::api::Replay::new(Arc::new(replay)),
        keys: Arc::clone(&shown.keys),
        health: Health::new(),
        assurance: Assurance::of(
            &permguard_core::assurance::Assurance::new(AssuranceProfile::Production, [])
                .report(&[]),
        ),
        effective: Effective {
            revision: 0,
            settings: Vec::new(),
            public_grants: Vec::new(),
        },
        trail: "test".to_owned(),
        mutations: None,
        identity: Some(Arc::clone(&shown.host.identity)),
        time: Arc::clone(&shown.host.time),
        peer_sessions: sessions,
        listeners: Vec::new(),
        audit: None,
        memberships: Vec::new(),
    }));
    let listener = members::peer_api(
        api,
        &shown.trusted,
        &shown.control_credential,
        "127.0.0.1:0",
    )
    .await;
    drop(volume);
    listener
}

/// The sessions `side` serves, its Control Plane proving with `proving`'s credential: what a
/// coordinator that relays another's proof would answer.
fn proving_as(side: &Side, proving: &Side) -> PeerSessions {
    let mut space = side.coordinating.clone();
    space.credential = proving.control_credential.signing();
    PeerSessions {
        report: SERVED,
        context: Some(Context {
            time: Arc::clone(&side.host.time),
            audit: None,
            metrics: permguard_core::Metrics::none(),
        }),
        spaces: vec![space],
    }
}

/// A Host without a Peer API listener serves no peer session: the channel is refused with the
/// unserveable code before any frame is read, and said as the endpoint's.
#[tokio::test]
async fn a_listener_that_serves_no_peer_sessions_refuses_the_channel() {
    let root = scratch("disabled");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        contracts(),
        None,
    )
    .await;
    let listener = peer_api_of(
        &root.join("disabled"),
        &coordinator,
        PeerSessions {
            report: PeerSessionsReport {
                served: false,
                reason: Some(PeerSessionsReport::NO_LISTENER),
            },
            ..proving_as(&coordinator, &coordinator)
        },
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        contracts(),
        Some(&coordinator),
    )
    .await;
    let refused = member
        .peer_connector()
        .prove(Target {
            address: format!("https://localhost:{}", listener.address().port()),
            ..coordinator.target(None)
        })
        .await
        .expect_err("no peer sessions served");
    assert_eq!(
        refused.code,
        codes::host::PEER_SESSIONS_UNSERVEABLE,
        "{}",
        refused.reason
    );
    listener.stop(Duration::from_secs(5)).await.expect("stops");
}

/// The channel is long-lived: the listener's cumulative body limit (1 MiB by default) does not
/// end it, each frame being bounded on its own: a frame past the body limit reaches the
/// established session, which answers it.
#[tokio::test]
async fn an_established_channel_carries_more_than_the_body_limit_frame_by_frame() {
    let root = scratch("long-lived");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        contracts(),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        contracts(),
        Some(&coordinator),
    )
    .await;
    registered(&member, &coordinator);
    let token = trusted.token(
        &member.data_credential,
        coordinator.control.identifier(),
        members::TOKEN_LIFETIME,
    );
    let mut connection = connection(&member, &coordinator, Some(&token)).await;
    let (_, open) = permguard_host::session::open_frame(
        Operation::Task,
        Some("0198f2aa-0000-7000-8000-000000000044".to_owned()),
        Some("decisions".to_owned()),
        AssuranceProfile::Production,
    )
    .expect("an opening");
    assert!(matches!(
        exchange(&mut connection, vec![open], 1).await.as_slice(),
        [Frame::Proved(_)]
    ));
    // Each frame past the body limit reaches the session: what no lease request is, and no
    // membership names, is refused by the session, never cut by the listener.
    let answered = exchange(&mut connection, vec![Frame::Task(vec![7; 400 * 1024])], 1).await;
    assert!(
        matches!(answered.as_slice(), [Frame::Refusal { code }] if code != codes::host::PEER_SESSIONS_UNSERVEABLE),
        "{answered:?}"
    );
    drop(connection);
    coordinator
        .listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
}

/// SEC-008 (memberships), on the wire: a session's token is asked again at every frame; once the
/// Authority Plane revokes it, the next frame ends the channel `unauthenticated`, and a session
/// opened with it is refused before any frame is read.
#[tokio::test]
async fn sec_008_a_session_whose_token_is_revoked_is_ended_at_its_next_frame() {
    let root = scratch("sec-008");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        contracts(),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        contracts(),
        Some(&coordinator),
    )
    .await;
    registered(&member, &coordinator);
    let token = trusted.token(
        &member.data_credential,
        coordinator.control.identifier(),
        members::TOKEN_LIFETIME,
    );
    let index = permguard_host_core::token::claims_of(&token).expect("claims")["status"]
        ["status_list"]["idx"]
        .as_u64()
        .expect("its list index");
    let mut connection = connection(&member, &coordinator, Some(&token)).await;
    let (_, open) = permguard_host::session::open_frame(
        Operation::Membership,
        Some("0198f2aa-0000-7000-8000-000000000044".to_owned()),
        None,
        AssuranceProfile::Production,
    )
    .expect("an opening");
    assert!(matches!(
        exchange(&mut connection, vec![open.clone()], 1)
            .await
            .as_slice(),
        [Frame::Proved(_)]
    ));
    trusted.authority.revoke(index);
    assert_eq!(
        exchange(&mut connection, vec![Frame::Task(b"a request".to_vec())], 1).await,
        vec![Frame::Refusal {
            code: codes::common::UNAUTHENTICATED.to_owned()
        }],
        "the next frame meets the revocation"
    );
    // A new session with the revoked token is refused by the listener, before any space reads
    // its frames.
    match opening(&member, &coordinator, Some(&token)).await {
        Err(permguard_server::host_api::peer::PeerError::Refused(refusal)) => {
            assert_eq!(
                refusal.code,
                codes::common::UNAUTHENTICATED,
                "{}",
                refusal.reason
            );
        }
        Ok(_) => panic!("a revoked token opened a session"),
        Err(other) => panic!("refused for another reason: {other:?}"),
    }
    coordinator
        .listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
}

/// WP-28.7: a member reaches its coordinator at the endpoints its configuration names besides
/// the address its membership holds. An endpoint that cannot connect, an instance that stopped,
/// passes to the next, where the coordinator proves the pinned identity; another Host at an
/// endpoint is refused, never passed over; none reachable is said.
#[tokio::test]
async fn a_member_reaches_its_coordinator_at_the_next_endpoint_when_one_cannot_connect() {
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("endpoints");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )]),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;
    let stranger = side(
        &root.join("stranger"),
        &trusted,
        "stranger",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )]),
        None,
    )
    .await;
    // Ports nothing listens on, reserved for this test: instances that stopped.
    let stopped = || {
        format!(
            "https://localhost:{}",
            permguard_conformance::ports::free_port().expect("a free loopback port")
        )
    };
    let (first, second) = (stopped(), stopped());
    let live = coordinator.peer_url();
    let elsewhere = stranger.peer_url();
    let connector = |endpoints: &[&str]| {
        let named: Vec<permguard_core::peer::CoordinatorEndpoints> = (!endpoints.is_empty())
            .then(|| {
                format!(
                    "{} {}",
                    coordinator.host.identity.host_id().hyphenated(),
                    endpoints.join(" ")
                )
                .parse()
                .expect("the coordinator's endpoints")
            })
            .into_iter()
            .collect();
        member.peer_connector().with_endpoints(&named)
    };
    let target = |address: &str| Target {
        address: address.to_owned(),
        ..coordinator.target(None)
    };

    // The address a membership holds, alone, where the instance stopped: unreachable.
    let alone = connector(&[])
        .prove(target(&first))
        .await
        .expect_err("nothing listens");
    assert_eq!(alone.code, permguard_core::codes::common::UNAVAILABLE);
    // Named with the live instance: the session opens on the next, which proves the Control
    // Plane.
    let failing_over = connector(&[&first, &live]);
    for _ in 0..2 {
        let proved = failing_over
            .prove(target(&first))
            .await
            .expect("proved at the next endpoint");
        assert_eq!(proved.host_id, coordinator.host.identity.host_id());
        assert_eq!(
            proved.first_fingerprint,
            coordinator.host.identity.first_fingerprint()
        );
    }
    // Another Control Plane at an endpoint answers for itself, and its credential refuses it:
    // never passed over, and said as the endpoint's, not as the coordinator's answer (BUG-0436).
    let refused = connector(&[&elsewhere, &live])
        .prove(target(&elsewhere))
        .await
        .expect_err("another Control Plane than the one followed");
    assert_ne!(refused.code, permguard_core::codes::common::UNAVAILABLE);
    assert!(
        refused.reason.starts_with(&format!(
            "the endpoint `{elsewhere}` did not prove the coordinator `{}`",
            coordinator.control.identifier()
        )),
        "{}",
        refused.reason
    );
    // The coordinator itself, proved, answers for itself: nothing is said of its endpoint.
    let proved = connector(&[&live])
        .prove(target(&live))
        .await
        .expect("the coordinator proves its Control Plane");
    assert_eq!(proved.host_id, coordinator.host.identity.host_id());
    // None that connects: said, with how many were tried.
    let none = connector(&[&first, &second])
        .prove(target(&first))
        .await
        .expect_err("none reachable");
    assert_eq!(none.code, permguard_core::codes::common::UNAVAILABLE);
    assert!(
        none.reason
            .contains("none of the coordinator's 2 endpoints could be reached"),
        "{}",
        none.reason
    );
}

fn code(refusal: &permguard_core::Refusal) -> &str {
    refusal.error().expect("a domain refusal").code()
}

/// Two Hosts over loopback mutual TLS (WP-4.1): the member joins the Control Plane its Data
/// Plane follows on a session carrying its space's token, inside the grant there; the
/// coordinator approves, suspends and revokes, and every manifest
/// reaches the member on a sync, verified against the coordinator its join proved.
#[tokio::test]
async fn a_member_joins_a_coordinator_over_mutual_tls_and_follows_its_manifests() {
    use permguard_host::api::members::{
        ApproveMember, ChangeMember, PlanMemberRevoke, RunMemberRevoke, SyncMembership,
    };
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("membership");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )]),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;

    let grant = granted(&coordinator, "plane/data/*", vec![decisions()]).await;
    let joined = join_under(&coordinator, &member, &grant).await;
    assert_eq!(
        (joined.status.as_str(), joined.role.as_str()),
        ("pending", "member")
    );
    let id = joined.membership_id.clone();
    let pending = coordinator.api.member(&admin(), &id).expect("enrolled");
    assert_eq!(
        (pending.status.as_str(), pending.role.as_str()),
        ("pending", "coordinator")
    );
    assert_eq!(pending.member.host_id, member.host.identity.host_id());

    // A join made again answers the membership held under the grant.
    let again = join_under(&coordinator, &member, &grant).await;
    assert_eq!(again.membership_id, id);
    let stranger = side(
        &root.join("stranger"),
        &trusted,
        "stranger",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;
    // Another Data Plane under the grant's prefix joins with its own token: a membership of its
    // own, never the first's.
    let other = join_under(&coordinator, &stranger, &grant).await;
    assert_ne!(other.membership_id, id);
    assert_eq!(other.member.host_id, stranger.host.identity.host_id());

    // Pending on the member until the coordinator decides.
    let synced = member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("s0".to_owned()),
            },
        )
        .await
        .expect("synced");
    assert_eq!((synced.status.as_str(), synced.epoch), ("pending", 0));

    let approved = coordinator
        .api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    let synced = member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("s1".to_owned()),
            },
        )
        .await
        .expect("synced");
    assert_eq!((synced.status.as_str(), synced.epoch), ("active", 1));
    assert_eq!(synced.manifest.as_deref(), Some(approved.manifest.as_str()));

    let suspended = coordinator
        .api
        .suspend_member(
            &admin(),
            &id,
            ChangeMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("suspend".to_owned()),
                expected_revision: approved.answer.revision,
                reason: Some("maintenance".to_owned()),
            },
        )
        .await
        .expect("suspended");
    let planned = coordinator
        .api
        .plan_member_revoke(
            &admin(),
            &id,
            PlanMemberRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed("plan".to_owned()),
                reason: "decommissioned".to_owned(),
                expected_revision: Some(suspended.answer.revision),
            },
        )
        .await
        .expect("planned");
    coordinator
        .api
        .run_member_revoke(
            &admin(),
            &id,
            RunMemberRevoke {
                idempotency: permguard_core::idempotency::Idempotency::keyed("run".to_owned()),
                receipt: planned.receipt,
            },
        )
        .await
        .expect("revoked");
    // Both successors in one sync, each the exact successor of the last.
    let synced = member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("s2".to_owned()),
            },
        )
        .await
        .expect("synced");
    assert_eq!((synced.status.as_str(), synced.epoch), ("revoked", 3));

    for side in [coordinator, member, stranger] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// A normal identity reset on the member (WP-4.1): the coordinator, reached over mutual TLS,
/// revokes the membership and its revoked manifest is the member's receipt; nothing is orphaned.
#[tokio::test]
async fn a_members_normal_reset_is_acknowledged_by_its_coordinator() {
    use permguard_host::api::members::ApproveMember;
    use permguard_host::api::reset::{PlanIdentityReset, RunIdentityReset};
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("member-reset");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )]),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;
    let grant = granted(&coordinator, "plane/data/*", vec![decisions()]).await;
    let joined = join_under(&coordinator, &member, &grant).await;
    let id = joined.membership_id;
    let revision = coordinator
        .api
        .member(&admin(), &id)
        .expect("read")
        .revision;
    coordinator
        .api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");

    member
        .api
        .sync_membership(
            &admin(),
            &id,
            permguard_host::api::members::SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("sync".to_owned()),
            },
        )
        .await
        .expect("synced");
    // A session the member holds open across the reset (WP-4.9).
    let membership_id = only_membership(&coordinator);
    let mut live = acting(&member)
        .open(&membership_id)
        .await
        .expect("a lease before the reset");
    assert_eq!(
        live.send("before", b"x".to_vec()).await.expect("answered"),
        b"echo:x"
    );

    let old = member.host.identity.host_id();
    let planned = member
        .api
        .plan_identity_reset(
            &admin(),
            PlanIdentityReset {
                idempotency: permguard_core::idempotency::Idempotency::keyed("plan".to_owned()),
                mode: "normal".to_owned(),
                reason: "a drill".to_owned(),
            },
        )
        .await
        .expect("planned");
    assert_eq!(planned.memberships.len(), 1);
    assert_eq!(planned.memberships[0].step, "revoke_remote");
    let done = member
        .api
        .run_identity_reset(
            &admin(),
            RunIdentityReset {
                idempotency: permguard_core::idempotency::Idempotency::keyed("run".to_owned()),
                receipt: planned.receipt,
            },
        )
        .await
        .expect("reset");
    assert!(done.orphaned.is_empty(), "the coordinator acknowledged");
    assert_eq!(done.ended.len(), 1);
    assert_eq!(
        (done.ended[0].role.as_str(), done.ended[0].status.as_str()),
        ("member", "revoked")
    );
    assert!(done.ended[0].manifest.is_some(), "the receipt is kept");
    assert_eq!(done.old_host_id, old);
    assert_ne!(done.host_id, old);
    assert_eq!(
        coordinator.api.member(&admin(), &id).expect("read").status,
        "revoked"
    );
    // The member's rings retired with its identity: their public records kept.
    let kept = std::fs::read_dir(root.join("member/spaces"))
        .expect("the spaces")
        .flatten()
        .filter_map(|space| {
            std::fs::read_dir(
                space
                    .path()
                    .join(format!("keys/retired/{}", old.hyphenated())),
            )
            .ok()
        })
        .flatten()
        .flatten()
        .any(|ring| {
            ring.file_name().to_string_lossy().ends_with(".data.attest")
                && ring.path().join("public").is_dir()
        });
    assert!(kept, "the Data Plane space's attest set is kept retired");
    // Recorded on both sides (WP-4.9): the coordinator's revocation, the member's reset.
    assert!(security_actions(&coordinator).contains(&"host.membership.revoked".to_owned()));
    assert!(security_actions(&member).contains(&"host.identity.reset".to_owned()));
    // The session open across the reset ends at its next frame: the membership is revoked.
    assert!(
        live.send("after", b"x".to_vec()).await.is_err(),
        "a live session outlived the revocation"
    );
    drop(live);
    let mut waited = 0;
    while !coordinator.tasks.live.of(&membership_id).is_empty() {
        assert!(waited < 100, "the coordinator kept the old session");
        tokio::time::sleep(Duration::from_millis(50)).await;
        waited += 1;
    }
    // The old membership is usable nowhere: the coordinator holds its revocation and takes no
    // task session for it (WP-4.9).
    assert!(
        acting(&member).open_task_now(&membership_id).await.is_err(),
        "no task session on a revoked membership"
    );
    assert!(coordinator.tasks.live.of(&membership_id).is_empty());

    // Restarted, the member serves its new identity and carries nothing of the old one over.
    member.stop().await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;
    assert_eq!(member.host.identity.host_id(), done.host_id);
    assert_eq!(member.host.identity.first_fingerprint(), done.fingerprint);
    let held = member
        .api
        .members(&admin(), None, None, None)
        .expect("listed")
        .members;
    assert_eq!(held.len(), 1, "the old membership, kept as evidence");
    assert_eq!(
        (held[0].membership_id.as_str(), held[0].status.as_str()),
        (id.as_str(), "revoked")
    );
    assert_eq!(held[0].member.host_id, old, "it names the old identity");
    assert!(
        member.tasks.live.of(&membership_id).is_empty() && held[0].last_session_at.is_none(),
        "no session under it"
    );
    // The grant admits the new identity too: its join makes a new membership, pending.
    let rejoined = join_under(&coordinator, &member, &grant).await;
    assert_ne!(rejoined.membership_id, id);
    let enrolled = coordinator
        .api
        .member(&admin(), &rejoined.membership_id)
        .expect("read");
    assert_eq!(enrolled.status, "pending");
    assert_eq!(enrolled.member.host_id, done.host_id);
    assert!(enrolled.manifest.is_none(), "no authority before approval");

    for side in [coordinator, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// The actions of `side`'s security trail on the Host, as its volume holds them.
fn security_actions(side: &Side) -> Vec<String> {
    security_records(side)
        .into_iter()
        .map(|record| record.action)
        .collect()
}

/// `side`'s security trail on the Host, as its volume holds it.
fn security_records(side: &Side) -> Vec<permguard_host::audit::record::AuditRecord> {
    use permguard_host::audit::{Class, Engine, HOST, Stamp, query::Query};
    let engine = Engine::open(
        &side.host.volume,
        Stamp {
            host_id: side.host.identity.host_id(),
            boot_id: side.host.identity.boot_id(),
            build: "test".to_owned(),
            config_revision: permguard_host::audit::config_revision(std::iter::empty()),
        },
        Arc::clone(&side.host.time),
        None,
    )
    .expect("the audit engine opens");
    engine
        .read(
            Class::Security,
            HOST,
            &Query {
                limit: Some(permguard_host::audit::query::MAX_LIMIT),
                ..Query::default()
            },
        )
        .expect("read")
        .records
}

/// The one membership `side` holds.
fn only_membership(side: &Side) -> [u8; 16] {
    let held = side.members.memberships();
    assert_eq!(held.len(), 1, "one membership");
    held[0].0
}

/// The member side of `side`, acting with its own store, identity, rings and peer client.
struct Acting<'a> {
    side: &'a Side,
    contracts: permguard_host::membership::contracts::Contracts,
}

fn acting(side: &Side) -> Acting<'_> {
    use permguard_host::membership::record::{Role, TaskType};
    Acting {
        side,
        contracts: permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
    }
}

impl Acting<'_> {
    async fn open_task_now(
        &self,
        membership_id: &[u8; 16],
    ) -> Result<(), permguard_host::membership::MembershipError> {
        self.open(membership_id).await.map(drop)
    }

    async fn open(
        &self,
        membership_id: &[u8; 16],
    ) -> Result<
        permguard_host::membership::member::MemberTask,
        permguard_host::membership::MembershipError,
    > {
        let member = permguard_host::membership::member::Member {
            space: &self.side.data,
            store: &self.side.members,
            mutations: self.side.mutations.as_ref(),
            identity: &self.side.host.identity,
            contracts: &self.contracts,
            connector: self.side.connector.as_deref().expect("a peer client"),
            declared_assurance: AssuranceProfile::Production,
            time: &self.side.host.time,
            shipping: None,
        };
        member
            .open_task(
                permguard_host::operations::journal::Initiator::System("test".to_owned()),
                membership_id,
                "decisions",
                "plane/data/tenant/platform/profile/native/zone/z1",
                Vec::new(),
            )
            .await
    }
}

/// A coordinator and a member joined, approved and synced over mutual TLS: the membership id.
async fn approved_pair(coordinator: &Side, member: &Side) -> String {
    use permguard_host::api::members::{ApproveMember, SyncMembership};

    let grant = granted(coordinator, "plane/data/*", vec![decisions()]).await;
    let id = join_under(coordinator, member, &grant).await.membership_id;
    let pending = coordinator.api.member(&admin(), &id).expect("enrolled");
    coordinator
        .api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("sync".to_owned()),
            },
        )
        .await
        .expect("synced");
    id
}

/// Memberships, step 2 and the Example (`billing-dp-01` joins its Control Plane): a Data Plane's
/// Host joins at start, with its space's token, the Control Plane `dataPlane.control` names, and
/// gets one membership under each grant there that admits it: none before a grant, none at a
/// Control Plane it does not follow; pending under a manual grant until approved, active at once
/// under an automatic one within its limit; every instance under the prefix its own membership,
/// and none past `max_instances`; a grant revoked revokes the memberships under it.
#[tokio::test]
async fn a_data_plane_joins_its_control_plane_at_start_inside_a_grant() {
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("join-at-start");
    let trusted = Trusted::new();
    let coordinating = || {
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )])
    };
    let following = || {
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )])
    };
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        coordinating(),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        following(),
        Some(&coordinator),
    )
    .await;
    registered(&member, &coordinator);
    async fn joins(
        side: &Side,
    ) -> Result<Vec<permguard_host::api::members::MemberView>, permguard_core::Refusal> {
        side.api.join_followed(side.data.plane_id()).await
    }
    // No grant yet: the join answers nothing, and nothing reaches the coordinator.
    assert!(joins(&member).await.expect("answered").is_empty());
    assert!(!member.api.holds_a_membership_as_member());
    // A Data Plane that follows no Control Plane joins none.
    let unfollowing = side(
        &root.join("unfollowing"),
        &trusted,
        "unfollowing",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        following(),
        None,
    )
    .await;
    let refused = joins(&unfollowing)
        .await
        .expect_err("no Control Plane followed");
    assert_eq!(
        code(&refused),
        codes::common::INVALID_ARGUMENT,
        "{refused:?}"
    );
    assert!(unfollowing.api.following().is_empty());

    // A manual grant: the join is pending, the approval the coordinator's.
    let grant = granted(&coordinator, "plane/data/*", vec![decisions()]).await;
    let joined = joins(&member).await.expect("joined").remove(0);
    assert_eq!(
        (joined.status.as_str(), joined.grant_id.as_str()),
        ("pending", grant.grant_id.as_str())
    );
    assert!(member.api.holds_a_membership_as_member());
    let pending = coordinator
        .api
        .member(&admin(), &joined.membership_id)
        .expect("the coordinator holds it");
    assert_eq!(
        pending.status, "pending",
        "the approval is the coordinator's"
    );
    // Joined again, the same membership.
    let again = joins(&member).await.expect("joined again");
    assert_eq!(again.len(), 1);
    assert_eq!(again[0].membership_id, joined.membership_id);
    coordinator
        .api
        .approve_member(
            &admin(),
            &joined.membership_id,
            permguard_host::api::members::ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    assert_eq!(
        member
            .api
            .sync_joined(&joined.membership_id)
            .await
            .expect("synced")
            .status,
        "active",
        "the member reads its approval by itself"
    );

    // The manual grant revoked, its membership with it; then an automatic grant, its limit one
    // join and its instances two: the first instance active at once, the second pending for an
    // operator, a third refused.
    let revoked = coordinator
        .api
        .change_grant(
            &admin(),
            &grant.grant_id,
            permguard_host::membership::grants::GrantChange::Revoke,
            permguard_host::api::members::ChangeGrant {
                idempotency: permguard_core::idempotency::Idempotency::none(),
                expected_revision: Some(grant.revision),
            },
        )
        .await
        .expect("revoked");
    assert_eq!(revoked.memberships_affected, 1);
    assert_eq!(
        coordinator
            .api
            .member(&admin(), &joined.membership_id)
            .expect("held")
            .status,
        "revoked",
        "its membership revoked with it"
    );
    let automatic = coordinator
        .api
        .create_grant(
            &admin(),
            permguard_host::api::members::CreateGrant {
                idempotency: permguard_core::idempotency::Idempotency::none(),
                parent: None,
                prefix: "permguard://cluster.local/global/local-region/platform/data-plane/"
                    .to_owned(),
                selector: "plane/data/tenant/platform/*".to_owned(),
                tasks: vec![permguard_host::api::members::TaskView {
                    task_id: "decisions-application".to_owned(),
                    selector: "plane/data/tenant/platform/*".to_owned(),
                    ..decisions()
                }],
                approval: "automatic".to_owned(),
                auto_approve_limit: Some(1),
                max_instances: Some(2),
                max_depth: None,
                expires: Some("2099-01-01T00:00:00Z".to_owned()),
                min_assurance: None,
            },
        )
        .await
        .expect("granted")
        .grant;
    let mut instances = Vec::new();
    for stem in ["second", "third", "fourth"] {
        let instance = side(
            &root.join(stem),
            &trusted,
            stem,
            permguard_host::keys::ring::testing::DATA_ATTEST,
            following(),
            Some(&coordinator),
        )
        .await;
        registered(&instance, &coordinator);
        instances.push(instance);
    }
    let under = |views: Vec<permguard_host::api::members::MemberView>| {
        views
            .into_iter()
            .find(|view| view.grant_id == automatic.grant_id)
            .expect("a membership under the automatic grant")
    };
    let first = under(joins(&instances[0]).await.expect("joined"));
    assert_eq!(
        coordinator
            .api
            .member(&admin(), &first.membership_id)
            .expect("held")
            .status,
        "active",
        "approved at once inside the grant's limit"
    );
    assert_eq!(
        instances[0]
            .api
            .sync_joined(&first.membership_id)
            .await
            .expect("synced")
            .status,
        "active"
    );
    let second = under(joins(&instances[1]).await.expect("joined"));
    assert_eq!(
        coordinator
            .api
            .member(&admin(), &second.membership_id)
            .expect("held")
            .status,
        "pending",
        "past the limit, an operator approves"
    );
    let third = joins(&instances[2])
        .await
        .expect_err("past `max_instances` no grant admits it");
    assert_eq!(
        code(&third),
        permguard_core::codes::iam::GRANT_OUTSIDE_LINEAGE,
        "{third:?}"
    );
}

/// WP-4.9: while a reset is under way, the member opens no task session and the coordinator
/// accepts none, each with its own refusal; lifted, both serve again.
#[tokio::test]
async fn a_reset_under_way_neither_opens_nor_accepts_a_task_session() {
    use permguard_host::membership::MembershipError;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("reset-fence");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )]),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;
    approved_pair(&coordinator, &member).await;
    let membership_id = only_membership(&coordinator);
    let acting = acting(&member);
    acting
        .open_task_now(&membership_id)
        .await
        .expect("a lease before any reset");

    coordinator.members.fence().expect("fenced");
    match acting.open_task_now(&membership_id).await {
        // The member is told the code; the coordinator's reason stays in its own log.
        Err(MembershipError::Remote { code, reason }) => {
            assert_eq!(code, codes::common::UNAVAILABLE, "{reason}");
        }
        other => panic!("the coordinator under a reset accepted a session: {other:?}"),
    }
    assert!(coordinator.tasks.live.of(&membership_id).is_empty());
    coordinator.members.unfence();
    acting
        .open_task_now(&membership_id)
        .await
        .expect("a lease once the coordinator's fence is lifted");

    member.members.fence().expect("fenced");
    match acting.open_task_now(&membership_id).await {
        Err(MembershipError::Invalid(reason)) => {
            assert!(reason.contains("identity reset"), "{reason}");
        }
        other => panic!("the member under a reset opened a session: {other:?}"),
    }
    member.members.unfence();
    acting
        .open_task_now(&membership_id)
        .await
        .expect("a lease once the member's fence is lifted");

    for side in [coordinator, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// WP-4.9: a coordinator nobody reaches refuses a normal reset, the fence lifted and the identity
/// unchanged; an emergency reset orphans the membership and names that coordinator, which still
/// holds it active until it is revoked out of band.
#[tokio::test]
async fn an_unreachable_coordinator_refuses_a_normal_reset_and_is_named_by_an_emergency_one() {
    use permguard_host::api::reset::{PlanIdentityReset, RunIdentityReset};
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("reset-orphan");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )]),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;
    let id = approved_pair(&coordinator, &member).await;
    let address = coordinator.peer_url();
    coordinator
        .listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");

    let plan = |request_id: &str, mode: &str| PlanIdentityReset {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        mode: mode.to_owned(),
        reason: "a drill".to_owned(),
    };
    let planned = member
        .api
        .plan_identity_reset(&admin(), plan("plan-1", "normal"))
        .await
        .expect("planned");
    let refused = member
        .api
        .run_identity_reset(
            &admin(),
            RunIdentityReset {
                idempotency: permguard_core::idempotency::Idempotency::keyed("run-1".to_owned()),
                receipt: planned.receipt,
            },
        )
        .await
        .expect_err("the coordinator is unreachable");
    assert_eq!(
        code(&refused),
        codes::host::IDENTITY_RESET_INCOMPLETE,
        "{refused:?}"
    );
    assert!(!member.host.identity.is_retired(), "the identity unchanged");
    assert!(!member.members.is_fenced(), "the fence lifted");

    let planned = member
        .api
        .plan_identity_reset(&admin(), plan("plan-2", "emergency"))
        .await
        .expect("planned");
    let done = member
        .api
        .run_identity_reset(
            &admin(),
            RunIdentityReset {
                idempotency: permguard_core::idempotency::Idempotency::keyed("run-2".to_owned()),
                receipt: planned.receipt,
            },
        )
        .await
        .expect("reset");
    assert!(done.ended.is_empty(), "nothing acknowledged");
    assert_eq!(done.orphaned.len(), 1);
    assert_eq!(done.orphaned[0].membership_id, id);
    assert_eq!(
        done.orphaned[0].coordinator.host_id,
        coordinator.host.identity.host_id()
    );
    assert_eq!(done.orphaned[0].address.as_deref(), Some(address.as_str()));
    assert_eq!(
        member.api.member(&admin(), &id).expect("read").status,
        "orphaned"
    );
    // The coordinator never heard of it: revoked out of band, by the operator the report names.
    assert_eq!(
        coordinator.api.member(&admin(), &id).expect("read").status,
        "active"
    );
    member
        .listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
}

/// WP-4.3: over mutual TLS the member opens a task session to its coordinator, verifies the lease
/// bound to that connection, exchanges a message; the coordinator lists the session with the
/// member's boot id and drops it with the connection.
#[tokio::test]
async fn a_member_opens_a_task_session_over_mutual_tls_and_the_coordinator_lists_it() {
    use permguard_host::api::members::{ApproveMember, SyncMembership};
    use permguard_host::membership::member::Member;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("task-session");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )]),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;
    let grant = granted(&coordinator, "plane/data/*", vec![decisions()]).await;
    let id = join_under(&coordinator, &member, &grant)
        .await
        .membership_id;
    let pending = coordinator.api.member(&admin(), &id).expect("enrolled");
    coordinator
        .api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("sync".to_owned()),
            },
        )
        .await
        .expect("synced");

    let contracts = permguard_host::membership::contracts::testing::acting([(
        TaskType::DECISIONS_SHIP,
        Role::Member,
    )]);
    let acting = Member {
        space: &member.data,
        store: &member.members,
        mutations: member.mutations.as_ref(),
        identity: &member.host.identity,
        contracts: &contracts,
        connector: member.connector.as_deref().expect("a peer client"),
        declared_assurance: AssuranceProfile::Production,
        time: &member.host.time,
        shipping: None,
    };
    let membership_id = coordinator
        .members
        .memberships()
        .into_iter()
        .map(|(id, _)| id)
        .next()
        .expect("one membership");
    let zone = permguard_core::authz::Resource::zone(
        "data",
        permguard_core::identifier::Tenant::Platform,
        permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
    );
    let mut task = acting
        .open_task(
            permguard_host::operations::journal::Initiator::System("test".to_owned()),
            &membership_id,
            "decisions",
            &zone.to_string(),
            Vec::new(),
        )
        .await
        .expect("a lease over mutual TLS");
    assert_eq!(task.lease.member_boot_id, member.host.identity.boot_id());
    assert_eq!(
        task.lease.coordinator_boot_id,
        coordinator.host.identity.boot_id()
    );
    assert_eq!(
        task.send("r-1", b"over tls".to_vec())
            .await
            .expect("answered"),
        b"echo:over tls"
    );
    // Frame after frame on the one connection, together past the listener's body limit.
    for round in 0..4 {
        let body = vec![7_u8; 400 * 1024];
        let answer = task
            .send(&format!("big-{round}"), body.clone())
            .await
            .expect("answered");
        assert_eq!(answer.len(), body.len() + 5);
    }
    let listed = coordinator
        .api
        .member_sessions(&admin(), &id)
        .expect("listed")
        .sessions;
    assert_eq!(listed.len(), 1);
    let hex: String = member
        .host
        .identity
        .boot_id()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    assert_eq!(listed[0].member_boot_id, hex);
    assert_eq!(listed[0].task_id, "decisions");
    // The connection closed, the coordinator drops the session.
    drop(task);
    let mut waited = 0;
    while !coordinator.tasks.live.of(&membership_id).is_empty() {
        assert!(
            waited < 100,
            "the session was not dropped with its connection"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
        waited += 1;
    }

    // A watch on its own session (WP-4.4): a hint the coordinator publishes is pushed to the
    // member over the same connection, and a quiet watch heartbeats.
    let mut watching = acting
        .open_task(
            permguard_host::operations::journal::Initiator::System("test".to_owned()),
            &membership_id,
            "decisions",
            &zone.to_string(),
            Vec::new(),
        )
        .await
        .expect("a second lease");
    watching
        .watch(vec![("l1".to_owned(), 1)])
        .await
        .expect("watching");
    let hint = permguard_host::membership::record::WatchHint {
        key: "l1".to_owned(),
        head: "head-2".to_owned(),
        counter: 2,
    };
    coordinator
        .tasks
        .hub
        .publish(TaskType::DECISIONS_SHIP, &zone, &hint);
    let event = watching.next_event().await.expect("pushed");
    assert_eq!(event.hints, vec![hint]);
    let quiet = watching.next_event().await.expect("a heartbeat");
    assert!(quiet.hints.is_empty());
    // The session belongs to its watch: a message on it is refused over the wire too.
    match watching.send("r-late", b"late".to_vec()).await {
        Err(permguard_host::membership::MembershipError::Remote { code, .. }) => {
            assert_eq!(code, permguard_core::codes::common::INVALID_ARGUMENT);
        }
        other => panic!("refused, not {other:?}"),
    }
    let _ = (&coordinator.listener, &member.listener);
}

/// `req1-iam-community.md` Who the server is: a member proves the Control Plane it follows under
/// the published Identity Sources as the Host holds them at each connection: once they no longer
/// admit it, the next connection of the same client is refused at the handshake,
/// with no restart, and said as the endpoint's.
#[tokio::test]
async fn a_member_refuses_a_coordinator_its_published_identity_sources_no_longer_admit() {
    let root = scratch("unadmitted-coordinator");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        contracts(),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        contracts(),
        Some(&coordinator),
    )
    .await;
    let connector = member.peer_connector();
    connector
        .prove(coordinator.target(None))
        .await
        .expect("proved under the published Identity Sources");

    // The Authority Plane publishes no Identity Source that vouches for the Control Plane any more.
    trusted
        .authority
        .publish_identity_sources(3, permguard_core::time::unix_now(), Vec::new());
    let refused = connector
        .prove(coordinator.target(None))
        .await
        .expect_err("no published Identity Source vouches for the coordinator");
    assert_eq!(
        refused.code,
        codes::host::SESSION_REFUSED,
        "{}",
        refused.reason
    );
    assert!(
        refused.reason.contains("did not prove the coordinator"),
        "{}",
        refused.reason
    );
    for side in [coordinator, member] {
        side.stop().await;
    }
}

/// WP-2.11 Part 2 step 3: an enrolled member whose credential then expires cannot establish a
/// task session; its credential valid again, it can. The member's client takes the
/// credential on disk at every session and asks no token with one past its dates
/// (`req1-iam-community.md` Run a Plane with its credential: certificate expired); a revocation
/// is the Authority Plane's, by the authority's CRL at `/token`: no listener holds a list.
#[tokio::test]
async fn an_expired_member_cannot_open_a_task_session() {
    use permguard_host::api::members::{ApproveMember, SyncMembership};
    use permguard_host::membership::MembershipError;
    use permguard_host::membership::member::Member;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("expired-member");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )]),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;
    let grant = granted(&coordinator, "plane/data/*", vec![decisions()]).await;
    let id = join_under(&coordinator, &member, &grant)
        .await
        .membership_id;
    let pending = coordinator.api.member(&admin(), &id).expect("enrolled");
    coordinator
        .api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("sync".to_owned()),
            },
        )
        .await
        .expect("synced");
    let contracts = permguard_host::membership::contracts::testing::acting([(
        TaskType::DECISIONS_SHIP,
        Role::Member,
    )]);
    let acting = Member {
        space: &member.data,
        store: &member.members,
        mutations: member.mutations.as_ref(),
        identity: &member.host.identity,
        contracts: &contracts,
        connector: member.connector.as_deref().expect("a peer client"),
        declared_assurance: AssuranceProfile::Production,
        time: &member.host.time,
        shipping: None,
    };
    let membership_id = coordinator
        .members
        .memberships()
        .into_iter()
        .map(|(id, _)| id)
        .next()
        .expect("one membership");
    let open = || {
        acting.open_task(
            permguard_host::operations::journal::Initiator::System("test".to_owned()),
            &membership_id,
            "decisions",
            "plane/data/tenant/platform/profile/native/zone/z1",
            Vec::new(),
        )
    };
    drop(open().await.expect("a lease under a valid certificate"));
    let wait_closed = || async {
        let mut waited = 0;
        while !coordinator.tasks.live.of(&membership_id).is_empty() {
            assert!(waited < 100, "the session was not dropped");
            tokio::time::sleep(Duration::from_millis(50)).await;
            waited += 1;
        }
    };
    wait_closed().await;

    // The Data Plane's credential past its dates: no token is asked with it and no connection
    // shows it, its own fault, before any connection; the coordinator holds no session.
    let credential = &member.data_credential;
    let held = (
        std::fs::read(&credential.certificate).expect("the certificate"),
        std::fs::read(&credential.key).expect("the key"),
    );
    let mut expired = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    expired.subject_alt_names = vec![rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(credential.identifier.to_string()).expect("a URI"),
    )];
    expired.not_before = rcgen::date_time_ymd(2020, 1, 1);
    expired.not_after = rcgen::date_time_ymd(2021, 1, 1);
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    std::fs::write(
        &credential.certificate,
        expired.self_signed(&key).expect("signed").pem(),
    )
    .expect("written");
    std::fs::write(&credential.key, key.serialize_pem()).expect("written");
    match open().await {
        Err(MembershipError::Remote { code, reason }) => {
            assert_eq!(code, codes::host::PEER_CLIENT_UNCONFIGURED, "{reason}");
            assert!(reason.contains("expired"), "{reason}");
        }
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a task session was established"),
    }
    assert!(
        coordinator.tasks.live.of(&membership_id).is_empty(),
        "the coordinator holds no session"
    );
    // Material this Host cannot read is its own fault: the same code, before any connection.
    std::fs::write(&credential.certificate, &held.0).expect("written");
    std::fs::write(&credential.key, "not a key").expect("written");
    match open().await {
        Err(MembershipError::Remote { code, .. }) => {
            assert_eq!(code, codes::host::PEER_CLIENT_UNCONFIGURED);
        }
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("a task session without a usable key"),
    }
    std::fs::write(&credential.key, &held.1).expect("written");
    drop(open().await.expect("valid again, a lease"));
    wait_closed().await;

    let _ = (&coordinator.listener, &member.listener);
}

/// One decision record of the log, the marker of its stream: what the producer appends.
fn decision_record(seq: u64) -> serde_json::Value {
    serde_json::json!({
        "v": 1,
        "kind": "marker",
        "stream": { "id": "plane", "instance": "drain-f28" },
        "seq": seq,
        "prev": format!("sha256:{}", "0".repeat(64)),
        "at": "2026-10-15T10:00:00Z",
        "pdp": { "version": "0.1.0", "engines": { "cedar": "4.4.0" } },
        "commitments": { "alg": "HMAC-SHA256", "key_version": "v1" },
        "sampling": { "permits": "1.0" }
    })
}

/// Whether `side`'s Host is `degraded: evidence`.
fn evidence_degraded(side: &Side) -> bool {
    side.api
        .status(&admin())
        .expect("the status")
        .degraded
        .iter()
        .any(|degraded| degraded.capability == "evidence")
}

/// Iteration 04, `1-architecture/6` Shipping: with the shipper running, a record appended on a
/// member reaches its coordinator in the round its append wakes, after the linger, never at a
/// later round a retry or a pass runs: no round leaves anything behind; records appended later
/// ride the session kept open.
#[tokio::test]
async fn a_members_append_reaches_its_coordinator_within_the_linger_not_at_a_pass() {
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("continuous");
    let trusted = Trusted::new();
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )]),
        None,
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;
    let id = approved_pair(&coordinator, &member).await;
    let membership_id = only_membership(&coordinator);
    let epoch = member.api.member(&admin(), &id).expect("read").epoch;
    let resource = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
        permguard_core::identifier::LedgerId::from_bytes([0x0b; 16]),
    );
    let producer = member.producer.clone().expect("a producer");
    let run = producer
        .open_run(
            &resource,
            Some(permguard_stream::engine::Fence {
                membership_id,
                task_id: "decisions".to_owned(),
                epoch,
            }),
        )
        .expect("the run opens")
        .run_id;
    member
        .api
        .register_subscriptions()
        .expect("the subscriptions are kept");
    let rounds = Arc::new(permguard_std::metrics::Registry::new());
    let _shipping = tokio::spawn(
        permguard_server::shipping::drive_observed(
            Arc::clone(&member.api),
            Duration::from_millis(50),
            Some(permguard_server::shipping::Observing {
                health: permguard_core::Health::new(),
                metrics: permguard_core::Metrics::new(Arc::clone(&rounds) as _),
                objective: None,
            }),
        )
        .expect("the member ships"),
    );
    // The rounds the shipper ran, by outcome: `ok` shipped and left nothing behind.
    let ran = |outcome: &str| -> f64 {
        permguard_core::metrics::Recorder::snapshot(rounds.as_ref())
            .into_iter()
            .filter(|sample| {
                sample.metric.name() == permguard_server::shipping::SHIP_ROUNDS.name()
                    && sample.labels.iter().any(|(_, value)| value == outcome)
            })
            .map(|sample| match sample.reading {
                permguard_core::metrics::Reading::Value(value) => value,
                permguard_core::metrics::Reading::Distribution { .. } => 0.0,
            })
            .sum()
    };
    for (n, through) in [(1_u64, 1_u64), (5, 6), (1, 7)] {
        let shipped_before = ran("ok");
        for seq in through - n + 1..=through {
            producer
                .append(&resource, &decision_record(seq))
                .expect("appended");
        }
        let started = std::time::Instant::now();
        while producer_acked(&producer, &resource, &run) < through {
            assert!(
                started.elapsed() < Duration::from_secs(10),
                "record {through} not acknowledged after {:?}",
                started.elapsed()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // Delivered by the rounds the appends woke, and no round was left behind for a retry to
        // finish, whatever the machine's load made a round take.
        assert!(
            ran("ok") > shipped_before,
            "records through {through}: shipped by a round an append woke"
        );
        assert_eq!(
            (ran("partial"), ran("deferred")),
            (0.0, 0.0),
            "records through {through}: no round left anything behind"
        );
    }
    assert!(!member.api.shipping_behind().expect("read"));
    assert_eq!(
        member.api.ship_sessions_open(),
        1,
        "one session kept for the stream"
    );
}

/// What a coordinator does once its member's identity rotated (BUG-0442).
#[derive(Clone, Copy)]
enum CoordinatorAfter {
    /// Rotates its own identity, its rings maintained.
    Rotates,
    /// Restarts on its volume, at the address its member reaches.
    Restarts,
}

/// BUG-0442: once a member's identity rotates, the key maintenance binds its rings' sets again
/// under the new identity. The coordinator verifies a batch with the keys the member's
/// registrations registered, so the member's registering pass enrolls the rotated identity and
/// the next record ships. The coordinator rotating its own identity needs no revision: the member
/// verifies what it signs under the sets the next session's proof presents, bound by the rotated
/// identity, and what it appends next is acknowledged.
#[tokio::test]
async fn a_member_keeps_shipping_after_its_rotation_and_then_its_coordinators() {
    ships_across_rotations(CoordinatorAfter::Rotates).await;
}

/// BUG-0442: the member's rotation registered, the coordinator restarting on its volume changes
/// nothing of it: what the member appends next is acknowledged.
#[tokio::test]
async fn a_member_keeps_shipping_after_its_rotation_and_its_coordinators_restart() {
    ships_across_rotations(CoordinatorAfter::Restarts).await;
}

/// A member ships, rotates its identity and ships again, then its coordinator does as `after`
/// says and the member ships a third record.
async fn ships_across_rotations(after: CoordinatorAfter) {
    use permguard_host::api::identity::RotateIdentity;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch(match after {
        CoordinatorAfter::Rotates => "rotations",
        CoordinatorAfter::Restarts => "rotation-restart",
    });
    let trusted = Trusted::new();
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )]),
        None,
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;
    let id = approved_pair(&coordinator, &member).await;
    let membership_id = only_membership(&coordinator);
    let epoch = member.api.member(&admin(), &id).expect("read").epoch;
    let resource = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
        permguard_core::identifier::LedgerId::from_bytes([0x0b; 16]),
    );
    let producer = member.producer.clone().expect("a producer");
    producer
        .open_run(
            &resource,
            Some(permguard_stream::engine::Fence {
                membership_id,
                task_id: "decisions".to_owned(),
                epoch,
            }),
        )
        .expect("the run opens");
    member
        .api
        .register_subscriptions()
        .expect("the subscriptions are kept");
    let _shipping = tokio::spawn(
        permguard_server::shipping::drive(Arc::clone(&member.api), Duration::from_millis(50))
            .expect("the member ships"),
    );
    let append = |seq: u64| {
        producer
            .append(&resource, &decision_record(seq))
            .expect("appended");
    };
    // Every run the stream produced, a run fenced at a later membership epoch included, is
    // acknowledged through its last record, and together they hold `through` records.
    let acked = |through: u64| {
        let producer = Arc::clone(&producer);
        let resource = resource.clone();
        async move {
            let started = std::time::Instant::now();
            loop {
                let runs = producer.produced_runs(&resource).expect("the runs");
                let held: u64 = runs.iter().map(|produced| produced.last_seq).sum();
                if held == through
                    && runs.iter().all(|produced| {
                        producer_acked(&producer, &resource, &produced.run) == produced.last_seq
                    })
                {
                    break;
                }
                assert!(
                    started.elapsed() < Duration::from_secs(15),
                    "record {through} not acknowledged after {:?}",
                    started.elapsed()
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
    };
    let rotate = |side: &Side, tag: &str| {
        let api = Arc::clone(&side.api);
        let request_id = format!("rotate-{tag}");
        async move {
            api.rotate_identity(
                &admin(),
                RotateIdentity {
                    idempotency: permguard_core::idempotency::Idempotency::keyed(request_id),
                    expected_epoch: 1,
                },
            )
            .await
            .expect("the identity rotates");
        }
    };
    // What the server's key maintenance does after a rotation: each ring's binding is issued
    // again under the identity that signs now.
    let maintain = |side: &Side| {
        for ring in side.keys.rings() {
            permguard_core::KeyManager::maintain(ring.as_ref()).expect("the ring is maintained");
        }
    };

    append(1);
    acked(1).await;
    rotate(&member, "member").await;
    maintain(&member);
    // The member's registering pass enrolls its rotated identity at the Control Plane it follows.
    registered(&member, &coordinator);
    // The set bound again is the same keys, registered: the batch verifies, never answered
    // `unverifiable`.
    append(2);
    acked(2).await;
    let _coordinator = match after {
        CoordinatorAfter::Rotates => {
            rotate(&coordinator, "coordinator").await;
            maintain(&coordinator);
            // No revision: the member verifies what the coordinator signs under the sets the
            // next session's proof presents, bound by the rotated identity.
            member.api.sync_due().await;
            coordinator
        }
        CoordinatorAfter::Restarts => {
            let address = format!("127.0.0.1:{}", coordinator.listener.address().port());
            coordinator.stop().await;
            streaming_side_at(
                &root.join("coordinator"),
                &trusted,
                "coordinator",
                "host.operations",
                permguard_host::membership::contracts::testing::acting([(
                    TaskType::DECISIONS_SHIP,
                    Role::Coordinator,
                )]),
                &address,
            )
            .await
        }
    };
    append(3);
    acked(3).await;
}

/// What `producer` holds acknowledged of `run` on `resource`.
fn producer_acked(
    producer: &DecisionProducer,
    resource: &permguard_core::authz::Resource,
    run: &[u8; 16],
) -> u64 {
    producer
        .truncate_safe(resource, run)
        .expect("safe")
        .unwrap_or(0)
}

/// WP-5.8, F-28: a drain with 1 000 records the coordinator has not acknowledged ships them all
/// while it answers, and is complete; while it does not, the drain is incomplete, the stream is
/// marked `unshipped`, nothing past the acknowledgement is truncated and the Host stays
/// `degraded: evidence`; a restart on the same volume resumes in Load and, the coordinator back,
/// ships every record, clears the mark and reports the stream `shipped` to the coordinator. The
/// coordinator stops answering through the fence an identity reset takes (WP-4.9), which refuses
/// every task session with `unavailable` as an unreachable Host would leave the drain.
#[tokio::test]
async fn a_drain_ships_every_record_or_leaves_a_marked_recoverable_volume() {
    use permguard_core::Drained;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("drain-f28");
    let trusted = Trusted::new();
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )]),
        None,
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;
    let id = approved_pair(&coordinator, &member).await;
    let membership_id = only_membership(&coordinator);
    let epoch = member.api.member(&admin(), &id).expect("read").epoch;
    let resource = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
        permguard_core::identifier::LedgerId::from_bytes([0x0b; 16]),
    );
    let producer = member.producer.clone().expect("a producer");
    let run = producer
        .open_run(
            &resource,
            Some(permguard_stream::engine::Fence {
                membership_id,
                task_id: "decisions".to_owned(),
                epoch,
            }),
        )
        .expect("the run opens")
        .run_id;
    let append = |producer: &DecisionProducer, from: u64| {
        for seq in from..from + 1_000 {
            producer
                .append(&resource, &decision_record(seq))
                .expect("appended");
        }
    };
    let budget = || std::time::Instant::now() + Duration::from_secs(60);

    // Before any pass the stream owes nobody it knows of; kept subscriptions make it owed.
    append(&producer, 1);
    assert!(!member.api.shipping_behind().expect("read"));
    member
        .api
        .register_subscriptions()
        .expect("the subscriptions are kept");
    assert!(member.api.shipping_behind().expect("read"));

    // A deadline already passed ships nothing and is never complete: no pass judged anything.
    // The stream behind is still marked, and the reason says the pass never ran (BUG-0222).
    let spent = permguard_server::shipping::drain(&member.api, std::time::Instant::now())
        .await
        .expect("drained");
    let Drained::Incomplete(reason) = spent else {
        panic!("a spent deadline is never a complete drain: {spent:?}");
    };
    assert_eq!(
        reason,
        "the drain deadline passed before the shipping pass ran: 1 stream(s) left unshipped \
         behind their required subscriptions; the volume keeps them for a fenced recovery"
    );
    assert!(
        evidence_degraded(&member),
        "the marked stream degrades the Host"
    );

    // The coordinator answers: every record is shipped, and the drain is complete.
    assert_eq!(
        permguard_server::shipping::drain(&member.api, budget())
            .await
            .expect("drained"),
        Drained::Complete
    );
    assert_eq!(
        producer.truncate_safe(&resource, &run).expect("safe"),
        Some(1_000)
    );
    assert!(!evidence_degraded(&member));

    // It does not: the drain is incomplete, the stream marked, nothing past 1 000 truncated.
    append(&producer, 1_001);
    coordinator.members.fence().expect("fenced");
    let drained = permguard_server::shipping::drain(
        &member.api,
        std::time::Instant::now() + Duration::from_secs(2),
    )
    .await
    .expect("drained");
    assert!(matches!(drained, Drained::Incomplete(_)), "{drained:?}");
    let marked = permguard_host::composition::Unshipped {
        stream: permguard_decisions::stream::STREAM.to_owned(),
        resource: resource.to_string(),
        tail: 2_000,
        truncate_safe: 1_000,
    };
    assert_eq!(
        member.api.settle_unshipped().expect("settled"),
        vec![marked.clone()]
    );
    assert_eq!(
        producer.truncate_safe(&resource, &run).expect("safe"),
        Some(1_000)
    );
    assert!(evidence_degraded(&member));

    // Restarted on the same volume: the mark is the volume's, and the Load pass, the coordinator
    // still silent, leaves it and the degradation.
    drop(producer);
    member.stop().await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;
    permguard_server::shipping::resume(&member.api, Duration::from_secs(2)).await;
    assert_eq!(
        member.api.settle_unshipped().expect("settled"),
        vec![marked]
    );
    assert!(evidence_degraded(&member));

    // The coordinator back: the next pass ships every record, the mark goes, the Host is no
    // longer degraded, and the coordinator holds the member's report that the stream is shipped.
    coordinator.members.unfence();
    permguard_server::shipping::resume(&member.api, Duration::from_secs(30)).await;
    let left = member.api.settle_unshipped().expect("settled");
    assert!(left.is_empty(), "still marked unshipped: {left:?}");
    assert!(!evidence_degraded(&member));
    let producer = member.producer.clone().expect("a producer");
    assert_eq!(
        producer.truncate_safe(&resource, &run).expect("safe"),
        Some(2_000)
    );
    let reported = coordinator
        .api
        .member(&admin(), &id)
        .expect("read")
        .task_progress
        .into_iter()
        .find(|task| task.task_id == "decisions")
        .and_then(|task| task.member_reported)
        .expect("a report");
    assert_eq!(reported.resources.len(), 1);
    assert_eq!(reported.resources[0].resource, resource.to_string());
    assert_eq!(reported.resources[0].state, "shipped");
    assert_eq!(reported.resources[0].frontier.as_deref(), Some("2000"));

    for side in [coordinator, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// A ship task's signed `max_body_bytes` is a ceiling, and a shipment is also one task message in
/// one peer frame: under a task signed at 1 MiB, as the chart and the CLI sign it, records taking
/// more than a frame carries ship whole, in batches a frame carries, and the drain is complete.
/// A batch sealed to the task's own limit would be dropped by the coordinator with its frame,
/// every pass, and the stream would stop behind it.
#[tokio::test]
async fn records_past_one_frame_ship_in_batches_a_frame_carries() {
    use permguard_core::Drained;
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("ship-past-frame");
    let trusted = Trusted::new();
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )]),
        None,
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&coordinator),
    )
    .await;
    let id = approved_pair(&coordinator, &member).await;
    let membership_id = only_membership(&coordinator);
    let epoch = member.api.member(&admin(), &id).expect("read").epoch;
    let resource = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
        permguard_core::identifier::LedgerId::from_bytes([0x0b; 16]),
    );
    let producer = member.producer.clone().expect("a producer");
    let run = producer
        .open_run(
            &resource,
            Some(permguard_stream::engine::Fence {
                membership_id,
                task_id: "decisions".to_owned(),
                epoch,
            }),
        )
        .expect("the run opens")
        .run_id;
    // 1 000 records of about 1.5 KiB each: past the task's 1 MiB, past a 512 KiB frame twice over.
    for seq in 1..=1_000 {
        let mut record = decision_record(seq);
        record["pdp"]["engines"]["padding"] = serde_json::json!("x".repeat(1_400));
        producer.append(&resource, &record).expect("appended");
    }
    member
        .api
        .register_subscriptions()
        .expect("the subscriptions are kept");

    let drained = permguard_server::shipping::drain(
        &member.api,
        std::time::Instant::now() + Duration::from_secs(60),
    )
    .await
    .expect("drained");
    assert_eq!(drained, Drained::Complete);
    assert_eq!(
        producer.truncate_safe(&resource, &run).expect("safe"),
        Some(1_000)
    );
    assert!(!evidence_degraded(&member));

    for side in [coordinator, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// WP-5.8: a Host that ships no stream drains complete at once, whatever its deadline.
#[tokio::test]
async fn a_host_shipping_no_stream_drains_complete() {
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("drain-no-stream");
    let trusted = Trusted::new();
    let alone = side(
        &root.join("alone"),
        &trusted,
        "alone",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        None,
    )
    .await;
    assert_eq!(
        permguard_server::shipping::drain(&alone.api, std::time::Instant::now())
            .await
            .expect("drained"),
        permguard_core::Drained::Complete
    );
    alone
        .listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
}

/// `member` restarted on its volume, its Data Plane now following the Control Plane of
/// `follows`, as its configuration names it once the Data Plane moves (Moving a Data Plane to
/// another cluster); its space registered again at `still`, whose memberships it holds.
async fn moved(
    member: Side,
    root: &Path,
    trusted: &Arc<Trusted>,
    follows: &Side,
    still: &Side,
) -> Side {
    use permguard_host::membership::record::{Role, TaskType};

    member.stop().await;
    let member = streaming_side(
        root,
        trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(follows),
    )
    .await;
    registered(&member, still);
    member
}

/// A `control` replace of `member`'s coordinator for the Control Plane its configuration names
/// now, `coordinator`, its space registered there first.
fn replace_of(
    coordinator: &Side,
    member: &Side,
    request_id: &str,
    drain_timeout_seconds: Option<u64>,
    abandon_unshipped: bool,
) -> permguard_host::api::members::ReplaceControl {
    registered(member, coordinator);
    permguard_host::api::members::ReplaceControl {
        idempotency: permguard_core::idempotency::Idempotency::keyed(request_id.to_owned()),
        reason: "moved to another Control Plane".to_owned(),
        drain_timeout_seconds,
        abandon_unshipped,
        space: None,
    }
}

/// The reasons `side` recorded with its membership revocations.
fn revocation_reasons(side: &Side) -> Vec<String> {
    security_records(side)
        .into_iter()
        .filter(|record| record.action == permguard_host::membership::AUDIT_REVOKED)
        .filter_map(|record| {
            record
                .facts
                .get("reason")
                .map(|reason| format!("{reason:?}"))
        })
        .collect()
}

/// Iteration 05, decision C10: a replace changes nothing while a stream is still behind its
/// subscriptions at the deadline; the operator
/// abandoning the unshipped records, the coordinator in force is ended, `orphaned` when it does
/// not answer, the records stay in the trail, their count audited, and the new one is joined.
#[tokio::test]
async fn a_control_replace_changes_nothing_until_its_streams_drain() {
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("control-replace");
    let trusted = Trusted::new();
    let coordinating = || {
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )])
    };
    let old = streaming_side(
        &root.join("old"),
        &trusted,
        "old",
        "host.operations",
        coordinating(),
        None,
    )
    .await;
    let new = side(
        &root.join("new"),
        &trusted,
        "new",
        "host.operations",
        coordinating(),
        None,
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&old),
    )
    .await;
    let id = approved_pair(&old, &member).await;
    let membership_id = only_membership(&old);
    let epoch = member.api.member(&admin(), &id).expect("read").epoch;
    let resource = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
        permguard_core::identifier::LedgerId::from_bytes([0x0b; 16]),
    );
    let producer = member.producer.clone().expect("a producer");
    let run = producer
        .open_run(
            &resource,
            Some(permguard_stream::engine::Fence {
                membership_id,
                task_id: "decisions".to_owned(),
                epoch,
            }),
        )
        .expect("the run opens")
        .run_id;
    for seq in 1..=10 {
        producer
            .append(&resource, &decision_record(seq))
            .expect("appended");
    }
    // The Data Plane's configuration names the new Control Plane: restarted, it follows `new`.
    drop(producer);
    let member = moved(member, &root.join("member"), &trusted, &new, &old).await;
    let producer = member.producer.clone().expect("a producer");
    granted(&new, "plane/data/*", vec![decisions()]).await;
    let unchanged = |member: &Side| {
        assert_eq!(
            member.api.member(&admin(), &id).expect("read").status,
            "active",
            "the coordinator in force stays"
        );
        assert!(new.members.memberships().is_empty(), "nobody joined");
    };

    // The coordinator in force no longer answers: the stream cannot drain, so nothing ends.
    old.listener
        .stop(Duration::from_secs(5))
        .await
        .expect("stops");
    // The drain waits between its passes on the runtime's timer, here a counted one. Its deadline
    // leaves room for a pass: on Windows a dial to a closed loopback port is refused only after
    // its SYN retries, about two seconds, and a pass that outlives the deadline judges unpaused.
    let paused = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    {
        let paused = Arc::clone(&paused);
        member.api.set_pause(Arc::new(move |wait| {
            paused.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(tokio::time::sleep(wait))
        }));
    }
    let started = std::time::Instant::now();
    let refused = member
        .api
        .replace_control(
            &admin(),
            replace_of(&new, &member, "replace-1", Some(5), false),
        )
        .await
        .expect_err("refused");
    assert_eq!(code(&refused), "control_not_drained", "{refused:?}");
    assert!(
        paused.load(std::sync::atomic::Ordering::SeqCst) >= 1,
        "the drain waited before it judged"
    );
    assert!(
        started.elapsed() >= Duration::from_secs(5),
        "the whole deadline was given to the drain"
    );
    assert!(
        format!("{refused:?}")
            .contains(&permguard_core::identifier::LedgerId::from_bytes([0x0b; 16]).to_string()),
        "{refused:?}"
    );
    unchanged(&member);

    // Abandoned: the old membership is ended here alone, the records stay, the new one joined.
    let replaced = member
        .api
        .replace_control(
            &admin(),
            replace_of(&new, &member, "replace-2", Some(1), true),
        )
        .await
        .expect("replaced");
    assert_eq!(replaced.ended.len(), 1);
    assert_eq!(replaced.ended[0].membership_id, id);
    assert_eq!(replaced.ended[0].status, "orphaned");
    assert_eq!(replaced.ended[0].coordinator, old.host.identity.host_id());
    assert_eq!(replaced.abandoned.len(), 1);
    assert_eq!(replaced.abandoned[0].tail, 10);
    assert_eq!(replaced.abandoned[0].acknowledged_through, 0);
    assert_eq!(replaced.joined.len(), 1);
    assert_eq!(replaced.joined[0].status, "pending");
    assert_eq!(new.members.memberships().len(), 1, "joined");
    assert_eq!(
        producer.truncate_safe(&resource, &run).expect("safe"),
        Some(0),
        "the orphaned membership's subscription still holds every record: none may be truncated"
    );
    let reasons = revocation_reasons(&member);
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("abandoning 10 unshipped record(s) of 1 stream(s)")),
        "{reasons:?}"
    );

    // Asked again, the replace finds the new coordinator in force and ends nothing more.
    let again = member
        .api
        .replace_control(
            &admin(),
            replace_of(&new, &member, "replace-2", Some(1), true),
        )
        .await
        .expect_err("the new coordinator is in force already");
    assert_eq!(
        again.error().map(|error| error.code()),
        Some("membership_conflict"),
        "{again:?}"
    );
    let joined = member
        .members
        .memberships()
        .into_iter()
        .find(|(_, held)| held.request.coordinator.host_id == new.host.identity.host_id())
        .expect("the new membership is held");
    assert_eq!(joined.1.status.as_str(), "pending", "and is not ended");
    for side in [new, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// Iteration 05, decision C10: a replace whose streams drain ships every record before it ends
/// the coordinator in force, which acknowledges the revocation; a release then ends the new one,
/// and nothing recorded is deleted.
#[tokio::test]
async fn a_control_replace_drains_first_and_a_release_leaves_the_trail_whole() {
    use permguard_host::api::members::{ApproveMember, ReleaseControl, SyncMembership};
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("control-release");
    let trusted = Trusted::new();
    let coordinating = || {
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )])
    };
    let old = streaming_side(
        &root.join("old"),
        &trusted,
        "old",
        "host.operations",
        coordinating(),
        None,
    )
    .await;
    let new = side(
        &root.join("new"),
        &trusted,
        "new",
        "host.operations",
        coordinating(),
        None,
    )
    .await;
    let member = streaming_side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Member,
        )]),
        Some(&old),
    )
    .await;
    let id = approved_pair(&old, &member).await;
    let membership_id = only_membership(&old);
    let epoch = member.api.member(&admin(), &id).expect("read").epoch;
    let resource = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
        permguard_core::identifier::LedgerId::from_bytes([0x0b; 16]),
    );
    let producer = member.producer.clone().expect("a producer");
    let run = producer
        .open_run(
            &resource,
            Some(permguard_stream::engine::Fence {
                membership_id,
                task_id: "decisions".to_owned(),
                epoch,
            }),
        )
        .expect("the run opens")
        .run_id;
    for seq in 1..=10 {
        producer
            .append(&resource, &decision_record(seq))
            .expect("appended");
    }
    // The Data Plane's configuration names the new Control Plane: restarted, it follows `new`.
    drop(producer);
    let member = moved(member, &root.join("member"), &trusted, &new, &old).await;
    let producer = member.producer.clone().expect("a producer");

    granted(&new, "plane/data/*", vec![decisions()]).await;
    let replaced = member
        .api
        .replace_control(&admin(), replace_of(&new, &member, "replace", None, false))
        .await
        .expect("replaced");
    assert!(replaced.abandoned.is_empty());
    assert_eq!(
        producer.truncate_safe(&resource, &run).expect("safe"),
        Some(10),
        "every record shipped before the revocation"
    );
    assert_eq!(replaced.ended.len(), 1);
    assert_eq!(replaced.ended[0].status, "revoked");
    assert_eq!(
        old.api.member(&admin(), &id).expect("read").status,
        "revoked",
        "the old coordinator acknowledged"
    );

    // The new coordinator approves; the member then releases it.
    let joined = replaced.joined[0].membership_id.clone();
    let pending = new.api.member(&admin(), &joined).expect("enrolled");
    new.api
        .approve_member(
            &admin(),
            &joined,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    member
        .api
        .sync_membership(
            &admin(),
            &joined,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("sync".to_owned()),
            },
        )
        .await
        .expect("synced");
    let release = ReleaseControl {
        idempotency: permguard_core::idempotency::Idempotency::keyed("release".to_owned()),
        reason: "decommissioned".to_owned(),
    };
    let released = member
        .api
        .release_control(&admin(), release.clone())
        .await
        .expect("released");
    assert_eq!(released.ended.len(), 1);
    assert_eq!(released.ended[0].membership_id, joined);
    assert_eq!(released.ended[0].status, "revoked");
    assert_eq!(
        new.api.member(&admin(), &joined).expect("read").status,
        "revoked"
    );
    // The trail is whole: both memberships still held, both revocations recorded with why.
    assert_eq!(member.members.memberships().len(), 2);
    let reasons = revocation_reasons(&member);
    assert!(
        reasons
            .iter()
            .any(|reason| reason.contains("moved to another Control Plane"))
            && reasons
                .iter()
                .any(|reason| reason.contains("decommissioned")),
        "{reasons:?}"
    );
    // Nothing left to release.
    let again = member
        .api
        .release_control(
            &admin(),
            ReleaseControl {
                idempotency: permguard_core::idempotency::Idempotency::keyed(
                    "release-again".to_owned(),
                ),
                ..release
            },
        )
        .await
        .expect("released");
    assert!(again.ended.is_empty());
    for side in [old, new, member] {
        side.listener
            .stop(Duration::from_secs(5))
            .await
            .expect("stops");
    }
}

/// WP-7.2a: the member side of `policy.mirror`. A member lists the tasks of its active
/// memberships, the coordinator as their authority, and opens a session on one whose messages the
/// coordinator's handler answers in turn, each under its own request id; the coordinator, which
/// never dials, lists none.
#[tokio::test]
async fn a_member_lists_its_mirror_tasks_and_reads_over_a_session_it_opens() {
    use permguard_host::api::members::{ApproveMember, SyncMembership, TaskView};
    use permguard_host::membership::record::{Role, TaskType};

    let root = scratch("mirror-tasks");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        // The ring a `policy.mirror` session's proof presents: what the member verifies head
        // statements under.
        permguard_host::keys::ring::testing::CONTROL_ATTEST,
        permguard_host::membership::contracts::testing::acting([
            (TaskType::POLICY_MIRROR, Role::Coordinator),
            (TaskType::DECISIONS_SHIP, Role::Coordinator),
        ]),
        None,
    )
    .await;
    let member = side(
        &root.join("member"),
        &trusted,
        "member",
        permguard_host::keys::ring::testing::DATA_ATTEST,
        permguard_host::membership::contracts::testing::acting([
            (TaskType::POLICY_MIRROR, Role::Member),
            (TaskType::DECISIONS_SHIP, Role::Member),
        ]),
        Some(&coordinator),
    )
    .await;
    let mirror_view = TaskView {
        task_id: "mirror".to_owned(),
        task_type: "policy.mirror".to_owned(),
        selector: "plane/control/*".to_owned(),
        resource_types: vec!["ledger".to_owned()],
        ..decisions()
    };
    let shipping = TaskView {
        selector: "plane/control/*".to_owned(),
        ..decisions()
    };
    let grant = granted(
        &coordinator,
        "plane/control/*",
        vec![mirror_view.clone(), shipping.clone()],
    )
    .await;
    // The member's membership is the grant's: the mirror task over the control plane.
    let id = join_under(&coordinator, &member, &grant)
        .await
        .membership_id;
    let pending = coordinator.api.member(&admin(), &id).expect("enrolled");
    coordinator
        .api
        .approve_member(
            &admin(),
            &id,
            ApproveMember {
                idempotency: permguard_core::idempotency::Idempotency::keyed("approve".to_owned()),
                expected_revision: pending.revision,
                narrow: None,
                lease_policy: None,
                assurance: None,
                groups: None,
                name: None,
            },
        )
        .await
        .expect("approved");
    member
        .api
        .sync_membership(
            &admin(),
            &id,
            SyncMembership {
                idempotency: permguard_core::idempotency::Idempotency::keyed("sync".to_owned()),
            },
        )
        .await
        .expect("synced");

    let tasks = member.api.mirror_tasks();
    assert_eq!(tasks.len(), 1, "{tasks:?}");
    let task = &tasks[0];
    assert_eq!(task.membership_id, only_membership(&member));
    assert_eq!(task.task_id, "mirror");
    assert_eq!(task.coordinator, coordinator.host.identity.host_id());
    assert_eq!(task.resource, "plane/control");
    assert!(task.required);
    assert!(task.revision >= 1);
    assert_eq!(task.max_body_bytes, 1 << 20);
    assert!(
        coordinator.api.mirror_tasks().is_empty(),
        "the coordinator never dials: it holds no member side of its own membership"
    );

    let mut session = member
        .api
        .open_mirror(task)
        .await
        .expect("the session opens");
    // The coordinator's `control.attest` set the session's proof presented, its binding verified
    // under the coordinator's identity the session proved (WP-7.2b): every key one of that ring's.
    let ring = session
        .ring()
        .expect("the session presents the coordinator's ring");
    assert!(ring.epoch >= 1);
    assert!(!ring.binding.is_empty());
    assert!(!ring.keys.is_empty());
    for key in &ring.keys {
        let jwk: serde_json::Value = serde_json::from_str(key).expect("a JWK");
        assert!(
            jwk["kid"]
                .as_str()
                .is_some_and(|kid| permguard_host_core::rings::of_kind(
                    kid.split_once(':').map_or(kid, |(name, _)| name),
                    "control.attest"
                )),
            "{jwk}"
        );
    }
    assert_eq!(
        session.call(b"first".to_vec()).await.expect("answered"),
        b"echo:first".to_vec()
    );
    assert_eq!(
        session.call(b"second".to_vec()).await.expect("answered"),
        b"echo:second".to_vec(),
        "each message its own request id: never answered from the replay window as the first"
    );
    // The task's progress on the session (WP-7.2d): the coordinator keeps the member's report.
    session
        .report(vec![permguard_host::membership::record::ProgressResource {
            resource: "plane/control/tenant/platform/profile/native/zone/zone/ledger/ledger"
                .to_owned(),
            state: "verified".to_owned(),
            frontier: Some("3".to_owned()),
            checkpoint_digest: None,
            verified_at: Some(1_700_000_000),
            reason: None,
        }])
        .await
        .expect("the coordinator keeps the report");
    let reported = coordinator
        .api
        .member(&admin(), &id)
        .expect("read")
        .task_progress
        .into_iter()
        .find(|task| task.task_id == "mirror")
        .and_then(|task| task.member_reported)
        .expect("a report");
    assert_eq!(reported.resources.len(), 1);
    assert_eq!(
        reported.resources[0].resource,
        "plane/control/tenant/platform/profile/native/zone/zone/ledger/ledger"
    );
    assert_eq!(reported.resources[0].state, "verified");
    assert_eq!(reported.resources[0].frontier.as_deref(), Some("3"));
    assert_eq!(
        reported.manifest_epoch, task.revision,
        "the session's epoch"
    );
    assert!(
        !reported.reported_at.starts_with("1970"),
        "dated by the member's clock: {}",
        reported.reported_at
    );
    // And a watch over the task (WP-7.2c): the coordinator takes it on a session of its own.
    let mut watch = member
        .api
        .watch_mirror(task, vec![("zone/ledger/main".to_owned(), 0)])
        .await
        .expect("the watch opens");

    // BUG-0222: the coordinator's drain ends the open watch rather than waiting for it, and
    // completes in moments; the member is told, and opens it again later.
    let started = std::time::Instant::now();
    let (_, complete) = coordinator
        .listener
        .finish(tokio::time::Instant::now() + std::time::Duration::from_secs(20))
        .await
        .expect("the listener drains");
    assert!(complete, "the drain completed: nothing was cut");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "the drain did not wait for the watch: {:?}",
        started.elapsed()
    );
    let ended = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            if let Err(refusal) = watch.next().await {
                return refusal;
            }
        }
    })
    .await
    .expect("the watch ends with the drain");
    assert_eq!(ended.code, "unavailable", "{}", ended.reason);
}

/// `1-architecture/3`, A member with no listener: a Host embedded in an application binds
/// nothing, and is a member all the same. Composed by the headless runtime with its spaces'
/// credentials and no `admin.addr`, it joins at start, over mutual TLS 1.3, the Control Plane its
/// Data Plane follows, inside the grant there, pending until the coordinator approves.
#[tokio::test(flavor = "multi_thread")]
async fn an_embedded_host_with_no_listener_joins_the_coordinator_it_dials_out_to() {
    use permguard_core::{BoxFuture, BuildSettings, ProductIdentity, ServerContext};
    use permguard_host::composition::Declaration;
    use permguard_host::membership::record::{Role, TaskType};
    use permguard_runtime::Composition;
    use permguard_server::plane::factories::{key_manager_for, secret_store_for};

    /// A service of the application's own: it hands the test the Operations API the composition
    /// built in process, which no listener serves.
    struct Probe(std::sync::Mutex<Option<tokio::sync::oneshot::Sender<Option<Arc<HostApi>>>>>);

    impl permguard_core::Service for Probe {
        fn name(&self) -> &'static str {
            "probe"
        }

        fn start<'a>(
            &'a self,
            context: &'a ServerContext<'a>,
        ) -> BoxFuture<'a, anyhow::Result<()>> {
            Box::pin(async move {
                if let Some(report) = self.0.lock().ok().and_then(|mut held| held.take()) {
                    let _ = report.send(context.host_handles::<HostApi>());
                }
                Ok(())
            })
        }
    }

    let root = scratch("embedded-member");
    let trusted = Trusted::new();
    let coordinator = side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([(
            TaskType::DECISIONS_SHIP,
            Role::Coordinator,
        )]),
        None,
    )
    .await;
    // The grant the embedded Data Plane joins under, at start: no invitation, nothing to run.
    granted(&coordinator, "plane/data/*", vec![decisions()]).await;

    // The embedded Host: a volume of its own, its credentials, and no listener anywhere.
    let anchor = root.join("anchor.pem");
    std::fs::write(&anchor, trusted.ca.pem()).expect("the platform anchor");
    let configuration = |extra: &str| {
        let file = root.join(format!("embedded-{}.yml", extra.len()));
        std::fs::write(
            &file,
            format!(
                "assurance:\n  profile: development\nworking_dir: {}\nhost:\n  addr: \"off\"\n\
                 credential:\n  cert: {}\n  key: {}\n\
                 platform:\n  url: https://localhost:1\n  \
                 identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  anchor: {}\n{extra}",
                root.join(format!("embedded-volume-{}", extra.len()))
                    .display(),
                root.join(format!("embedded-host-{}.pem", extra.len())).display(),
                root.join(format!("embedded-host-{}.key", extra.len())).display(),
                anchor.display(),
            ),
        )
        .expect("the configuration file");
        file
    };
    // Every space starts with its credential: the Data Plane's, stated as the Data Plane's
    // settings, and the Host's, written once its identity is open.
    permguard_host::credential::testing::write_credential(
        &root.join("embedded-data-plane.pem"),
        &root.join("embedded-data-plane.key"),
        "permguard://cluster.local/global/local-region/platform/data-plane/local",
    )
    .expect("the Data Plane's credential");
    // The Data Plane's credential, and the Control Plane it follows when `follows`.
    let attested = |follows: bool| {
        let keys = permguard_core::planes::settings::DATA_CREDENTIAL;
        let mut settings = vec![
            (
                keys.cert.to_owned(),
                root.join("embedded-data-plane.pem").display().to_string(),
            ),
            (
                keys.key.to_owned(),
                root.join("embedded-data-plane.key").display().to_string(),
            ),
        ];
        if follows {
            settings.extend([
                (
                    permguard_core::planes::settings::SETTING_DATA_CONTROL_URL.to_owned(),
                    coordinator.peer_url(),
                ),
                (
                    permguard_core::planes::settings::SETTING_DATA_CONTROL_IDENTIFIER.to_owned(),
                    coordinator.control.identifier().to_string(),
                ),
            ]);
        }
        settings
    };
    let composed = |probe, stop: Option<tokio::sync::oneshot::Receiver<()>>| {
        let stop = std::sync::Mutex::new(stop);
        Composition::new(
            ProductIdentity::new("an-application", "An Application", "", "", ""),
            BuildSettings::new("9.9.9", "2026", "Test Holder"),
            // The runtime's own host: it starts the services below and binds nothing.
            Box::new(permguard_runtime::host::DefaultServerHost::new()),
            Box::new(permguard_std::storage::MemoryStorage::new()),
            Box::new(permguard_std::audit::RecordingAuditSink::new()),
        )
        .with_host_credential_provisioner(|config, host_id| {
            permguard_host::credential::testing::provision_host(config, host_id)
                .map_err(anyhow::Error::msg)
        })
        .with_declared_settings(permguard_core::planes::settings::DATA_CREDENTIAL.settings())
        .with_declared_settings(vec![
            permguard_core::planes::settings::SETTING_DATA_CONTROL_URL,
            permguard_core::planes::settings::SETTING_DATA_CONTROL_IDENTIFIER,
        ])
        .with_secrets_factory(secret_store_for)
        .with_keys_factory(key_manager_for)
        // The Data Plane's part in a membership: it ships its decisions as a member.
        .with_plane_declaration(|_| {
            Some((
                "data",
                true,
                Declaration::new("data")
                    .keeps_ring(
                        permguard_host::composition::DATA_ATTEST,
                        permguard_host::composition::RingCustody::Credential,
                    )
                    .task(
                        &permguard_host::membership::contracts::DECISIONS_SHIP,
                        permguard_host::membership::record::ContractRole::Provider,
                    ),
            ))
        })
        .with_peer_connector({
            let trusted = Arc::clone(&trusted);
            move |_, context| Ok(embedded_connector(&trusted, context))
        })
        // The Control Plane its Data Plane follows, where it registers before any session.
        .with_service(Box::new(Registers {
            trusted: Arc::clone(&trusted),
            identifier: coordinator.control.identifier().clone(),
            url: coordinator.peer_url(),
        }))
        // The Platform Plane's document, read as every Host reads it: it does not answer here.
        .with_authority_refresh(|trust, source, observing| {
            use permguard_server::authority_refresh;
            let anchor = permguard_host::authz::server::PlatformAnchor::read(&source.anchor)
                .map_err(anyhow::Error::msg)?;
            let refreshing = authority_refresh::drive(
                trust,
                authority_refresh::Source {
                    platform: source.platform,
                    url: source.url,
                    anchor: Arc::new(anchor),
                    platform_refresh: source.platform_refresh,
                    refresh: source.refresh,
                    fetch_authority: source.fetch_authority,
                },
                authority_refresh::Observing {
                    health: observing.health,
                    metrics: observing.metrics,
                    time: observing.time,
                },
            )?;
            Ok(Box::new(refreshing) as Box<dyn std::any::Any + Send>)
        })
        // The rings' upkeep, which gives each its first key, as an embedded Host composes it.
        .with_service(Box::new(permguard_std::keys::KeyService::new()))
        .with_service(Box::new(Probe(std::sync::Mutex::new(probe))))
        .with_shutdown_signal(move || {
            match stop.lock().ok().and_then(|mut held| held.take()) {
                Some(stop) => Box::pin(async move {
                    let _ = stop.await;
                }) as BoxFuture<'static, ()>,
                None => Box::pin(std::future::ready(())),
            }
        })
    };

    // Following it, and still with no listener, the Host registers its Data Plane there, dials
    // out with its token and joins.
    let file = configuration(
        // Its rings are on, as on any Host that is a member: its space registers `data.attest`; it
        // registers again every second until its Control Plane holds it.
        "operations:\n  keys:\n    enabled: true\n    publish_ahead: 1h\n    rotate_every: 30d\n    \
         retain: 365d\naudit:\n  ship_interval: 1s\n",
    );
    let (probe, probed) = tokio::sync::oneshot::channel();
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let member = composed(Some(probe), Some(stopped));
    let config = member
        .config_from(Some(&file), attested(true))
        .expect("the configuration")
        .embedded();
    assert!(config.admin_addr().is_none(), "no listener is configured");

    let application = async {
        let api = probed
            .await
            .ok()
            .flatten()
            .expect("the membership side is composed with no listener");
        let mut joined = false;
        for _ in 0..400 {
            if api.holds_a_membership_as_member() {
                joined = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = stop.send(());
        joined
    };
    let mut out = Vec::new();
    let (served, joined) = tokio::join!(member.serve(&config, &file, &mut out), application);
    served.expect("the embedded Host started and ended");
    assert!(joined, "the embedded Host joined no coordinator");

    let pending = coordinator
        .api
        .members(&admin(), Some("pending"), None, None)
        .expect("listed")
        .members;
    assert_eq!(pending.len(), 1, "the coordinator holds the join");
    assert_eq!(
        pending[0].status, "pending",
        "the approval is the coordinator's"
    );
}
