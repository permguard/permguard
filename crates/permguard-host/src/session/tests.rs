// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use permguard_core::authz::Actor;
use permguard_core::time::ManualClock;

use super::testing::{UnderCa, space_token};
use super::*;
use crate::membership::record::{Action, MembershipRequest};
use crate::membership::registration::control::ControlRegistrations;
use crate::membership::registration::host::RingKey;
use crate::membership::registration::record::Generation;
use crate::membership::tests::protocol::{Side, active, registered};
use crate::membership::tests::{EXPORTER, Host};
use crate::time::{ManualMonotonic, TimeGuard};

/// Whether the tests' one token is revoked: what the status list says of it.
#[derive(Default)]
struct Standing(AtomicBool);

impl crate::authz::access_tokens::TokenStanding for Standing {
    fn standing(&self, _uri: &str, _index: u64, _now: u64) -> Option<bool> {
        Some(!self.0.load(Ordering::SeqCst))
    }
}

/// A clock a test moves, and the time guard over it.
struct Clock {
    wall: Arc<ManualClock>,
    monotonic: Arc<ManualMonotonic>,
    time: Arc<TimeGuard>,
}

impl Clock {
    fn now() -> Self {
        let wall = Arc::new(ManualClock::at(
            i64::try_from(permguard_core::time::unix_now()).expect("a time"),
        ));
        let monotonic = Arc::new(ManualMonotonic::default());
        let time = Arc::new(TimeGuard::new(
            Arc::clone(&wall) as Arc<dyn permguard_core::time::Clock>,
            Arc::clone(&monotonic) as Arc<dyn crate::time::Monotonic>,
            Duration::from_secs(30),
        ));
        Self {
            wall,
            monotonic,
            time,
        }
    }

    fn advance(&self, by: Duration) {
        self.wall
            .jump(i64::try_from(by.as_secs()).expect("seconds"));
        self.monotonic.advance(by);
    }
}

fn now() -> u64 {
    permguard_core::time::unix_now()
}

/// The coordinator `c`'s responder for a session opened with `actor` on a connection proving
/// `key`.
fn responder(c: &Side, actor: Actor, key: CredentialKey) -> Responder {
    Responder::new(
        c.context.clone(),
        c.coordinating().clone(),
        Arc::new(Registry::new(
            Some(Arc::clone(&c.host.identity)),
            c.host.rings.clone(),
        )),
        actor,
        key,
        EXPORTER,
    )
}

/// `m`'s Data Plane space's token toward `c`'s Control Plane, until `expires_at`.
fn token_of(c: &Side, m: &Side, expires_at: u64) -> Actor {
    space_token(
        m.host.data_space().identifier(),
        &c.coordinating().identifier,
        expires_at,
    )
}

/// Opens a session of `operation` on `responder`: the `proved` frame and the challenge it
/// answers, or the refusal.
fn open(
    responder: &mut Responder,
    operation: Operation,
    membership_id: Option<String>,
    task: Option<String>,
) -> Result<(String, Vec<u8>), Refusal> {
    let (challenge, frame) =
        open_frame(operation, membership_id, task, AssuranceProfile::Production)?;
    match responder.receive(frame)?.pop() {
        Some(Frame::Proved(proved)) => Ok((challenge, proved)),
        other => panic!("a proved frame, not {other:?}"),
    }
}

/// What a member of `c`'s Control Plane trusts its Peer API under.
fn trust(c: &Side) -> UnderCa {
    UnderCa {
        anchor: c.host.ca.clone(),
        expected: c.coordinating().identifier.clone(),
    }
}

/// Memberships, Who the server is: a `prove` session is answered by the Control Plane's proof,
/// which the member checks as the one its configuration names, bound to the Host identity it
/// presents; a session of any other operation acts for the space the token's `sub` and the
/// connection's credential key name, its registration here.
#[test]
fn a_session_proves_the_control_plane_and_acts_for_the_registration_of_its_token() {
    let (c, m) = (
        Side::new("session-open-c", true),
        Side::new("session-open-m", false),
    );
    registered(&m, &c);
    let (_, key) = m.host.credential("data");

    let mut proving = responder(&c, token_of(&c, &m, now() + 600), key.clone());
    let (challenge, proved) = open(&mut proving, Operation::Prove, None, None).expect("proved");
    let (peer, rings) = check_proved(
        &proved,
        &challenge,
        &c.coordinating().identifier,
        &c.host.server_certificate(),
        &trust(&c),
        now(),
    )
    .expect("the member checks the proof");
    assert_eq!(peer.host_id, c.host.identity.host_id());
    assert_eq!(
        peer.first_fingerprint(),
        c.host.identity.first_fingerprint()
    );
    // The coordinator's key sets, each bound to the Host identity the proof proved: its
    // operations set, and its Control Plane space's `control.attest`.
    assert_eq!(
        rings.operations,
        c.host
            .statement(permguard_host_core::rings::HOST_OPERATIONS)
    );
    assert_eq!(
        rings.attest,
        c.host.statement(permguard_host_core::rings::in_space(
            c.coordinating().plane_id,
            permguard_host_core::rings::CONTROL_ATTEST
        ))
    );
    let session = proving.session().expect("served");
    assert_eq!(
        session.registration, None,
        "a `prove` holds no registration"
    );
    // A `prove` serves nothing after its answer.
    assert!(proving.receive(Frame::Task(b"anything".to_vec())).is_err());

    let mut reading = responder(&c, token_of(&c, &m, now() + 600), key);
    open(
        &mut reading,
        Operation::Membership,
        Some(Uuid::from_bytes([0x44; 16]).to_string()),
        None,
    )
    .expect("admitted");
    let session = reading.session().expect("established");
    assert_eq!(session.registration, Some(m.host.member()));
    assert_eq!(
        session.principal,
        permguard_core::authz::Principal::Identifier {
            issuer: testing::ISSUER.to_owned(),
            identifier: m.host.data_space().identifier().clone(),
        }
    );
    // One exchange per connection: a second `open` ends the channel.
    let (_, again) =
        open_frame(Operation::Prove, None, None, AssuranceProfile::Production).expect("a frame");
    assert!(reading.receive(again).is_err());
}

/// SEC-002, Key registration: a space that holds no registration here, or none under the key its
/// connection proves, opens no session but `prove`: refused `forbidden`, the space registering
/// first; a token without `members.join` is refused the same way, before anything is read of it.
#[test]
fn sec_002_a_space_without_a_registration_here_opens_no_session_but_prove() {
    let (c, m) = (
        Side::new("session-unregistered-c", true),
        Side::new("session-unregistered-m", false),
    );
    let (_, key) = m.host.credential("data");
    let mut unregistered = responder(&c, token_of(&c, &m, now() + 600), key.clone());
    let refused = open(
        &mut unregistered,
        Operation::Membership,
        Some(Uuid::from_bytes([0x44; 16]).to_string()),
        None,
    )
    .expect_err("no registration");
    assert_eq!(refused.code, codes::common::FORBIDDEN);
    assert!(refused.reason.contains("registers first"), "{refused}");
    let mut proving = responder(&c, token_of(&c, &m, now() + 600), key);
    open(&mut proving, Operation::Prove, None, None).expect("a `prove` needs no registration");

    // Registered, but the connection proves another key than the registration names.
    registered(&m, &c);
    let other = Host::new("session-unregistered-other");
    let (_, other_key) = other.credential("data");
    let mut another_key = responder(&c, token_of(&c, &m, now() + 600), other_key);
    let refused = open(&mut another_key, Operation::Enroll, None, None).expect_err("another key");
    assert_eq!(refused.code, codes::common::FORBIDDEN);

    // A token holding no `members.join`.
    let (_, key) = m.host.credential("data");
    let without = testing::token(
        m.host.data_space().identifier(),
        &c.coordinating().identifier,
        &["catalog.read"],
        testing::ZONE,
        now() + 600,
    );
    let refused = open(
        &mut responder(&c, without, key),
        Operation::Enroll,
        None,
        None,
    )
    .expect_err("no members.join");
    assert_eq!(refused.code, codes::common::FORBIDDEN);
}

/// SEC-047, Who the server is: the member refuses a proof of another identifier than the
/// Control Plane its configuration names, one for another challenge than its own, one whose
/// credential does not chain to the authority of that identifier, one signed under another
/// credential than the server's, and one binding another key ring than the statement presented.
#[test]
fn sec_047_a_member_refuses_a_coordinator_that_proves_another_identifier() {
    let (c, m) = (
        Side::new("session-proof-c", true),
        Side::new("session-proof-m", false),
    );
    let (_, key) = m.host.credential("data");
    let mut proving = responder(&c, token_of(&c, &m, now() + 600), key);
    let (challenge, proved) = open(&mut proving, Operation::Prove, None, None).expect("proved");
    let expected = &c.coordinating().identifier;
    let server = c.host.server_certificate();
    let other = permguard_core::identifier::PermguardId::parse(
        "permguard://cluster.local/global/local-region/platform/control-plane/payments",
    )
    .expect("an identifier");
    let checked = |proved: &[u8],
                   challenge: &str,
                   expected: &permguard_core::identifier::PermguardId,
                   server: &[u8],
                   trust: &dyn ServerTrust| {
        check_proved(proved, challenge, expected, server, trust, now())
    };

    let refused = checked(
        &proved,
        &challenge,
        &other,
        &server,
        &UnderCa {
            anchor: c.host.ca.clone(),
            expected: other.clone(),
        },
    )
    .expect_err("another identifier");
    assert_eq!(refused.code, codes::host::SESSION_REFUSED);
    assert!(
        refused.reason.contains("another Control Plane"),
        "{refused}"
    );

    let (replayed, _) = open_frame(Operation::Prove, None, None, AssuranceProfile::Production)
        .expect("another challenge");
    let refused =
        checked(&proved, &replayed, expected, &server, &trust(&c)).expect_err("another challenge");
    assert!(refused.reason.contains("another challenge"), "{refused}");

    let stranger = Host::new("session-proof-stranger");
    let refused = checked(
        &proved,
        &challenge,
        expected,
        &server,
        &UnderCa {
            anchor: stranger.ca.clone(),
            expected: expected.clone(),
        },
    )
    .expect_err("a credential of another authority");
    assert!(refused.reason.contains("does not prove"), "{refused}");

    let refused = checked(
        &proved,
        &challenge,
        expected,
        &stranger.server_certificate(),
        &trust(&c),
    )
    .expect_err("another server");
    assert!(refused.reason.contains("another credential"), "{refused}");

    let mut forged = record::Proved::decode(&proved).expect("decodes");
    forged.statement.push(0);
    let refused = checked(
        &forged.encode().expect("encodes"),
        &challenge,
        expected,
        &server,
        &trust(&c),
    )
    .expect_err("another key ring");
    assert!(refused.reason.contains("another key ring"), "{refused}");

    checked(&proved, &challenge, expected, &server, &trust(&c)).expect("the proof itself");
}

/// SEC-008, Revocation: a session opened under a token that is revoked or expired, or past
/// `revocation.max_staleness` without a read of the Authority Plane's revocations, is refused at
/// `open`, and a session already open is ended at its next frame, its watch at its next poll.
#[tokio::test]
async fn sec_008_a_revoked_expired_or_stale_token_is_refused_at_open_and_at_the_next_frame() {
    let clock = Clock::now();
    let standing = Arc::new(Standing::default());
    let authorization = Arc::new(crate::authz::Authorization::closed().with_standing(
        Arc::clone(&standing) as Arc<dyn crate::authz::access_tokens::TokenStanding>,
        Arc::clone(&clock.time),
    ));
    let c = Side::authorized(
        Host::timed("session-standing-c", Arc::clone(&clock.time)),
        Arc::clone(&clock.time),
        authorization,
        Duration::from_secs(300),
    );
    let m = Side::timed(
        Host::timed("session-standing-m", Arc::clone(&clock.time)),
        false,
        Arc::clone(&clock.time),
    );
    let id = active(&c, &m, None).await;
    let (_, key) = m.host.credential("data");
    let start = clock.time.now_secs();
    let reading = |responder: &mut Responder| {
        let request = MembershipRequest {
            action: Action::Fetch,
            membership_id: id,
            held_epoch: None,
            authority: None,
            endpoints: None,
        }
        .encode()
        .expect("encodes");
        responder.receive(Frame::Task(request))
    };

    // Revoked: refused at `open`, and an open session ends at its next frame.
    let mut open_before = responder(&c, token_of(&c, &m, start + 600), key.clone());
    open(
        &mut open_before,
        Operation::Membership,
        Some(Uuid::from_bytes(id).to_string()),
        None,
    )
    .expect("admitted while the token stands");
    standing.0.store(true, Ordering::SeqCst);
    let refused = reading(&mut open_before).expect_err("revoked meanwhile");
    assert_eq!(refused.code, codes::common::UNAUTHENTICATED);
    let refused = open(
        &mut responder(&c, token_of(&c, &m, start + 600), key.clone()),
        Operation::Membership,
        Some(Uuid::from_bytes(id).to_string()),
        None,
    )
    .expect_err("revoked");
    assert_eq!(refused.code, codes::common::UNAUTHENTICATED);
    standing.0.store(false, Ordering::SeqCst);

    // Expired: past its `exp` and the clock tolerance a token keeps.
    let mut open_before = responder(&c, token_of(&c, &m, start + 100), key.clone());
    open(
        &mut open_before,
        Operation::Membership,
        Some(Uuid::from_bytes(id).to_string()),
        None,
    )
    .expect("admitted while the token stands");
    clock.advance(Duration::from_secs(200));
    let refused = reading(&mut open_before).expect_err("expired meanwhile");
    assert_eq!(refused.code, codes::common::UNAUTHENTICATED);
    let refused = open(
        &mut responder(&c, token_of(&c, &m, start + 100), key.clone()),
        Operation::Membership,
        Some(Uuid::from_bytes(id).to_string()),
        None,
    )
    .expect_err("expired");
    assert_eq!(refused.code, codes::common::UNAUTHENTICATED);

    // The Authority Plane's revocations unread for longer than `revocation.max_staleness`: no
    // session opens, whatever the token, until a read.
    clock.advance(Duration::from_secs(150));
    let refused = open(
        &mut responder(&c, token_of(&c, &m, start + 3600), key.clone()),
        Operation::Membership,
        Some(Uuid::from_bytes(id).to_string()),
        None,
    )
    .expect_err("stale revocations");
    assert_eq!(refused.code, codes::common::UNAVAILABLE);
    c.registrations()
        .learn(
            &crate::membership::registration::revocations::Revoked {
                hosts: Vec::new(),
                keys: Vec::new(),
            },
            &permguard_core::authz::Principal::Identifier {
                issuer: testing::ISSUER.to_owned(),
                identifier: c.coordinating().identifier.clone(),
            },
        )
        .expect("read");
    let mut fresh = responder(&c, token_of(&c, &m, start + 3600), key);
    open(
        &mut fresh,
        Operation::Membership,
        Some(Uuid::from_bytes(id).to_string()),
        None,
    )
    .expect("admitted once the revocations were read");
    reading(&mut fresh).expect("answered");
}

/// SEC-025 (member half) and SEC-047, Roles (Tasks are operations): a task session opens only
/// under a token toward this Control Plane that holds the task's operation on the task's
/// selector. A token toward another Control Plane is refused at `open`, before any proof, even
/// holding every task's operation; one toward this Control Plane holding `members.join` but not
/// the task's operation is admitted, and its lease request refused, the channel ended.
#[tokio::test]
async fn sec_025_sec_047_a_task_session_opens_only_under_a_token_holding_its_operation_here() {
    let (c, m) = (
        Side::new("session-task-c", true),
        Side::new("session-task-m", false),
    );
    let id = active(&c, &m, None).await;
    let (_, key) = m.host.credential("data");
    let space = m.host.data_space().identifier().clone();
    let task = || {
        (
            Some(Uuid::from_bytes(id).to_string()),
            Some("decisions".to_owned()),
        )
    };
    let lease = || {
        crate::membership::record::LeaseRequest {
            membership_id: id,
            task_id: "decisions".to_owned(),
            epoch: 1,
            resource: "plane/data/tenant/platform/profile/native/zone/z1".to_owned(),
            member_boot_id: m.host.identity.boot_id(),
            evidence: Vec::new(),
        }
        .encode()
        .expect("encodes")
    };

    let elsewhere = PermguardId::parse(
        "permguard://cluster.local/global/local-region/platform/control-plane/payments",
    )
    .expect("an identifier");
    let toward_another = testing::token_of(
        &space,
        &elsewhere,
        &[(testing::member_operations(), "plane/data/*")],
        now() + 600,
    );
    let (membership, named) = task();
    let refused = open(
        &mut responder(&c, toward_another, key.clone()),
        Operation::Task,
        membership,
        named,
    )
    .expect_err("a token toward another Control Plane");
    assert_eq!(refused.code, codes::common::FORBIDDEN);

    let without = testing::token_of(
        &space,
        &c.coordinating().identifier,
        &[(
            &[crate::membership::registration::control::JOIN],
            "plane/control/*",
        )],
        now() + 600,
    );
    let mut admitted = responder(&c, without, key.clone());
    let (membership, named) = task();
    open(&mut admitted, Operation::Task, membership, named).expect("`members.join` admits");
    let refused = admitted
        .receive(Frame::Task(lease()))
        .expect_err("no `decisions.ship`");
    assert_eq!(refused.code, codes::common::FORBIDDEN);
    assert!(c.tasks.live.of(&id).is_empty(), "no session opened");

    let mut holding = responder(&c, token_of(&c, &m, now() + 600), key);
    let (membership, named) = task();
    open(&mut holding, Operation::Task, membership, named).expect("admitted");
    match holding.receive(Frame::Task(lease())).expect("leased").pop() {
        Some(Frame::Task(_)) => {}
        other => panic!("a lease, not {other:?}"),
    }
}

/// SEC-018 and SEC-025 (member half): the spaces of one Host each open their own session, each
/// resolved to its own registration by its token's `sub` and its connection's key, never the
/// other's; and a session reaches only memberships whose member is its own space, another space's
/// refused `forbidden`, even of the same Host.
#[tokio::test]
async fn sec_018_sec_025_each_space_of_a_host_opens_its_own_session_and_reaches_its_own_memberships()
 {
    let (c, m) = (
        Side::new("session-spaces-c", true),
        Side::new("session-spaces-m", false),
    );
    let id = active(&c, &m, None).await;
    // A second Data Plane on the member's Host: its own identifier, plane id and credential.
    let second = crate::spaces::Space::new(
        permguard_host_core::ids::PlaneId::from_bytes([0x26; 16]),
        permguard_core::identifier::PermguardId::parse(
            "permguard://cluster.local/global/local-region/platform/data-plane/second",
        )
        .expect("an identifier"),
    )
    .expect("a space");
    let ca = permguard_host_core::x509::testing::Ca::new("second-ca", None);
    let (der, private) = ca.issue(&second.identifier().to_string());
    let root = std::env::temp_dir().join(format!(
        "permguard-host-session-second-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&root).expect("a directory");
    std::fs::write(
        root.join("second.pem"),
        crate::membership::registration::testing::pem(&der),
    )
    .expect("written");
    std::fs::write(root.join("second.key"), private.serialize_pem()).expect("written");
    let credential = crate::first_contact::SigningCredential::at(
        root.join("second.pem"),
        root.join("second.key"),
    );
    let second_key = CredentialKey::of_certificate(&der).expect("its key");
    let data = RingKey(
        m.host
            .rings
            .iter()
            .find(|ring| ring.id() == crate::keys::ring::testing::DATA_ATTEST)
            .cloned()
            .expect("the data ring"),
        crate::composition::DATA_ATTEST.as_str(),
    );
    let registrations: Arc<ControlRegistrations> = c.registrations();
    testing::register(
        &registrations,
        &m.host.identity,
        &second,
        &credential,
        &second_key,
        &[&data],
        Generation::Claim(0),
        None,
        now(),
    )
    .expect("the second space registers");

    let (_, first_key) = m.host.credential("data");
    let second_token = || {
        space_token(
            second.identifier(),
            &c.coordinating().identifier,
            now() + 600,
        )
    };
    let mut first = responder(&c, token_of(&c, &m, now() + 600), first_key.clone());
    open(
        &mut first,
        Operation::Membership,
        Some(Uuid::from_bytes(id).to_string()),
        None,
    )
    .expect("the first");
    let mut other = responder(&c, second_token(), second_key.clone());
    open(
        &mut other,
        Operation::Membership,
        Some(Uuid::from_bytes(id).to_string()),
        None,
    )
    .expect("the second");
    let (first, other) = (
        first.session().expect("open").registration.clone(),
        other.session().expect("open").registration.clone(),
    );
    assert_eq!(first, Some(m.host.member()));
    assert_eq!(
        other,
        Some(Member {
            identifier: second.identifier().clone(),
            host_id: m.host.identity.host_id(),
            plane_id: *second.plane_id().as_bytes(),
            boot_id: m.host.identity.boot_id(),
        })
    );
    // One space's token on a connection proving the other's key resolves to neither.
    let refused = open(
        &mut responder(&c, second_token(), first_key),
        Operation::Membership,
        Some(Uuid::from_bytes(id).to_string()),
        None,
    )
    .expect_err("another space's key");
    assert_eq!(refused.code, codes::common::FORBIDDEN);

    // The second space asks for the first space's membership: another space's, refused.
    let mut reaching = responder(&c, second_token(), second_key);
    open(
        &mut reaching,
        Operation::Membership,
        Some(Uuid::from_bytes(id).to_string()),
        None,
    )
    .expect("admitted");
    let request = MembershipRequest {
        action: Action::Fetch,
        membership_id: id,
        held_epoch: None,
        authority: None,
        endpoints: None,
    }
    .encode()
    .expect("encodes");
    let refused = reaching
        .receive(Frame::Task(request))
        .expect_err("another space's membership");
    assert_eq!(refused.code, codes::common::FORBIDDEN);

    let _ = std::fs::remove_dir_all(root);
}

/// Frames out of their order, a frame beyond its bound and a peer's refusal end the channel.
#[test]
fn a_frame_out_of_order_or_beyond_its_bound_ends_the_channel() {
    let (c, m) = (
        Side::new("session-order-c", true),
        Side::new("session-order-m", false),
    );
    let (_, key) = m.host.credential("data");
    let refused = responder(&c, token_of(&c, &m, now() + 600), key.clone())
        .receive(Frame::Task(b"before open".to_vec()))
        .expect_err("a task before the open");
    assert_eq!(refused.code, codes::host::SESSION_REFUSED);
    let refused = responder(&c, token_of(&c, &m, now() + 600), key.clone())
        .receive(Frame::Open(vec![0; record::MAX_FRAME_BYTES + 1]))
        .expect_err("beyond the bound");
    assert_eq!(refused.code, codes::host::SESSION_REFUSED);
    let refused = responder(&c, token_of(&c, &m, now() + 600), key.clone())
        .receive(Frame::Proved(Vec::new()))
        .expect_err("a coordinator's frame from the member");
    assert_eq!(refused.code, codes::host::SESSION_REFUSED);
    let refused = responder(&c, token_of(&c, &m, now() + 600), key)
        .receive(Frame::Refusal {
            code: "Made Up!".to_owned(),
        })
        .expect_err("the peer refused");
    assert!(refused.reason.contains("an unregistered code"), "{refused}");
}
