// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Control Plane's space as the coordinator of Key registration, as its Host's Peer API serves
//! it (`req1-iam-community.md` Memberships, step 3; Key registration; Revocation): the Hosts of
//! the Data Planes that follow it enroll there with their own token, and each such space registers
//! its keys there with its own, every call under a token whose `aud` is this Control Plane.
//!
//! | Call                        | Operation, on `plane/control`        | The token of     |
//! | --------------------------- | ------------------------------------ | ---------------- |
//! | [`ControlRegistrations::challenge`] | `hosts.enroll` or `members.join` | the registrant |
//! | [`ControlRegistrations::enroll`]    | `hosts.enroll`                   | the Host       |
//! | [`ControlRegistrations::register`]  | `members.join`, the call proving the credential key the body names | the space |
//!
//! Every call is checked at acceptance and again inside the mutation that commits it: its token
//! still stands (its expiry, its status list, the Plane's degraded mode), and the Authority
//! Plane's revocations were read within `revocation.max_staleness`. The checks of the body, the
//! signatures, `previous`, the challenge and the generation are the [`Registrar`]'s, the same at
//! every coordinator.
//!
//! The same registrations admit the Control Plane's membership sessions
//! ([`ControlRegistrations::admit`]): a session acts for the space whose registration its token's
//! `sub` and its connection's credential key name, and the live sessions of the Control Plane's
//! side of the memberships are what tells another boot of a space from a clone (SEC-007).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use permguard_core::authz::{Actor, Principal, Resource};
use permguard_core::identifier::{HostId, PermguardId};
use permguard_core::{AccessDenial, ErrorClass, PeerIdentity, Refusal, codes};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::api::peer_planes::{Delivery, PeerServed};
use crate::authz::Authorization;
use crate::composition::MemberKeys;
use crate::refusal;
use crate::registration::keys::CredentialKey;
use crate::registration::record::{Enrollment, Registration};
use crate::registration::registrar::{Caller, Registered, Registrar, Sessions, answer_of};
use crate::registration::revocations::{Freshness, Learnt, Revoked};
use crate::session::record::Operation;
use crate::session::{Admitted, Member};
use crate::time::TimeGuard;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::published::{Presentation, Verified};

/// The operation a Host enrolls under.
pub const ENROLL: &str = "hosts.enroll";
/// The operation a space registers its keys under.
pub const JOIN: &str = "members.join";
/// The Plane whose resource the operations are asked on.
const PLANE: &str = "control";

/// A Control Plane's registrations, as its Host's Peer API serves them.
pub struct ControlRegistrations {
    own: PermguardId,
    registrar: Registrar,
    /// The live sessions of the Control Plane's side of the memberships, by space and boot.
    sessions: Arc<dyn Sessions>,
    authorization: Arc<Authorization>,
    time: Arc<TimeGuard>,
    /// When the Authority Plane's revocations were last read here: degraded before the first read
    /// since start, and past `revocation.max_staleness` from the last one.
    revocations: Freshness,
}

impl std::fmt::Debug for ControlRegistrations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ControlRegistrations")
            .field("own", &self.own.to_string())
            .finish_non_exhaustive()
    }
}

impl ControlRegistrations {
    /// The registrations of the Control Plane `own`, kept by `registrar`, another boot beside a
    /// live session of `sessions` refused as a clone, its calls authorized by `authorization` at
    /// the time `time` reads: degraded until the first read of the Authority Plane's revocations,
    /// then `max_staleness` after the last one.
    pub fn new(
        own: PermguardId,
        registrar: Registrar,
        sessions: Arc<dyn Sessions>,
        authorization: Arc<Authorization>,
        time: Arc<TimeGuard>,
        max_staleness: Duration,
    ) -> Self {
        Self {
            own,
            registrar,
            sessions,
            authorization,
            time,
            revocations: Freshness::new(max_staleness),
        }
    }

    /// The Control Plane they are of.
    pub fn identifier(&self) -> &PermguardId {
        &self.own
    }

    /// Its registrar: the Hosts enrolled, the registrations held, the revoked Hosts' keys to
    /// report.
    pub fn registrar(&self) -> &Registrar {
        &self.registrar
    }

    /// Whether it is degraded now: the Authority Plane's revocations not read since start, or not
    /// within `revocation.max_staleness`, so it accepts no enrollment and no registration.
    pub fn degraded(&self) -> bool {
        self.revocations.degraded(self.time.now_secs())
    }

    /// Applies the Authority Plane's revocations, read whole now: each Host enrolled here that
    /// they name revoked here, each key a registration here proved revoked with its registration,
    /// then the read recorded, so it is not degraded until `revocation.max_staleness` from now.
    pub fn learn(
        &self,
        revoked: &Revoked,
        initiator: &Principal,
    ) -> Result<Learnt, refusal::Refusal> {
        let now = self.time.now_secs();
        let learnt = crate::registration::revocations::learn(
            &self.registrar,
            &self.own,
            revoked,
            initiator,
            now,
        )?;
        self.revocations.read(now);
        Ok(learnt)
    }

    /// A single-use challenge for an enrollment or a registration, to a caller holding
    /// `hosts.enroll` or `members.join` toward this Control Plane.
    pub fn challenge(&self, actor: &Actor) -> Result<String, Refusal> {
        self.authorize(actor, ENROLL)
            .or_else(|_| self.authorize(actor, JOIN))?;
        self.stands(actor).map_err(answer_of)?;
        self.registrar
            .challenge(principal_of(actor)?, self.time.now_secs())
            .map_err(answer_of)
    }

    /// Step 1, Host enrollment: the Host's identity key bound to its `host_id`, by the Host itself
    /// with its own token (`hosts.enroll`). Answers the revision of the registry.
    pub fn enroll(&self, actor: &Actor, enrollment: &[u8]) -> Result<u64, Refusal> {
        self.authorize(actor, ENROLL)?;
        self.stands(actor).map_err(answer_of)?;
        let stands = || self.stands(actor);
        self.registrar
            .enroll(
                Caller {
                    principal: principal_of(actor)?,
                    credential: None,
                    stands: Some(&stands),
                },
                enrollment,
                self.time.now_secs(),
            )
            .map_err(answer_of)
    }

    /// Step 2, space registration: a space's keys bound to its enrolled Host, by the space with
    /// its own token (`members.join`), on a call proving `credential`. Answers the digest the
    /// next registration names as its `previous`.
    pub fn register(
        &self,
        actor: &Actor,
        credential: Option<&CredentialKey>,
        registration: &[u8],
    ) -> Result<Registered, Refusal> {
        self.authorize(actor, JOIN)?;
        self.stands(actor).map_err(answer_of)?;
        let stands = || self.stands(actor);
        self.registrar
            .register(
                Caller {
                    principal: principal_of(actor)?,
                    credential,
                    stands: Some(&stands),
                },
                registration,
                self.sessions.as_ref(),
                self.time.now_secs(),
            )
            .map_err(answer_of)
    }

    /// Whether `actor`'s token holds `operation` anywhere under `plane/control`, toward this
    /// Control Plane: a Host's `hosts.enroll@plane/control/*`, a Data Plane's `members.join` on
    /// the zones its permissions name.
    fn authorize(&self, actor: &Actor, operation: &str) -> Result<(), AccessDenial> {
        self.authorization
            .may_act_under(actor, operation, &Resource::plane(PLANE))?;
        match actor {
            Actor::Authenticated(context) if context.audience() == Some(&self.own.to_string()) => {
                Ok(())
            }
            _ => Err(AccessDenial::forbidden(format!(
                "a call at `{}` is made with a token for it",
                self.own
            ))),
        }
    }

    /// Admits a membership session of `operation`, opened with `actor`'s token on a connection
    /// whose client certificate proves `credential` (`req1-iam-community.md` Memberships; Key
    /// registration, step 3): `members.join` held under `plane/control`, or for `prove`
    /// `members.join` or `hosts.enroll`; the token toward this Control Plane, still standing, and
    /// the Authority Plane's revocations read within `revocation.max_staleness`; then, for any
    /// operation but `prove`, the registration held here whose `identifier` is the token's `sub`
    /// and whose credential key the connection proves, its Host enrolled and neither revoked
    /// (SEC-002: a space that holds none registers first). Answers that registration with the Host
    /// identity its enrollment here proved, and that identity's presentation; `None` for `prove`.
    pub fn admit(
        &self,
        actor: &Actor,
        credential: &CredentialKey,
        operation: Operation,
    ) -> Result<Option<Admitted>, refusal::Refusal> {
        let authorized = match operation {
            Operation::Prove => self
                .authorize(actor, JOIN)
                .or_else(|_| self.authorize(actor, ENROLL)),
            Operation::Enroll | Operation::Membership | Operation::Task => {
                self.authorize(actor, JOIN)
            }
        };
        authorized.map_err(|denial| refusal::Refusal {
            code: denial.code(),
            reason: denial.message().to_owned(),
        })?;
        self.stands(actor)?;
        if operation == Operation::Prove {
            return Ok(None);
        }
        let subject = match actor {
            Actor::Authenticated(context) => match context.authorization_principal() {
                Principal::Identifier { identifier, .. } => identifier.clone(),
                _ => {
                    return Err(refusal::Refusal::forbidden(
                        "a membership session is opened with a workload's token",
                    ));
                }
            },
            _ => {
                return Err(refusal::Refusal::forbidden(
                    "a membership session is opened with an access token",
                ));
            }
        };
        let registry = self.registrar.registry()?;
        let unreadable = |why: String| refusal::Refusal {
            code: codes::common::UNAVAILABLE,
            reason: format!("a registration held here does not read: {why}"),
        };
        let mut held = None;
        for registration in registry.spaces.values() {
            if registration.identifier != subject {
                continue;
            }
            let registration = Registration::decode(&registration.bytes().map_err(unreadable)?)
                .map_err(|error| unreadable(error.0))?;
            if registration.body().credential_key == credential.thumbprint() {
                held = Some(registration.body().clone());
                break;
            }
        }
        let body = held.ok_or_else(|| {
            refusal::Refusal::forbidden(format!(
                "`{subject}` holds no registration here under the key its connection proves: the \
                 space registers first"
            ))
        })?;
        if registry
            .revoked(&body.host_id, &body.plane_id)
            .map_err(unreadable)?
        {
            return Err(refusal::Refusal::forbidden(
                "the space's registration is revoked here: its Host or its credential key",
            ));
        }
        let host = registry
            .hosts
            .get(&body.host_id)
            .ok_or_else(|| refusal::Refusal::forbidden("the space's Host is not enrolled here"))?;
        let enrollment = URL_SAFE_NO_PAD
            .decode(&host.enrollment)
            .map_err(|_| unreadable("an enrollment held is not base64url".to_owned()))
            .and_then(|bytes| Enrollment::decode(&bytes).map_err(|error| unreadable(error.0)))?;
        let presentation = Presentation {
            document: enrollment.body().document.clone(),
            successions: enrollment.body().successions.clone(),
            first_public_key: enrollment.body().first_public_key.clone(),
        }
        .encode()
        .map_err(|error| unreadable(error.0))?;
        Ok(Some(Admitted {
            member: Member {
                identifier: body.identifier,
                host_id: body.host_id,
                plane_id: body.plane_id,
                boot_id: body.boot_id,
            },
            host: enrollment.identity().clone(),
            presentation,
        }))
    }

    /// Refuses a call once its token no longer stands, or the Authority Plane's revocations have
    /// not been read since start or within `revocation.max_staleness`: asked at acceptance and in
    /// the commit, and at every frame of a membership session.
    pub(crate) fn stands(&self, actor: &Actor) -> Result<(), refusal::Refusal> {
        self.authorization
            .token_stands(actor)
            .map_err(|denial| refusal::Refusal {
                code: denial.code(),
                reason: denial.message().to_owned(),
            })?;
        self.revocations.stands(self.time.now_secs())
    }
}

/// The registrations a Control Plane's space coordinates, filled once its Plane opened them: what
/// the Host's Peer API serves the Hosts and spaces that register there (`req1-iam-community.md`
/// Key registration). Until it is filled, a call there is refused `unavailable`.
#[derive(Default)]
pub struct RegistrationSlot(std::sync::OnceLock<Arc<ControlRegistrations>>);

impl RegistrationSlot {
    /// `registrations` are served from now on; filled once.
    pub fn fill(&self, registrations: Arc<ControlRegistrations>) -> Result<(), String> {
        self.0
            .set(registrations)
            .map_err(|_| "a Plane serves the space's registrations already".to_owned())
    }

    /// The registrations served, once filled.
    pub fn get(&self) -> Option<Arc<ControlRegistrations>> {
        self.0.get().cloned()
    }
}

impl MemberKeys for RegistrationSlot {
    /// Refused while the space's Plane serves no registrations: no key is accepted unchecked.
    fn check(&self, plane_id: &[u8; 16], purpose: &str, public: &[u8]) -> Result<(), String> {
        let registrations = self
            .get()
            .ok_or("the space serves no registrations yet: no member key is accepted")?;
        registrations
            .registrar()
            .check_key(plane_id, purpose, public)
            .map_err(|refusal| refusal.reason)
    }

    fn identity(&self, host_id: &HostId) -> Result<Verified, String> {
        let registrations = self
            .get()
            .ok_or("the space serves no registrations yet: no member Host is known")?;
        registrations
            .registrar()
            .enrolled_identity(host_id)
            .map_err(|refusal| refusal.reason)
    }

    fn keys(&self, plane_id: &[u8; 16], purpose: &str) -> Result<Vec<Vec<u8>>, String> {
        let registrations = self
            .get()
            .ok_or("the space serves no registrations yet: no member key is known")?;
        registrations
            .registrar()
            .registered_keys(plane_id, purpose)
            .map_err(|refusal| refusal.reason)
    }
}

/// The slots of every space of this Host whose Control Plane serves registrations, by plane id:
/// what such a Plane finds its own in, through its context.
#[derive(Default)]
pub struct RegistrationSlots(pub BTreeMap<PlaneId, Arc<RegistrationSlot>>);

/// A Control Plane of this Host as its Peer API serves its registrations, from before they are
/// open: a call is refused `unavailable` until they are.
pub struct Registering {
    pub identifier: PermguardId,
    pub registrations: Arc<RegistrationSlot>,
}

impl Registering {
    fn open(&self) -> Result<Arc<ControlRegistrations>, Refusal> {
        self.registrations.get().ok_or_else(|| {
            Refusal::new(
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                format!(
                    "the registrations of `{}` are not open yet: send it again",
                    self.identifier
                ),
            )
        })
    }
}

impl PeerServed for Registering {
    fn identifier(&self) -> &PermguardId {
        &self.identifier
    }

    fn challenge(&self, actor: &Actor) -> Result<String, Refusal> {
        self.open()?.challenge(actor)
    }

    fn enroll(&self, actor: &Actor, enrollment: &[u8]) -> Result<u64, Refusal> {
        self.open()?.enroll(actor, enrollment)
    }

    /// A connection that showed no certificate proves no key, which the registrar judges.
    fn register(
        &self,
        actor: &Actor,
        peer: Option<&PeerIdentity>,
        registration: &[u8],
    ) -> Result<Registered, Refusal> {
        let registrations = self.open()?;
        let credential = peer
            .and_then(|peer| peer.chain().first())
            .map(|certificate| CredentialKey::of_certificate(certificate))
            .transpose()
            .map_err(|why| {
                AccessDenial::forbidden(format!(
                    "the connection's certificate does not read: {why}"
                ))
            })?;
        registrations.register(actor, credential.as_ref(), registration)
    }

    /// Refused: no trail and no report is delivered to it.
    fn deliver(&self, _: &Actor, _: &CredentialKey, _: Delivery<'_>) -> Result<Vec<u8>, Refusal> {
        Err(Refusal::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            format!(
                "`{}` takes registrations, never a delivery",
                self.identifier
            ),
        ))
    }
}

/// The principal of `actor`'s token: what an enrollment or a registration is bound to.
fn principal_of(actor: &Actor) -> Result<&Principal, Refusal> {
    match actor {
        Actor::Authenticated(context) if context.token().is_some() => {
            Ok(context.authorization_principal())
        }
        _ => Err(AccessDenial::unauthenticated("an access token is required").into()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;
    use std::time::Duration;

    use permguard_core::BoxFuture;
    use permguard_core::authz::{
        Actor, ActorContext, AuthorizationDetail, Confirmation, Principal, Selector, TokenGrant,
    };
    use permguard_core::time::ManualClock;

    use super::*;
    use crate::registration::host::RingKey;
    use crate::registration::record::{Enrollment, Generation};
    use crate::registration::report::{self, KeyReport, KeyReports};
    use crate::registration::revocations::Revoked;
    use crate::registration::testing::{
        DATA_PLANE, ISSUER, Live, NOW, TestHost, TestSpace, body, coordinator_on, data_space,
        identifier, scratch, signed,
    };
    use crate::time::ManualMonotonic;
    use permguard_host_core::ids::PlaneId;

    const CONTROL_PLANE: &str =
        "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
    const OTHER_CONTROL_PLANE: &str =
        "permguard://acme.com/global/eu-west-1/platform/control-plane/payments";
    /// The Control Plane's space, which coordinates.
    const SPACE: PlaneId = PlaneId::from_bytes([7; 16]);
    /// A zone of billing, where the Data Plane's permissions put `members.join`.
    const ZONE: &str =
        "plane/control/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000010/*";
    const MAX_STALENESS: Duration = Duration::from_secs(300);

    /// A Control Plane's registrations on a volume of their own, at a clock the test moves.
    struct Coordinating {
        control: ControlRegistrations,
        /// The live sessions its registrations read.
        live: Arc<Live>,
        clock: Arc<ManualClock>,
        monotonic: Arc<ManualMonotonic>,
        _engine: Arc<crate::operations::mutation::Mutations>,
    }

    impl Coordinating {
        /// A Control Plane's registrations once its pass has read the revocations, as it does at
        /// once after its start.
        fn on(root: &std::path::Path) -> Self {
            let coordinating = Self::unread(root);
            coordinating.read_revocations();
            coordinating
        }

        /// A Control Plane's registrations just started, before its first revocation read.
        fn unread(root: &std::path::Path) -> Self {
            let clock = Arc::new(ManualClock::at(i64::try_from(NOW).expect("a time")));
            let monotonic = Arc::new(ManualMonotonic::default());
            let time = Arc::new(TimeGuard::new(
                Arc::clone(&clock) as Arc<dyn permguard_core::time::Clock>,
                Arc::clone(&monotonic) as Arc<dyn crate::time::Monotonic>,
                Duration::from_secs(30),
            ));
            let (registrar, engine) = coordinator_on(root, SPACE);
            let live = Arc::new(Live::default());
            Self {
                live: Arc::clone(&live),
                control: ControlRegistrations::new(
                    identifier(CONTROL_PLANE),
                    registrar,
                    Arc::clone(&live) as Arc<dyn Sessions>,
                    Arc::new(Authorization::closed()),
                    time,
                    MAX_STALENESS,
                ),
                clock,
                monotonic,
                _engine: engine,
            }
        }

        /// The Authority Plane's revocations read, naming nothing.
        fn read_revocations(&self) {
            let reporter = Principal::identified(ISSUER.to_owned(), identifier(CONTROL_PLANE));
            self.control
                .learn(&Revoked::default(), &reporter)
                .expect("read");
        }

        /// Moves both clocks by `by`.
        fn advance(&self, by: Duration) {
            self.clock
                .jump(i64::try_from(by.as_secs()).expect("seconds"));
            self.monotonic.advance(by);
        }
    }

    /// A token of `subject` toward `audience`, holding `operations` on `selector`.
    fn token(subject: &str, audience: &str, operations: &[&str], selector: &str) -> Actor {
        Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject(ISSUER, subject).expect("a principal"),
            TokenGrant {
                details: vec![AuthorizationDetail {
                    selector: Selector::parse(selector).expect("a selector"),
                    actions: operations.iter().map(|op| (*op).to_owned()).collect(),
                }],
                tenant: None,
                audience: audience.to_owned(),
                confirmation: Confirmation::Key("jkt".to_owned()),
                expires_at: NOW + 600,
                degraded: false,
                jti: "j".to_owned(),
                list_uri: "u".to_owned(),
                list_iat: 1,
                list_digest: [0; 32],
                list_index: 0,
            },
        ))
    }

    /// The Host's own token toward the Control Plane, `hosts.enroll@plane/control/*`.
    fn host_token(host: &TestHost) -> Actor {
        token(
            &host.host_identifier().to_string(),
            CONTROL_PLANE,
            &[ENROLL],
            "plane/control/*",
        )
    }

    /// The Data Plane's token toward the Control Plane: `members.join` on its zone, as
    /// `data-plane-member` gives it.
    fn space_token() -> Actor {
        token(DATA_PLANE, CONTROL_PLANE, &[JOIN], ZONE)
    }

    /// The code a refusal answers with.
    fn code(refusal: &Refusal) -> &'static str {
        match refusal {
            Refusal::Api(error) | Refusal::Conflict { error, .. } => error.code(),
            Refusal::Denied(denial) => denial.code(),
        }
    }

    fn enroll(coordinating: &ControlRegistrations, host: &TestHost) -> Result<u64, Refusal> {
        let actor = host_token(host);
        let challenge = coordinating.challenge(&actor)?;
        let enrollment = Enrollment::sign(&host.identity, &challenge, NOW).expect("signed");
        coordinating.enroll(&actor, enrollment.bytes())
    }

    /// A registration of `space`'s data keys under `generation`, continuing `previous`, on a
    /// challenge the Control Plane issued to the space.
    fn registration(
        coordinating: &ControlRegistrations,
        host: &TestHost,
        space: &TestSpace,
        generation: Generation,
        previous: Option<permguard_objects::digest::Digest>,
        boot: Option<[u8; 16]>,
    ) -> crate::registration::record::Registration {
        let data = RingKey(
            Arc::clone(&host.data),
            crate::composition::DATA_ATTEST.as_str(),
        );
        let challenge = coordinating.challenge(&space_token()).expect("a challenge");
        let (mut held, signers) = body(host, space, &[&data], generation, previous, challenge);
        if let Some(boot) = boot {
            held.boot_id = boot;
        }
        signed(host, space, held, &signers)
    }

    /// SEC-019: a space registers its keys at its Control Plane only once its Host enrolled there
    /// with its own token, never with the space's, and the registration is then held under the
    /// Host it names.
    #[test]
    fn sec_019_a_space_registers_at_its_control_plane_only_on_a_host_enrolled_with_its_own_token() {
        let root = scratch("control-sec-019");
        let coordinating = Coordinating::on(&root.join("control"));
        let host = TestHost::new(root.join("host"));
        let space = data_space(&host);
        let first = registration(
            &coordinating.control,
            &host,
            &space,
            Generation::Claim(0),
            None,
            None,
        );

        // No Host enrolled: the space is refused.
        let refused = coordinating
            .control
            .register(&space_token(), Some(&space.key), first.bytes())
            .expect_err("the Host is not enrolled");
        assert_eq!(code(&refused), codes::common::FORBIDDEN);

        // The space's own token enrolls nothing: it holds no `hosts.enroll`, and the enrollment
        // is the Host's, never another workload's.
        let challenge = coordinating
            .control
            .challenge(&space_token())
            .expect("a challenge");
        let enrollment = Enrollment::sign(&host.identity, &challenge, NOW).expect("signed");
        let refused = coordinating
            .control
            .enroll(&space_token(), enrollment.bytes())
            .expect_err("a space's token enrolls no Host");
        assert_eq!(code(&refused), codes::common::FORBIDDEN);
        let refused = coordinating
            .control
            .enroll(
                &token(DATA_PLANE, CONTROL_PLANE, &[ENROLL], "plane/control/*"),
                enrollment.bytes(),
            )
            .expect_err("only the Host enrolls itself");
        assert_eq!(code(&refused), codes::common::FORBIDDEN);
        assert!(
            coordinating
                .control
                .registrar()
                .registry()
                .expect("the registry")
                .hosts
                .is_empty()
        );

        // The Host enrolls with its own token, and the space registers with its own.
        enroll(&coordinating.control, &host).expect("enrolled");
        let second = registration(
            &coordinating.control,
            &host,
            &space,
            Generation::Claim(0),
            None,
            None,
        );
        let registered = coordinating
            .control
            .register(&space_token(), Some(&space.key), second.bytes())
            .expect("registered");
        assert_eq!(registered.digest, second.digest().to_string());
        let registry = coordinating.control.registrar().registry().expect("read");
        let held = &registry.spaces[&space.plane_id.to_string()];
        assert_eq!(held.host_id, host.identity.host_id());
        assert_eq!(held.identifier.as_str(), DATA_PLANE);
        assert_eq!(held.digest, registered.digest);
    }

    /// A Control Plane is served on the Peer API from before its registrations are open: every call
    /// is refused `unavailable` until they are, then answered by them, a connection that showed no
    /// certificate proving no key. It takes no delivery.
    #[test]
    fn a_control_plane_is_served_before_its_registrations_are_open() {
        let root = scratch("control-served");
        let slot = Arc::new(RegistrationSlot::default());
        let served = Registering {
            identifier: identifier(CONTROL_PLANE),
            registrations: Arc::clone(&slot),
        };
        let host = TestHost::new(root.join("host"));
        let space = data_space(&host);
        for refused in [
            served.challenge(&space_token()).expect_err("not open"),
            served.enroll(&space_token(), b"").expect_err("not open"),
            served
                .register(&space_token(), None, b"")
                .expect_err("not open"),
        ] {
            assert_eq!(code(&refused), codes::common::UNAVAILABLE);
        }

        let Coordinating {
            control, _engine, ..
        } = Coordinating::on(&root.join("control"));
        let control = Arc::new(control);
        slot.fill(Arc::clone(&control)).expect("once");
        assert!(slot.fill(Arc::clone(&control)).is_err(), "only once");
        served.challenge(&space_token()).expect("a challenge");
        enroll(&control, &host).expect("enrolled");
        let first = registration(&control, &host, &space, Generation::Claim(0), None, None);
        let refused = served
            .register(&space_token(), None, first.bytes())
            .expect_err("no credential key proved");
        assert_eq!(code(&refused), codes::common::FORBIDDEN);
        let refused = served
            .deliver(&space_token(), &space.key, Delivery::Report(b""))
            .expect_err("no delivery");
        assert_eq!(code(&refused), codes::common::INVALID_ARGUMENT);
    }

    /// SEC-002: no instance is registered without its Host's identity key and its own keys
    /// signing: a call that proves no credential key, or another than the one the body names,
    /// is refused, and a registration for another workload than the token's.
    #[test]
    fn sec_002_no_space_registers_at_its_control_plane_without_its_host_and_its_keys_signing() {
        let root = scratch("control-sec-002");
        let coordinating = Coordinating::on(&root.join("control"));
        let host = TestHost::new(root.join("host"));
        let space = data_space(&host);
        enroll(&coordinating.control, &host).expect("enrolled");
        let held = registration(
            &coordinating.control,
            &host,
            &space,
            Generation::Claim(0),
            None,
            None,
        );
        let refused = coordinating
            .control
            .register(&space_token(), None, held.bytes())
            .expect_err("no credential key proved");
        assert_eq!(code(&refused), codes::common::FORBIDDEN);
        let (_, another) = host.issue("another", DATA_PLANE);
        let refused = coordinating
            .control
            .register(&space_token(), Some(&another), held.bytes())
            .expect_err("another key than the body names");
        assert_eq!(code(&refused), codes::common::FORBIDDEN);
        let refused = coordinating
            .control
            .register(
                &token(
                    "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02",
                    CONTROL_PLANE,
                    &[JOIN],
                    ZONE,
                ),
                Some(&space.key),
                held.bytes(),
            )
            .expect_err("a registration for another workload");
        assert_eq!(code(&refused), codes::common::FORBIDDEN);
        // A Host with an identity of its own, not enrolled, cannot register this one's space.
        let thief = TestHost::new(root.join("thief"));
        let (credential, key) = thief.issue("stolen", DATA_PLANE);
        let stolen = registration(
            &coordinating.control,
            &thief,
            &TestSpace {
                identifier: space.identifier.clone(),
                plane_id: space.plane_id,
                credential,
                key,
            },
            Generation::Claim(0),
            None,
            None,
        );
        let refused = coordinating
            .control
            .register(&space_token(), Some(&space.key), stolen.bytes())
            .expect_err("signed by a Host not enrolled, under another key");
        assert_eq!(code(&refused), codes::common::FORBIDDEN);
        assert!(
            coordinating
                .control
                .registrar()
                .registry()
                .expect("read")
                .spaces
                .is_empty()
        );
    }

    /// SEC-007: a copied volume never takes over by itself. Another boot of the space under the
    /// claim generation held is the owner started again (D-668) while no session of the held boot
    /// is live here, and continues the chain; beside a live task session of the boot held it is a
    /// clone, whatever its generation; a lower generation, a generation of the other kind and a
    /// registration that does not continue the one held are refused stale, so a copy of the volume
    /// taken before the held registration never takes over.
    #[test]
    fn sec_007_at_the_control_plane_a_restart_continues_the_chain_and_a_stale_copy_is_refused() {
        let root = scratch("control-sec-007");
        let coordinating = Coordinating::on(&root.join("control"));
        let host = TestHost::new(root.join("host"));
        let space = data_space(&host);
        enroll(&coordinating.control, &host).expect("enrolled");
        let first = registration(
            &coordinating.control,
            &host,
            &space,
            Generation::Claim(4),
            None,
            None,
        );
        coordinating
            .control
            .register(&space_token(), Some(&space.key), first.bytes())
            .expect("registered");

        // A copy of the volume from before that registration: it names none, a fork.
        let forked = registration(
            &coordinating.control,
            &host,
            &space,
            Generation::Claim(4),
            None,
            Some([0xc0; 16]),
        );
        let refused = coordinating
            .control
            .register(&space_token(), Some(&space.key), forked.bytes())
            .expect_err("does not continue the registration held");
        assert_eq!(code(&refused), codes::iam::REGISTRATION_STALE);
        // A boot under a lower claim, or a lease generation, never replaces the one held.
        for generation in [Generation::Claim(3), Generation::Lease(9)] {
            let lower = registration(
                &coordinating.control,
                &host,
                &space,
                generation,
                Some(first.digest()),
                Some([0xc1; 16]),
            );
            let refused = coordinating
                .control
                .register(&space_token(), Some(&space.key), lower.bytes())
                .expect_err("a lower generation, or one of the other kind");
            assert_eq!(code(&refused), codes::iam::REGISTRATION_STALE);
        }

        // The owner started again: a new boot under the claim held continues the chain.
        let restarted = registration(
            &coordinating.control,
            &host,
            &space,
            Generation::Claim(4),
            Some(first.digest()),
            Some([0xc2; 16]),
        );
        let registered = coordinating
            .control
            .register(&space_token(), Some(&space.key), restarted.bytes())
            .expect("a restart under the claim held, the chain continued");
        assert_eq!(registered.digest, restarted.digest().to_string());

        // While the registration held has a live task session at this Control Plane, another
        // boot is a clone whatever its generation: the registrar reads the live sessions.
        let live = (*space.plane_id.as_bytes(), [0xc2; 16]);
        coordinating
            .live
            .0
            .lock()
            .expect("the live sessions")
            .insert(live);
        let cloned = registration(
            &coordinating.control,
            &host,
            &space,
            Generation::Claim(5),
            Some(restarted.digest()),
            Some([0xc4; 16]),
        );
        let refused = coordinating
            .control
            .register(&space_token(), Some(&space.key), cloned.bytes())
            .expect_err("another boot beside a live session");
        assert_eq!(code(&refused), codes::iam::REGISTRATION_CLONE);
        coordinating
            .live
            .0
            .lock()
            .expect("the live sessions")
            .remove(&live);

        // A takeover, the claim raised once the old writer is fenced, continues it too.
        let taken_over = registration(
            &coordinating.control,
            &host,
            &space,
            Generation::Claim(5),
            Some(restarted.digest()),
            Some([0xc3; 16]),
        );
        let registered = coordinating
            .control
            .register(&space_token(), Some(&space.key), taken_over.bytes())
            .expect("a higher generation, the chain continued");
        assert_eq!(registered.digest, taken_over.digest().to_string());
    }

    /// The Authority Plane as a test reaches it: every report acknowledged, and kept.
    #[derive(Default)]
    struct Acknowledging(std::sync::Mutex<Vec<KeyReport>>);

    impl KeyReports for Acknowledging {
        fn report<'a>(
            &'a self,
            report: &'a KeyReport,
        ) -> BoxFuture<'a, Result<(), refusal::Refusal>> {
            Box::pin(async move {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(report.clone());
                Ok(())
            })
        }
    }

    /// SEC-003: once the Control Plane learns from the Authority Plane's revocations that a Host
    /// is revoked, the Host enrolls and registers no more there, and the keys its spaces
    /// registered are reported until the Authority Plane acknowledges them.
    #[tokio::test]
    async fn sec_003_a_revoked_host_registers_no_more_at_the_control_plane_and_its_keys_are_reported()
     {
        let root = scratch("control-sec-003");
        let coordinating = Coordinating::on(&root.join("control"));
        let host = TestHost::new(root.join("host"));
        let space = data_space(&host);
        enroll(&coordinating.control, &host).expect("enrolled");
        let first = registration(
            &coordinating.control,
            &host,
            &space,
            Generation::Claim(0),
            None,
            None,
        );
        coordinating
            .control
            .register(&space_token(), Some(&space.key), first.bytes())
            .expect("registered");

        let reporter = Principal::identified(ISSUER.to_owned(), identifier(CONTROL_PLANE));
        let learnt = coordinating
            .control
            .learn(
                &Revoked {
                    hosts: vec![host.host_identifier()],
                    keys: Vec::new(),
                },
                &reporter,
            )
            .expect("learnt");
        assert_eq!((learnt.hosts, learnt.keys), (1, 0));

        let refused = enroll(&coordinating.control, &host).expect_err("revoked");
        assert_eq!(code(&refused), codes::common::FORBIDDEN);
        let next = registration(
            &coordinating.control,
            &host,
            &space,
            Generation::Claim(0),
            Some(first.digest()),
            None,
        );
        let refused = coordinating
            .control
            .register(&space_token(), Some(&space.key), next.bytes())
            .expect_err("revoked");
        assert_eq!(code(&refused), codes::common::FORBIDDEN);

        let authority = Acknowledging::default();
        let acknowledged = report::send(coordinating.control.registrar(), &authority, &reporter)
            .await
            .expect("sent");
        assert_eq!(acknowledged, 1);
        let reported = authority.0.lock().expect("held").clone();
        assert_eq!(reported.len(), 1);
        assert_eq!(reported[0].host, host.host_identifier());
        assert_eq!(reported[0].registrations.len(), 1);
        let (revoked_host, denied) = report::verify(&reported[0]).expect("the report verifies");
        assert_eq!(revoked_host, host.host_identifier());
        assert!(denied.contains(space.key.thumbprint()));
        // Acknowledged: nothing is sent again.
        assert_eq!(
            report::send(coordinating.control.registrar(), &authority, &reporter)
                .await
                .expect("sent"),
            0
        );
    }

    /// SEC-008: a Control Plane that has not read the Authority Plane's revocations since its
    /// start, or within `revocation.max_staleness` of its last read, takes no enrollment and no
    /// registration, `unavailable`, until a read succeeds (D-WP84-1).
    #[test]
    fn sec_008_past_max_staleness_without_a_read_the_control_plane_registers_nothing() {
        let root = scratch("control-sec-008");
        let coordinating = Coordinating::unread(&root.join("control"));
        let host = TestHost::new(root.join("host"));
        // Just started: a revocation made while it was stopped may be unknown here.
        assert!(coordinating.control.degraded());
        let refused = coordinating
            .control
            .challenge(&host_token(&host))
            .expect_err("degraded until the first read");
        assert_eq!(code(&refused), codes::common::UNAVAILABLE);
        coordinating.read_revocations();
        coordinating
            .control
            .challenge(&host_token(&host))
            .expect("served once read");

        coordinating.advance(MAX_STALENESS + Duration::from_secs(1));
        assert!(coordinating.control.degraded());
        let refused = coordinating
            .control
            .challenge(&host_token(&host))
            .expect_err("degraded");
        assert_eq!(code(&refused), codes::common::UNAVAILABLE);

        let reporter = Principal::identified(ISSUER.to_owned(), identifier(CONTROL_PLANE));
        coordinating
            .control
            .learn(&Revoked::default(), &reporter)
            .expect("read");
        assert!(!coordinating.control.degraded());
        coordinating
            .control
            .challenge(&host_token(&host))
            .expect("served again");
    }

    /// SEC-047: a registration is taken only under a token for this Control Plane, its `aud`, and
    /// holding the operation of its step: a token toward another Control Plane, or one without
    /// the operation, is refused.
    #[test]
    fn sec_047_a_control_plane_takes_registrations_only_under_a_token_for_itself() {
        let root = scratch("control-sec-047");
        let coordinating = Coordinating::on(&root.join("control"));
        let host = TestHost::new(root.join("host"));
        for refused in [
            token(
                &host.host_identifier().to_string(),
                OTHER_CONTROL_PLANE,
                &[ENROLL],
                "plane/control/*",
            ),
            token(
                &host.host_identifier().to_string(),
                CONTROL_PLANE,
                &["policy.mirror"],
                "plane/control/*",
            ),
            token(
                &host.host_identifier().to_string(),
                CONTROL_PLANE,
                &[ENROLL],
                "plane/data/*",
            ),
        ] {
            let refusal = coordinating
                .control
                .challenge(&refused)
                .expect_err("not a token for this Control Plane's registrations");
            assert_eq!(code(&refusal), codes::common::FORBIDDEN);
        }
        let refusal = coordinating
            .control
            .challenge(&Actor::Anonymous)
            .expect_err("no token");
        assert!(
            [codes::common::UNAUTHENTICATED, codes::common::FORBIDDEN].contains(&code(&refusal)),
            "{refusal:?}"
        );
    }
}
