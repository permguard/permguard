// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's side of Key registration (`req1-iam-community.md`): it enrolls at each
//! coordinator once a start, with its own token, then registers each space's keys there with the
//! space's token, at the first join and at every rotation.
//!
//! ```text
//! Host   ── challenge, its own token ─────────────▶ coordinator
//!        ── enrollment: host_id ↔ identity key ───▶ (at each start, and after an identity rotation)
//! space  ── challenge, the space's token ─────────▶
//!        ── registration: identifier, host_id, plane_id, boot_id, generation, keys, previous
//!           signed by host/identity, credential and each key ─▶ acknowledged: its digest
//! ```
//!
//! | Rule                                   | Here                                                              |
//! | -------------------------------------- | ----------------------------------------------------------------- |
//! | toward                                 | the Audit and the Inventory Plane the platform record names ([`Destination`]); the Control Plane each space follows, its `control.identifier`, on its Peer API ([`Followed`]) |
//! | a new registration                     | when the keys, the credential key, the boot or the generation changed since the one acknowledged |
//! | `previous`                             | the digest the coordinator acknowledged last, never one it did not |
//! | kept before it is sent                 | a registration is kept as pending before it leaves, and sent again as it is until answered |
//! | one generation                         | the claim generation on a volume, the lease generation of the lease a shared Host registers under |
//!
//! How a message reaches the coordinator, its Peer API with the right token, is [`Coordinator`]'s.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::BoxFuture;
use permguard_core::codes;
use permguard_core::identifier::{Kind, PermguardId, Uuid};
use permguard_core::keys::{PublicSet as _, Sign as _};
use permguard_core::platform::PlatformRecord;
use permguard_objects::cose::Sign;
use permguard_objects::crypto::suite::Suite;
use permguard_objects::digest::Digest;
use serde::{Deserialize, Serialize};

use super::keys::Alg;
use crate::composition::{
    AUTHORITY_TOKENS, AUTHORITY_TRUST, CONTROL_ATTEST, DATA_ATTEST, HOST_OPERATIONS, RingId,
};

use super::record::{
    Body, Countersigner, Enrollment, Generation, LIFETIME, RegisteredKey, Registration,
};
use crate::first_contact::SigningCredential;
use crate::identity::Identity;
use crate::keys::ring::Ring;
use crate::refusal::Refusal;
use permguard_host_core::ids::PlaneId;

/// A coordinator the Host enrolls and registers at, as the platform record names it: the Audit
/// or the Inventory Plane, never one of a `history`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destination {
    pub coordinator: PermguardId,
    /// Its Peer API, where Hosts enroll, register, ship and report.
    pub peer: String,
}

impl Destination {
    /// The Audit Plane `record` names, the active one.
    pub fn audit(record: &PlatformRecord) -> Self {
        Self {
            coordinator: record.audit().identifier.clone(),
            peer: record.audit().peer.clone(),
        }
    }

    /// The Inventory Plane `record` names, the active one.
    pub fn inventory(record: &PlatformRecord) -> Self {
        Self {
            coordinator: record.inventory().identifier.clone(),
            peer: record.inventory().peer.clone(),
        }
    }
}

/// A call a coordinator refused: the one that refused it, the space it was made for, none for the
/// Host's enrollment, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refused {
    pub coordinator: PermguardId,
    pub space: Option<PermguardId>,
    pub refusal: Refusal,
}

impl Refused {
    fn by(coordinator: &dyn Coordinator, space: Option<&Space<'_>>, refusal: Refusal) -> Self {
        Self {
            coordinator: coordinator.identifier().clone(),
            space: space.map(|space| space.identifier.clone()),
            refusal,
        }
    }
}

/// Who a call is made as: the Host with its own token, or a space with its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Registrant {
    Host,
    Space(PlaneId),
}

/// How the Host reaches one coordinator: each call on its Peer API, with the registrant's own
/// token toward it.
pub trait Coordinator: Send + Sync {
    /// The coordinator's identifier: the `aud` of every token sent to it.
    fn identifier(&self) -> &PermguardId;
    /// A single-use challenge.
    fn challenge(&self, registrant: Registrant) -> BoxFuture<'_, Result<String, Refusal>>;
    /// Sends the Host's enrollment, with the Host's own token (`hosts.enroll`).
    fn enroll<'a>(&'a self, enrollment: &'a [u8]) -> BoxFuture<'a, Result<(), Refusal>>;
    /// Sends a registration, with the registrant's token: answers the digest the coordinator
    /// holds.
    fn register<'a>(
        &'a self,
        registrant: Registrant,
        registration: &'a [u8],
    ) -> BoxFuture<'a, Result<String, Refusal>>;
}

/// What a registration was made of: when any of it changes, the space registers again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Made {
    /// The RFC 7638 thumbprint of the credential key the registration's call proved.
    pub credential_key: String,
    /// Each key, `<set>/<epoch>` and the digest of its public bytes.
    pub keys: Vec<String>,
    /// The earlier `host.operations` epochs carried (D-942).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub earlier: Vec<u64>,
    pub boot_id: String,
    pub generation_kind: String,
    pub generation: u64,
}

/// One space's registration at one coordinator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SpaceRegistered {
    /// The digest the coordinator acknowledged last: the next one's `previous`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acknowledged: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub made: Option<Made>,
    /// A registration sent and not answered, base64url, with what it was made of: sent again as
    /// it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<(String, Made)>,
}

/// What the Host keeps at one coordinator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AtCoordinator {
    /// The identity epoch it enrolled with last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled_epoch: Option<u64>,
    /// The boot it enrolled in last: a start enrolls again, since a coordinator may be new under
    /// its identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enrolled_boot: Option<String>,
    /// By plane id; the Host's own space is the nil one.
    #[serde(default)]
    pub spaces: BTreeMap<String, SpaceRegistered>,
}

/// What the Host keeps of its enrollments and registrations, by coordinator.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registered {
    #[serde(default)]
    pub coordinators: BTreeMap<String, AtCoordinator>,
}

/// Where the Host keeps its [`Registered`] state: on a volume [`super::store::VolumeRegistered`].
pub trait RegisteredStore: Send + Sync {
    fn load(&self) -> Result<Registered, String>;
    /// Replaces it, durably, before the call returns.
    fn store(&self, registered: &Registered) -> Result<(), String>;
}

/// Ends the Host's membership with each of `coordinators`, Audit Planes of the platform record's
/// `history` that acknowledge none of its trails any longer (`req1-iam-community.md` Changing the
/// Audit Plane, the Host's step 3): what it enrolled and registered there is forgotten, so it never
/// registers there again. Such an Audit Plane refuses every write already: no call ends it there.
pub fn release(store: &dyn RegisteredStore, coordinators: &[String]) -> Result<(), String> {
    let mut registered = store.load()?;
    let before = registered.coordinators.len();
    registered
        .coordinators
        .retain(|coordinator, _| !coordinators.contains(coordinator));
    if registered.coordinators.len() != before {
        store.store(&registered)?;
    }
    Ok(())
}

/// A key set whose current key a space registers.
pub trait RegisteringKey: Send + Sync {
    /// The key it signs with now, and the signer of a registration naming it.
    fn prepare(&self) -> Result<(RegisteredKey, Box<dyn Countersigner + '_>), String>;
}

/// One of the Host's rings, its active key, and the kind of set it is: the set is the ring's last
/// name, `attest` of `<plane_id>.data.attest`, and its purpose the kind, `data.attest`.
pub struct RingKey(pub Arc<Ring>, pub &'static str);

impl RegisteringKey for RingKey {
    fn prepare(&self) -> Result<(RegisteredKey, Box<dyn Countersigner + '_>), String> {
        let ring = &self.0;
        let id = ring.id();
        let set = id
            .rsplit_once('.')
            .map(|(_, set)| set)
            .ok_or_else(|| format!("the ring `{id}` names no set"))?;
        let epoch = ring.key_set().map_err(|error| error.to_string())?.epoch;
        let kid = ring
            .active_key_id()
            .map_err(|error| error.to_string())?
            .as_str()
            .to_owned();
        let jwk = ring
            .public_keys()
            .map_err(|error| error.to_string())?
            .into_iter()
            .find(|jwk| jwk.kid == kid)
            .ok_or_else(|| format!("the ring `{id}` publishes no key {kid}"))?;
        let decode = |text: &str| {
            URL_SAFE_NO_PAD
                .decode(text)
                .map_err(|_| format!("a key of the ring `{id}` does not read"))
        };
        let suite = ring.suite();
        let public = match suite {
            Suite::Ed25519Sha256V1 => decode(&jwk.x)?,
            Suite::P256Sha256V1 => {
                let mut point = vec![4];
                point.extend(decode(&jwk.x)?);
                point.extend(decode(jwk.y.as_deref().unwrap_or_default())?);
                point
            }
        };
        let key = RegisteredKey {
            set: set.to_owned(),
            purpose: self.1.to_owned(),
            epoch,
            suite,
            public,
        };
        Ok((key, Box::new(RingSigner { ring, kid, suite })))
    }
}

/// The ring's active key, as it was when the registration named it.
struct RingSigner<'a> {
    ring: &'a Ring,
    kid: String,
    suite: Suite,
}

impl Countersigner for RingSigner<'_> {
    fn countersign(&self, envelope: &mut Sign, kid: &[u8]) -> Result<(), String> {
        envelope
            .add(Alg::of_suite(self.suite).cose(), kid, |bytes| {
                let signature = self.ring.sign(bytes).map_err(|error| error.to_string())?;
                if signature.key_id().as_str() != self.kid {
                    return Err(
                        "the ring rotated since the registration named its key: register again"
                            .to_owned(),
                    );
                }
                Ok(signature.bytes().to_vec())
            })
            .map_err(|error| error.to_string())
    }
}

/// The credential key, as it was when the registration named it.
struct CredentialSigner<'a> {
    credential: &'a SigningCredential,
    thumbprint: String,
}

impl Countersigner for CredentialSigner<'_> {
    fn countersign(&self, envelope: &mut Sign, kid: &[u8]) -> Result<(), String> {
        self.credential.countersign(envelope, kid, &self.thumbprint)
    }
}

/// A space as it registers: who it calls as, its identifier, its credential and its keys.
pub struct Space<'a> {
    pub registrant: Registrant,
    pub identifier: PermguardId,
    pub credential: &'a SigningCredential,
    pub keys: Vec<&'a dyn RegisteringKey>,
    /// The Host's own space at an Audit Plane only: the earlier `host.operations` epochs whose
    /// seals or records that Audit Plane receives past its predecessor's last checkpoint, carried
    /// to verify them, never to sign (D-942).
    pub earlier: Vec<super::record::EarlierEpoch>,
}

impl Space<'_> {
    fn plane_id(&self) -> PlaneId {
        match self.registrant {
            Registrant::Host => PlaneId::HOST,
            Registrant::Space(plane_id) => plane_id,
        }
    }
}

fn unavailable(reason: impl Into<String>) -> Refusal {
    Refusal {
        code: codes::common::UNAVAILABLE,
        reason: reason.into(),
    }
}

/// Whether the coordinator refused a message for what it says, so sending it again changes
/// nothing: the Host makes a new one.
fn refused_for_good(refusal: &Refusal) -> bool {
    [
        codes::iam::REGISTRATION_STALE,
        codes::iam::REGISTRATION_CLONE,
        codes::common::FORBIDDEN,
        codes::common::INVALID_ARGUMENT,
    ]
    .contains(&refusal.code)
}

/// Whether a coordinator that holds nothing of the Host answers so: the Host not enrolled, or a
/// registration that continues none. One that holds another registration answers the same.
fn holds_nothing(refusal: &Refusal) -> bool {
    [codes::iam::REGISTRATION_STALE, codes::common::FORBIDDEN].contains(&refusal.code)
}

/// A key of a space and what signs with it.
type Prepared<'a> = (RegisteredKey, Box<dyn Countersigner + 'a>);

/// The keys of `space` as they stand now, each with what signs for it.
fn prepare<'a>(space: &'a Space<'_>) -> Result<Vec<Prepared<'a>>, Refusal> {
    space
        .keys
        .iter()
        .map(|key| key.prepare())
        .collect::<Result<_, _>>()
        .map_err(unavailable)
}

/// The Host's enrollments and registrations, made under one generation.
pub struct Registering<'a> {
    identity: &'a Identity,
    store: &'a dyn RegisteredStore,
    generation: Generation,
}

impl<'a> Registering<'a> {
    /// `identity`'s registrations, kept by `store`, made under `generation`: the claim generation
    /// of a Host on a volume, [`Identity::generation`], or the lease generation of the lease a
    /// shared Host's instance registers under.
    pub fn new(
        identity: &'a Identity,
        store: &'a dyn RegisteredStore,
        generation: Generation,
    ) -> Self {
        Self {
            identity,
            store,
            generation,
        }
    }

    fn load(&self) -> Result<Registered, Refusal> {
        self.store.load().map_err(unavailable)
    }

    fn keep(&self, registered: &Registered) -> Result<(), Refusal> {
        self.store.store(registered).map_err(unavailable)
    }

    /// Enrolls the Host at `coordinator` unless it did in this boot, at the identity's current
    /// epoch: answers whether it enrolled now. A coordinator that holds the enrollment takes it
    /// again as it is.
    pub async fn enroll(&self, coordinator: &dyn Coordinator, now: u64) -> Result<bool, Refusal> {
        let enrolled = self
            .load()?
            .coordinators
            .get(&coordinator.identifier().to_string())
            .is_some_and(|at| {
                at.enrolled_epoch == Some(self.identity.epoch())
                    && at.enrolled_boot.as_deref() == Some(self.boot().as_str())
            });
        if !enrolled {
            self.enroll_again(coordinator, now).await?;
        }
        Ok(!enrolled)
    }

    /// This boot of the Host, as the Host keeps it beside what it made.
    fn boot(&self) -> String {
        Uuid::from_bytes(self.identity.boot_id()).to_string()
    }

    async fn enroll_again(&self, coordinator: &dyn Coordinator, now: u64) -> Result<(), Refusal> {
        let challenge = coordinator.challenge(Registrant::Host).await?;
        let enrollment = Enrollment::sign(self.identity, &challenge, now)
            .map_err(|error| unavailable(error.0))?;
        coordinator.enroll(enrollment.bytes()).await?;
        let mut registered = self.load()?;
        let at = registered
            .coordinators
            .entry(coordinator.identifier().to_string())
            .or_default();
        at.enrolled_epoch = Some(enrollment.identity().epoch);
        at.enrolled_boot = Some(self.boot());
        self.keep(&registered)
    }

    /// Registers `space`'s keys at `coordinator`, the Host enrolled first, unless the registration
    /// acknowledged there is of the same keys, credential key, boot and generation: answers the
    /// digest the coordinator holds now when it registered.
    ///
    /// A coordinator whose store is new under its identifier, added again or on another database,
    /// holds nothing of what the Host knows it by, and refuses a registration that continues it.
    /// The Host then enrolls and registers there as at a first join, with no `previous`, which a
    /// coordinator takes only where it holds no registration of the space: one that holds another
    /// refuses this one too, and the Host keeps what it had.
    pub async fn register(
        &self,
        coordinator: &dyn Coordinator,
        space: &Space<'_>,
        now: u64,
    ) -> Result<Option<String>, Refusal> {
        let refusal = match self.continue_at(coordinator, space, now).await {
            Err(refusal) if holds_nothing(&refusal) => refusal,
            answered => return answered,
        };
        if self.acknowledged(coordinator, space)?.is_none() {
            return Err(refusal);
        }
        let first = async {
            self.enroll_again(coordinator, now).await?;
            let prepared = prepare(space)?;
            let made = self.made(space, &prepared)?;
            self.send(coordinator, space, (&prepared, made), None, now)
                .await
        };
        match first.await {
            Ok(digest) => {
                tracing::info!(
                    event.name = "host.registered_anew",
                    component = "host",
                    at = %coordinator.identifier(),
                    space = %space.identifier,
                    "the coordinator held nothing of this Host: it is enrolled and registered \
                     there as at a first join"
                );
                Ok(Some(digest))
            }
            Err(_) => Err(refusal),
        }
    }

    /// The digest `coordinator` acknowledged last of `space`, none before its first registration.
    fn acknowledged(
        &self,
        coordinator: &dyn Coordinator,
        space: &Space<'_>,
    ) -> Result<Option<Digest>, Refusal> {
        self.load()?
            .coordinators
            .get(&coordinator.identifier().to_string())
            .and_then(|at| at.spaces.get(&space.plane_id().to_string()))
            .and_then(|held| held.acknowledged.as_deref())
            .map(Digest::parse)
            .transpose()
            .map_err(|_| unavailable("the digest acknowledged last does not read"))
    }

    /// [`Registering::register`], continuing what `coordinator` acknowledged.
    async fn continue_at(
        &self,
        coordinator: &dyn Coordinator,
        space: &Space<'_>,
        now: u64,
    ) -> Result<Option<String>, Refusal> {
        self.enroll(coordinator, now).await?;
        let name = coordinator.identifier().to_string();
        let plane_id = space.plane_id().to_string();
        // A registration sent and not answered goes again as it is: the coordinator answers one it
        // holds as held, so nothing is registered twice.
        let held = self
            .load()?
            .coordinators
            .get(&name)
            .and_then(|at| at.spaces.get(&plane_id))
            .cloned()
            .unwrap_or_default();
        if let Some((pending, made)) = held.pending.clone() {
            let bytes = URL_SAFE_NO_PAD
                .decode(&pending)
                .map_err(|_| unavailable("a pending registration does not read"))?;
            let answered = coordinator.register(space.registrant, &bytes).await;
            self.answered(&name, &plane_id, &bytes, made, answered)?;
        }
        let prepared = prepare(space)?;
        let made = self.made(space, &prepared)?;
        let held = self
            .load()?
            .coordinators
            .get(&name)
            .and_then(|at| at.spaces.get(&plane_id))
            .cloned()
            .unwrap_or_default();
        if held.acknowledged.is_some() && held.made.as_ref() == Some(&made) {
            return Ok(None);
        }
        let previous = self.acknowledged(coordinator, space)?;
        self.send(coordinator, space, (&prepared, made), previous, now)
            .await
            .map(Some)
    }

    /// What a registration of `space`, its keys `prepared`, is made of now.
    fn made(&self, space: &Space<'_>, prepared: &[Prepared<'_>]) -> Result<Made, Refusal> {
        Ok(Made {
            credential_key: space.credential.thumbprint().map_err(unavailable)?,
            keys: prepared
                .iter()
                .map(|(key, _)| format!("{} {}", key.kid(), key.digest()))
                .collect(),
            earlier: space.earlier.iter().map(|earlier| earlier.epoch).collect(),
            boot_id: self.boot(),
            generation_kind: match self.generation {
                Generation::Claim(_) => "claim",
                Generation::Lease(_) => "lease",
            }
            .to_owned(),
            generation: self.generation.value(),
        })
    }

    /// Signs the registration of `space` that follows `previous` and sends it: the digest the
    /// coordinator acknowledged.
    async fn send(
        &self,
        coordinator: &dyn Coordinator,
        space: &Space<'_>,
        (prepared, made): (&[Prepared<'_>], Made),
        previous: Option<Digest>,
        now: u64,
    ) -> Result<String, Refusal> {
        let name = coordinator.identifier().to_string();
        let plane_id = space.plane_id().to_string();
        let thumbprint = made.credential_key.clone();
        let challenge = coordinator.challenge(space.registrant).await?;
        let body = Body {
            identifier: space.identifier.clone(),
            host_id: self.identity.host_id(),
            host_key: self.identity.first_fingerprint().to_owned(),
            plane_id: *space.plane_id().as_bytes(),
            boot_id: self.identity.boot_id(),
            generation: self.generation,
            credential_key: thumbprint.clone(),
            keys: prepared.iter().map(|(key, _)| key.clone()).collect(),
            previous,
            challenge,
            issued_at: now,
            expires_at: now.saturating_add(LIFETIME),
            earlier: space.earlier.clone(),
        };
        let credential = CredentialSigner {
            credential: space.credential,
            thumbprint,
        };
        let signers: Vec<&dyn Countersigner> =
            prepared.iter().map(|(_, signer)| signer.as_ref()).collect();
        let registration = Registration::sign(body, self.identity, &credential, &signers)
            .map_err(|error| unavailable(error.0))?;
        // Kept before it leaves: a Host that crashes once it is sent sends it again as it is.
        let mut registered = self.load()?;
        registered
            .coordinators
            .entry(name.clone())
            .or_default()
            .spaces
            .entry(plane_id.clone())
            .or_default()
            .pending = Some((URL_SAFE_NO_PAD.encode(registration.bytes()), made.clone()));
        self.keep(&registered)?;
        let answered = coordinator
            .register(space.registrant, registration.bytes())
            .await;
        self.answered(&name, &plane_id, registration.bytes(), made, answered)
    }

    /// Keeps what the coordinator answered a registration: its digest acknowledged and the
    /// pending one gone, or the pending one dropped when refused for what it says.
    fn answered(
        &self,
        coordinator: &str,
        plane_id: &str,
        sent: &[u8],
        made: Made,
        answered: Result<String, Refusal>,
    ) -> Result<String, Refusal> {
        let mut registered = self.load()?;
        let at = registered
            .coordinators
            .entry(coordinator.to_owned())
            .or_default()
            .spaces
            .entry(plane_id.to_owned())
            .or_default();
        match answered {
            Ok(digest) => {
                if digest != Digest::compute(sent).to_string() {
                    return Err(unavailable(
                        "the coordinator acknowledged another registration than the one sent",
                    ));
                }
                at.acknowledged = Some(digest.clone());
                at.made = Some(made);
                at.pending = None;
                self.keep(&registered)?;
                Ok(digest)
            }
            Err(refusal) => {
                if refused_for_good(&refusal) {
                    at.pending = None;
                    self.keep(&registered)?;
                }
                Err(refusal)
            }
        }
    }

    /// Enrolls the Host at its Inventory Plane, and at its Audit Plane registers the keys of the
    /// Host's own space and of every space it runs, each with its own token: what the Host does
    /// at start and at every rotation (`req1-iam-community.md` Audit Plane, Inventory Plane). The
    /// Audit Plane takes a space only of a Host registered there: until `spaces`, the Host's own
    /// first, holds the Host's registration acknowledged, no other is asked for. A coordinator the
    /// Host cannot reach yet, `None`, is left for the next pass. Every refusal is answered, by
    /// coordinator and space, and the others go on.
    pub async fn at_shared_planes(
        &self,
        audit: Option<&dyn Coordinator>,
        inventory: Option<&dyn Coordinator>,
        spaces: &[Space<'_>],
        now: u64,
    ) -> Vec<Refused> {
        let mut refused = Vec::new();
        if let Some(inventory) = inventory
            && let Err(refusal) = self.enroll(inventory, now).await
        {
            refused.push(Refused::by(inventory, None, refusal));
        }
        if let Some(audit) = audit {
            // The Host enrolled first: refused, no space registers there, so none asks a token
            // in vain.
            match self.enroll(audit, now).await {
                Err(refusal) => refused.push(Refused::by(audit, None, refusal)),
                Ok(_) => {
                    for space in spaces {
                        if space.registrant != Registrant::Host && !self.host_registered_at(audit) {
                            continue;
                        }
                        if let Err(refusal) = self.register(audit, space, now).await {
                            refused.push(Refused::by(audit, Some(space), refusal));
                        }
                    }
                }
            }
        }
        refused
    }

    /// Whether `coordinator` acknowledged a registration of the Host's own space. State that does
    /// not read answers yes: the registration itself then says why it cannot be made.
    fn host_registered_at(&self, coordinator: &dyn Coordinator) -> bool {
        self.store.load().map_or(true, |registered| {
            registered
                .coordinators
                .get(&coordinator.identifier().to_string())
                .and_then(|at| at.spaces.get(&PlaneId::HOST.to_string()))
                .is_some_and(|own| own.acknowledged.is_some())
        })
    }

    /// Registers each space's keys at the Control Plane it follows, the Host enrolled there
    /// first with its own token: what the Host does at start, at every rotation and at every
    /// `audit.ship_interval` (`req1-iam-community.md` Memberships, step 3). Every refusal is
    /// answered, by space, and the others go on.
    pub async fn at_control_planes(
        &self,
        followed: &[(&dyn Coordinator, &Space<'_>)],
        now: u64,
    ) -> Vec<Refused> {
        let mut refused = Vec::new();
        for (coordinator, space) in followed {
            if let Err(refusal) = self.register(*coordinator, space, now).await {
                refused.push(Refused::by(*coordinator, Some(space), refusal));
            }
        }
        refused
    }
}

/// The Control Plane each space of the Host follows, as its configuration names it
/// (`dataPlane.control`), reached on its Peer API: published by the Plane of the space once it
/// composed the calls, the Host registering the space there through it. A context's extension.
#[derive(Default)]
pub struct Followed(Mutex<BTreeMap<PlaneId, Arc<dyn Coordinator>>>);

impl std::fmt::Debug for Followed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let held = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_map()
            .entries(
                held.iter()
                    .map(|(space, coordinator)| (space, coordinator.identifier().to_string())),
            )
            .finish()
    }
}

impl Followed {
    /// The space `space` follows `coordinator` from now on.
    pub fn publish(&self, space: PlaneId, coordinator: Arc<dyn Coordinator>) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(space, coordinator);
    }

    /// The Control Plane the space `space` follows, once published.
    pub fn of(&self, space: PlaneId) -> Option<Arc<dyn Coordinator>> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&space)
            .cloned()
    }

    /// Whether no space follows a Control Plane published yet.
    pub fn is_empty(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty()
    }
}

/// The key sets a space of `kind` registers at the Audit Plane, by the rings that hold them
/// (`req1-iam-community.md` Keys, Audit Plane): `None` for a space that registers there not at
/// all.
///
/// | Space                | Registers                                   |
/// | -------------------- | ------------------------------------------- |
/// | the Host's own       | `host.operations`, what seals every trail   |
/// | a Control Plane      | `control.attest`                            |
/// | a Data Plane         | `data.attest`                               |
/// | the Authority Plane  | `authority.tokens`, `authority.trust`       |
/// | the Inventory Plane  | no key: its registration binds its space to the Host, so its trail ships |
/// | the Audit Plane      | nothing: it keeps its own trail in its own store |
/// | the Platform Plane   | nothing: no membership, no trail of its own |
/// | an unfederated Host  | nothing: it registers nowhere               |
pub fn key_sets(kind: Kind) -> Option<&'static [RingId]> {
    match kind {
        Kind::Host => Some(&[HOST_OPERATIONS]),
        Kind::ControlPlane => Some(&[CONTROL_ATTEST]),
        Kind::DataPlane => Some(&[DATA_ATTEST]),
        Kind::AuthorityPlane => Some(&[AUTHORITY_TOKENS, AUTHORITY_TRUST]),
        Kind::InventoryPlane => Some(&[]),
        Kind::AuditPlane
        | Kind::PlatformPlane
        | Kind::IdentityPool
        | Kind::TenantPlane
        | Kind::InfrastructureHost => None,
    }
}

/// The coordinators that run in the Host's own process: each Plane that coordinates publishes its
/// own once it is composed, and the Host enrolls and registers there through it, as through the
/// Peer API of one that runs elsewhere; with the authenticator every listener of the process
/// verifies a token with, which verifies the token of each such call. A context's extension, each
/// coordinator set once.
pub struct InProcess {
    authenticator: Arc<dyn permguard_core::authz::Authenticator>,
    audit: OnceLock<Arc<dyn Coordinator>>,
    inventory: OnceLock<Arc<dyn Coordinator>>,
    /// The Audit Plane of this process as the Host ships to it.
    audit_link: OnceLock<Arc<dyn crate::audit::ship::AuditPlane>>,
    /// The Inventory Plane of this process as the Host reports to it.
    inventory_link: OnceLock<Arc<dyn crate::inventory::InventoryPlane>>,
}

impl std::fmt::Debug for InProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InProcess")
            .field("audit", &self.audit.get().map(|held| held.identifier()))
            .field(
                "inventory",
                &self.inventory.get().map(|held| held.identifier()),
            )
            .finish()
    }
}

impl InProcess {
    /// The coordinators of a process whose listeners verify tokens with `authenticator`.
    pub fn new(authenticator: Arc<dyn permguard_core::authz::Authenticator>) -> Self {
        Self {
            authenticator,
            audit: OnceLock::new(),
            inventory: OnceLock::new(),
            audit_link: OnceLock::new(),
            inventory_link: OnceLock::new(),
        }
    }

    /// The authenticator every listener of the process verifies a token with.
    pub fn authenticator(&self) -> &Arc<dyn permguard_core::authz::Authenticator> {
        &self.authenticator
    }

    /// The Audit Plane of this process, published by its module.
    pub fn publish_audit(&self, coordinator: Arc<dyn Coordinator>) {
        let _ = self.audit.set(coordinator);
    }

    /// The Inventory Plane of this process, published by its module.
    pub fn publish_inventory(&self, coordinator: Arc<dyn Coordinator>) {
        let _ = self.inventory.set(coordinator);
    }

    /// The Audit Plane published, when it is.
    pub fn audit(&self) -> Option<Arc<dyn Coordinator>> {
        self.audit.get().cloned()
    }

    /// The Inventory Plane published, when it is.
    pub fn inventory(&self) -> Option<Arc<dyn Coordinator>> {
        self.inventory.get().cloned()
    }

    /// The Audit Plane of this process as the Host ships to it, published by its module.
    pub fn publish_audit_link(&self, link: Arc<dyn crate::audit::ship::AuditPlane>) {
        let _ = self.audit_link.set(link);
    }

    /// The Inventory Plane of this process as the Host reports to it, published by its module.
    pub fn publish_inventory_link(&self, link: Arc<dyn crate::inventory::InventoryPlane>) {
        let _ = self.inventory_link.set(link);
    }

    /// The Audit Plane of this process as the Host ships to it, when published.
    pub fn audit_link(&self) -> Option<Arc<dyn crate::audit::ship::AuditPlane>> {
        self.audit_link.get().cloned()
    }

    /// The Inventory Plane of this process as the Host reports to it, when published.
    pub fn inventory_link(&self) -> Option<Arc<dyn crate::inventory::InventoryPlane>> {
        self.inventory_link.get().cloned()
    }
}

/// How the Host reaches the Audit and Inventory Plane its platform record names when they run in
/// another process: each on its Peer API, at the record's `peer`, the server proved to be the
/// Plane named under `platform.anchor`, every call with the caller's own token
/// (`req1-iam-community.md` Platform Plane, Start; Audit Plane; Inventory Plane). Built by the
/// server, which holds the clients, and handed to the runtime.
pub trait SharedPeers: Send + Sync {
    /// The coordinator `identifier` on its Peer API at `peer`, where the Host enrolls and its
    /// spaces register.
    fn coordinator(
        &self,
        identifier: &PermguardId,
        peer: &str,
    ) -> Result<Arc<dyn Coordinator>, String>;
    /// `audit.ship` on the Peer API of the Audit Plane each call names.
    fn audit(&self) -> Arc<dyn crate::audit::ship::AuditPlane>;
    /// `inventory.report` on the Peer API of the Inventory Plane each call names.
    fn inventory(&self) -> Arc<dyn crate::inventory::InventoryPlane>;
}

/// The coordinator a Host reaches at the shared Plane `named` names: the one this process runs,
/// `in_process`, when it is that very Plane, else the one on its Peer API through `peers`; `None`
/// when neither reaches it yet.
pub fn shared_coordinator(
    named: &Destination,
    in_process: Option<Arc<dyn Coordinator>>,
    peers: Option<&dyn SharedPeers>,
) -> Option<Arc<dyn Coordinator>> {
    if let Some(held) = in_process
        && *held.identifier() == named.coordinator
    {
        return Some(held);
    }
    match peers?.coordinator(&named.coordinator, &named.peer) {
        Ok(coordinator) => Some(coordinator),
        Err(error) => {
            tracing::warn!(
                event.name = "host.shared_plane_unreached",
                component = "host",
                coordinator = %named.coordinator,
                peer = %named.peer,
                error = %error,
                "the shared Plane the platform record names cannot be reached on its Peer API"
            );
            None
        }
    }
}

impl Registered {
    /// Whether the space `plane_id` (the Host's own under [`PlaneId::HOST`]) holds at
    /// `coordinator` a registration acknowledged under `boot_id` and `generation`: what a Host
    /// ships and sends a heartbeat under, so the coordinator's live session names the boot that
    /// ships (`req1-iam-community.md` Key registration; Audit Plane, Heartbeat).
    pub fn current(
        &self,
        coordinator: &PermguardId,
        plane_id: PlaneId,
        boot_id: &[u8; 16],
        generation: Generation,
    ) -> bool {
        self.coordinators
            .get(&coordinator.to_string())
            .and_then(|at| at.spaces.get(&plane_id.to_string()))
            .filter(|held| held.acknowledged.is_some())
            .and_then(|held| held.made.as_ref())
            .is_some_and(|made| {
                made.boot_id == Uuid::from_bytes(*boot_id).to_string()
                    && made.generation == generation.value()
                    && made.generation_kind
                        == match generation {
                            Generation::Claim(_) => "claim",
                            Generation::Lease(_) => "lease",
                        }
            })
    }
}
