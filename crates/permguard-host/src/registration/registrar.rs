// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The coordinator's side of Key registration (`req1-iam-community.md`): the Hosts enrolled at one
//! space that coordinates, the registration each space holds there, every key ever registered, and
//! the Hosts revoked whose keys are reported to the Authority Plane. The Plane that coordinates,
//! a Control Plane or the Audit Plane, composes one for its space; the Inventory Plane takes only
//! the enrollments.
//!
//! | The coordinator checks                                                 | Refuses, with                    |
//! | ---------------------------------------------------------------------- | -------------------------------- |
//! | the enrollment by the Host itself, its token's `sub` its `…/host/<host_id>` | `forbidden`                 |
//! | a space of a Host enrolled, not revoked, the `host_key` it enrolled with | `forbidden`                     |
//! | `identifier` = the token's `sub`; `credential` = the key the call proves | `forbidden`                     |
//! | the signatures of the identity, the credential and every key registered | `forbidden`                     |
//! | a `plane_id` bound to one `host_id`; a key to one Host and one purpose  | `forbidden`                      |
//! | `previous` = the registration held; the challenge issued and unused     | `registration_stale`             |
//! | another `boot_id` beside a live session of the one held                 | `registration_clone`             |
//! | the same boot: the same generation or higher; another, its session ended: on a volume the claim held or higher, on a shared Host a higher lease, of the same kind | `registration_stale` |
//! | a new `host_key` for a known `host_id`                                  | `forbidden`                      |
//! | a credential key the Authority Plane revoked                          | `forbidden`                      |
//!
//! Every accepted enrollment, registration and revocation of a Host or of a key is one operation of the
//! mutation transaction, a security mutation of the coordinator's space: it takes the next number
//! of its `security_seq` and its record carries the whole change (Restore and clone). The same
//! registration sent again is answered as held, so a Host that lost the answer learns it.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::authz::Principal;
use permguard_core::identifier::{HostId, Kind, PermguardId, Uuid, host_id};
use permguard_core::security::{SecuritySeq, Taken};
use permguard_core::{AccessDenial, ErrorClass, codes};
use permguard_objects::crypto::suite::Suite;
use permguard_objects::digest::Digest;
use serde::{Deserialize, Serialize};

use super::keys::CredentialKey;
use super::record::{Enrollment, Generation, Registration};
use super::report::{KeyReport, ReportedRegistration};
use super::revocations::Revoked;
use crate::composition::MutationHandle;
use crate::operations::journal::Initiator;
use crate::operations::mutation::{
    Applied, Begin, Domain, Failure, MutationError, Observed, Outcome,
};
use crate::refusal::Refusal;
use permguard_host_core::ids::{OperationId, PlaneId};

/// The mutation domain of a coordinator that is no shared Plane's: each Plane of one Host takes a
/// domain of its own, since a domain is declared once on a Host (`AUDIT_DOMAIN`,
/// `INVENTORY_DOMAIN`).
pub const DOMAIN: &str = "registrations";
/// The mutation domain of the Audit Plane's registrations.
pub const AUDIT_DOMAIN: &str = "audit.registrations";
/// The mutation domain of the Inventory Plane's enrollments.
pub const INVENTORY_DOMAIN: &str = "inventory.registrations";
/// The operations.
pub const ENROLL: &str = "registrations.enroll";
pub const REGISTER: &str = "registrations.register";
pub const REVOKE_HOST: &str = "registrations.revoke_host";
pub const REVOKE_KEY: &str = "registrations.revoke_key";
pub const REPORTED: &str = "registrations.reported";
/// The audit actions of the phases.
pub const AUDIT_ENROLLED: &str = "host.registration.enrolled";
pub const AUDIT_REGISTERED: &str = "host.registration.registered";
pub const AUDIT_HOST_REVOKED: &str = "host.registration.host_revoked";
pub const AUDIT_KEY_REVOKED: &str = "host.registration.key_revoked";
pub const AUDIT_REPORTED: &str = "host.registration.reported";
/// The record of each change, whole, with the space's `security_seq`: what `restore reconcile`
/// replays.
pub const AUDIT_RECORDED: &str = "host.registration.recorded";
/// How long a challenge stays usable once issued.
pub const CHALLENGE_LIFETIME: u64 = 300;
/// The most challenges outstanding at once: past it a new one is refused, retryably, and none
/// is dropped for it.
pub const MAX_CHALLENGES: usize = 4096;
/// The most challenges one caller holds outstanding: a caller that asks more has its own oldest
/// dropped, never another caller's.
pub const MAX_CHALLENGES_PER_CALLER: usize = 16;
/// How far a body's `issued_at` may be ahead of the coordinator's clock.
const CLOCK_SKEW: u64 = 60;

/// A Host enrolled at this coordinator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolledHost {
    /// Its identifier, `…/host/<host_id>`, as its token named it.
    pub identifier: PermguardId,
    /// The fingerprint of its identity's first key.
    pub host_key: String,
    /// The suite and the public key of the identity's epoch it enrolled at, base64url.
    pub suite: String,
    pub epoch: u64,
    pub public_key: String,
    /// The enrollment, base64url: what a key report carries of the Host's identity.
    pub enrollment: String,
    /// When the coordinator learnt it was revoked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
    /// Whether the Authority Plane acknowledged the report of its keys.
    #[serde(default)]
    pub reported: bool,
}

impl EnrolledHost {
    /// Whether `other` enrolls the same Host with the same key: only what signed it differs, its
    /// challenge and its times.
    fn enrolls_as(&self, other: &Self) -> bool {
        self.identifier == other.identifier
            && self.host_key == other.host_key
            && self.suite == other.suite
            && self.epoch == other.epoch
            && self.public_key == other.public_key
    }
}

/// The registration a space holds here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeldRegistration {
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    pub identifier: PermguardId,
    pub boot_id: String,
    /// `claim` or `lease`, and its value.
    pub generation_kind: String,
    pub generation: u64,
    pub digest: String,
    /// The registration, base64url, and the credential key the call proved, as a JWK: what a key
    /// report carries.
    pub registration: String,
    pub credential: serde_json::Value,
    pub at: u64,
}

impl HeldRegistration {
    fn generation(&self) -> Generation {
        if self.generation_kind == "lease" {
            Generation::Lease(self.generation)
        } else {
            Generation::Claim(self.generation)
        }
    }

    /// The registration as it travelled.
    pub fn bytes(&self) -> Result<Vec<u8>, String> {
        URL_SAFE_NO_PAD
            .decode(&self.registration)
            .map_err(|_| "a registration held does not read".to_owned())
    }
}

/// A key registered here: by which Host and space, for what, and under which credential key the
/// last registration naming it was made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyHolder {
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    pub plane_id: String,
    pub purpose: String,
    /// The suite's raw public key, base64url.
    pub public: String,
    /// The RFC 7638 thumbprint of the credential key that registration proved: revoking it
    /// revokes the key with it.
    pub credential_key: String,
}

/// What a coordinator keeps of its registrations: one document, its revision raised by every
/// change, the operation that made it named in it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub revision: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation: Option<String>,
    /// By `host_id`.
    #[serde(default, with = "host_id::hyphenated::keys")]
    pub hosts: BTreeMap<HostId, EnrolledHost>,
    /// By `plane_id`, a Host's own space by [`space_key`].
    #[serde(default)]
    pub spaces: BTreeMap<String, HeldRegistration>,
    /// Every key ever registered, by the digest of its public bytes: never another Host's, never
    /// another purpose.
    #[serde(default)]
    pub keys: BTreeMap<String, KeyHolder>,
    /// The challenges issued and not used, with when each expires.
    #[serde(default)]
    pub challenges: BTreeMap<String, u64>,
    /// Who asked each challenge outstanding, and when: what bounds one caller's share.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub challengers: BTreeMap<String, Asked>,
    /// Every credential key a registration proved here, by its thumbprint, with the last
    /// registration that named it: what a key report carries once its Host is revoked, a key a
    /// renewed certificate replaced included.
    #[serde(default)]
    pub credentials: BTreeMap<String, ProvedCredential>,
    /// The credential keys the Authority Plane revoked, by their thumbprint, with when this
    /// coordinator learnt it: a registration that names one is revoked, and none is accepted
    /// under it again (`req1-iam-community.md` Revocation, Key of a replica revoked).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub revoked_keys: BTreeMap<String, u64>,
}

impl Registry {
    /// Whether the registration of the space `plane_id` of the Host `host_id` held here is
    /// revoked: its Host revoked, or the credential key it names. A space holding none answers
    /// `false`. The Host is named because every Host registers its own space under the nil plane
    /// id, held under [`space_key`].
    pub fn revoked(&self, host_id: &HostId, plane_id: &[u8; 16]) -> Result<bool, String> {
        let key = space_key(host_id, &Uuid::from_bytes(*plane_id).to_string());
        match self.spaces.get(&key) {
            Some(held) => self.held_revoked(held),
            None => Ok(false),
        }
    }

    /// Whether `held`, a registration of this registry, is revoked: its Host, or its credential
    /// key.
    fn held_revoked(&self, held: &HeldRegistration) -> Result<bool, String> {
        if self
            .hosts
            .get(&held.host_id)
            .is_none_or(|host| host.revoked_at.is_some())
        {
            return Ok(true);
        }
        let registration =
            Registration::decode(&held.bytes()?).map_err(|error| error.to_string())?;
        Ok(self
            .revoked_keys
            .contains_key(&registration.body().credential_key))
    }
}

/// Who asked a challenge, by its principal, and at which revision of the registry: the oldest of a
/// caller's is the one dropped for its next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asked {
    pub caller: String,
    pub revision: u64,
}

/// A credential key a registration proved, and that registration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvedCredential {
    #[serde(with = "host_id::hyphenated")]
    pub host_id: HostId,
    pub registration: String,
    pub credential: serde_json::Value,
}

/// Where a coordinator keeps its [`Registry`]: on a volume [`super::store::VolumeRegistrations`].
pub trait RegistrationStore: Send + Sync {
    /// The registry held, the empty one before the first change.
    fn load(&self) -> Result<Registry, String>;
    /// Replaces it, durably, before the call returns: refused when the one held is no longer at
    /// `expected`, the revision it was read at.
    fn store(&self, expected: u64, registry: &Registry) -> Result<(), String>;
}

/// Whether a space's registration held has a live session at this coordinator: what tells two
/// copies of one volume running at once from a new boot that replaced the last.
pub trait Sessions: Send + Sync {
    fn live(&self, plane_id: &[u8; 16], boot_id: &[u8; 16]) -> bool;
}

/// Whether the token of a call still stands: what a coordinating Plane asks at acceptance and
/// again in the transaction that commits the change, so a write begun under a valid token never
/// commits past its expiry (`req1-iam-community.md` Changing the Audit Plane).
pub type Stands<'a> = &'a (dyn Fn() -> Result<(), Refusal> + Sync);

/// Who calls, as its token and its connection prove it.
#[derive(Clone, Copy)]
pub struct Caller<'a> {
    /// The token's principal: its `sub`.
    pub principal: &'a Principal,
    /// The credential key the call proved; none for an enrollment, which needs none.
    pub credential: Option<&'a CredentialKey>,
    /// Whether the call's token still stands, asked with every check: none where the caller's
    /// Plane bounds its writes otherwise.
    pub stands: Option<Stands<'a>>,
}

impl std::fmt::Debug for Caller<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Caller")
            .field("principal", self.principal)
            .field("credential", &self.credential)
            .finish_non_exhaustive()
    }
}

impl Caller<'_> {
    /// Refuses once the call's token no longer stands.
    fn still_stands(&self) -> Result<(), Refusal> {
        self.stands.map_or(Ok(()), |stands| stands())
    }

    fn subject(&self) -> Result<&PermguardId, Refusal> {
        match self.principal {
            Principal::Identifier { identifier, .. } => Ok(identifier),
            _ => Err(forbidden(
                "a registration is made only with a workload's token",
            )),
        }
    }
}

/// What an accepted registration answers: the digest a successor names as its `previous`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registered {
    pub plane_id: String,
    pub digest: String,
    pub revision: u64,
}

/// One change of the registry, whole, as its record carries it and `restore reconcile` replays it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    Enrolled {
        #[serde(with = "host_id::hyphenated")]
        host_id: HostId,
        host: EnrolledHost,
    },
    Registered {
        plane_id: String,
        held: HeldRegistration,
    },
    HostRevoked {
        #[serde(with = "host_id::hyphenated")]
        host_id: HostId,
        at: u64,
    },
    KeyRevoked {
        thumbprint: String,
        at: u64,
    },
    Reported {
        #[serde(with = "host_id::hyphenated")]
        host_id: HostId,
    },
}

/// The key a space's registration is held under in a registry: its plane id; a Host's own space,
/// which every Host registers under the nil plane id, under that Host's id and `/host`, so two
/// Hosts' own spaces never take each other's place.
pub fn space_key(host_id: &HostId, plane_id: &str) -> String {
    if plane_id == Uuid::from_bytes(*PlaneId::HOST.as_bytes()).to_string() {
        format!("{}/host", host_id.hyphenated())
    } else {
        plane_id.to_owned()
    }
}

impl Change {
    fn kind(&self) -> &'static str {
        match self {
            Self::Enrolled { .. } => "enrolled",
            Self::Registered { .. } => "registered",
            Self::HostRevoked { .. } => "host_revoked",
            Self::KeyRevoked { .. } => codes::host::KEY_REVOKED,
            Self::Reported { .. } => "reported",
        }
    }

    /// Applies the change to `registry`, as the coordinator did and as a replay does.
    pub fn apply(&self, registry: &mut Registry) -> Result<(), String> {
        match self.clone() {
            Self::Enrolled { host_id, host } => {
                registry.hosts.insert(host_id, host);
            }
            Self::Registered { plane_id, held } => {
                let registration =
                    Registration::decode(&held.bytes()?).map_err(|error| error.to_string())?;
                for key in &registration.body().keys {
                    registry.keys.insert(
                        key.digest(),
                        KeyHolder {
                            host_id: held.host_id,
                            plane_id: plane_id.clone(),
                            purpose: key.purpose.clone(),
                            public: URL_SAFE_NO_PAD.encode(&key.public),
                            credential_key: registration.body().credential_key.clone(),
                        },
                    );
                }
                registry.credentials.insert(
                    registration.body().credential_key.clone(),
                    ProvedCredential {
                        host_id: held.host_id,
                        registration: held.registration.clone(),
                        credential: held.credential.clone(),
                    },
                );
                registry
                    .spaces
                    .insert(space_key(&held.host_id, &plane_id), held);
            }
            Self::HostRevoked { host_id, at } => {
                let host = registry
                    .hosts
                    .get_mut(&host_id)
                    .ok_or_else(|| format!("the Host {} is not enrolled", host_id.hyphenated()))?;
                host.revoked_at.get_or_insert(at);
            }
            Self::KeyRevoked { thumbprint, at } => {
                registry.revoked_keys.entry(thumbprint).or_insert(at);
            }
            Self::Reported { host_id } => {
                if let Some(host) = registry.hosts.get_mut(&host_id) {
                    host.reported = true;
                }
            }
        }
        Ok(())
    }
}

/// The Hosts enrolled past the last number proved, which no change of theirs gives.
#[derive(Default)]
pub struct Unproved(BTreeMap<HostId, EnrolledHost>);

impl Unproved {
    /// Applies to `registry` what `change`, past the last number proved, takes away: a Host or a key
    /// revoked. An enrollment and a registration give, and a report says what the Authority Plane
    /// was told, which it is told again; but a Host enrolled past that number and then revoked is
    /// written, revoked, so it never enrolls again. One whose enrollment is held nowhere is named.
    pub fn take(&mut self, change: &Change, registry: &mut Registry) -> Result<Taken, String> {
        match change {
            Change::Enrolled { host_id, host } => {
                self.0.insert(*host_id, host.clone());
                Ok(Taken::Left(None))
            }
            Change::HostRevoked { host_id, .. } => {
                if !registry.hosts.contains_key(host_id) {
                    let Some(host) = self.0.get(host_id) else {
                        return Ok(Taken::Left(Some(format!(
                            "the Host {} was revoked, and the restored state never enrolled it: \
                             revoke it again if it enrolls",
                            host_id.hyphenated()
                        ))));
                    };
                    registry.hosts.insert(*host_id, host.clone());
                }
                change.apply(registry).map(|()| Taken::Applied(None))
            }
            Change::KeyRevoked { .. } => change.apply(registry).map(|()| Taken::Applied(None)),
            Change::Registered { .. } | Change::Reported { .. } => Ok(Taken::Left(None)),
        }
    }
}

/// What a `host.registration.recorded` record replays: the change, whole, its `after` fact among
/// the record's facts as `restore reconcile` hands them (`crate::restore::reconcile::replay_bytes`).
pub fn decode_change(record: &[u8]) -> Result<Change, String> {
    #[derive(serde::Deserialize)]
    struct Facts {
        after: String,
    }
    let facts: Facts = serde_json::from_slice(record)
        .map_err(|error| format!("a registration record's facts: {error}"))?;
    serde_json::from_str(&facts.after).map_err(|error| format!("a registration change: {error}"))
}

/// Registers the registrations' security mutation type in `registry`.
pub fn register(
    registry: &mut permguard_core::security::MutationRegistry<Change>,
) -> Result<(), permguard_core::security::RegistryError> {
    registry.register(permguard_core::security::MutationType {
        name: AUDIT_RECORDED,
        version: 1,
        decode: decode_change,
    })
}

fn refusal(code: &'static str, reason: impl Into<String>) -> Refusal {
    Refusal {
        code,
        reason: reason.into(),
    }
}

fn forbidden(reason: impl Into<String>) -> Refusal {
    refusal(codes::common::FORBIDDEN, reason)
}

fn stale(reason: impl Into<String>) -> Refusal {
    refusal(codes::iam::REGISTRATION_STALE, reason)
}

fn invalid(reason: impl Into<String>) -> Refusal {
    refusal(codes::common::INVALID_ARGUMENT, reason)
}

fn unavailable(reason: impl Into<String>) -> Refusal {
    refusal(codes::common::UNAVAILABLE, reason)
}

/// A refusal of the registrar as an API answers it, its class read from its code: the Host's own
/// API and every Plane that takes registrations answer it so.
pub fn answer_of(refusal: Refusal) -> permguard_core::Refusal {
    let Refusal { code, reason } = refusal;
    let class = match code {
        codes::common::FORBIDDEN => return AccessDenial::forbidden(reason).into(),
        codes::common::UNAUTHENTICATED => return AccessDenial::unauthenticated(reason).into(),
        codes::common::INVALID_ARGUMENT => ErrorClass::Validation,
        codes::common::NOT_FOUND => ErrorClass::NotFound,
        codes::common::UNAVAILABLE => ErrorClass::Unavailable,
        _ => ErrorClass::Conflict,
    };
    permguard_core::Refusal::new(class, code, reason)
}

/// The registration the space `plane_id` holds in `registry`, of a Host enrolled and not revoked,
/// under a credential key not revoked: what a key of the space is checked under. A Host's own
/// space is held by its Host ([`space_key`]), never found by its nil plane id alone.
fn registered_space<'r>(
    registry: &'r Registry,
    plane_id: &[u8; 16],
) -> Result<&'r HeldRegistration, Refusal> {
    if plane_id == PlaneId::HOST.as_bytes() {
        return Err(forbidden(
            "a Host's own space is held under its Host, never checked by its plane id alone",
        ));
    }
    let held = registry
        .spaces
        .get(&Uuid::from_bytes(*plane_id).to_string())
        .ok_or_else(|| forbidden("the space holds no registration here"))?;
    if registry.held_revoked(held).map_err(unavailable)? {
        return Err(forbidden(
            "the space's registration is revoked here: its Host or its credential key",
        ));
    }
    Ok(held)
}

/// A space's identifier as the Host names it: `…/host/<host_id>`, of the host's own kind.
fn host_of(identifier: &PermguardId) -> Option<HostId> {
    (identifier.kind() == Kind::Host)
        .then(|| HostId::parse_hyphenated(identifier.name()?.as_str()))
        .flatten()
}

/// The registrar of the space `registration` gives a coordinating Plane, the Audit or the
/// Inventory Plane: its registry on the shared backend when the composition handed `shared`, on
/// the volume otherwise; its changes through the mutation domain `domain`, which the Plane
/// declares, numbered by its space's `security_seq`.
pub fn of_plane(
    registration: &crate::composition::Registration,
    shared: Option<&super::store::SharedRegistrations>,
    domain: &'static str,
) -> Result<Registrar, String> {
    let space = registration
        .space()
        .ok_or("the Host gives the Plane no space")?
        .plane_id();
    let store = match shared {
        Some(shared) => (shared.space)(space)?,
        None => registration
            .registrations()
            .ok_or("the Host composes no volume and no shared registrations")?,
    };
    let mutations = registration
        .mutations(domain)
        .map_err(|error| error.to_string())?
        .ok_or("the Host composes no mutation transaction")?;
    let kind = registration
        .space()
        .ok_or("the Host gives the Plane no space")?
        .kind();
    Registrar::open_in(domain, kind, space, store, mutations)
}

/// The registrations of one coordinating space.
pub struct Registrar {
    domain: &'static str,
    space: PlaneId,
    /// The root of the space's Plane, `plane/<plane>`: its trails, where its changes are recorded.
    root: String,
    store: Arc<dyn RegistrationStore>,
    mutations: MutationHandle,
    /// Serializes this process's changes; the store's revision fences other instances'.
    serial: Mutex<()>,
    metrics: permguard_core::Metrics,
}

/// The registrations a coordinator answered, by outcome.
pub const REGISTRATIONS: permguard_core::Metric = permguard_core::Metric::counter(
    "permguard_registrations_total",
    "Key registrations of a space this coordinator answered, by outcome: accepted or refused.",
);

/// The registrations it refused, by their code: `registration_clone` for another boot beside a
/// live session, two copies of one volume running at once (SEC-007).
pub const REGISTRATIONS_REFUSED: permguard_core::Metric = permguard_core::Metric::counter(
    "permguard_registrations_refused_total",
    "Key registrations this coordinator refused, by code: registration_clone for a clone, \
     registration_stale for a lower generation, and the codes of every other refusal.",
);

impl std::fmt::Debug for Registrar {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Registrar({})", self.space)
    }
}

impl Registrar {
    /// The registrations of the Control Plane's space `space` kept by `store`, changed through
    /// `mutations`, the domain [`DOMAIN`] numbered by the space's `security_seq`; the changes a
    /// crash left open resolved first.
    pub fn open(
        space: PlaneId,
        store: Arc<dyn RegistrationStore>,
        mutations: MutationHandle,
    ) -> Result<Self, String> {
        Self::open_in(DOMAIN, Kind::ControlPlane, space, store, mutations)
    }

    /// The same for the space of the Plane of `kind`, in the mutation domain `domain`, which
    /// `mutations` is the handle of: its changes are recorded in that space's own trail, under its
    /// Plane's root.
    pub fn open_in(
        domain: &'static str,
        kind: Kind,
        space: PlaneId,
        store: Arc<dyn RegistrationStore>,
        mutations: MutationHandle,
    ) -> Result<Self, String> {
        let root = kind
            .as_str()
            .strip_suffix("-plane")
            .map(|plane| format!("plane/{plane}"))
            .ok_or_else(|| format!("a `{kind}` space coordinates no registration"))?;
        mutations
            .recover(&RegistryDomain {
                name: domain,
                store: Arc::clone(&store),
            })
            .map_err(|error| format!("the registrations' open changes: {error}"))?;
        Ok(Self {
            domain,
            space,
            root,
            store,
            mutations,
            serial: Mutex::new(()),
            metrics: permguard_core::Metrics::none(),
        })
    }

    /// The registry as it is.
    pub fn registry(&self) -> Result<Registry, Refusal> {
        self.store.load().map_err(unavailable)
    }

    /// Issues `caller` a single-use challenge, usable until `now` + [`CHALLENGE_LIFETIME`]: what
    /// an enrollment or a registration signs. A caller holds at most
    /// [`MAX_CHALLENGES_PER_CALLER`], its own oldest dropped for a new one; past
    /// [`MAX_CHALLENGES`] in all a new one is refused, `unavailable`, so no caller's outstanding
    /// challenge is ever dropped for another's.
    pub fn challenge(&self, caller: &Principal, now: u64) -> Result<String, Refusal> {
        let challenge = crate::first_contact::challenge().map_err(unavailable)?;
        let caller = caller.to_string();
        let _serial = self.serial.lock().unwrap_or_else(PoisonError::into_inner);
        let mut registry = self.registry()?;
        let expected = registry.revision;
        registry.challenges.retain(|_, expires| *expires > now);
        let Registry {
            challenges,
            challengers,
            ..
        } = &mut registry;
        challengers.retain(|held, _| challenges.contains_key(held));
        loop {
            let own: Vec<(&String, u64)> = challengers
                .iter()
                .filter(|(_, asked)| asked.caller == caller)
                .map(|(held, asked)| (held, asked.revision))
                .collect();
            if own.len() < MAX_CHALLENGES_PER_CALLER {
                break;
            }
            let oldest = own
                .into_iter()
                .min_by_key(|(_, revision)| *revision)
                .map(|(held, _)| held.clone());
            if let Some(oldest) = oldest {
                challenges.remove(&oldest);
                challengers.remove(&oldest);
            }
        }
        if challenges.len() >= MAX_CHALLENGES {
            return Err(unavailable(
                "too many challenges are outstanding at this coordinator: ask again later",
            ));
        }
        challengers.insert(
            challenge.clone(),
            Asked {
                caller,
                revision: expected,
            },
        );
        registry
            .challenges
            .insert(challenge.clone(), now.saturating_add(CHALLENGE_LIFETIME));
        registry.revision += 1;
        self.store.store(expected, &registry).map_err(unavailable)?;
        Ok(challenge)
    }

    /// Step 1, Host enrollment: the Host's identity key bound to its `host_id`, by the Host itself
    /// with its own token, on the challenge this coordinator issued.
    pub fn enroll(&self, caller: Caller<'_>, enrollment: &[u8], now: u64) -> Result<u64, Refusal> {
        let subject = caller.subject()?.clone();
        let enrollment = Enrollment::decode(enrollment).map_err(|error| invalid(error.0))?;
        let host_id = enrollment.body().host_id;
        if host_of(&subject) != Some(host_id) {
            return Err(forbidden(
                "a Host enrolls itself, with its own token: the token's `sub` is not the Host the \
                 enrollment names",
            ));
        }
        let host = EnrolledHost {
            identifier: subject.clone(),
            host_key: enrollment.host_key().to_owned(),
            suite: enrollment.identity().suite.name().to_owned(),
            epoch: enrollment.identity().epoch,
            public_key: URL_SAFE_NO_PAD.encode(&enrollment.identity().public_key),
            enrollment: URL_SAFE_NO_PAD.encode(enrollment.bytes()),
            revoked_at: None,
            reported: false,
        };
        let challenge = enrollment.body().challenge.clone();
        let (host_key, epoch) = (host.host_key.clone(), host.epoch);
        let check = |registry: &Registry| -> Result<(), Refusal> {
            caller.still_stands()?;
            usable(registry, &challenge, now)?;
            if enrollment.body().issued_at > now.saturating_add(CLOCK_SKEW)
                || enrollment.body().expires_at <= now
            {
                return Err(stale("the enrollment is not valid now"));
            }
            if let Some(held) = registry.hosts.get(&host_id) {
                if held.revoked_at.is_some() {
                    return Err(forbidden("the Host is revoked"));
                }
                if held.host_key != host_key {
                    return Err(forbidden(
                        "the Host is enrolled with another identity key: a new one only once the \
                         old one is revoked and the Host admitted again",
                    ));
                }
                if held.epoch > epoch {
                    return Err(stale(
                        "the enrollment names an identity epoch before the one enrolled",
                    ));
                }
            }
            Ok(())
        };
        if let Some(revision) = self.enrolled_already(&host_id, &host, &challenge, check)? {
            return Ok(revision);
        }
        let change = Change::Enrolled { host_id, host };
        self.change(
            caller.principal,
            ENROLL,
            AUDIT_ENROLLED,
            format!("host/{}", host_id.hyphenated()),
            Some(&challenge),
            check,
            change,
        )
        .map(|registered| registered.revision)
    }

    /// The revision of the registry when it holds `host` as it enrolls, which a Host does again at
    /// each of its starts: checked as any enrollment and its challenge spent, and nothing else
    /// changed, so nothing is recorded in the trail nor numbered.
    fn enrolled_already(
        &self,
        host_id: &HostId,
        host: &EnrolledHost,
        challenge: &str,
        check: impl Fn(&Registry) -> Result<(), Refusal>,
    ) -> Result<Option<u64>, Refusal> {
        let _serial = self.serial.lock().unwrap_or_else(PoisonError::into_inner);
        let mut registry = self.registry()?;
        let held = registry.hosts.get(host_id);
        if !held.is_some_and(|held| held.enrolls_as(host)) {
            return Ok(None);
        }
        check(&registry)?;
        let expected = registry.revision;
        registry.challenges.remove(challenge);
        registry.challengers.remove(challenge);
        registry.revision += 1;
        self.store.store(expected, &registry).map_err(unavailable)?;
        Ok(Some(registry.revision))
    }

    /// Step 2, space registration: the space's keys bound to its enrolled Host, its plane id and
    /// its boot, with the space's own token, on its own connection.
    pub fn register(
        &self,
        caller: Caller<'_>,
        registration: &[u8],
        sessions: &dyn Sessions,
        now: u64,
    ) -> Result<Registered, Refusal> {
        use permguard_core::metrics::labels;
        let answered = self.registered(caller, registration, sessions, now);
        match &answered {
            Ok(_) => self
                .metrics
                .count(&REGISTRATIONS, &[(labels::OUTCOME, "accepted")]),
            Err(refusal) => {
                self.metrics
                    .count(&REGISTRATIONS, &[(labels::OUTCOME, "refused")]);
                self.metrics
                    .count(&REGISTRATIONS_REFUSED, &[(labels::REASON, refusal.code)]);
            }
        }
        answered
    }

    /// The same registrar, counting what it answers in `metrics` ([`REGISTRATIONS`],
    /// [`REGISTRATIONS_REFUSED`]).
    #[must_use]
    pub fn metered(mut self, metrics: permguard_core::Metrics) -> Self {
        self.metrics = metrics;
        self
    }

    fn registered(
        &self,
        caller: Caller<'_>,
        registration: &[u8],
        sessions: &dyn Sessions,
        now: u64,
    ) -> Result<Registered, Refusal> {
        let subject = caller.subject()?.clone();
        let credential = caller
            .credential
            .ok_or_else(|| forbidden("a registration's call proves a credential key"))?;
        let registration = Registration::decode(registration).map_err(|error| invalid(error.0))?;
        let body = registration.body().clone();
        let plane_id = Uuid::from_bytes(body.plane_id).to_string();
        let host_id = body.host_id;
        let key = space_key(&host_id, &plane_id);
        let digest = registration.digest().to_string();
        if body.identifier != subject {
            return Err(forbidden(
                "the registration is for another workload than the token's `sub`",
            ));
        }
        if body.credential_key != credential.thumbprint() {
            return Err(forbidden(
                "the registration names another credential key than the one the call proves",
            ));
        }
        // The same registration again, by the same workload and key: answered as held, so a Host
        // that lost the answer learns it.
        {
            let registry = self.registry()?;
            let revoked = registry
                .hosts
                .get(&host_id)
                .is_none_or(|host| host.revoked_at.is_some())
                || registry.revoked_keys.contains_key(&body.credential_key);
            if let Some(held) = registry.spaces.get(&key)
                && held.digest == digest
                && !revoked
            {
                return Ok(Registered {
                    plane_id,
                    digest,
                    revision: registry.revision,
                });
            }
        }
        let held = HeldRegistration {
            host_id,
            identifier: body.identifier.clone(),
            boot_id: Uuid::from_bytes(body.boot_id).to_string(),
            generation_kind: match body.generation {
                Generation::Claim(_) => "claim",
                Generation::Lease(_) => "lease",
            }
            .to_owned(),
            generation: body.generation.value(),
            digest: digest.clone(),
            registration: URL_SAFE_NO_PAD.encode(registration.bytes()),
            credential: credential.jwk().clone(),
            at: now,
        };
        let check = |registry: &Registry| -> Result<(), Refusal> {
            caller.still_stands()?;
            usable(registry, &body.challenge, now)?;
            if body.issued_at > now.saturating_add(CLOCK_SKEW) || body.expires_at <= now {
                return Err(stale("the registration is not valid now"));
            }
            let host = registry.hosts.get(&host_id).ok_or_else(|| {
                forbidden("the space's Host is not enrolled here: it enrolls first, itself")
            })?;
            if host.revoked_at.is_some() {
                return Err(forbidden("the space's Host is revoked"));
            }
            if registry.revoked_keys.contains_key(&body.credential_key) {
                return Err(forbidden(
                    "the credential key the call proves is revoked: a registration is made only \
                     under a key not revoked",
                ));
            }
            if host.host_key != body.host_key {
                return Err(forbidden(
                    "the registration names another Host's identity key",
                ));
            }
            let suite = Suite::from_name(&host.suite)
                .ok_or_else(|| unavailable("an enrolled Host's suite does not read"))?;
            let public = URL_SAFE_NO_PAD
                .decode(&host.public_key)
                .map_err(|_| unavailable("an enrolled Host's key does not read"))?;
            registration
                .verify((suite, &public), credential)
                .map_err(forbidden)?;
            // An earlier `host.operations` epoch is proved by the identity's binding of it, under
            // the identity the Host enrolled with, never by a key's own signature (D-942).
            if !body.earlier.is_empty() {
                let enrollment = URL_SAFE_NO_PAD
                    .decode(&host.enrollment)
                    .ok()
                    .and_then(|bytes| Enrollment::decode(&bytes).ok())
                    .ok_or_else(|| unavailable("an enrolled Host's enrollment does not read"))?;
                for earlier in &body.earlier {
                    earlier.prove(enrollment.identity()).map_err(forbidden)?;
                }
            }
            let mut seen = BTreeSet::new();
            for key in &body.keys {
                if !seen.insert(key.digest()) {
                    return Err(forbidden("one key is registered for two purposes"));
                }
                if let Some(holder) = registry.keys.get(&key.digest()) {
                    if holder.host_id != host_id {
                        return Err(forbidden("a key already registered under another Host"));
                    }
                    if holder.purpose != key.purpose {
                        return Err(forbidden("a key already registered for another purpose"));
                    }
                }
            }
            let held = registry.spaces.get(&key);
            if let Some(held) = held
                && held.host_id != host_id
            {
                return Err(forbidden("the plane id is bound to another Host"));
            }
            if held.map(|held| held.digest.as_str())
                != body.previous.as_ref().map(ToString::to_string).as_deref()
            {
                return Err(stale(
                    "the registration does not continue the one held: its `previous` skips or \
                     forks the history",
                ));
            }
            if let Some(held) = held {
                generation_follows(held, &body.boot_id, body.generation, sessions)?;
            }
            Ok(())
        };
        let change = Change::Registered {
            plane_id: plane_id.clone(),
            held,
        };
        self.change(
            caller.principal,
            REGISTER,
            AUDIT_REGISTERED,
            format!("space/{plane_id}"),
            Some(&body.challenge),
            check,
            change,
        )
    }

    /// A Host the Authority Plane revoked: its enrollments and registrations are refused from now
    /// on, every call proving a key it registered too, and its keys are reported until the
    /// Authority Plane acknowledges them.
    pub fn revoke_host(
        &self,
        initiator: &Principal,
        host_id: &HostId,
        now: u64,
    ) -> Result<(), Refusal> {
        let check = |registry: &Registry| -> Result<(), Refusal> {
            match registry.hosts.get(host_id) {
                None => Err(refusal(
                    codes::common::NOT_FOUND,
                    "the Host is not enrolled here",
                )),
                Some(host) if host.revoked_at.is_some() => Err(refusal(
                    codes::common::CONFLICT,
                    "the Host is revoked already",
                )),
                Some(_) => Ok(()),
            }
        };
        let change = Change::HostRevoked {
            host_id: *host_id,
            at: now,
        };
        self.change(
            initiator,
            REVOKE_HOST,
            AUDIT_HOST_REVOKED,
            format!("host/{}", host_id.hyphenated()),
            None,
            check,
            change,
        )
        .map(|_| ())
    }

    /// A credential key the Authority Plane revoked, `thumbprint` (RFC 7638), that a registration
    /// held here proved: every registration naming it is revoked from now on, a call proving it
    /// refused, and none is accepted under it again (`req1-iam-community.md` Revocation, Key of a
    /// replica revoked). A key no registration here proved is `not_found`.
    pub fn revoke_key(
        &self,
        initiator: &Principal,
        thumbprint: &str,
        now: u64,
    ) -> Result<(), Refusal> {
        let check = |registry: &Registry| -> Result<(), Refusal> {
            if !registry.credentials.contains_key(thumbprint) {
                return Err(refusal(
                    codes::common::NOT_FOUND,
                    "no registration here proved that key",
                ));
            }
            if registry.revoked_keys.contains_key(thumbprint) {
                return Err(refusal(
                    codes::common::CONFLICT,
                    "the key is revoked already",
                ));
            }
            Ok(())
        };
        self.change(
            initiator,
            REVOKE_KEY,
            AUDIT_KEY_REVOKED,
            format!("key/{thumbprint}"),
            None,
            check,
            Change::KeyRevoked {
                thumbprint: thumbprint.to_owned(),
                at: now,
            },
        )
        .map(|_| ())
    }

    /// The mutation transaction this registrar's changes run in: what a coordinating Plane's own
    /// writes outside it hold the backup barrier with.
    pub fn mutations(&self) -> &MutationHandle {
        &self.mutations
    }

    /// The keys of every revoked Host to report, by `host_id`: those the Authority Plane has not
    /// acknowledged, and those `listed`, what it lists now, shows it does not deny: the Host is
    /// there and one of its keys is not. So an Authority Plane that starts with new state, where
    /// another acknowledged them, denies them too, once the Host is revoked there
    /// (ISO-017, `req-005-plane-isolation.md`). A Host that registered no key has none to report.
    pub fn pending_reports(&self, listed: &Revoked) -> Result<Vec<(HostId, KeyReport)>, Refusal> {
        let registry = self.registry()?;
        let hosts: BTreeSet<&PermguardId> = listed.hosts.iter().collect();
        let denied: BTreeSet<&str> = listed.keys.iter().map(String::as_str).collect();
        let mut pending = Vec::new();
        for (host_id, host) in &registry.hosts {
            if host.revoked_at.is_none() || (host.reported && !hosts.contains(&host.identifier)) {
                continue;
            }
            let held: Vec<_> = registry
                .credentials
                .iter()
                .filter(|(_, held)| &held.host_id == host_id)
                .collect();
            if held.is_empty()
                || (host.reported && held.iter().all(|(key, _)| denied.contains(key.as_str())))
            {
                continue;
            }
            pending.push((
                *host_id,
                KeyReport {
                    host: host.identifier.clone(),
                    enrollment: host.enrollment.clone(),
                    registrations: held
                        .into_iter()
                        .map(|(_, held)| ReportedRegistration {
                            registration: held.registration.clone(),
                            credential: held.credential.clone(),
                        })
                        .collect(),
                },
            ));
        }
        Ok(pending)
    }

    /// The Authority Plane acknowledged the report of `host_id`'s keys.
    pub fn reported(&self, initiator: &Principal, host_id: &HostId) -> Result<(), Refusal> {
        let check = |registry: &Registry| -> Result<(), Refusal> {
            match registry.hosts.get(host_id) {
                Some(held) if held.revoked_at.is_some() => Ok(()),
                _ => Err(refusal(
                    codes::common::NOT_FOUND,
                    "no revoked Host of that id is held",
                )),
            }
        };
        self.change(
            initiator,
            REPORTED,
            AUDIT_REPORTED,
            format!("host/{}", host_id.hyphenated()),
            None,
            check,
            Change::Reported { host_id: *host_id },
        )
        .map(|_| ())
    }

    /// Whether `public`, a key of `purpose`, is one the space `plane_id` registered here: a key
    /// its registration held now registers, or one a registration it replaced did, by a rotation
    /// (`req1-iam-community.md` Key registration, "Key rotation: the next in the chain"), so a
    /// batch sealed under the key before the rotation still verifies. Refused when the space holds
    /// no registration, its Host is revoked, the credential key of its registration or of the one
    /// that registered the key is revoked, or no registration of the space registered that key for
    /// that purpose: a batch, a checkpoint or a seal signed by any other key is refused (Key
    /// registration, step 3; Revocation, Key of a replica revoked).
    pub fn check_key(
        &self,
        plane_id: &[u8; 16],
        purpose: &str,
        public: &[u8],
    ) -> Result<(), Refusal> {
        let registry = self.registry()?;
        let held = registered_space(&registry, plane_id)?;
        let holder = registry
            .keys
            .get(&Digest::compute(public).to_string())
            .filter(|holder| {
                holder.plane_id == Uuid::from_bytes(*plane_id).to_string()
                    && holder.host_id == held.host_id
                    && holder.purpose == purpose
            })
            .ok_or_else(|| {
                forbidden(
                    "the key is not one a registration of the space registered here for that \
                     purpose",
                )
            })?;
        if registry.revoked_keys.contains_key(&holder.credential_key) {
            return Err(forbidden(
                "the key was registered under a credential key since revoked",
            ));
        }
        Ok(())
    }

    /// The Host identity the Host `host_id` enrolled here with, its latest enrollment's: what the
    /// key sets it binds, its `host.operations` among them, verify under. Refused for a Host not
    /// enrolled here, or revoked.
    pub fn enrolled_identity(
        &self,
        host_id: &HostId,
    ) -> Result<permguard_host_core::published::Verified, Refusal> {
        let registry = self.registry()?;
        let host = registry
            .hosts
            .get(host_id)
            .ok_or_else(|| forbidden("the Host is not enrolled here"))?;
        if host.revoked_at.is_some() {
            return Err(forbidden("the Host is revoked"));
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(&host.enrollment)
            .map_err(|_| unavailable("an enrollment held is not base64url"))?;
        let enrollment = Enrollment::decode(&bytes).map_err(|error| unavailable(error.0))?;
        Ok(enrollment.identity().clone())
    }

    /// The public keys of `purpose` the space `plane_id` registered here, as
    /// [`Registrar::check_key`] accepts them: none for a space that holds no registration or
    /// whose registration is revoked.
    pub fn registered_keys(
        &self,
        plane_id: &[u8; 16],
        purpose: &str,
    ) -> Result<Vec<Vec<u8>>, Refusal> {
        let registry = self.registry()?;
        let Ok(held) = registered_space(&registry, plane_id) else {
            return Ok(Vec::new());
        };
        let space = Uuid::from_bytes(*plane_id).to_string();
        registry
            .keys
            .values()
            .filter(|holder| {
                holder.plane_id == space
                    && holder.host_id == held.host_id
                    && holder.purpose == purpose
                    && !registry.revoked_keys.contains_key(&holder.credential_key)
            })
            .map(|holder| {
                URL_SAFE_NO_PAD
                    .decode(&holder.public)
                    .map_err(|_| unavailable("a key held does not read"))
            })
            .collect()
    }

    /// Runs `change` as one operation of the mutation transaction, a security mutation of the
    /// space: `check` against the registry read in it, the challenge consumed, the next number of
    /// the space's `security_seq` taken and the change recorded whole before the registry is
    /// written.
    #[allow(clippy::too_many_arguments)]
    fn change(
        &self,
        principal: &Principal,
        operation: &'static str,
        action: &'static str,
        target: String,
        challenge: Option<&str>,
        check: impl Fn(&Registry) -> Result<(), Refusal>,
        change: Change,
    ) -> Result<Registered, Refusal> {
        let _serial = self.serial.lock().unwrap_or_else(PoisonError::into_inner);
        let begin = Begin {
            domain: self.domain,
            operation,
            action,
            initiator: Initiator::of(principal),
            request: None,
            target: Some(target.clone()),
        };
        let outcome = self.mutations.run_checked(
            begin,
            || check(&self.registry()?),
            |applying| {
                let mut registry = self.registry().map_err(Failure::Refused)?;
                check(&registry).map_err(Failure::Refused)?;
                let expected = registry.revision;
                if let Some(challenge) = challenge {
                    registry.challenges.remove(challenge);
                    registry.challengers.remove(challenge);
                }
                change
                    .apply(&mut registry)
                    .map_err(|why| Failure::Refused(unavailable(why)))?;
                registry.revision += 1;
                registry.operation = Some(applying.operation_id().to_string());
                let taken = self
                    .mutations
                    .security_seq(applying)
                    .map_err(|why| Failure::Refused(unavailable(why)))?;
                self.record(applying, principal, &target, &change, taken)
                    .map_err(Failure::Refused)?;
                self.store
                    .store(expected, &registry)
                    .map_err(|why| Failure::Indeterminate(unavailable(why)))?;
                Ok(Applied {
                    revision: registry.revision,
                    target: Some(target.clone()),
                    value: answer(&change, registry.revision),
                })
            },
        );
        match outcome {
            Ok(Outcome::Applied(answer) | Outcome::Replayed(answer)) => Ok(answer),
            Ok(Outcome::Reconciled { revision, .. }) => Ok(answer(&change, revision)),
            Err(MutationError::Refused(refusal) | MutationError::Indeterminate(refusal)) => {
                Err(refusal)
            }
            Err(error) => Err(unavailable(format!(
                "the registration's change was not recorded: {error:?}"
            ))),
        }
    }

    /// The record of `change`, whole, with the number `taken` of the space's `security_seq`, in
    /// the operation `applying` names, in the space's own trail under its Plane's root, never the
    /// Host's: written before the registry, so a change its trail does not take writes nothing.
    fn record(
        &self,
        applying: &crate::operations::mutation::Applying<'_>,
        principal: &Principal,
        target: &str,
        change: &Change,
        taken: Option<SecuritySeq>,
    ) -> Result<(), Refusal> {
        use permguard_core::{AuditEvent, AuditOutcome, AuditPhase, Fact, Subject};
        let after = serde_json::to_string(change)
            .map_err(|error| unavailable(format!("the change did not encode: {error}")))?;
        let name = principal.to_string();
        let operation_id = applying.operation_id();
        let mut facts = vec![
            ("change", Fact::Text(change.kind())),
            ("after", Fact::Text(&after)),
        ];
        if let Some(taken) = taken {
            facts.push(("security_epoch", Fact::Uint(taken.epoch())));
            facts.push(("security_number", Fact::Uint(taken.number())));
        }
        let event = AuditEvent::new(AUDIT_RECORDED, Subject::Principal(&name))
            .issued_by(principal.issuer())
            .in_operation(operation_id.as_bytes(), AuditPhase::Intent)
            .with_outcome(AuditOutcome::Ok)
            .on(target)
            .in_space(*self.space.as_bytes())
            .in_resource(&self.root)
            .with_facts(&facts);
        self.mutations
            .engine()
            .project(&event)
            .map(|_| ())
            .map_err(|error| {
                unavailable(format!(
                    "the security trail did not take the registration's record: {error}"
                ))
            })
    }
}

/// What an applied change answers.
fn answer(change: &Change, revision: u64) -> Registered {
    match change {
        Change::Registered { plane_id, held } => Registered {
            plane_id: plane_id.clone(),
            digest: held.digest.clone(),
            revision,
        },
        _ => Registered {
            plane_id: String::new(),
            digest: String::new(),
            revision,
        },
    }
}

/// Whether `challenge` was issued here, is unused and has not expired.
fn usable(registry: &Registry, challenge: &str, now: u64) -> Result<(), Refusal> {
    match registry.challenges.get(challenge) {
        Some(expires) if *expires > now => Ok(()),
        Some(_) => Err(stale("the challenge has expired: ask another")),
        None => Err(stale(
            "the challenge was not issued here, or was used before: the message is replayed",
        )),
    }
}

/// Whether a registration under `boot_id` and `generation` may replace `held`: under the same boot
/// the same generation or a higher one; never a new boot beside a live session of the held one,
/// a clone; and once that session has ended, a generation of the same kind, never a lower one.
///
/// | Another boot, its session ended | Accepted when                                         |
/// | ------------------------------- | ----------------------------------------------------- |
/// | on a volume, `claim`            | the claim generation held, or a higher one            |
/// | on a shared Host, `lease`       | a lease generation above the one held                 |
///
/// A plain restart of a volume's owner takes a new boot under the claim it already holds: only a
/// new owner raises the claim, after fencing the old writer (`req1-iam-community.md` Restore and
/// clone), so the same claim under a new boot is that owner starting again, and a copy of its
/// volume shows only as one running beside it, a live session of the held boot. A lease holding is
/// one boot's: a new boot of a shared Host holds the lease anew, at a higher generation, so the
/// same lease generation under another boot is never a holder's.
fn generation_follows(
    held: &HeldRegistration,
    boot_id: &[u8; 16],
    generation: Generation,
    sessions: &dyn Sessions,
) -> Result<(), Refusal> {
    let held_generation = held.generation();
    if !held_generation.same_kind(generation) {
        return Err(stale(
            "the registration's generation is of another kind than the one held",
        ));
    }
    if Uuid::from_bytes(*boot_id).to_string() == held.boot_id {
        return if generation.value() >= held_generation.value() {
            Ok(())
        } else {
            Err(stale(
                "the registration's generation is lower than the one held",
            ))
        };
    }
    let held_boot = Uuid::parse(&held.boot_id)
        .ok_or_else(|| unavailable("a registration held names a boot id that does not read"))?;
    let plane_id = PlaneId::parse(&held.registration_plane_id()?)
        .ok_or_else(|| unavailable("a registration held names a plane id that does not read"))?;
    if sessions.live(plane_id.as_bytes(), held_boot.as_bytes()) {
        return Err(refusal(
            codes::iam::REGISTRATION_CLONE,
            "another boot of this space has a live session here: two copies of one volume run \
             at once",
        ));
    }
    match generation {
        Generation::Claim(claim) if claim >= held_generation.value() => Ok(()),
        Generation::Lease(lease) if lease > held_generation.value() => Ok(()),
        Generation::Claim(_) => Err(stale(
            "a new boot of the space registers only under the claim generation held or a higher \
             one",
        )),
        Generation::Lease(_) => Err(stale(
            "a new boot of a shared Host registers only under a lease generation above the one \
             held",
        )),
    }
}

impl HeldRegistration {
    /// The plane id the registration held names.
    fn registration_plane_id(&self) -> Result<String, Refusal> {
        let registration = Registration::decode(&self.bytes().map_err(unavailable)?)
            .map_err(|error| unavailable(error.0))?;
        Ok(Uuid::from_bytes(registration.body().plane_id).to_string())
    }
}

/// The registry as the mutation transaction's domain: an operation shows when it made the registry
/// held now.
pub struct RegistryDomain {
    pub name: &'static str,
    pub store: Arc<dyn RegistrationStore>,
}

impl Domain for RegistryDomain {
    fn name(&self) -> &'static str {
        self.name
    }

    fn observe(
        &self,
        operation_id: &OperationId,
        target: Option<&str>,
    ) -> Result<Option<Observed>, String> {
        let registry = self.store.load()?;
        let operation = operation_id.to_string();
        Ok(
            (registry.operation.as_deref() == Some(operation.as_str())).then(|| Observed {
                revision: registry.revision,
                target: target.map(str::to_owned),
            }),
        )
    }
}
