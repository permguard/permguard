// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane's facade: what every route and every `inventory.report` calls.
//!
//! A report, or a heartbeat, is taken in order:
//!
//! | Step | Check                                                                              | Refused        |
//! | ---: | ---------------------------------------------------------------------------------- | -------------- |
//! | 1    | the call's token holds `inventory.report` on `plane/inventory`, and its `sub` is a Host of this partition, enrolled here and not revoked | denied |
//! | 2    | the platform record names this Plane, active: one in `history` reads only; the Authority Plane's revocations read within `revocation.max_staleness` | `infrastructure_mismatch`, `unavailable` |
//! | 3    | the report reads, and its `host` and `host_id` are the token's `sub` and its name  | `invalid_argument`, denied |
//! | 4    | in the step that keeps it, under the Host's backup barrier: step 2 again, and the token of this very call still stands, so a write begun under a valid token never commits past its expiry | `infrastructure_mismatch`, `unavailable`, denied |
//! | 5    | ordered by Host: a higher generation wins; within one boot a higher sequence; between two boots of one generation the last to arrive; an older one changes nothing, the same one again neither | — |
//!
//! Nothing here is read by an authorization, a revocation, a uniqueness check or a liveness that
//! decides anything: the Inventory is advisory (`req1-iam-community.md` Inventory Plane).

use std::sync::Arc;
use std::time::Duration;

use permguard_core::authz::{Actor, Principal, Resource, operations};
use permguard_core::codes;
use permguard_core::identifier::{Kind, PermguardId, Tenant};
use permguard_core::platform::PlatformRecord;
use permguard_core::{AccessDenial, ApiError, ErrorClass};
use permguard_host::authz::Authorization;
use permguard_host::inventory::{Ack, Heartbeat, Report, digest};
use permguard_host::membership::registration::registrar::{Caller, Registrar};
use permguard_host::membership::registration::revocations::{self, Freshness, Learnt, Revoked};
use permguard_host::platform::HeldPlatform;
use permguard_host::session;
use permguard_host::time::TimeGuard;

use crate::hosts::{Arrival, Counted, HISTORY, HostStore, Kept, Step, StoreError, VERSION};
use crate::views::{self, HostView, PartitionView, ReportView, TenantView};

/// The Plane every selector of the Inventory Plane names.
pub const SELECTOR_PLANE: &str = "inventory";

/// Why the Inventory Plane refused a call: a refusal with its code, or a denial at the token.
#[derive(Debug, Clone)]
pub enum Refusal {
    Api(ApiError),
    Denied(AccessDenial),
}

impl Refusal {
    /// The stable code of the refusal.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Api(error) => error.code(),
            Self::Denied(denial) => denial.code(),
        }
    }

    fn mismatch(message: impl Into<String>) -> Self {
        Self::Api(ApiError::new(
            ErrorClass::Validation,
            codes::iam::INFRASTRUCTURE_MISMATCH,
            message,
        ))
    }

    fn invalid(message: impl Into<String>) -> Self {
        Self::Api(ApiError::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            message,
        ))
    }

    /// The registrar's refusal, answered as the Inventory Plane answers its own.
    fn of_registration(refusal: session::Refusal) -> Self {
        let session::Refusal { code, reason } = refusal;
        let class = match code {
            codes::common::FORBIDDEN => return AccessDenial::forbidden(reason).into(),
            codes::common::UNAUTHENTICATED => return AccessDenial::unauthenticated(reason).into(),
            codes::common::INVALID_ARGUMENT => ErrorClass::Validation,
            codes::common::NOT_FOUND => ErrorClass::NotFound,
            codes::common::UNAVAILABLE => ErrorClass::Unavailable,
            _ => ErrorClass::Conflict,
        };
        Self::Api(ApiError::new(class, code, reason))
    }

    /// The Inventory Plane's refusal as a coordinator of Key registration answers it: what the
    /// registrar is handed inside its commit, and what a Host enrolling here is answered.
    pub fn to_registration(&self) -> session::Refusal {
        session::Refusal {
            code: self.code(),
            reason: match self {
                Self::Api(error) => error.message().to_owned(),
                Self::Denied(denial) => denial.message().to_owned(),
            },
        }
    }

    fn not_found(message: impl Into<String>) -> Self {
        Self::Api(ApiError::new(
            ErrorClass::NotFound,
            codes::common::NOT_FOUND,
            message,
        ))
    }

    /// The store or the record cannot answer now: retrying is reasonable.
    pub(crate) fn unavailable(detail: &str) -> Self {
        Self::Api(
            ApiError::new(
                ErrorClass::Unavailable,
                codes::common::UNAVAILABLE,
                "the Inventory Plane cannot answer now",
            )
            .with_internal(detail.to_owned()),
        )
    }
}

impl From<AccessDenial> for Refusal {
    fn from(denial: AccessDenial) -> Self {
        Self::Denied(denial)
    }
}

/// The Inventory Plane's refusal as the Host's Peer API answers it.
impl From<Refusal> for permguard_host::api::Refusal {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Api(error) => Self::Api(error),
            Refusal::Denied(denial) => Self::Denied(denial),
        }
    }
}

/// How this Inventory Plane stands in the platform record its Host holds (`req1-iam-community.md`
/// Platform Plane, One partition, one set).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The Host holds no record yet: it is not ready, and neither is this Plane.
    Unread,
    /// The record names it: it takes reports and serves reads.
    Active,
    /// The record lists it in the Inventory Plane's `history`: it serves reads only, the reports
    /// as they were, and refuses every report.
    History,
    /// The record neither names it nor lists it: it is not ready, `infrastructure_mismatch`.
    Unnamed,
}

impl Standing {
    /// How `own` stands in `record`.
    pub fn of(record: Option<&PlatformRecord>, own: &PermguardId) -> Self {
        let Some(record) = record else {
            return Self::Unread;
        };
        let inventory = record.inventory();
        if inventory.identifier == *own {
            Self::Active
        } else if inventory
            .history
            .iter()
            .any(|before| before.identifier == *own)
        {
            Self::History
        } else {
            Self::Unnamed
        }
    }
}

/// The liveness settings: `inventory.report_interval` and `inventory.host_dead_after`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Liveness {
    pub report_interval: Duration,
    pub host_dead_after: Duration,
}

impl Liveness {
    /// The settings `config` states.
    pub fn of(config: &permguard_core::Config) -> Self {
        Self {
            report_interval: config.inventory_report_interval(),
            host_dead_after: config.inventory_host_dead_after(),
        }
    }
}

/// The Hosts that report here, by their liveness: what shows a Host gone stale or dead without
/// a read of the API.
pub const HOSTS: permguard_core::Metric = permguard_core::Metric::gauge(
    "permguard_inventory_hosts",
    "The Hosts that report to this Inventory Plane, by liveness: live, stale after three \
     inventory.report_interval without a report or a heartbeat, dead after \
     inventory.host_dead_after.",
);

/// The Inventory Plane: the Hosts it keeps, read and changed under the token of each call.
pub struct Inventory {
    own: PermguardId,
    hosts: Arc<dyn HostStore>,
    authorization: Arc<Authorization>,
    platform: Arc<HeldPlatform>,
    time: Arc<TimeGuard>,
    liveness: Liveness,
    /// Key registration's coordinator for this Plane's space: the Hosts enrolled here, a report
    /// bound to one of them (`req1-iam-community.md` Inventory Plane, Bound; Revocation).
    registrar: Registrar,
    /// When the Authority Plane's revocations were last read here, or it started: past
    /// `revocation.max_staleness`, degraded, and every report and enrollment refused.
    revocations: Freshness,
}

/// Who reports: a Host of this partition, by its token's `sub`.
struct Reporter {
    host: PermguardId,
    host_id: [u8; 16],
}

impl Inventory {
    /// The Inventory Plane `own`, keeping its Hosts in `hosts`, deciding with `authorization`,
    /// standing as the platform record `platform` holds says, its clock `time`, its Hosts enrolled
    /// with `registrar`, degraded past `max_staleness` without a read of the revocations.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        own: PermguardId,
        hosts: Arc<dyn HostStore>,
        authorization: Arc<Authorization>,
        platform: Arc<HeldPlatform>,
        time: Arc<TimeGuard>,
        liveness: Liveness,
        registrar: Registrar,
        max_staleness: Duration,
    ) -> Self {
        let revocations = Freshness::new(max_staleness);
        Self {
            own,
            hosts,
            authorization,
            platform,
            time,
            liveness,
            registrar,
            revocations,
        }
    }

    /// Applies the Authority Plane's revocations, read whole now: each Host enrolled here that
    /// they name is revoked here, its reports, heartbeats and enrollments refused from then on
    /// (`req1-iam-community.md` Revocation, Host compromised), then the read recorded, so the
    /// Inventory Plane is not degraded until `revocation.max_staleness` from now.
    pub fn learn(&self, revoked: &Revoked, initiator: &Principal) -> Result<Learnt, Refusal> {
        let now = self.time.now_secs();
        let learnt = revocations::learn(&self.registrar, &self.own, revoked, initiator, now)
            .map_err(Refusal::of_registration)?;
        self.revocations.read(now);
        Ok(learnt)
    }

    /// Whether it is degraded now: the Authority Plane's revocations not read within
    /// `revocation.max_staleness`, so it takes no report and no enrollment.
    pub fn degraded(&self) -> bool {
        self.revocations.degraded(self.time.now_secs())
    }

    /// Refused unless the record names this Plane, active, and its revocations are fresh: what
    /// every write asks, at acceptance and in its commit.
    fn takes(&self) -> Result<(), Refusal> {
        self.writable()?;
        self.revocations
            .stands(self.time.now_secs())
            .map_err(Refusal::of_registration)
    }

    /// Records the Hosts kept here by their liveness in `metrics` ([`HOSTS`]).
    pub fn measure(&self, metrics: &permguard_core::Metrics) -> Result<(), StoreError> {
        use crate::views::Liveness as State;
        use permguard_core::metrics::labels;
        let now = self.time.now_secs();
        let (mut live, mut stale, mut dead) = (0_u64, 0_u64, 0_u64);
        for kept in self.hosts.all()? {
            match State::of(
                kept.last_contact,
                now,
                self.liveness.report_interval,
                self.liveness.host_dead_after,
            ) {
                State::Live => live += 1,
                State::Stale => stale += 1,
                State::Dead => dead += 1,
            }
        }
        for (state, count) in [("live", live), ("stale", stale), ("dead", dead)] {
            metrics.set(&HOSTS, &[(labels::LIVENESS, state)], count as f64);
        }
        Ok(())
    }

    /// Key registration's coordinator for this Plane's space.
    pub fn registrar(&self) -> &Registrar {
        &self.registrar
    }

    /// A single-use challenge for a Host's enrollment, under `hosts.enroll` on `plane/inventory`.
    pub fn challenge(&self, actor: &Actor) -> Result<String, Refusal> {
        self.authorization.authorize(
            actor,
            operations::HOSTS_ENROLL,
            &Resource::plane(SELECTOR_PLANE),
        )?;
        self.writable()?;
        self.authorization.token_stands(actor)?;
        let Actor::Authenticated(context) = actor else {
            return Err(AccessDenial::unauthenticated("an access token is required").into());
        };
        self.registrar
            .challenge(context.authorization_principal(), self.time.now_secs())
            .map_err(Refusal::of_registration)
    }

    /// A Host's enrollment, its identity key bound to its `host_id`, by the Host itself with its
    /// own token (`hosts.enroll`): what a report is bound to from then on. Checked against the
    /// token of this call at acceptance and in the commit; answers the registry's revision.
    pub fn enroll(&self, actor: &Actor, enrollment: &[u8]) -> Result<u64, Refusal> {
        self.authorization.authorize(
            actor,
            operations::HOSTS_ENROLL,
            &Resource::plane(SELECTOR_PLANE),
        )?;
        let Actor::Authenticated(context) = actor else {
            return Err(AccessDenial::unauthenticated("an access token is required").into());
        };
        let stands = || {
            self.takes()
                .and_then(|()| {
                    self.authorization
                        .token_stands(actor)
                        .map_err(Refusal::from)
                })
                .map_err(|refusal| refusal.to_registration())
        };
        stands().map_err(Refusal::of_registration)?;
        self.registrar
            .enroll(
                Caller {
                    principal: context.authorization_principal(),
                    credential: None,
                    stands: Some(&stands),
                },
                enrollment,
                self.time.now_secs(),
            )
            .map_err(Refusal::of_registration)
    }

    /// Its identifier, its credential's.
    pub fn own(&self) -> &PermguardId {
        &self.own
    }

    /// How it stands in the record its Host holds now.
    pub fn standing(&self) -> Standing {
        Standing::of(self.platform.current().as_ref(), &self.own)
    }

    /// Takes a Host's report, sent whole, under the token of this call.
    pub fn report(&self, actor: &Actor, bytes: &[u8]) -> Result<Ack, Refusal> {
        let reporter = self.reporter(actor)?;
        self.takes()?;
        let report = Report::decode(bytes)
            .map_err(|error| Refusal::invalid(format!("not an inventory.report: {}", error.0)))?;
        self.check(&reporter, &report)?;
        let digest = digest(bytes);
        let host_id = views::uuid(&reporter.host_id);
        let taken = ReportView::of(&report);
        let generation = report.generation.value();
        self.store(&host_id, actor, &|held: Option<Kept>| {
            let now = self.time.now_secs();
            let order = held.as_ref().map_or(Order::Take, |held| {
                Order::of(held, generation, &taken.boot_id, report.sequence)
            });
            let digest_text = hex(&digest);
            match (order, held) {
                (Order::Older, Some(held)) => Ok(self.unchanged(&held, now)),
                (Order::Same, Some(held)) if held.digest == digest_text => {
                    Ok(self.unchanged(&held, now))
                }
                (Order::Same, Some(_)) => Err(Refusal::invalid(
                    "another report under a sequence already taken of this boot",
                )),
                (_, held) => {
                    let kept = taken_report(held.as_ref(), &taken, digest_text, generation, now);
                    Ok(Step {
                        ack: self.ack(&kept, now),
                        keep: Some(kept),
                    })
                }
            }
        })
    }

    /// Takes a Host's heartbeat: the report it stands for, by its digest, unchanged.
    pub fn heartbeat(&self, actor: &Actor, bytes: &[u8]) -> Result<Ack, Refusal> {
        let reporter = self.reporter(actor)?;
        self.takes()?;
        let heartbeat = Heartbeat::decode(bytes).map_err(|error| {
            Refusal::invalid(format!("not an inventory.report heartbeat: {}", error.0))
        })?;
        if heartbeat.host_id != reporter.host_id {
            return Err(bound(&reporter.host, "its `host_id`"));
        }
        let host_id = views::uuid(&reporter.host_id);
        let boot_id = views::uuid(&heartbeat.boot_id);
        let generation = heartbeat.generation.value();
        let standing_for = hex(&heartbeat.digest);
        self.store(&host_id, actor, &|held: Option<Kept>| {
            let now = self.time.now_secs();
            let Some(held) = held else {
                return Err(Refusal::not_found(
                    "no report of this Host is held here: send the report whole",
                ));
            };
            match Order::of(&held, generation, &boot_id, heartbeat.sequence) {
                Order::Older | Order::Same => Ok(self.unchanged(&held, now)),
                Order::Take if held.digest != standing_for => Err(Refusal::not_found(
                    "the report this heartbeat stands for is not the one held: send the report \
                     whole",
                )),
                Order::Take => {
                    let kept = Kept {
                        generation,
                        boot_id: boot_id.clone(),
                        sequence: heartbeat.sequence,
                        last_contact: now,
                        ..held
                    };
                    Ok(Step {
                        ack: self.ack(&kept, now),
                        keep: Some(kept),
                    })
                }
            }
        })
    }

    /// The partition by region, cluster, Host and space; `region`'s part alone when asked.
    pub fn partition(&self, actor: &Actor, region: Option<&str>) -> Result<PartitionView, Refusal> {
        self.authorization.authorize(
            actor,
            operations::INVENTORY_READ,
            &Resource::plane(SELECTOR_PLANE),
        )?;
        self.readable()?;
        if let Some(region) = region {
            self.region(region)?;
        }
        let hosts = self
            .hosts
            .all()
            .map_err(|error| Refusal::unavailable(&error.0))?;
        Ok(views::partition(
            &self.own.partition().to_string(),
            &hosts,
            region,
        ))
    }

    /// The Control and Data Planes that hold or serve `tenant`, their Hosts, and its usage:
    /// `platform` when it names none, otherwise `platform` or an Account ID, anything else
    /// `invalid_argument` before anything is authorized.
    pub fn tenant(&self, actor: &Actor, tenant: &str) -> Result<TenantView, Refusal> {
        let parsed =
            permguard_core::identifier::named_tenant(Some(tenant)).map_err(Refusal::Api)?;
        self.authorization.authorize(
            actor,
            operations::INVENTORY_READ,
            &Resource::plane_tenant(SELECTOR_PLANE, parsed),
        )?;
        self.readable()?;
        let hosts = self
            .hosts
            .all()
            .map_err(|error| Refusal::unavailable(&error.0))?;
        Ok(views::tenant(&parsed.to_string(), &hosts))
    }

    /// One Host's last report, its endpoints, its last contact and its liveness.
    pub fn host(&self, actor: &Actor, host_id: &str) -> Result<HostView, Refusal> {
        self.authorization.authorize(
            actor,
            operations::INVENTORY_READ,
            &Resource::plane(SELECTOR_PLANE),
        )?;
        self.readable()?;
        self.host_identifier(host_id)?;
        let kept = self
            .hosts
            .get(host_id)
            .map_err(|error| Refusal::unavailable(&error.0))?
            .ok_or_else(|| Refusal::not_found("no Host of that id has reported here"))?;
        Ok(views::host(
            &kept,
            self.time.now_secs(),
            self.liveness.report_interval,
            self.liveness.host_dead_after,
        ))
    }

    /// Refused unless the record names this Plane: one in `history` takes no report.
    fn writable(&self) -> Result<(), Refusal> {
        let refused = match self.standing() {
            Standing::Active => return Ok(()),
            Standing::History => Refusal::mismatch(format!(
                "{} is in the platform record's history: it serves reads only, and takes no report",
                self.own
            )),
            standing => match self.readable_in(standing) {
                Ok(()) => return Ok(()),
                Err(refused) => refused,
            },
        };
        // A Host that reports here holds a record naming this Plane: this Host's may lag, so it
        // is read again at once (Platform Plane, Refresh).
        if refused.code() == codes::iam::INFRASTRUCTURE_MISMATCH {
            self.platform.want();
        }
        Err(refused)
    }

    /// Refused unless the record names this Plane or lists it in its `history`.
    fn readable(&self) -> Result<(), Refusal> {
        self.readable_in(self.standing())
    }

    fn readable_in(&self, standing: Standing) -> Result<(), Refusal> {
        match standing {
            Standing::Active | Standing::History => Ok(()),
            Standing::Unread => Err(Refusal::unavailable(
                "the Host holds no platform record yet: the Inventory Plane is not ready",
            )),
            Standing::Unnamed => Err(Refusal::mismatch(format!(
                "{} is not the Inventory Plane the platform record names, nor one of its history",
                self.own
            ))),
        }
    }

    /// The Host the call's token is for: `inventory.report` on `plane/inventory`, a `sub` of the
    /// kind `host` in this Plane's org and partition, its name the `host_id`.
    fn reporter(&self, actor: &Actor) -> Result<Reporter, Refusal> {
        self.authorization.authorize(
            actor,
            operations::INVENTORY_REPORT,
            &Resource::plane(SELECTOR_PLANE),
        )?;
        let principal = match actor {
            Actor::Authenticated(context) if context.token().is_some() => {
                context.authorization_principal()
            }
            _ => {
                return Err(AccessDenial::forbidden(
                    "a Host reports with its own token, `inventory.report`",
                )
                .into());
            }
        };
        let Principal::Identifier { identifier, .. } = principal else {
            return Err(AccessDenial::forbidden("a Host reports with its own token").into());
        };
        if identifier.kind() != Kind::Host
            || identifier.org() != self.own.org()
            || identifier.partition() != self.own.partition()
        {
            return Err(AccessDenial::forbidden(
                "only a Host of this Inventory Plane's partition reports here",
            )
            .into());
        }
        let host_id = identifier
            .name()
            .and_then(|name| uuid_bytes(name.as_str()))
            .ok_or_else(|| AccessDenial::forbidden("a Host's name is its `host_id`"))?;
        // Bound to its registered Host: the enrollment the Host made here itself, never revoked.
        let registry = self
            .registrar
            .registry()
            .map_err(Refusal::of_registration)?;
        match registry.hosts.get(&views::uuid(&host_id)) {
            None => {
                return Err(AccessDenial::forbidden(format!(
                    "{identifier} is not enrolled at this Inventory Plane: it enrolls first, \
                     with its own token"
                ))
                .into());
            }
            Some(enrolled) if enrolled.revoked_at.is_some() => {
                return Err(AccessDenial::forbidden(format!("{identifier} is revoked")).into());
            }
            Some(enrolled) if enrolled.identifier != identifier.to_string() => {
                return Err(bound(identifier, "the enrolled Host"));
            }
            Some(_) => {}
        }
        Ok(Reporter {
            host: identifier.clone(),
            host_id,
        })
    }

    /// The report is the token's Host's, and what it names reads: every space a Plane of this
    /// partition, under `platform`, run in a space, each tenant in its form, each address `https`.
    fn check(&self, reporter: &Reporter, report: &Report) -> Result<(), Refusal> {
        if PermguardId::parse(&report.host).ok().as_ref() != Some(&reporter.host) {
            return Err(bound(&reporter.host, "its `host`"));
        }
        if report.host_id != reporter.host_id {
            return Err(bound(&reporter.host, "its `host_id`"));
        }
        if let Some(peer) = &report.peer {
            address(peer, "the Host's `peer`")?;
        }
        let mut planes = std::collections::BTreeSet::new();
        let mut identifiers = std::collections::BTreeSet::new();
        for space in &report.spaces {
            let identifier = self.of_partition(&space.identifier, "a space's identifier")?;
            // A Host runs each identifier in one space (Host, One identifier, one space).
            if !planes.insert(space.plane_id) || !identifiers.insert(identifier.clone()) {
                return Err(Refusal::invalid(
                    "a report names each space once, and each identifier in one space",
                ));
            }
            if !matches!(
                identifier.kind(),
                Kind::PlatformPlane
                    | Kind::AuthorityPlane
                    | Kind::AuditPlane
                    | Kind::InventoryPlane
                    | Kind::ControlPlane
                    | Kind::DataPlane
            ) || identifier.tenant() != Tenant::Platform
            {
                return Err(Refusal::invalid(format!(
                    "`{}` is no Plane a Host runs in a space",
                    space.identifier
                )));
            }
            if let Some(endpoint) = &space.endpoint {
                address(endpoint, "a space's `endpoint`")?;
            }
            if space.state.is_empty() || space.state.len() > 64 {
                return Err(Refusal::invalid("a space's `state` is a word"));
            }
            let mut tenants = std::collections::BTreeSet::new();
            for served in &space.tenants {
                let tenant = Tenant::parse(&served.tenant).ok_or_else(|| {
                    Refusal::invalid(format!("`{}` is not a tenant", served.tenant))
                })?;
                if !tenants.insert(tenant) {
                    return Err(Refusal::invalid("a space names each tenant once"));
                }
                for zone in &served.zones {
                    Resource::parse(&format!(
                        "plane/control/tenant/{tenant}/profile/native/zone/{zone}"
                    ))
                    .map_err(|_| Refusal::invalid(format!("`{zone}` is not a zone's id")))?;
                }
            }
            for membership in &space.memberships {
                self.of_partition(&membership.with, "a membership's `with`")?;
                if membership.state.is_empty() || membership.state.len() > 64 {
                    return Err(Refusal::invalid("a membership's `state` is a word"));
                }
            }
        }
        Ok(())
    }

    /// `text` read as an identifier of this Plane's org and partition.
    fn of_partition(&self, text: &str, what: &str) -> Result<PermguardId, Refusal> {
        let identifier = PermguardId::parse(text)
            .map_err(|error| Refusal::invalid(format!("{what} `{text}`: {error}")))?;
        if identifier.org() != self.own.org() || identifier.partition() != self.own.partition() {
            return Err(Refusal::invalid(format!(
                "{what} `{text}` is of another org or partition than this Inventory Plane's"
            )));
        }
        Ok(identifier)
    }

    /// A `host_id`, read as the name of a Host of this partition is.
    fn host_identifier(&self, host_id: &str) -> Result<PermguardId, Refusal> {
        PermguardId::parse(&format!(
            "permguard://{}/{}/{}/platform/host/{host_id}",
            self.own.org(),
            self.own.partition(),
            self.own.region()
        ))
        .map_err(|_| Refusal::invalid("a `host_id` is a UUID in lower case with hyphens"))
    }

    /// A region, read as the segment of an identifier is.
    fn region(&self, region: &str) -> Result<(), Refusal> {
        PermguardId::parse(&format!(
            "permguard://{}/{}/{region}/platform/inventory-plane",
            self.own.org(),
            self.own.partition()
        ))
        .map(|_| ())
        .map_err(|_| Refusal::invalid("a region is a segment of an identifier"))
    }

    /// Runs `decide` on what is kept of `host_id` and keeps what it answers, in one step that first
    /// checks again, in it, that the record names this Plane, that its revocations are fresh and
    /// that the call's token stands; held by the Host's backup barrier as a mutation is, refused
    /// retryably while one holds.
    fn store(
        &self,
        host_id: &str,
        actor: &Actor,
        decide: &(dyn Fn(Option<Kept>) -> Result<Step, Refusal> + Sync),
    ) -> Result<Ack, Refusal> {
        let committed = self
            .registrar
            .mutations()
            .beside(|| {
                self.hosts.change(host_id, &|held| {
                    self.takes()?;
                    self.authorization.token_stands(actor)?;
                    decide(held)
                })
            })
            .map_err(|why| Refusal::unavailable(&format!("{why}: send it again")))?;
        match committed {
            Ok(answered) => answered,
            Err(error) => Err(Refusal::unavailable(&error.0)),
        }
    }

    /// The Host is heard from, and nothing it says changes what is kept: an older report, or the
    /// same one again, is acknowledged with what is held, and is a contact.
    fn unchanged(&self, held: &Kept, now: u64) -> Step {
        let kept = Kept {
            last_contact: now,
            ..held.clone()
        };
        Step {
            ack: self.ack(&kept, now),
            keep: Some(kept),
        }
    }

    fn ack(&self, kept: &Kept, now: u64) -> Ack {
        Ack {
            inventory_plane: self.own.to_string(),
            host_id: uuid_bytes(&kept.report.host_id).unwrap_or_default(),
            sequence: kept.sequence,
            digest: unhex(&kept.digest),
            received_at: now,
        }
    }
}

/// Where a report or a heartbeat falls against what is kept of its Host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    /// Newer: it is taken.
    Take,
    /// The same boot and sequence as the last taken.
    Same,
    /// Older: it changes nothing.
    Older,
}

impl Order {
    /// A higher generation wins; within one boot, a higher sequence; between two boots of one
    /// generation, the last to arrive, since a `boot_id` is never ordered.
    fn of(held: &Kept, generation: u64, boot_id: &str, sequence: u64) -> Self {
        use std::cmp::Ordering::{Equal, Greater, Less};

        match generation.cmp(&held.generation) {
            Greater => Self::Take,
            Less => Self::Older,
            Equal if boot_id != held.boot_id => Self::Take,
            Equal => match sequence.cmp(&held.sequence) {
                Greater => Self::Take,
                Equal => Self::Same,
                Less => Self::Older,
            },
        }
    }
}

/// What is kept once `taken` is: its counters' differences from what `held` last reported of the
/// same boot added to each tenant's sums, a whole counter where the boot is new.
fn taken_report(
    held: Option<&Kept>,
    taken: &ReportView,
    digest: String,
    generation: u64,
    now: u64,
) -> Kept {
    let mut usage = held.map(|held| held.usage.clone()).unwrap_or_default();
    let before = held.filter(|held| held.report.boot_id == taken.boot_id);
    for space in &taken.spaces {
        for served in &space.tenants {
            let last = before
                .and_then(|held| {
                    held.report
                        .spaces
                        .iter()
                        .find(|was| was.plane_id == space.plane_id)
                })
                .and_then(|was| was.tenants.iter().find(|was| was.tenant == served.tenant))
                .map(|was| was.usage);
            let (decisions, events) = match last {
                Some(last) => (
                    served.usage.decisions.saturating_sub(last.decisions),
                    served.usage.events.saturating_sub(last.events),
                ),
                None => (served.usage.decisions, served.usage.events),
            };
            match usage.iter_mut().find(|counted| {
                counted.plane_id == space.plane_id && counted.tenant == served.tenant
            }) {
                Some(counted) => {
                    counted.decisions = counted.decisions.saturating_add(decisions);
                    counted.events = counted.events.saturating_add(events);
                }
                None => usage.push(Counted {
                    plane_id: space.plane_id.clone(),
                    tenant: served.tenant.clone(),
                    decisions,
                    events,
                }),
            }
        }
    }
    let mut history = held.map(|held| held.history.clone()).unwrap_or_default();
    history.push(Arrival {
        received_at: now,
        boot_id: taken.boot_id.clone(),
        generation,
        sequence: taken.sequence,
        digest: digest.clone(),
    });
    if history.len() > HISTORY {
        history.drain(..history.len() - HISTORY);
    }
    Kept {
        version: VERSION,
        report: taken.clone(),
        digest,
        generation,
        boot_id: taken.boot_id.clone(),
        sequence: taken.sequence,
        last_contact: now,
        usage,
        history,
    }
}

/// A report or a heartbeat that is not the token's Host's: refused, never filed under another.
fn bound(host: &PermguardId, what: &str) -> Refusal {
    AccessDenial::forbidden(format!(
        "{what} is not that of the Host the token is for, {host}"
    ))
    .into()
}

/// An address a report states: where a listener answers, an `https` URL.
fn address(text: &str, what: &str) -> Result<(), Refusal> {
    let rest = text.strip_prefix("https://").unwrap_or_default();
    if rest.is_empty()
        || text.len() > 2048
        || text.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(Refusal::invalid(format!("{what} is an `https` URL")));
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn unhex(text: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (at, byte) in out.iter_mut().enumerate() {
        *byte = text
            .get(at * 2..at * 2 + 2)
            .and_then(|pair| u8::from_str_radix(pair, 16).ok())
            .unwrap_or_default();
    }
    out
}

/// A UUID's text, in its one spelling, as 16 bytes.
fn uuid_bytes(text: &str) -> Option<[u8; 16]> {
    let digits: String = text.chars().filter(|c| *c != '-').collect();
    if text.len() != 36 || digits.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (at, byte) in out.iter_mut().enumerate() {
        let pair = digits.get(at * 2..at * 2 + 2)?;
        if pair.chars().any(|c| c.is_ascii_uppercase()) {
            return None;
        }
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    (views::uuid(&out) == text).then_some(out)
}
