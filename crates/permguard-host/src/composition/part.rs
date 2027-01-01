// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The capabilities of the whole Host that a composition selects beside its Planes: each opens once,
//! after the Planes opened what they keep, and the Host never knows what it is.
//!
//! | Turn                   | What the part does                                                  |
//! | ---------------------- | ------------------------------------------------------------------- |
//! | [`HostPart`]           | says what it records and which tasks it knows, before anything opens |
//! | [`HostPart::open`]     | opens and recovers what it keeps                                    |
//! | [`OpenedPart::serve`]  | answers the Host's facade, before anything serves it                |
//! | [`DrivenPart::drive`]  | runs its passes beside the server                                   |
//! | [`DrivenPart::drain`]  | ships what it owes before the Host stops                            |

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

use permguard_core::{BoxFuture, Config, Drained, ServerContext, ready};
use permguard_host_core::ids::PlaneId;

use super::{Backend, Declaration, HostBuilder, RingId};
use crate::api::peer_planes::PeerServedPlanes;
use crate::api::{Answers, PartApi};
use crate::audit::ActionSchema;
use crate::authz::AuthorityTrust;
use crate::authz::bootstrap::Coordinators;
use crate::credential::SpaceCredential;
use crate::first_contact::SvidKeysOf;
use crate::identity::Identity;
use crate::inventory::Followed;
use crate::jobs::Jobs;
use crate::keys::custody::Custodian;
use crate::keys::registry::Registry;
use crate::keys::ring::{MaintenanceHold, Ring};
use crate::operations::mutation::Engine;
use crate::spaces::Space;
use crate::streams::{Retention, Served};
use crate::tasks::contracts::Contracts;
use crate::time::TimeGuard;

/// A capability of the whole Host.
///
/// A part is code the program trusts as it trusts the Host. Whoever composes the binary chooses the
/// parts it takes, and what is linked in it runs in one process: a Plane that brings a part reaches
/// what the part is handed, the facade it runs its own mutations over ([`PartApi`]) among it. What
/// holding the two apart gives is that a Plane reaches nothing of another's by mistake, and that
/// the composition shows which parts a binary has.
pub trait HostPart: Send + Sync {
    /// What it is told apart by: a Host has one of each name, and refuses to start with two different
    /// ones.
    fn name(&self) -> &'static str;

    /// The actions it records, which the audit engine knows from its opening.
    fn actions(&self) -> Vec<&'static ActionSchema> {
        Vec::new()
    }

    /// The contracts of the tasks it reads, with the sides of them it takes whatever Planes the
    /// Host runs.
    fn contracts(&self) -> Contracts {
        Contracts::default()
    }

    /// Whether it reads the side each space keeps of what its Host shares with others. A Host none of
    /// whose parts does refuses to start over a side that still stands ([`crate::standing`]), so that
    /// nothing another Host waits for is forgotten.
    fn reads_sides(&self) -> bool {
        false
    }

    /// Opens what it keeps over `host`, recovered from what a crash left open.
    fn open(&self, host: &HostState<'_>) -> anyhow::Result<Box<dyn OpenedPart>>;
}

/// A part that is open, and serves nothing yet.
pub trait OpenedPart: Send + Sync {
    /// How long what the Host receives is kept; `None` when it has no say in it.
    fn retention(&self) -> Option<Arc<dyn Retention>> {
        None
    }

    /// Whom each space of the Host follows, as the Inventory Plane is told; `None` when it does not
    /// know.
    fn followed(&self) -> Option<Followed> {
        None
    }

    /// On a Host that follows a coordinator and is none itself, how many take it: its recovery
    /// principal is watched once one does.
    fn coordinators(&self) -> Option<Arc<dyn Coordinators>> {
        None
    }

    /// Whether it opens connections of its own on a Host that listens to nobody, which is then
    /// operated through its facade as one that listens.
    fn calls_out(&self, _host: &HostState<'_>) -> anyhow::Result<bool> {
        Ok(false)
    }

    /// Makes what answers the Host's facade, and what the surfaces reach. Nothing runs yet, and
    /// nothing is listened to, until every part has answered.
    fn serve(&self, host: &HostState<'_>, serving: &PartServing<'_>) -> anyhow::Result<ServedPart>;
}

/// What a part runs beside the server, and keeps for as long as the Host serves.
pub trait DrivenPart: Send + Sync {
    /// Starts its passes, and waits for what the Host cannot serve without: what it answers hands
    /// the Planes of the Host their own share of the part, once each registers.
    fn drive<'a>(
        &'a self,
        host: &'a HostState<'a>,
        driving: PartDriving<'a>,
    ) -> BoxFuture<'a, anyhow::Result<Handover>>;

    /// Ships what it owes before the Host stops, until `deadline`, in a task of its own beside every
    /// other part's, which is ended soon after: what is left behind makes the stop incomplete, and
    /// says why.
    fn drain(&self, _deadline: Instant) -> BoxFuture<'_, anyhow::Result<Drained>> {
        ready(Ok(Drained::Complete))
    }
}

/// What adds to the Host its Planes register with what a part hands them.
pub type Handover = Box<dyn Fn(HostBuilder) -> anyhow::Result<HostBuilder> + Send + Sync>;

/// What a part answers once it serves.
pub struct ServedPart {
    /// What the Host's facade asks it.
    pub answers: Answers,
    /// What the services of the Host alone reach by its type, `ServerContext::host_handles`: a Plane
    /// is handed its own share of the part by its registration ([`Handover`]).
    pub handles: Vec<Arc<dyn Any + Send + Sync>>,
    /// What it runs; `None` for a part that only answers.
    pub driven: Option<Box<dyn DrivenPart>>,
}

/// The Host as its parts read it, once its Planes opened what they keep.
pub struct HostState<'a> {
    pub config: &'a Config,
    pub backend: Backend<'a>,
    pub time: &'a Arc<TimeGuard>,
    /// Who runs the jobs one instance alone runs.
    pub jobs: &'a Jobs,
    pub identity: &'a Arc<Identity>,
    pub custodian: &'a Arc<Custodian>,
    pub trails: &'a Arc<crate::audit::Engine>,
    /// What every security mutation is made through.
    pub mutations: &'a Arc<dyn Engine>,
    /// The backup barrier of a volume, which what is written outside a mutation waits for.
    pub barrier: Option<Arc<dyn MaintenanceHold>>,
    /// The credential of each space, the Host's first.
    pub credentials: &'a [SpaceCredential],
    /// Every ring of the Host.
    pub keys: &'a Arc<Registry>,
    /// The key sets each Plane keeps in its space.
    pub rings: &'a [(PlaneId, RingId, Arc<Ring>)],
    /// What each selected Plane declares.
    pub declared: &'a [Declaration],
    /// The Planes that run in a space, each in its own.
    pub planes: Vec<PlacedPlane<'a>>,
    /// The tasks known here, those of the parts and those the Planes declare.
    pub contracts: &'a Arc<Contracts>,
    /// The streams each space's Plane opened, in the order they did.
    pub streams: Vec<(PlaneId, Arc<Served>)>,
    /// Every stream of the Host; `None` when its Planes opened none.
    pub every_stream: Option<Arc<Served>>,
}

/// A Plane that runs in a space.
#[derive(Clone, Copy)]
pub struct PlacedPlane<'a> {
    /// The Plane, by its id.
    pub plane: &'a str,
    /// Its configuration: the process's, its section the space's own entry.
    pub config: &'a Config,
    pub space: &'a Space,
    pub declaration: &'a Declaration,
}

impl HostState<'_> {
    /// The streams the Plane of `space` opened.
    pub fn streams_of(&self, space: &PlaneId) -> Option<&Arc<Served>> {
        self.streams
            .iter()
            .find(|(held, _)| held == space)
            .map(|(_, served)| served)
    }

    /// The Plane that runs in `space`.
    pub fn plane_of(&self, space: &PlaneId) -> Option<&PlacedPlane<'_>> {
        self.planes
            .iter()
            .find(|placed| placed.space.plane_id() == *space)
    }
}

/// What a part serves over.
pub struct PartServing<'a> {
    /// What every Plane and service reads.
    pub server: &'a ServerContext<'a>,
    /// The facade the Host is operated through; `None` on a Host nobody operates.
    pub api: Option<&'a PartApi>,
    pub trust: &'a Arc<AuthorityTrust>,
    /// The Planes this Host's Peer API serves.
    pub peer_planes: &'a Arc<PeerServedPlanes>,
    /// The SVIDs' keys, when this build reads them from the Workload API.
    pub svid_keys: Option<&'a SvidKeysOf>,
}

/// What a part runs on.
pub struct PartDriving<'a> {
    /// What every Plane and service reads.
    pub server: &'a ServerContext<'a>,
    /// How many spaces are registered at the Control Plane each follows, as it changes; `None` on a
    /// Host that registers none.
    pub registered: Option<tokio::sync::watch::Receiver<usize>>,
    /// `objectives.evidence_freshness`, when declared.
    pub evidence_freshness: Option<Duration>,
    /// Runs a pass beside the server, by its name, until the Host stops.
    pub run: &'a mut (dyn FnMut(&'static str, BoxFuture<'static, ()>) + Send),
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    /// What every part is asked names no part: the memberships are one of them, and their words
    /// stay theirs.
    #[test]
    fn the_contract_of_a_part_names_none() {
        let source = include_str!("part.rs");
        let (contract, _) = source.split_once("#[cfg(test)]").expect("its tests");

        for word in ["membership", "joined"] {
            let named: Vec<_> = contract
                .lines()
                .filter(|line| line.to_lowercase().contains(word))
                .collect();
            assert!(named.is_empty(), "`{word}`: {named:#?}");
        }
    }
}
