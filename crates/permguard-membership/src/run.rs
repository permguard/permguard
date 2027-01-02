// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The memberships of a Host, one of its parts ([`HostPart`]):
//!
//! | File         | What it does                                                                |
//! | ------------ | --------------------------------------------------------------------------- |
//! | this one     | opens the side each space takes of them, and the secrets it keeps           |
//! | `slots`      | keeps what each space's own Plane fills once it registers                   |
//! | `task_slots` | keeps what each fills with the handlers of its own tasks                    |
//! | `retention`  | says how long what the Host receives is kept                                |
//! | `served`     | serves the sessions of the members, and the API they are administered by    |
//! | `passes`     | runs the passes below, and ships what the Host owes as it stops             |
//! | [`member`]   | syncs, as a member, what the coordinators decided, and imports the history  |
//! | [`imports`]  | imports that history on a pass of its own, for a Plane that bounds its age  |
//! | [`join`]     | joins, for each Data Plane, the Control Plane it follows, inside its grants |
//! | [`shipping`] | ships the streams as they are written, and those an incomplete drain left   |
//! | [`zone`]     | receives and confirms the zone keys of a member                             |
//! | [`dormancy`] | suspends, then revokes, the members silent past their thresholds            |
//! | `handed`     | hands the Plane of each space its own side                                  |

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_core::{Config, ServerContext};
use permguard_host::audit::ActionSchema;
use permguard_host::authz::bootstrap::Coordinators;
use permguard_host::composition::{
    Backend, HostPart, HostState, OpenedPart, PartServing, ServedPart,
};
use permguard_host::inventory::{Followed, Membership};
use permguard_host::membership::Sides;
use permguard_host::membership::member::Connector;
use permguard_host::secrets::{Coordinator, SharedSecrets, SpaceSecrets};
use permguard_host::streams::Retention;
use permguard_host::tasks::contracts::Contracts;
use permguard_host::tasks::watch::Hub;
use permguard_host_core::ids::PlaneId;
use permguard_host_core::manifest::Role;

use slots::PlaneSlots;
use task_slots::TaskSlots;

pub mod dormancy;
mod handed;
pub mod imports;
pub mod join;
pub mod member;
mod passes;
mod retention;
mod served;
pub mod shipping;
mod slots;
mod task_slots;
pub mod zone;

/// Builds how this Host, as a member, reaches the Control Planes its spaces follow, from its
/// configuration and what its composition holds: its platform record, its spaces' credentials and
/// the Identity Sources the Authority Plane publishes.
type ConnectorFactory =
    Arc<dyn Fn(&Config, &ServerContext<'_>) -> Result<Arc<dyn Connector>> + Send + Sync>;

/// The memberships of a Host, as a composition selects them.
#[derive(Default)]
pub struct MembershipsPart {
    connector: Option<ConnectorFactory>,
}

impl MembershipsPart {
    /// The memberships of a Host that reaches, as a member, the Control Planes its spaces follow
    /// through what `connect` makes: each session with the token of the space it acts for
    /// (`req1-iam-community.md` Memberships). One made without it reaches none: a join is refused.
    pub fn reaching<F>(connect: F) -> Self
    where
        F: Fn(&Config, &ServerContext<'_>) -> Result<Arc<dyn Connector>> + Send + Sync + 'static,
    {
        Self {
            connector: Some(Arc::new(connect)),
        }
    }
}

impl HostPart for MembershipsPart {
    fn name(&self) -> &'static str {
        "memberships"
    }

    fn actions(&self) -> Vec<&'static ActionSchema> {
        permguard_host::membership::actions::ACTIONS
            .iter()
            .collect()
    }

    fn contracts(&self) -> Contracts {
        permguard_host::membership::contracts::contracts()
    }

    fn reads_sides(&self) -> bool {
        true
    }

    fn open(&self, host: &HostState<'_>) -> Result<Box<dyn OpenedPart>> {
        Ok(Box::new(Opened {
            memberships: Arc::new(open(host)?),
            connector: self.connector.clone(),
        }))
    }
}

/// The memberships of this Host, open and recovered.
struct Memberships {
    /// What coordinates the zones of the tenants of each Control Plane's space.
    coordinators: BTreeMap<PlaneId, Coordinator>,
    /// The secrets of each side's space, by tenant.
    secrets: BTreeMap<PlaneId, Arc<dyn SpaceSecrets>>,
    sides: Sides,
    slots: PlaneSlots,
    /// What each Plane fills with the handlers of its own tasks.
    task_slots: TaskSlots,
    hub: Arc<Hub>,
}

/// The memberships, open, and how this Host reaches a coordinator.
struct Opened {
    memberships: Arc<Memberships>,
    connector: Option<ConnectorFactory>,
}

impl OpenedPart for Opened {
    fn retention(&self) -> Option<Arc<dyn Retention>> {
        Some(Arc::new(retention::Received(
            self.memberships.sides.clone(),
        )))
    }

    fn followed(&self) -> Option<Followed> {
        let sides = self.memberships.sides.clone();
        Some(Arc::new(move |space| held_as_member(&sides, space)))
    }

    fn coordinators(&self) -> Option<Arc<dyn Coordinators>> {
        let sides = &self.memberships.sides;
        let follows = sides.following().next().is_some();
        (follows && sides.coordinating().next().is_none())
            .then(|| Arc::new(sides.clone()) as Arc<dyn Coordinators>)
    }

    fn calls_out(&self, host: &HostState<'_>) -> Result<bool> {
        served::calls_out(host)
    }

    fn serve(&self, host: &HostState<'_>, serving: &PartServing<'_>) -> Result<ServedPart> {
        served::serve(
            Arc::clone(&self.memberships),
            self.connector.as_ref(),
            host,
            serving,
        )
    }
}

/// The memberships the side of `space` holds as a member, as the Inventory Plane is told of them.
fn held_as_member(
    sides: &Sides,
    space: PlaneId,
) -> Vec<(Membership, permguard_core::authz::Selector)> {
    let Some(side) = sides.of(space) else {
        return Vec::new();
    };
    side.store
        .memberships()
        .into_iter()
        .filter(|(_, held)| held.role == Role::Member)
        .map(|(_, held)| {
            let membership = Membership {
                with: held.request.coordinator.identifier.to_string(),
                state: held.status.as_str().to_owned(),
            };
            (membership, held.request.selector)
        })
        .collect()
}

/// The memberships (WP-4.1): each space's own side, a Control Plane's the memberships it
/// coordinates, a Data Plane's those it follows its Control Plane with
/// (`req1-iam-community.md` Host Space Capabilities, Membership sides): its store in the
/// space on the volume, rows keyed by its plane id on the shared backend, so a membership
/// mutation a crash left open is resolved before anything reads it.
fn open(host: &HostState<'_>) -> Result<Memberships> {
    let backend = host.backend;
    let slots = PlaneSlots::of(&host.planes);
    // A coordinator restored for disaster recovery on the shared backend re-anchors each
    // membership's chain at its first revision since, as a volume's does (BUG-0199).
    let restored = match backend {
        Backend::Shared(shared) => permguard_host::restore::anchor(shared.restore.as_ref())
            .map_err(anyhow::Error::msg)
            .context("reading the restore of the shared backend")?,
        Backend::Volume(_) => None,
    };
    let sides = Sides::new(
        host.planes
            .iter()
            .filter(|placed| permguard_host::membership::keeps_a_side(placed.space.kind()))
            .map(|placed| {
                let plane_id = placed.space.plane_id();
                let store = match backend {
                    Backend::Volume(volume) => permguard_host::membership::Store::open(
                        volume,
                        plane_id,
                        Arc::clone(host.contracts),
                    )
                    .with_context(|| {
                        format!(
                            "opening the memberships of {} on {}",
                            placed.space.identifier(),
                            volume.root().display()
                        )
                    })?,
                    Backend::Shared(shared) => permguard_host::membership::Store::open_in(
                        (shared
                            .host_handle::<permguard_host::membership::store::SharedMembers>()
                            .context(
                                "the shared backend keeps no memberships: the Plane that holds \
                                 them must be served with what keeps them",
                            )?
                            .space)(plane_id),
                        Arc::clone(host.contracts),
                        restored.clone(),
                    )
                    .with_context(|| {
                        format!("opening the memberships of {}", placed.space.identifier())
                    })?,
                };
                Ok(permguard_host::membership::Side {
                    space: placed.space.clone(),
                    store,
                })
            })
            .collect::<Result<Vec<_>>>()?,
    );
    // A Control Plane's space follows none: it is its own `control` coordinator, so a remote
    // one it held is ignored; every other space follows the one its configuration names, local
    // or remote (iteration 05, decision C6; CL Memberships).
    sides.hold_control_planes();
    for side in sides.iter() {
        // A member's leases are written once a backup barrier lowers, as the rings' maintenance
        // waits: the snapshot holds the memberships it was inventoried with (BUG-0475).
        if let Some(barrier) = &host.barrier {
            side.store.set_hold(Arc::clone(barrier));
        }
        host.mutations
            .recover(&permguard_host::membership::Memberships(&side.store))
            .map_err(anyhow::Error::msg)
            .with_context(|| {
                format!(
                    "recovering the membership mutations of {} a crash left open",
                    side.space.identifier()
                )
            })?;
        // No new invitation, enrollment or approval naming a tenant its fence does not serve
        // (Tenants): the fences of the Control Plane whose side it is.
        if let Some(gate) = slots.fences.get(&side.space.plane_id()) {
            side.store.hold_fences(Arc::clone(gate));
        }
        // The Control Plane reads the Authority Plane's revocations for the memberships it
        // coordinates: until its first successful read since this start, and past
        // `revocation.max_staleness` with none since the last, nothing is admitted (the one
        // rule of `registration::revocations`).
        if side.coordinates() {
            // Every change of the memberships it coordinates is a security mutation of the
            // Control Plane's space, replayed by `restore reconcile` (Restore and clone).
            side.store
                .number_security(Arc::clone(host.mutations), side.space.plane_id());
            side.store.require_revocations(Arc::new(
                permguard_host::registration::revocations::Freshness::new(
                    host.config.revocation_max_staleness(),
                ),
            ));
        }
    }
    // Each side's space keeps its secrets by tenant (`req1-iam-community.md` Files on the
    // volume, Secrets; Tenants on the volume): `spaces/<plane_id>/secrets/tenants/<tenant>/`
    // on the volume, rows keyed by its plane id and tenant on the shared backend, sealed by
    // the `file` custody's key-encryption key, bound to this Host. A Control Plane's space
    // keeps there the zone root it mints per tenant, a Data Plane's the zone keys its Control
    // Plane delivered to it.
    let secrets: BTreeMap<PlaneId, Arc<dyn SpaceSecrets>> = {
        // What one space keeps there, by its plane id.
        let open: Box<dyn Fn(PlaneId) -> Result<Arc<dyn SpaceSecrets>> + '_> = match backend {
            Backend::Volume(volume) => Box::new(|plane_id| {
                let secrets =
                    permguard_host::secrets::files::FileSpaceSecrets::open(volume, plane_id)?;
                Ok(Arc::new(secrets))
            }),
            Backend::Shared(shared) => {
                let sealer = Arc::new(
                    host.custodian
                        .sealer(host.identity.host_id())
                        .map_err(anyhow::Error::msg)
                        .context("sealing the spaces' secrets")?,
                );
                let kept = shared.host_handle::<SharedSecrets>().context(
                    "the shared backend keeps no secrets of its spaces: the Plane that holds \
                     memberships must be served with what keeps them",
                )?;
                Box::new(move |plane_id| Ok((kept.space)(Arc::clone(&sealer), plane_id)))
            }
        };
        sides
            .iter()
            .map(|side| {
                let plane_id = side.space.plane_id();
                let secrets = open(plane_id).with_context(|| {
                    format!("opening the secrets of {}", side.space.identifier())
                })?;
                Ok((plane_id, secrets))
            })
            .collect::<Result<_>>()?
    };
    // Each Control Plane's space coordinates the zones of its tenants with the roots it keeps,
    // at `operations.secrets.zone_key_version`, this Host the authority of their keys (WP-3.3).
    let zone_key_version: permguard_host::secrets::KeyVersion = host
        .config
        .secrets_zone_key_version()
        .parse()
        .map_err(|error| anyhow::anyhow!("{error}"))?;
    let coordinators: BTreeMap<PlaneId, Coordinator> = sides
        .coordinating()
        .filter_map(|side| {
            let plane_id = side.space.plane_id();
            secrets.get(&plane_id).map(|secrets| {
                (
                    plane_id,
                    Coordinator::new(
                        Arc::clone(secrets),
                        host.identity.host_id(),
                        zone_key_version,
                    ),
                )
            })
        })
        .collect();
    for side in sides.coordinating() {
        // The version keys are delivered at, what the member view compares a receipt with
        // (BUG-0097).
        side.store.hold_root_version(zone_key_version.get());
    }
    // The handlers of the tasks a coordinating Plane answers are its own, and it is composed after the
    // task sessions: each task of each such space routes to a slot its Plane fills (WP-7.12). The
    // watches' hub is shared the same way, so a commit's hint reaches every watch of the ledger.
    let task_slots = TaskSlots::new(
        sides.coordinating().map(|side| {
            let plane_id = side.space.plane_id();
            let own = host.plane_of(&plane_id).and_then(|placed| {
                host.declared
                    .iter()
                    .find(|declaration| declaration.plane() == placed.plane)
            });
            (plane_id, own.cloned())
        }),
        host.declared
            .iter()
            .filter(|declaration| {
                host.planes
                    .iter()
                    .all(|placed| placed.plane != declaration.plane())
            })
            .cloned(),
    );
    Ok(Memberships {
        coordinators,
        secrets,
        sides,
        slots,
        task_slots,
        hub: Arc::default(),
    })
}

/// The memberships as a test follows them.
#[cfg(any(test, feature = "test-support"))]
pub mod testing {
    #![allow(clippy::expect_used)]

    use std::sync::{Mutex, Weak};

    use super::passes::DeliveredZoneKeys;
    use super::*;

    /// The part a composition gives, and what it opened last.
    #[derive(Clone, Default)]
    pub struct Followed(Arc<Mutex<Option<Opening>>>);

    struct Opening {
        memberships: Weak<Memberships>,
        hub: Weak<Hub>,
        stores: Vec<Weak<permguard_host::membership::Store>>,
    }

    impl Followed {
        /// Whether the memberships opened last keep the secrets of `space`, and the slot its Plane
        /// fills with the batches it imports.
        pub fn keep_what_is_of(&self, space: &PlaneId) -> bool {
            let memberships = self.opened();
            memberships.secrets.contains_key(space)
                && memberships.slots.import_receipts.contains_key(space)
        }

        /// Whether `space` is delivered zone keys as a member, over `backend`.
        pub fn receive_zone_keys_of(&self, space: &PlaneId, backend: Backend<'_>) -> bool {
            DeliveredZoneKeys::of(&self.opened(), backend)
                .expect("the delivered zone keys")
                .received
                .contains_key(space)
        }

        /// Whether nothing holds the memberships opened last, nor the hub of their watches.
        pub fn are_gone(&self) -> bool {
            let opening = self.0.lock().expect("held");
            let opening = opening.as_ref().expect("opened");
            opening.memberships.strong_count() == 0 && opening.hub.strong_count() == 0
        }

        /// Whether nothing holds the store of any side opened last.
        pub fn stores_are_gone(&self) -> bool {
            let opening = self.0.lock().expect("held");
            let stores = &opening.as_ref().expect("opened").stores;
            assert!(!stores.is_empty(), "no side was opened");
            stores.iter().all(|store| store.strong_count() == 0)
        }

        fn opened(&self) -> Arc<Memberships> {
            let opening = self.0.lock().expect("held");
            let opening = opening.as_ref().expect("opened");
            opening.memberships.upgrade().expect("still held")
        }
    }

    impl HostPart for Followed {
        fn name(&self) -> &'static str {
            MembershipsPart::default().name()
        }

        fn actions(&self) -> Vec<&'static ActionSchema> {
            MembershipsPart::default().actions()
        }

        fn contracts(&self) -> Contracts {
            MembershipsPart::default().contracts()
        }

        fn open(&self, host: &HostState<'_>) -> Result<Box<dyn OpenedPart>> {
            let memberships = Arc::new(open(host)?);
            *self.0.lock().expect("held") = Some(Opening {
                memberships: Arc::downgrade(&memberships),
                hub: Arc::downgrade(&memberships.hub),
                stores: memberships
                    .sides
                    .iter()
                    .map(|side| Arc::downgrade(&side.store))
                    .collect(),
            });
            Ok(Box::new(Opened {
                memberships,
                connector: None,
            }))
        }
    }
}
