// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Inventory Plane composed from what its Host hands it: its space and the store of its Hosts
//! in it, the authorization every call decides with, and the platform record it stands by.
//!
//! | From                                 | Here                                                      |
//! | ------------------------------------ | --------------------------------------------------------- |
//! | its credential                      | its identifier, `…/inventory-plane[/<name>]`              |
//! | the Host's registration              | its space, `spaces/<plane_id>/data/hosts/` on a volume, the authorization |
//! | the shared backend, when one is named | its Hosts' rows, by its plane id ([`InventoryStores`])   |
//! | the Host's platform record           | whether it is the one named, one in `history`, or neither: not ready |

use permguard_host::membership::registration::registrar;
use permguard_host::membership::registration::store::SharedRegistrations;
use std::sync::{Arc, OnceLock};

use permguard_core::PlaneContext;
use permguard_core::identifier::Identifier;
use permguard_core::planes::settings::PlaneSettingKeys;
use permguard_host::composition::{Declaration, Registration};
use permguard_host::credential::{self, INVENTORY_PLANE};
use permguard_host::platform::HeldPlatform;
use permguard_host::spaces::PlaneId;

use crate::hosts::HostStore;
use crate::hosts::files::FileHosts;
use crate::{Inventory, Liveness, Standing};

/// What holds readiness while the platform record does not name this Plane.
const NOT_NAMED: &str = "inventory.infrastructure_mismatch";
/// The capability reported degraded meanwhile.
const CAPABILITY: &str = "inventory";

/// What opens the store of a space's Hosts on the shared backend, by its plane id: built by the
/// composition root, which names the concrete store.
pub type OpenSpace = Box<dyn Fn(PlaneId) -> Result<Arc<dyn HostStore>, String> + Send + Sync>;

/// The Inventory Plane's state on a backend that is not a volume: what the composition hands it
/// among the context's extensions, its Hosts kept by the plane id of the space it runs in.
pub struct InventoryStores {
    pub space: OpenSpace,
}

/// The facade, composed once from the Host's handles: `None` when the Plane is dormant or could
/// not compose, as the log says why.
#[derive(Default)]
pub struct Composition {
    inventory: OnceLock<Option<Arc<Inventory>>>,
}

impl Composition {
    /// The facade under `context`, composed at the first call.
    pub fn inventory(&self, context: &PlaneContext<'_>) -> Option<Arc<Inventory>> {
        self.inventory.get_or_init(|| compose(context)).clone()
    }
}

/// The Inventory Plane's own identifier: the one URI SAN of its credential's certificate, of the
/// kind `inventory-plane`.
pub fn own_identifier(config: &permguard_core::Config) -> Result<Identifier, String> {
    credential::own_identifier(config, &INVENTORY_PLANE)
}

/// Whether it has a listener of its own: without one it is dormant, as every Plane is that is
/// given no address, and keeps and serves nothing.
fn listening(config: &permguard_core::Config) -> bool {
    let keys = PlaneSettingKeys::INVENTORY;
    [keys.http().addr, keys.grpc().addr].into_iter().any(|key| {
        config
            .setting(key)
            .is_some_and(|address| !address.trim().is_empty())
    })
}

/// Whether the Inventory Plane, though selected, has nothing to serve under `config`.
pub fn dormant(config: &permguard_core::Config) -> bool {
    !listening(config)
}

/// What the Inventory Plane declares to the Host: nothing it signs, no ring, no stream; its space
/// is its own, every call decides with the operations the core registers, `inventory.read`,
/// `inventory.report` and `hosts.enroll`, and its Hosts' enrollments are Key registration's
/// mutation domain, a security mutation of its space.
pub fn declaration(_config: &permguard_core::Config) -> Declaration {
    Declaration::new(crate::PLANE).mutates(registrar::INVENTORY_DOMAIN)
}

/// What the Inventory Plane requires before the process starts: its own credential, unless
/// `autogenerate` writes the development one: an SVID, or a certificate an external PKI names by
/// its own names, whose identifier its Host maps at start, or a certificate naming its
/// identifier.
pub fn startup_check(config: &permguard_core::Config) -> Result<(), String> {
    if dormant(config) || config.autogenerate() {
        return Ok(());
    }
    if credential::svid_of(config, &INVENTORY_PLANE)?.is_some()
        || credential::unnamed_chain(config, &INVENTORY_PLANE)?.is_some()
    {
        return Ok(());
    }
    own_identifier(config).map(|_| ())
}

/// Composed only for a Plane its Host registered: whether it is dormant is the composition root's
/// to say, a server's by its listeners ([`dormant`]), an embedding application's by its section.
fn compose(context: &PlaneContext<'_>) -> Option<Arc<Inventory>> {
    let config = context.config();
    let fail = |what: &str, error: &dyn std::fmt::Display| {
        tracing::error!(
            event.name = "inventory.unserved",
            component = crate::COMPONENT,
            error = %error,
            "the Inventory Plane serves nothing: {what}"
        );
    };
    let Some(registration) = context.handles::<Registration>() else {
        fail("no Host registered it", &"no registration");
        return None;
    };
    // Its identifier is its space's, which its Host took from its credential at start: a
    // certificate's URI SAN, or what the published Identity Sources map an SVID or an external
    // PKI's names to (The infrastructure's sources).
    let Some(own) = registration.space().map(|space| space.identifier().clone()) else {
        fail("the Host gives it no space", &"no space");
        return None;
    };
    let Some(platform) = context.extension::<HeldPlatform>() else {
        fail(
            "its Host holds no platform record",
            &"name the Platform Plane in `platform`",
        );
        return None;
    };
    let hosts: Arc<dyn HostStore> = match context.extension::<InventoryStores>() {
        // On the shared backend its Hosts are the space's rows, by the plane id the Host gave it.
        Some(stores) => {
            let Some(space) = registration.space() else {
                fail("the Host gives it no space", &"no space");
                return None;
            };
            match (stores.space)(space.plane_id()) {
                Ok(hosts) => hosts,
                Err(error) => {
                    fail("its state does not open", &error);
                    return None;
                }
            }
        }
        None => match registration.state_dir() {
            Ok(Some((data, _))) => match FileHosts::new(&data) {
                Ok(hosts) => Arc::new(hosts),
                Err(error) => {
                    fail("its directory does not open", &error);
                    return None;
                }
            },
            Ok(None) => {
                fail("the Host composes no volume", &"no volume");
                return None;
            }
            Err(error) => {
                fail("its directory does not open", &error);
                return None;
            }
        },
    };
    let shared = context.extension::<SharedRegistrations>();
    let registrar = match registrar::of_plane(
        &registration,
        shared.as_deref(),
        registrar::INVENTORY_DOMAIN,
    ) {
        Ok(registrar) => registrar.metered(context.metrics().clone()),
        Err(error) => {
            fail("its enrollments do not open", &error);
            return None;
        }
    };
    let inventory = Arc::new(Inventory::new(
        own.clone(),
        hosts,
        registration.authorization(),
        Arc::clone(&platform),
        Arc::new(permguard_host::time::TimeGuard::system(
            config.time_max_clock_skew(),
        )),
        Liveness::of(config),
        registrar,
        config.revocation_max_staleness(),
    ));
    // Not ready while the record does not name it, active or in its history: read at once from
    // the record held, then at every document the Host follows.
    let health = context.health();
    platform.follow(Box::new(move |record| {
        match Standing::of(Some(record), &own) {
            Standing::Unnamed => {
                tracing::error!(
                    event.name = "inventory.infrastructure_mismatch",
                    component = crate::COMPONENT,
                    inventory_plane = %own,
                    named = %record.inventory().identifier,
                    "the platform record names another Inventory Plane: this one is not ready"
                );
                health.hold(
                    NOT_NAMED,
                    CAPABILITY,
                    format!(
                        "infrastructure_mismatch: the platform record names {}, not {own}",
                        record.inventory().identifier
                    ),
                );
            }
            _ => health.release(NOT_NAMED, CAPABILITY),
        }
    }));
    Some(inventory)
}
