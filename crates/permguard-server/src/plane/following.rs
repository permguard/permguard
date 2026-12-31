// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Control Plane a Data Plane follows, reached on its Peer API (`req1-iam-community.md` Run a
//! Plane with its credential, `dataPlane.control`; Memberships, step 3): once the Data Plane is
//! composed, its space publishes to its Host the calls the Host enrolls and registers the space's
//! keys there with ([`Followed`]).
//!
//! | Rule        | Here                                                                         |
//! | ----------- | ---------------------------------------------------------------------------- |
//! | where       | `control.url`, the Control Plane's Peer API                                   |
//! | who         | `control.identifier`, proved by the server's credential under the Identity Sources the Authority Plane publishes, before anything is sent ([`UnderPublished`]) |
//! | with what   | the Host's own token, and the space's, each from its credential, toward that Control Plane alone (D-236) |

use std::sync::Arc;

use permguard_core::{BoxFuture, PlaneContext, PlaneTask};
use permguard_host::authz::AuthorityTrust;
use permguard_host::authz::server::UnderPublished;
use permguard_host::credential::SpaceCredentials;
use permguard_host::membership::registration::host::Followed;
use permguard_outbound::registration::PeerCoordinator;

use super::in_process::{Parts, Registrants};

/// Publishes, once the Data Plane is composed, the Control Plane its space follows.
#[derive(Default)]
pub struct Follow;

/// The calls toward the Control Plane the Data Plane of `context` follows, and its plane id:
/// `None` when it follows none.
fn following(
    context: &PlaneContext<'_>,
) -> Result<Option<(permguard_host_core::ids::PlaneId, PeerCoordinator)>, String> {
    let Some(control) = permguard_core::planes::settings::followed_control(context.config())
        .map_err(|error| format!("{error:#}"))?
    else {
        return Ok(None);
    };
    let own = context
        .identifier()
        .ok_or("the Data Plane has no identifier")?;
    let space = context
        .extension::<SpaceCredentials>()
        .and_then(|credentials| credentials.of(own).and_then(|held| held.space))
        .ok_or("the Data Plane has no space of its own")?;
    let trust = context
        .extension::<AuthorityTrust>()
        .ok_or("the Host holds no published Identity Sources")?;
    let registrants = Arc::new(Registrants::made(&Parts::of(context))?);
    let coordinator = PeerCoordinator::new(
        control.identifier.clone(),
        &control.url,
        Arc::new(move |space| registrants.source(space)),
        Arc::new(UnderPublished::new(trust, control.identifier)),
    )?;
    Ok(Some((space, coordinator)))
}

impl PlaneTask for Follow {
    fn name(&self) -> &'static str {
        "data-plane-control-followed"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, anyhow::Result<()>> {
        Box::pin(async move {
            let Some(followed) = context.extension::<Followed>() else {
                return Ok(());
            };
            match following(context) {
                Ok(Some((space, coordinator))) => {
                    followed.publish(space, Arc::new(coordinator));
                }
                Ok(None) => {}
                Err(error) => tracing::error!(
                    event.name = "registration.control_unreached",
                    component = "data-plane",
                    error = %error,
                    "the Data Plane's keys are registered at no Control Plane: its Host cannot \
                     reach the one `dataPlane.control` names"
                ),
            }
            Ok(())
        })
    }
}
