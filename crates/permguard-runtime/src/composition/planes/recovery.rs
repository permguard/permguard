// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The watch over the recovery principal of a member.

use std::sync::Arc;

use super::super::capabilities::Capabilities;
use super::super::context::Prepared;
use super::super::identity::Identified;
use super::super::storage::OpenedStorage;

/// On a member, a Host that follows a coordinator and is none itself, its bootstrap principal
/// is watched, whatever surface it reaches: every use once joined is audited and reported,
/// and the report cleared on a tick (WP-12.4).
pub(super) fn watched<'a>(
    storage: &OpenedStorage,
    identified: &Identified,
    capabilities: &Capabilities,
    mut prepared: Prepared<'a>,
) -> Prepared<'a> {
    let sides = &capabilities.memberships.sides;
    let members_joined: Arc<dyn permguard_host::authz::bootstrap::Joined> = Arc::new(sides.clone());
    let is_member = sides.following().next().is_some() && sides.coordinating().next().is_none();
    if is_member {
        match (
            prepared.context.server.authenticator(),
            prepared.context.recovery.clone(),
        ) {
            (Some(inner), Some(principal)) => {
                let watch = Arc::new(permguard_host::authz::bootstrap::BootstrapWatch::new(
                    inner,
                    principal,
                    Arc::clone(&members_joined),
                    Some(Arc::clone(&identified.trails)),
                    prepared.context.server.health().clone(),
                    Arc::clone(&storage.time),
                ));
                prepared.context.server =
                    prepared.context.server.with_authenticator(
                        Arc::clone(&watch) as Arc<dyn permguard_core::authz::Authenticator>
                    );
                prepared
                    .tasks
                    .spawn("the recovery principal's watch", async move {
                        let mut every = tokio::time::interval(std::time::Duration::from_secs(60));
                        loop {
                            every.tick().await;
                            watch.expire();
                        }
                    });
            }
            (_, None) if members_joined.memberships() == 0 => tracing::warn!(
                event.name = "host.bootstrap_missing",
                component = "server",
                "this member has no bootstrap principal and no membership: nobody administers \
                 it; commit one offline (`permguard host grants bootstrap`)"
            ),
            _ => {}
        }
    }
    prepared
}
