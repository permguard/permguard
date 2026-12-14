// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The tenants' fences in a mirror round (`req1-iam-community.md`, Tenants): what this replica
//! reports to each coordinator, and what it keeps of the fences a round answered.
//!
//! A round's first listing reports the Data Plane, the replica's space, the `expire_after` its
//! mirrors run with and, for each tenant whose fence it holds of that coordinator, the generation
//! and, under `deleting`, whether it holds nothing of the tenant any more. What the round answers
//! is kept, with the round's start and this process's boot, as what the decision path serves
//! under ([`permguard_mirror::fences`]); a round that answered no fences confirms nothing, and is
//! kept as answered, so the plane is back without the latest generation once
//! `tenants.fence.ack_timeout` has passed since the last confirmation.

use std::collections::BTreeMap;
use std::time::SystemTime;

use permguard_core::fence::FenceState;
use permguard_mirror::fences::{Held, HeldFence};
use tracing::warn;

const COMPONENT: &str = "sync";

/// What this replica reports to the coordinator `authority` in the first listing of a round.
pub(crate) fn report(context: &super::round::Context, authority: &str) -> permguard_notp::Round {
    let held = permguard_mirror::fences::read(&context.root, authority);
    let mirrored: Vec<_> = permguard_mirror::held::mirrors(&context.root)
        .into_iter()
        .filter(|mirror| mirror.identity.authority.as_deref() == Some(authority))
        .collect();
    let mut fences: Vec<permguard_notp::Acknowledged> = held
        .map(|held| held.fences)
        .unwrap_or_default()
        .into_iter()
        .map(|fence| permguard_notp::Acknowledged {
            tenant: fence.tenant,
            generation: fence.generation,
            // Cleaned once nothing of the tenant from this coordinator is mirrored here.
            cleaned: fence.state == FenceState::Deleting
                && !mirrored
                    .iter()
                    .any(|mirror| mirror.identity.tenant == fence.tenant),
        })
        .collect();
    fences.sort_by_key(|fence| fence.tenant);
    fences.dedup_by_key(|fence| fence.tenant);
    permguard_notp::Round {
        data_plane: context.data_plane.clone(),
        plane_id: context.plane_id.clone(),
        expire_after: context.expire_after.map(|bound| bound.as_secs()),
        fences,
    }
}

/// Keeps what the round that started at `round_started` answered of the coordinator
/// `authority`'s fences, when every listing answered them: the highest generation of each tenant.
/// A round whose listings answered none is kept as answered, the fences held unconfirmed.
pub(crate) fn confirmed(
    root: &std::path::Path,
    authority: &str,
    answered: Option<Vec<permguard_notp::MirroredFence>>,
    round_started: SystemTime,
) {
    let started = round_started
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let Some(answered) = answered else {
        warn!(
            event.name = "sync.fences_unconfirmed",
            component = COMPONENT,
            server = super::round::source_key(authority).as_str(),
            "the coordinator answered no fences this round: once tenants.fence.ack_timeout has \
             passed since a round confirmed them, this plane serves none of the zones it mirrors \
             from it until a round does"
        );
        // Only a round of this boot is kept as answered: one of an earlier boot confirms nothing.
        if let Some(held) = permguard_mirror::fences::read(root, authority)
            && held.boot == permguard_mirror::fences::boot()
        {
            keep(
                root,
                authority,
                &permguard_mirror::fences::Held {
                    answered_at: started.max(held.answered_at),
                    ..held
                },
            );
        }
        return;
    };
    let mut fences: BTreeMap<_, HeldFence> = BTreeMap::new();
    for fence in answered {
        let held = fences.entry(fence.tenant).or_insert(HeldFence {
            tenant: fence.tenant,
            state: fence.state,
            generation: fence.generation,
        });
        if fence.generation > held.generation {
            *held = HeldFence {
                tenant: fence.tenant,
                state: fence.state,
                generation: fence.generation,
            };
        }
    }
    keep(
        root,
        authority,
        &Held::confirmed(fences.into_values().collect(), started),
    );
}

/// Keeps `held` as what is held of the coordinator `authority`; when it cannot, forgets what was
/// held, so the zones of that coordinator are never served under fences a round did not leave.
fn keep(root: &std::path::Path, authority: &str, held: &Held) {
    let Err(error) = permguard_mirror::fences::write(root, authority, held) else {
        return;
    };
    let forgotten = permguard_mirror::fences::forget(root, authority);
    warn!(
        event.name = "sync.fences_unkept",
        component = COMPONENT,
        error = error.as_str(),
        forgotten = forgotten.is_ok(),
        "the fences a round answered could not be kept: the zones of that coordinator are not \
         served until a round keeps them"
    );
}

#[cfg(test)]
mod tests {
    /// D-290, Tenants (a fence acknowledged by replica, (`host_id`, `plane_id`)): the report a
    /// round's first listing carries names the replica's space on its Host, the plane id of the
    /// Host's registry, beside the Data Plane and its `expire_after`: what the coordinator records
    /// the replica among a fence's participants by.
    #[test]
    fn a_round_reports_the_replicas_plane_id_beside_its_data_plane() {
        let root = std::env::temp_dir().join(format!(
            "permguard-sync-fenced-report-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("created");
        let plane_id = "0198f2aa-0000-7000-8000-0000000000dd";
        let context = super::super::round::Context {
            expire_after: Some(std::time::Duration::from_secs(600)),
            data_plane: "permguard://localhost/global/local/data-plane/billing-dp-01".to_owned(),
            plane_id: plane_id.to_owned(),
            tasks: None,
            selections: Default::default(),
            root: root.clone(),
            decider: None,
            deadline: std::time::Duration::from_secs(30),
            parallelism: 1,
            stale_after: None,
            reap_grace: std::time::Duration::ZERO,
            holds: Default::default(),
            permits: std::sync::Arc::new(tokio::sync::Semaphore::new(1)),
            metrics: permguard_core::Metrics::none(),
        };
        let report = super::report(&context, "coordinator");
        assert_eq!(report.plane_id, plane_id);
        assert_eq!(
            report.data_plane,
            "permguard://localhost/global/local/data-plane/billing-dp-01"
        );
        assert_eq!(report.expire_after, Some(600));
        assert!(
            report.fences.is_empty(),
            "no fence held of this coordinator"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
