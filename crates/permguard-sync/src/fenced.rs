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
use permguard_core::identifier::HostId;
use permguard_mirror::fences::{Held, HeldFence};
use tracing::warn;

const COMPONENT: &str = "sync";

/// What a replica removes of a tenant being deleted, once none of its zones is mirrored here
/// (`req1-iam-community.md`, Tenants on the volume, step 3).
pub trait Cleanup: Send + Sync {
    /// `true` once this replica holds nothing of `tenant`: its spool holds no run of it, and every
    /// `tenants/<tenant>/` directory of its space is removed, removing them now when the spool
    /// is drained; `false` while a run waits; an error when it cannot say.
    fn clean(&self, tenant: permguard_core::identifier::Tenant) -> Result<bool, String>;
}

/// Whether this replica has cleaned up `tenant`, fenced `deleting`, of the coordinator whose
/// mirrors are `mirrored`: none of its zones mirrored, then what [`Cleanup`] removes. Only then is
/// the cleanup acknowledged.
fn cleaned(
    context: &super::round::Context,
    mirrored: &[permguard_mirror::held::Mirror],
    tenant: permguard_core::identifier::Tenant,
) -> bool {
    if mirrored
        .iter()
        .any(|mirror| mirror.identity.tenant == tenant)
    {
        return false;
    }
    let Some(cleanup) = &context.cleanup else {
        return true;
    };
    match cleanup.clean(tenant) {
        Ok(clean) => clean,
        Err(error) => {
            warn!(
                event.name = "sync.cleanup_failed",
                component = COMPONENT,
                error = error.as_str(),
                "the tenant's data could not be removed: its cleanup is not acknowledged"
            );
            false
        }
    }
}

/// What this replica reports to the coordinator `authority` in the first listing of a round.
pub(crate) fn report(context: &super::round::Context, authority: HostId) -> permguard_notp::Round {
    let held = permguard_mirror::fences::read(&context.root, authority);
    let mirrored: Vec<_> = permguard_mirror::held::mirrors(&context.root)
        .into_iter()
        .filter(|mirror| mirror.identity.authority == Some(authority))
        .collect();
    let mut fences: Vec<permguard_notp::Acknowledged> = held
        .map(|held| held.fences)
        .unwrap_or_default()
        .into_iter()
        .map(|fence| permguard_notp::Acknowledged {
            tenant: fence.tenant,
            generation: fence.generation,
            // Cleaned once nothing of the tenant from this coordinator is mirrored here, its runs
            // drained and its directories removed.
            cleaned: fence.state == FenceState::Deleting
                && cleaned(context, &mirrored, fence.tenant),
        })
        .collect();
    fences.sort_by_key(|fence| fence.tenant);
    fences.dedup_by_key(|fence| fence.tenant);
    permguard_notp::Round {
        data_plane: context
            .data_plane
            .as_ref()
            .map(ToString::to_string)
            .unwrap_or_default(),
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
    authority: HostId,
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
fn keep(root: &std::path::Path, authority: HostId, held: &Held) {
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
    #![allow(clippy::expect_used)]

    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use permguard_core::identifier::{LedgerId, Tenant, ZoneId};

    use super::*;

    const AUTHORITY: HostId = HostId::from_bytes([0x23; 16]);
    const ZONE: ZoneId = ZoneId::from_bytes([0x71; 16]);
    const LEDGER: LedgerId = LedgerId::from_bytes([0x11; 16]);

    /// A replica's spool and directories: whether a run of the tenant still waits, how many
    /// times its directories were removed, and its space on the volume they are removed from.
    struct Spool {
        waiting: AtomicBool,
        removed: AtomicUsize,
        volume: std::path::PathBuf,
        space: permguard_host::spaces::Space,
    }

    impl Cleanup for Spool {
        fn clean(&self, tenant: Tenant) -> Result<bool, String> {
            if self.waiting.load(Ordering::SeqCst) {
                return Ok(false);
            }
            self.removed.fetch_add(1, Ordering::SeqCst);
            permguard_host::spaces::remove_tenant(&self.volume, &self.space, tenant)
                .map_err(|error| error.to_string())?;
            Ok(true)
        }
    }

    fn context(root: &std::path::Path, spool: Arc<Spool>) -> super::super::round::Context {
        super::super::round::Context {
            cleanup: Some(spool as Arc<dyn Cleanup>),
            expire_after: None,
            data_plane: None,
            plane_id: String::new(),
            tasks: None,
            selections: Default::default(),
            root: root.to_path_buf(),
            decider: None,
            deadline: std::time::Duration::from_secs(30),
            parallelism: 1,
            stale_after: None,
            reap_grace: std::time::Duration::ZERO,
            holds: Default::default(),
            permits: Arc::new(tokio::sync::Semaphore::new(1)),
            metrics: permguard_core::Metrics::none(),
        }
    }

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
            data_plane: Some(
                permguard_core::identifier::PermguardId::parse(
                    "permguard://cluster.local/global/local-region/platform/data-plane/billing-dp-01",
                )
                .expect("an identifier"),
            ),
            plane_id: plane_id.to_owned(),
            cleanup: None,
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
        let report = super::report(&context, AUTHORITY);
        assert_eq!(report.plane_id, plane_id);
        assert_eq!(
            report.data_plane,
            "permguard://cluster.local/global/local-region/platform/data-plane/billing-dp-01"
        );
        assert_eq!(report.expire_after, Some(600));
        assert!(
            report.fences.is_empty(),
            "no fence held of this coordinator"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// SEC-039: under `deleting` a replica acknowledges its cleanup of a tenant only once its
    /// catalog holds none of the tenant's zones and its spool holds no run of it, every
    /// `tenants/<tenant>/` directory of its space removed then, its mirrors and `ZONE_KEYS` with
    /// them; never while a zone is mirrored or a run waits, and another tenant's directories stay
    /// (Tenants on the volume, step 3).
    #[test]
    fn sec_039_a_replica_acknowledges_its_cleanup_only_once_its_spool_is_drained() {
        let scratch = std::env::temp_dir().join(format!(
            "permguard-sync-cleanup-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&scratch);
        let tenant = Tenant::parse("2000000000000077").expect("a tenant");
        let space = permguard_host::spaces::Space::new(
            permguard_host_core::ids::PlaneId::from_bytes([2; 16]),
            permguard_core::identifier::PermguardId::parse(
                "permguard://cluster.local/global/local-region/platform/data-plane/dp-01",
            )
            .expect("an identifier"),
        )
        .expect("a space");
        let volume = scratch.join("volume");
        let space_dir = volume.join(space.directory());
        // The round's root: the Data Plane's data in its space, the fences at its root.
        let root = space_dir.join("data");
        permguard_mirror::fences::write(
            &root,
            AUTHORITY,
            &Held::confirmed(
                vec![HeldFence {
                    tenant,
                    state: FenceState::Deleting,
                    generation: 3,
                }],
                1,
            ),
        )
        .expect("kept");
        let mirror = |tenant: Tenant| {
            let mirror = permguard_mirror::layout::Mirror {
                tenant,
                zone_id: ZONE,
                ledger_id: LEDGER,
            };
            let path = mirror.path(&root);
            std::fs::create_dir_all(&path).expect("made");
            permguard_mirror::held::record(
                &path,
                &permguard_mirror::held::Identity {
                    zone_id: ZONE,
                    zone_name: "z1".to_owned(),
                    ledger_id: LEDGER,
                    ledger_name: "l1".to_owned(),
                    server: super::super::round::source_key(AUTHORITY),
                    authority: Some(AUTHORITY),
                    task: Some("m/t".to_owned()),
                    tenant,
                },
            )
            .expect("recorded");
            std::fs::write(root.join(format!("tenants/{tenant}/ZONE_KEYS")), b"v1\t-\n")
                .expect("its zone keys witnessed");
            mirror
        };
        let held = mirror(tenant);
        mirror(Tenant::Platform);
        let theirs = [
            root.join(format!("tenants/{tenant}")),
            space_dir.join(format!("secrets/tenants/{tenant}")),
        ];
        let kept = [
            root.join("tenants/platform"),
            space_dir.join("secrets/tenants/platform"),
        ];
        for dir in [&theirs[1], &kept[1]] {
            std::fs::create_dir_all(dir).expect("made");
            std::fs::write(dir.join("zone-root"), b"root").expect("written");
        }
        let spool = Arc::new(Spool {
            waiting: AtomicBool::new(false),
            removed: AtomicUsize::new(0),
            volume,
            space,
        });
        let context = context(&root, Arc::clone(&spool));
        let acknowledged = |context: &super::super::round::Context| {
            report(context, AUTHORITY)
                .fences
                .into_iter()
                .find(|fence| fence.tenant == tenant)
                .expect("the tenant's fence")
        };
        let mirrored = acknowledged(&context);
        assert_eq!(mirrored.generation, 3);
        assert!(
            !mirrored.cleaned,
            "a zone of the tenant is still in the replica's catalog"
        );
        assert_eq!(spool.removed.load(Ordering::SeqCst), 0);
        // The round removes the mirror of the deleted ledger; a run of the tenant still waits.
        permguard_mirror::layout::remove(&root, &held).expect("reaped");
        spool.waiting.store(true, Ordering::SeqCst);
        assert!(
            !acknowledged(&context).cleaned,
            "a run of the tenant still waits in the spool"
        );
        assert_eq!(
            spool.removed.load(Ordering::SeqCst),
            0,
            "nothing removed yet"
        );
        assert!(theirs.iter().all(|dir| dir.is_dir()));
        spool.waiting.store(false, Ordering::SeqCst);
        assert!(acknowledged(&context).cleaned);
        assert_eq!(
            spool.removed.load(Ordering::SeqCst),
            1,
            "removed, then acknowledged"
        );
        for dir in &theirs {
            assert!(!dir.exists(), "{} removed whole", dir.display());
        }
        for dir in &kept {
            assert!(dir.is_dir(), "another tenant's {} stays", dir.display());
        }
        assert!(
            root.join("tenants/platform/ZONE_KEYS").is_file()
                && permguard_mirror::held::mirrors(&root).len() == 1,
            "another tenant's mirror and zone keys stay"
        );
        assert!(
            permguard_mirror::fences::read(&root, AUTHORITY).is_some(),
            "the fence stays at the space's root, outside every tenant"
        );
        let _ = std::fs::remove_dir_all(scratch);
    }
}
