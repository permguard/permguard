// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The backups of a Host, held to what its Planes declare of their spaces.

use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_host::composition::Backend;
use permguard_host::operations::backup::BackupStore;
use permguard_host::spaces::rules::PlaneRules;

use super::super::identity::{Identified, Placed};
use super::super::storage::OpenedStorage;

/// The Host's backups (WP-7.8). On a volume a prepare a restart cut short is aborted, and
/// recorded: recovery first, so an ending a crash left open is judged on its own write,
/// then what is still prepared is cut. On `postgresql-s3` the barrier is the Host's, kept
/// in its database for every instance until its backup ends or it expires: a start
/// records aborted what expired while no instance ran.
pub(super) fn open_backups(
    storage: &OpenedStorage,
    identified: &Identified,
) -> Result<Option<Arc<dyn BackupStore>>> {
    let (backend, time) = (storage.backend.open(), &storage.time);
    match (backend, &identified.file_mutations) {
        (Backend::Volume(volume), Some(engine)) => {
            let backups = permguard_host::operations::backup::Backups::open(
                volume,
                plane_rules(&identified.placed),
            )
            .with_context(|| {
                format!("opening the backups on {}", volume.host().path().display())
            })?;
            engine
                .recover(&backups)
                .context("recovering the backup mutations a crash left open")?;
            let cut = backups
                .cut(time.now_secs())
                .context("aborting the backups a restart cut short")?;
            if !cut.is_empty() {
                let recorded = backups.record_cut(engine, &cut, time.now_secs());
                tracing::warn!(
                    event.name = "host.backup_cut",
                    component = "server",
                    backups = cut.len(),
                    recorded,
                    "a restart cut a prepared backup short: it is aborted"
                );
            }
            Ok(Some(Arc::new(
                permguard_host::operations::backup::OnVolume::new(
                    Arc::new(backups),
                    Arc::clone(engine),
                ),
            )))
        }
        (Backend::Shared(shared), None) => {
            let backups = (shared.backups)(Arc::clone(&identified.mutations));
            if let Some(ended) = backups.expire(time.now_secs()) {
                tracing::warn!(
                    event.name = "host.backup_cut",
                    component = "server",
                    backup = %ended.backup,
                    "a prepared backup's barrier expired with no instance to end it: it is \
                     aborted"
                );
            }
            Ok(Some(backups))
        }
        _ => Ok(None),
    }
}

/// What the Planes of this Host declare of their spaces for a backup, by the kind of each.
fn plane_rules(placed: &[Placed]) -> PlaneRules {
    placed
        .iter()
        .filter_map(|placed| Some((placed.space.kind(), placed.declaration.storage_rules()?)))
        .fold(PlaneRules::default(), |held, (kind, rules)| {
            held.with(kind, rules)
        })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::KeyManager as _;
    use permguard_host::operations::backup::{DIRECTORY, INVENTORY, ROOTS, Signing};
    use permguard_host::operations::journal::Initiator;
    use permguard_host::spaces::rules::StorageRules;

    use super::super::super::testing::TestHost;

    /// What a Plane declares of its space reaches the Host's backups: a store it writes past the
    /// barrier is bound as one that grows, so the backup it is found longer in verifies.
    #[test]
    fn a_backup_reads_what_the_planes_declare_of_their_spaces() {
        let host = TestHost::new("backups-rules");
        let composition = host
            .with_data_plane(|declaration| {
                declaration.storage(StorageRules {
                    issued_outside_the_barrier_in_a_tenant: &["tokens/"],
                    ..StorageRules::default()
                })
            })
            .with_keys_factory(permguard_offline::factories::key_manager_for);
        let (storage, identified) = host.identified(&composition);
        let capabilities = composition
            .open_capabilities(&[], &storage, &identified)
            .expect("the capabilities");
        let plane_id = identified.placed[0].space.plane_id();
        let tenant = format!("spaces/{plane_id}/data/tenants/platform");
        for store in ["tokens", "zones"] {
            let store = host.volume().join(&tenant).join(store);
            std::fs::create_dir_all(&store).expect("the store");
            std::fs::write(store.join("1.cborseq"), b"").expect("written");
        }
        let ring = capabilities.rings.operations.as_ref().expect("the ring");
        ring.maintain().expect("its first key");

        let prepared = capabilities
            .backups
            .as_ref()
            .expect("the backups of a volume")
            .prepare(
                Initiator::System("test".to_owned()),
                &Signing {
                    ring,
                    host_id: identified.identity.host_id(),
                    recovery_key_id: None,
                    encryption_profile: None,
                },
                storage.time.now_secs(),
            )
            .expect("prepared");

        let inventory = std::fs::read(
            host.volume()
                .join("host")
                .join(DIRECTORY)
                .join(prepared.operation_id.to_string())
                .join(INVENTORY),
        )
        .expect("the inventory");
        let entries = permguard_host::operations::backup::decode_inventory(&inventory, &ROOTS)
            .expect("its items");
        let grows = |store: &str| {
            let path = format!("{tenant}/{store}/1.cborseq");
            entries
                .iter()
                .find(|entry| entry.path == path)
                .expect("inventoried")
                .append
        };
        assert!(
            grows("tokens"),
            "the store the Plane writes past the barrier"
        );
        assert!(!grows("zones"), "one it declares nothing of");
    }
}
