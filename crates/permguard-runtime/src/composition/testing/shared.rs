// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A shared backend with no database: every store of the Host on files, behind the contracts the
//! adapter of `postgresql-s3` answers.

use std::path::Path;
use std::sync::{Arc, OnceLock, Weak};

use permguard_core::SecretError;
use permguard_core::assurance::AssuranceProfile;
use permguard_core::authz::Resource;
use permguard_core::secrets::{Secret, SecretRef, SecretStore};
use permguard_host::api::replay::files::FileReplay;
use permguard_host::audit::ship::{ShippedState, VolumeShipped};
use permguard_host::audit::store::FileTrails;
use permguard_host::authz::held::files::FileHeld;
use permguard_host::authz::store::files::FileBootstrap;
use permguard_host::backend::{Outage, Shared};
use permguard_host::composition::{ArrivalRelay, ArrivalsRelayed};
use permguard_host::holds::files::FileHolds;
use permguard_host::identity::files::{FileIdentity, directories};
use permguard_host::identity::witness::files::FileVersionWitnesses;
use permguard_host::jobs::Jobs;
use permguard_host::keys::home::VolumeHome;
use permguard_host::keys::slots::files::FileSlots;
use permguard_host::membership::files::FileMembers;
use permguard_host::membership::store::{MemberStore as _, SharedMembers};
use permguard_host::membership::task::{Live, SessionStore, SharedSessions, Unopened};
use permguard_host::operations::backup::{Backups, OnVolume};
use permguard_host::operations::mutation::Mutations;
use permguard_host::platform::VolumePlatform;
use permguard_host::registration::store::{
    SharedRegistrations, VolumeRegistered, VolumeRegistrations,
};
use permguard_host::restore::VolumeRestore;
use permguard_host::secrets::SharedSecrets;
use permguard_host::secrets::files::{FileSpaceSecrets, FileWitnesses};
use permguard_host::spaces::VolumeSpaces;
use permguard_host::spaces::rules::PlaneRules;
use permguard_host::standing::SharedEntries;
use permguard_host::tasks::watch::{Hub, Relay, Relayed, WatchHint};
use permguard_host::time::TimeGuard;
use permguard_host::time::files::FileClockMark;
use permguard_host_core::manifest::TaskType;
use permguard_host_core::storage::volume::Volume;

/// What a configuration says of the backend, and of the custody that seals its secrets.
pub(super) const SECTIONS: &str = "storage:\n  backend: postgresql-s3\n  postgresql:\n    \
     host: db.internal\n    database: permguard\n    user: permguard\n  s3:\n    \
     endpoint: https://s3.internal:9000\n    region: eu-west-1\n    bucket: permguard\n    \
     access_key: AKIA\n    secret_ref: s3-secret\noperations:\n  keys:\n    enabled: true\n    \
     custody: file\n    kek_ref: kek\n    publish_ahead: 10m\n    rotate_every: 1h\n    \
     retain: 90d\n";

/// A store that answers every reference with one key-encryption key.
pub(super) struct OneKey;

impl SecretStore for OneKey {
    fn name(&self) -> &'static str {
        "one-key"
    }

    fn resolve(&self, _: &SecretRef) -> Result<Secret, SecretError> {
        Ok(Secret::new(vec![7; 32]))
    }
}

/// One instance alone: it holds no session of another, and there is nobody to tell.
struct Alone;

impl SessionStore for Alone {
    fn open(&self, _: &[u8; 16], _: &Live, _: u64, _: u64) -> Result<String, Unopened> {
        Ok("held".to_owned())
    }

    fn close(&self, _: &[u8; 16], _: &str) {}

    fn of(&self, _: &[u8; 16], _: u64) -> Vec<Live> {
        Vec::new()
    }

    fn live(&self, _: &[u8; 16], _: &[u8; 16], _: u64) -> bool {
        false
    }
}

impl Relay for Alone {
    fn send(&self, _: TaskType, _: &Resource, _: &WatchHint) {}

    fn listen(&self, _: Weak<Hub>) -> Box<dyn std::any::Any + Send + Sync> {
        Box::new(())
    }
}

impl ArrivalRelay for Alone {
    fn send(&self, _: &str) {}

    fn listen(&self, _: Box<dyn Fn(&str) + Send + Sync>) -> Box<dyn std::any::Any + Send + Sync> {
        Box::new(())
    }
}

/// The backend, its files below `root`. The volume it claims is never released: a backend outlives
/// every store made of it.
pub(super) fn backend(root: &Path) -> Shared {
    let volume: &'static Volume = Box::leak(Box::new(
        Volume::claim(root, AssuranceProfile::Development).expect("the backend's files"),
    ));
    let time = Arc::new(TimeGuard::system(std::time::Duration::from_secs(30)));
    let engine: Arc<OnceLock<Arc<Mutations>>> = Arc::default();
    let recorded = Arc::clone(&engine);

    Shared {
        backend: "postgresql-s3",
        home: volume.id(),
        clock_mark: Arc::new(FileClockMark::open(volume).expect("the clock's mark")),
        identity: Arc::new(FileIdentity::open(volume).expect("the identity")),
        identity_slots: Arc::new(FileSlots::new(
            directories(volume).expect("the identity's directory").1,
        )),
        rings: Arc::new(VolumeHome {
            volume,
            time: Arc::clone(&time),
        }),
        witnesses: Arc::new(FileWitnesses::open(volume).expect("the witnesses")),
        versions: Arc::new(FileVersionWitnesses::new(volume.root())),
        held: Arc::new(FileHeld::open(volume).expect("what is held of the authority")),
        bootstrap: Arc::new(FileBootstrap::open(volume).expect("the bootstrap commitment")),
        holds: Arc::new(FileHolds::open(volume).expect("the holds")),
        plans: Arc::new(
            FileReplay::open(volume, time.now_secs())
                .expect("the plans")
                .0,
        ),
        trails: Arc::new(
            FileTrails::open(volume, "2027-01-01")
                .expect("the trails")
                .0,
        ),
        audit_cursor_root: Box::new(|_| Ok(vec![9; 32].into())),
        ready: Arc::new(|| Ok(())),
        outage: Outage::default(),
        mutations: Box::new(move |projection| {
            let made = Arc::new(
                Mutations::open(volume, projection, Arc::clone(&time)).expect("the mutations"),
            );
            Arc::clone(recorded.get_or_init(|| made)) as _
        }),
        spaces: Box::new(move || Box::new(VolumeSpaces::new(volume))),
        platform: Arc::new(VolumePlatform::new(volume.root())),
        restore: Arc::new(VolumeRestore(volume)),
        backups: Box::new(move |_| {
            Arc::new(OnVolume::new(
                Arc::new(Backups::open(volume, PlaneRules::default()).expect("the backups")),
                Arc::clone(engine.get().expect("made before its backups")),
            ))
        }),
        handles: vec![
            Arc::new(Jobs::on_volume()),
            Arc::new(SharedRegistrations {
                space: Box::new(move |space| {
                    Ok(Arc::new(VolumeRegistrations::new(volume.root(), space)) as _)
                }),
                host: Arc::new(VolumeRegistered::new(volume.root())),
            }),
        ],
        host_handles: vec![
            Arc::new(SharedMembers {
                space: Box::new(move |space| {
                    Arc::new(FileMembers::open(volume, space).expect("the memberships"))
                }),
            }),
            Arc::new(SharedEntries(Box::new(move |space| {
                FileMembers::open(volume, space)
                    .and_then(|side| side.entries())
                    .map_err(|error| error.to_string())
            }))),
            Arc::new(SharedSessions(Arc::new(|_| Arc::new(Alone) as _))),
            Arc::new(SharedSecrets {
                space: Box::new(move |_, space| {
                    Arc::new(FileSpaceSecrets::open(volume, space).expect("the space's secrets"))
                }),
            }),
            Arc::new(ShippedState(Arc::new(VolumeShipped::new(volume.root())))),
            Arc::new(Relayed(Arc::new(Alone))),
            Arc::new(ArrivalsRelayed(Arc::new(Alone))),
        ],
    }
}
