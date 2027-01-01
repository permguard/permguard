// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host's stores are made of on a backend that is not a volume (iteration 03, WP-28.1).
//!
//! On `files` a composition root opens every store from the volume it claimed. On
//! `postgresql-s3` it has no volume: a build hands it a [`Shared`], made by the adapter of that
//! backend over one database and one bucket, and every store of the Host comes from there. The
//! domain code is the same on both: it is given the store, never told which backend made it.
//!
//! | Store                         | Contract                                         |
//! | ----------------------------- | ------------------------------------------------ |
//! | the clock's high-water mark   | [`ClockMark`]                                    |
//! | the identity, its key slots   | [`IdentityStore`], [`SlotStore`]                 |
//! | the rings                     | [`Home`]                                         |
//! | the witnesses, space secrets  | [`WitnessStore`], [`SpaceSecrets`], sealed       |
//! | the version witnesses         | [`VersionWitnesses`]                             |
//! | what is held of the authority | [`HeldStore`]                                    |
//! | the bootstrap commitment      | [`BootstrapStore`]                               |
//! | the holds, the plans          | [`HoldStore`], [`ReplayStore`]                   |
//! | the audit trails              | [`Trails`]                                       |
//! | the mutation engine           | [`Engine`], made over the audit's [`Projection`] |
//! | the space registry            | [`SpaceStore`], under the Host's lease           |
//! | the platform record           | [`PlatformStore`], under the Host's lease        |
//! | the backups                   | [`BackupStore`], over the mutation engine        |
//!
//! What is not here by its name is found by its type, in one of two lists: what the Planes the build
//! composed into the backend make their stores of is among the [`handles`](Shared::handles), and what
//! the Host, its parts and its offline commands alone use, the memberships of every space among them,
//! among the [`host_handles`](Shared::host_handles). A Plane is handed the first and never the second.

use std::sync::Arc;

use permguard_core::identifier::HostId;

use crate::api::replay::ReplayStore;
use crate::audit::store::Trails;
use crate::authz::held::HeldStore;
use crate::authz::store::BootstrapStore;
use crate::holds::HoldStore;
use crate::identity::store::IdentityStore;
use crate::identity::witness::VersionWitnesses;
use crate::keys::registry::Home;
use crate::keys::slots::SlotStore;
use crate::operations::backup::BackupStore;
use crate::operations::mutation::{Engine, Projection};
use crate::platform::PlatformStore;
use crate::secrets::sealed::Sealer;
use crate::secrets::{SpaceSecrets, WitnessStore};
use crate::spaces::SpaceStore;
use crate::time::ClockMark;

/// The space registry of a backend, opened for one start: the lease it takes to add a space is
/// held until the store is dropped.
pub type Spaces = Box<dyn Fn() -> Box<dyn SpaceStore> + Send + Sync>;

/// The mutation engine of a backend, made once the audit engine it projects through exists.
pub type Mutations = Box<dyn Fn(Arc<dyn Projection>) -> Arc<dyn Engine> + Send + Sync>;

/// The Host's backups on a backend, made over the mutation engine whose operations hold with
/// their barrier and record them.
pub type Backups = Box<dyn Fn(Arc<dyn Engine>) -> Arc<dyn BackupStore> + Send + Sync>;

/// A space's secrets on a backend, sealed by what seals the Host's secrets and made for that
/// space: every row names its plane id and tenant (`req1-iam-community.md` Tenants on the volume,
/// Every backend). Made once the identity is open, since the seal binds its `host_id`.
pub type Secrets = Box<
    dyn Fn(Arc<Sealer>, permguard_host_core::ids::PlaneId) -> Arc<dyn SpaceSecrets> + Send + Sync,
>;

/// The root the cursors of the Host's audit queries are issued under, sealed by what seals the
/// Host's secrets: one root every instance reads, minted once, so a cursor one instance issued
/// opens at another (iteration 03, WP-28.6).
pub type AuditCursorRoot =
    Box<dyn Fn(Arc<Sealer>) -> Result<zeroize::Zeroizing<Vec<u8>>, String> + Send + Sync>;

/// Whether the backend answers now, the database and the bucket each: what readiness asks of a
/// process on it (decision E28, WP-29.1).
pub type Ready = Arc<dyn Fn() -> Result<(), String> + Send + Sync>;

/// Whether the backend does not answer, as the running check last found it, and why (BUG-0383):
/// while it does not, the process makes no change and issues no token, whichever of the database
/// and the bucket is the one gone. One for the process, shared by what holds and what reads it.
#[derive(Debug, Clone, Default)]
pub struct Outage(Arc<std::sync::Mutex<Option<String>>>);

impl Outage {
    /// Holds the outage, `reason` saying what did not answer.
    pub fn hold(&self, reason: String) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reason);
    }

    /// Releases it: both answer again.
    pub fn release(&self) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Why the backend does not answer, while it does not.
    pub fn held(&self) -> Option<String> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Every store of a Host on a shared backend, and the connection a Plane's server composes its
/// own stores over.
pub struct Shared {
    /// What the backend is, for a message: `postgresql-s3`.
    pub backend: &'static str,
    /// The id the identity is provisioned and opened under: the deployment's, kept by the
    /// backend, as a volume's id is on files.
    pub home: [u8; 16],
    pub clock_mark: Arc<dyn ClockMark>,
    pub identity: Arc<dyn IdentityStore>,
    pub identity_slots: Arc<dyn SlotStore>,
    pub rings: Arc<dyn Home + Send + Sync>,
    pub witnesses: Arc<dyn WitnessStore>,
    /// Each space's secrets, its tenants' zone roots and delivered keys, made for its plane id.
    pub secrets: Secrets,
    pub versions: Arc<dyn VersionWitnesses>,
    pub held: Arc<dyn HeldStore>,
    pub bootstrap: Arc<dyn BootstrapStore>,
    pub holds: Arc<dyn HoldStore>,
    pub plans: Arc<dyn ReplayStore>,
    pub trails: Arc<dyn Trails>,
    pub audit_cursor_root: AuditCursorRoot,
    pub ready: Ready,
    /// Whether the backend does not answer now: held by the check that asks [`Shared::ready`],
    /// read by the mutation engine and the token endpoint.
    pub outage: Outage,
    pub mutations: Mutations,
    /// The space registry, a table of the Host's shared state written under its lease.
    pub spaces: Spaces,
    /// The platform record, a row of the Host's shared state written under its lease.
    pub platform: Arc<dyn PlatformStore>,
    /// The restore marker, a row of the Host's shared state written under its lease.
    pub restore: Arc<dyn crate::restore::RestoreStore>,
    /// The Host's application-consistent backups: a barrier every instance holds with, and the
    /// manifest of the database's rows and the bucket's objects.
    pub backups: Backups,
    /// What the Planes' stores are made of over the same connection, each found by its type: the
    /// stream consumers' runs, a Plane's own. Every Plane reaches them, `PlaneContext::extension`.
    /// Every store of the process is over the one database and the one bucket.
    pub handles: Vec<Arc<dyn std::any::Any + Send + Sync>>,
    /// What the Host, its parts and its offline commands alone use over it, each found by its type:
    /// the memberships of every space, the connection itself. No Plane's context holds them.
    pub host_handles: Vec<Arc<dyn std::any::Any + Send + Sync>>,
}

impl Shared {
    /// The mutation engine of an offline command on this backend, the server stopped: its
    /// records, of the actions `registry` names, written by an audit engine over the backend's
    /// trails, under a start of its own drawn for its Host, as an offline command on files draws one.
    pub fn offline_engine(
        &self,
        registry: impl Into<Arc<[crate::audit::ActionSchema]>>,
        build: &str,
    ) -> Result<Arc<dyn Engine>, String> {
        let time = Arc::new(crate::time::TimeGuard::system(
            std::time::Duration::from_secs(30),
        ));
        let revision = crate::audit::config_revision(std::iter::empty());
        // The Host the records are of: the identity's, once one is provisioned, and until then
        // the deployment's id in its place.
        let host = crate::identity::provisioned_in(self.identity.as_ref(), &self.home)
            .map_err(|error| error.to_string())?
            .map_or(HostId::from_bytes(self.home), |provisioned| {
                provisioned.host_id
            });
        let stamp =
            crate::audit::Stamp::draw(host, build, revision).map_err(|error| error.to_string())?;
        Ok((self.mutations)(self.offline_audit(registry, stamp, time)?))
    }

    /// The audit engine of an offline command on this backend, over the backend's trails, its
    /// records of the actions `registry` names stamped `stamp`: what [`Shared::offline_engine`]
    /// projects through, and what an offline command that seals checkpoints, an emergency
    /// reset's, holds itself.
    pub fn offline_audit(
        &self,
        registry: impl Into<Arc<[crate::audit::ActionSchema]>>,
        stamp: crate::audit::Stamp,
        time: Arc<crate::time::TimeGuard>,
    ) -> Result<Arc<crate::audit::Engine>, String> {
        let engine = crate::audit::Engine::over(
            Arc::clone(&self.trails),
            Vec::new(),
            registry,
            stamp,
            time,
            None,
        )
        .map_err(|error| error.to_string())?;
        // Every record names the Audit Plane of the platform record the Host holds, an offline
        // command's too, as on a volume (`req1-iam-community.md` Audit Plane, Bound): a trail that
        // named one never names none. None is named while the Host holds no record.
        if let Ok(Some(record)) = self.platform.load() {
            engine.name_audit_plane(record.audit().identifier.to_string());
        }
        Ok(Arc::new(engine))
    }

    /// The handle of type `T` among the Planes', when the backend made one.
    pub fn handle<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        found(&self.handles)
    }

    /// The handle of type `T` among those of the Host alone, when the backend made one. For the
    /// Host, its parts and the offline commands: a Plane that opens its stores asks [`Self::handle`].
    pub fn host_handle<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        found(&self.host_handles)
    }
}

/// The one of type `T` among `handles`.
fn found<T: Send + Sync + 'static>(
    handles: &[Arc<dyn std::any::Any + Send + Sync>],
) -> Option<Arc<T>> {
    handles
        .iter()
        .find_map(|handle| Arc::clone(handle).downcast::<T>().ok())
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared")
            .field("backend", &self.backend)
            .finish_non_exhaustive()
    }
}
