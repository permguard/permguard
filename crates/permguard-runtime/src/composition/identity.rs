// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The third phase of a start: who this Host is, and each Plane it runs, from their credentials, and
//! the trail every later act is recorded in.
//!
//! | Part     | What it opens                                                                    |
//! | -------- | -------------------------------------------------------------------------------- |
//! | `host`   | the Host identity, in the custody of its keys                                    |
//! | `mapped` | the identifiers the published Identity Sources give, when a credential names none |
//! | `spaces` | the space of the Host and of each Plane, with its credential                     |
//! | `trail`  | the audit trails, the journal of security mutations, and this start's first records |

use std::io::Write;
use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_core::identifier::Uuid;
use permguard_core::{AuditSink, Config, LogFormat, Pseudonymizer};
use permguard_host::composition::Backend;
use permguard_offline::custodian_for;

use super::Composition;
use super::storage::OpenedStorage;
use crate::banner::Banner;
use host::{HostIdentity, checked_witnesses, opened_identity};
use mapped::{MappedIdentifiers, PUBLISHED_WAIT};
use spaces::{opened_spaces, placed, space_credentials};
use trail::{Journal, custody_recorded, opened_journal, provisioning_recorded};

mod host;
mod mapped;
mod spaces;
mod trail;

pub(super) use spaces::{Placed, ServedSpace, by_key, instances_of};

/// Who the Host is, and where what it does is recorded. Its fields go in the reverse of the order
/// they were acquired in.
pub(super) struct Identified {
    /// Where every record goes: the trails, and the destination the configuration names.
    pub(super) audit: Arc<dyn AuditSink>,
    /// What every security mutation is made through.
    pub(super) mutations: Arc<dyn permguard_host::operations::mutation::Engine>,
    /// The same on files, whose barrier a backup holds.
    pub(super) file_mutations: Option<Arc<permguard_host::operations::mutation::Mutations>>,
    /// The audit trails.
    pub(super) trails: Arc<permguard_host::audit::Engine>,
    pub(super) pseudonymizer: Option<Arc<dyn Pseudonymizer>>,
    /// The credential of each space, the Host's first; none on an unfederated Host.
    pub(super) credentials: Vec<permguard_host::credential::SpaceCredential>,
    /// Each Plane under its key and in its space: several of one kind, each in its own.
    pub(super) placed: Vec<Placed>,
    /// The highest number the spaces the Host removed published under each name.
    pub(super) floors: permguard_host::spaces::Floors,
    pub(super) host: ServedSpace,
    pub(super) identity: Arc<permguard_host::identity::Identity>,
    pub(super) custodian: Arc<permguard_host::keys::custody::Custodian>,
    /// The configuration, with the relaxation the identity's custody is.
    pub(super) config: Config,
}

impl Composition {
    /// Opens who this Host is over `storage`, and says it on `out` when the log is a terminal.
    pub(super) fn open_identity(
        &self,
        storage: &OpenedStorage,
        out: &mut dyn Write,
    ) -> Result<Identified> {
        let (backend, time) = (storage.backend.open(), &storage.time);
        let secrets = storage.secrets(self);
        // The identity's witness before the custody writes the key-encryption key's.
        // Each ring's provider, from its custody (WP-3.2): the identity's first.
        let witnesses = checked_witnesses(&storage.config, backend)?;
        let custodian = custodian_for(&storage.config, secrets, &witnesses)?;

        // The Host identity (WP-2.2), before anything is recorded under it: opened and verified,
        // or provisioned when the profile allows it, and matched to its external witness.
        let HostIdentity {
            identity: host_identity,
            provisioned,
            config,
            custody: identity_custody,
        } = opened_identity(&storage.config, backend, time, &custodian)?;

        // Who this Host and each Plane it runs are, from their credentials, before any Plane's
        // state opens: every space starts with its own (`req1-iam-community.md` Run a Plane with
        // its credential).
        let mapped = MappedIdentifiers {
            client: self.svid_client.as_deref(),
            config: &config,
            backend,
            now: &|| time.now_secs(),
            wait: PUBLISHED_WAIT,
            read: std::sync::OnceLock::new(),
        };
        let served = self.served_spaces(&config, host_identity.host_id(), &mapped)?;
        let host_served = served
            .iter()
            .find(|served| served.plane == permguard_core::server::HOST_IDENTIFIER)
            .cloned()
            .context("the Host's own credential is read first")?;
        // The Host's spaces (`req1-iam-community.md` Host, Configuration and runtime state): the
        // registry, reconciled with the Planes this configuration runs, the one record every
        // component reads them from: `host/spaces.cbor` on the volume, a table of the Host's
        // shared state on `postgresql-s3`, written under the Host's lease; a start whose
        // configuration names other spaces is refused `spaces_mismatch`.
        let registry = opened_spaces(backend, &served, time)?;
        // Each Plane under its key and in its space: several of one kind, each in its own.
        let placed = placed(&served, &registry, |served| self.declaration_of(served))?;
        // Each space's credential as the Host serves and shows it, a key the custody holds opened
        // and matched to its certificate now, so one the custody does not hold stops the start
        // (`req1-iam-community.md` The key is the identity).
        let credentials = if config.host_trust().is_federated() {
            space_credentials(&host_served, &placed, &custodian)?
        } else {
            Vec::new()
        };

        tracing::info!(
            event.name = "host.identity_opened",
            host_id = %host_identity.host_id().hyphenated(),
            epoch = host_identity.epoch(),
            fingerprint = %host_identity.fingerprint(),
            boot_id = %Uuid::from_bytes(host_identity.boot_id()),
            provisioned,
            "the Host identity is open"
        );

        if config.log_format() == LogFormat::Terminal {
            let banner = Banner::new(&self.identity, &config);

            write!(out, "{}", banner.render_full()).context("writing the startup banner")?;
            out.flush().context("flushing the startup banner")?;
        }

        // The Host-local pseudonym root (WP-3.3): the sinks' policy for the resource `host`, and
        // the audit engine's per-resource pseudonyms below.
        let pseudonym_root =
            self.pseudonym_root_for(&config, secrets, &witnesses, host_identity.host_id())?;
        let pseudonymizer: Option<Arc<dyn Pseudonymizer>> = match &pseudonym_root {
            Some(local) => Some(Arc::new(
                local
                    .pseudonymizer(permguard_host::audit::HOST)
                    .map_err(|error| anyhow::anyhow!("{error}"))?,
            )),
            None => None,
        };

        // Before the first record is written, not after: the damage a silent key change does is
        // done by the records made under it.
        // Per Host (BUG-0079): a reset's new identity derives new keys under the same labels.
        let host_scope = permguard_host::identity::witness::HostScope::new(
            &host_identity.host_id(),
            host_identity
                .was_reset()
                .context("reading the identities a reset retired")?,
        );
        let file_versions;
        let versions: &dyn permguard_host::identity::witness::VersionWitnesses = match backend {
            Backend::Shared(shared) => shared.versions.as_ref(),
            Backend::Volume(_) => {
                file_versions = permguard_host::identity::witness::files::FileVersionWitnesses::new(
                    config.working_dir(),
                );
                &file_versions
            }
        };
        crate::witness::check_for(versions, pseudonymizer.as_deref(), &host_scope)?;

        let destination = self.audit_for(&config)?;
        let audit_engine = self.opened_trails(
            storage,
            &config,
            &host_identity,
            pseudonym_root,
            &placed,
            &custodian,
        )?;
        let also = match config.audit_destination() {
            permguard_core::AuditDestination::Tracing => Some(destination),
        };
        // The security-mutation journal (WP-3.6), its records written as every other record is:
        // the audit engine under the privacy policy, and the destination too. Its open intents
        // are resolved once each domain is open, the grants just below.
        let projection: Arc<dyn permguard_host::operations::mutation::Projection> =
            Arc::new(permguard_host::operations::mutation::HostProjection::new(
                Arc::clone(&audit_engine),
                pseudonymizer.clone(),
                also.clone(),
            ));
        let Journal {
            mutations,
            file_mutations,
        } = opened_journal(backend, time, &host_identity, projection)?;
        provisioning_recorded(&audit_engine, &host_identity, provisioned)?;
        custody_recorded(&audit_engine, &host_identity, &identity_custody, time);
        let audit: Arc<dyn AuditSink> = Arc::new(permguard_host::audit::HostAuditSink::new(
            Arc::clone(&audit_engine),
            also,
        ));
        Ok(Identified {
            audit,
            mutations,
            file_mutations,
            trails: audit_engine,
            pseudonymizer,
            credentials,
            placed,
            floors: registry.floors().clone(),
            host: host_served,
            identity: host_identity,
            custodian,
            config,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::super::testing::TestHost;
    use super::*;

    fn storage(host: &TestHost, composition: &Composition) -> OpenedStorage {
        composition
            .open_storage(&host.config(composition, &[]), &host.file())
            .expect("the storage")
    }

    fn opened(composition: &Composition, storage: &OpenedStorage) -> Result<Identified> {
        composition.open_identity(storage, &mut std::io::sink())
    }

    /// ISO-014: once dropped, the identity and the trail hold nothing of the volume, and open again
    /// over the same storage, the same Host.
    #[test]
    fn iso_014_an_identity_dropped_gives_back_what_it_opened() {
        let host = TestHost::new("identity-opens");
        let composition = host.composition();
        let storage = storage(&host, &composition);
        let before = host.open_files();

        let identified = opened(&composition, &storage).expect("opens");

        let host_id = identified.identity.host_id();
        let held = (
            Arc::downgrade(&identified.identity),
            Arc::downgrade(&identified.trails),
            Arc::downgrade(&identified.mutations),
            Arc::downgrade(&identified.custodian),
        );
        drop(identified);
        assert!(
            held.0.upgrade().is_none()
                && held.1.upgrade().is_none()
                && held.2.upgrade().is_none()
                && held.3.upgrade().is_none(),
            "still held: {held:?}"
        );
        assert_eq!(host.open_files(), before);
        let again = opened(&composition, &storage).expect("opens again in the same process");
        assert_eq!(again.identity.host_id(), host_id);
    }

    /// ISO-014: refused at its start, halfway and at its end, the phase leaves nothing of the volume
    /// open, and the same process opens the identity next.
    #[test]
    fn iso_014_an_identity_that_does_not_open_leaves_nothing_open() {
        let host = TestHost::new("identity-refuses");
        let composition = host.composition();
        let storage = storage(&host, &composition);
        let before = host.open_files();
        // What the last of them opens, the journal of security mutations, is not a directory.
        let journal = host.volume().join("host/audit/mutations");
        std::fs::create_dir_all(journal.parent().expect("its directory")).expect("written");
        std::fs::write(&journal, b"").expect("written");

        for (why, refusing) in [
            (
                "no development credential",
                host.composition().with_host_credential_provisioner(|_, _| {
                    anyhow::bail!("no development credential")
                }),
            ),
            (
                "no destination",
                host.composition()
                    .with_audit_factory(|_| anyhow::bail!("no destination")),
            ),
            ("opening the mutation journal", host.composition()),
        ] {
            let refused = opened(&refusing, &storage).err().expect("refused");
            assert!(format!("{refused:#}").contains(why), "{refused:#}");
            assert_eq!(host.open_files(), before, "{why}");
        }

        std::fs::remove_file(&journal).expect("removed");
        opened(&composition, &storage).expect("the next start");
    }

    /// D-039: a removal of a space a crash stopped is resolved by the next start: the space it
    /// names no more loses what was left of it, its keys with it, and the Host takes the next
    /// mutation.
    #[test]
    fn a_removal_of_a_space_left_open_is_finished_by_the_next_start() {
        use permguard_host::operations::mutation::{MutationError, Mutations};
        use permguard_host::spaces::{
            self, Floors, Space, SpaceState, SpaceStore as _, Spaces, VolumeSpaces,
        };

        /// The state of a space that does not go, as after a crash before it.
        struct Kept;
        impl SpaceState for Kept {
            fn published(&self, _: &Space) -> Result<Floors, String> {
                Ok(Floors::default())
            }
            fn unlay(&self, _: &Space, _: &Spaces) -> Result<(), String> {
                Ok(())
            }
            fn remove(&self, _: permguard_host_core::ids::PlaneId) -> Result<bool, String> {
                Err("the disk went".to_owned())
            }
        }

        let host = TestHost::new("identity-removal");
        let gone = "permguard://cluster.local/global/local-region/platform/authority-plane";
        let (space, data) = spaces::testing::registered(&host.volume(), gone).expect("registered");
        {
            let volume = permguard_host_core::storage::volume::Volume::claim(
                &host.volume(),
                permguard_core::assurance::AssuranceProfile::Development,
            )
            .expect("claimed");
            let engine =
                Mutations::open_offline(&volume, permguard_host::membership::registry(), "test")
                    .expect("the journal");
            let store = VolumeSpaces::new(&volume);
            let stopped = spaces::remove(&engine, &store, space.plane_id(), "test", &Kept);
            assert!(
                matches!(&stopped, Err(MutationError::Indeterminate(why)) if why == "the disk went"),
                "{stopped:?}"
            );
            assert!(store.load().expect("read").unwrap_or_default().is_empty());
        }
        assert!(
            data.exists(),
            "its keys are on the volume, which names it no more"
        );

        let composition = host.composition();
        let identified = opened(&composition, &storage(&host, &composition)).expect("starts");
        assert!(!data.exists() && !data.parent().expect("its directory").exists());
        let journal = identified.file_mutations.as_ref().expect("on files");
        assert!(journal.open_intents().is_empty());
    }
}
