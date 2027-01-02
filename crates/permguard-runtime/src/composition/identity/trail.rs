// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Where what this Host does is recorded: the audit trails, the journal of security mutations
//! beside them, and the first records of a start, about the identity it opened.

use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_core::Config;
use permguard_host::audit::Engine;
use permguard_host::composition::Backend;
use permguard_host::identity::Identity;
use permguard_host::keys::custody::{Custodian, Prepared};
use permguard_host::operations::mutation::{self, Mutations};
use permguard_host::secrets::HostLocal;
use permguard_host::time::TimeGuard;

use super::super::Composition;
use super::super::storage::OpenedStorage;
use super::spaces::Placed;

impl Composition {
    /// The audit trails of this Host over `storage`, signed under no key yet.
    pub(super) fn opened_trails(
        &self,
        storage: &OpenedStorage,
        config: &Config,
        host_identity: &Arc<Identity>,
        pseudonym_root: Option<HostLocal>,
        placed: &[Placed],
        custodian: &Custodian,
    ) -> Result<Arc<Engine>> {
        let (backend, time) = (storage.backend.open(), &storage.time);
        // The audit engine (WP-3.5): every record of the process in a trail per (class,
        // resource), in the space that acted: the Host's own under `host/audit/trails`, each
        // Plane's under `spaces/<plane_id>/audit/trails` as the registry opened above names the
        // spaces, whatever `audit.destination` says; the sink the destination chose sees every
        // record too, the log stream by default, nothing under `file` (owner decisions of
        // 2026-10-07).
        let audit_engine = {
            use permguard_host::audit::{Engine, Stamp, config_revision};

            let settings = config.effective_settings();
            let revision = config_revision(
                settings
                    .iter()
                    .map(|setting| (setting.key.as_str(), setting.value.as_deref())),
            );
            let stamp = Stamp {
                host_id: host_identity.host_id(),
                boot_id: host_identity.boot_id(),
                build: config.version().to_owned(),
                config_revision: revision,
            };
            let pseudonyms =
                pseudonym_root.map(permguard_host::audit::pseudonym::ResourcePseudonyms::new);
            let registry = permguard_host::audit::registry_with(
                self.part_actions(config).chain(self.plane_actions(config)),
            );
            Arc::new(
                match backend {
                    Backend::Volume(volume) => {
                        Engine::open(volume, registry, stamp, Arc::clone(time), pseudonyms)
                    }
                    Backend::Shared(shared) => Engine::over(
                        Arc::clone(&shared.trails),
                        Vec::new(),
                        registry,
                        stamp,
                        Arc::clone(time),
                        pseudonyms,
                    ),
                }
                .map_err(|error| anyhow::anyhow!("{error}"))
                .context("opening the audit trails")?,
            )
        };
        // Every record names the Audit Plane the record held names when it is written
        // (`req1-iam-community.md` Audit Plane, Bound), from the first record of this start: an
        // engine on a volume names the one the volume holds as it opens; one on a shared backend
        // is told here, before any record, the platform record itself followed once the trail
        // signs (below), so its own records name a key.
        if let Backend::Shared(shared) = backend
            && let Ok(Some(record)) =
                permguard_host::platform::PlatformStore::load(shared.platform.as_ref())
        {
            audit_engine.name_audit_plane(record.audit().identifier.to_string());
        }
        // The Audit Plane's own space keeps its trail in its own store, never shipped (Audit Plane,
        // One per Host): the records of its registrations stay there.
        for placed in placed {
            if placed.space.kind() == permguard_core::identifier::Kind::AuditPlane {
                audit_engine.keep_unshipped(*placed.space.plane_id().as_bytes());
            }
        }
        // On a shared backend the cursors of an audit query are issued under one root every
        // instance holds, sealed by the `file` custody's key-encryption key bound to this Host: the
        // next page is answered by whichever instance it reaches (WP-28.6).
        if let Backend::Shared(shared) = backend {
            let sealer = custodian
                .sealer(host_identity.host_id())
                .map_err(anyhow::Error::msg)
                .context("sealing the audit queries' cursor root")?;
            let root = (shared.audit_cursor_root)(Arc::new(sealer))
                .map_err(anyhow::Error::msg)
                .context("reading the audit queries' cursor root")?;
            audit_engine
                .cursors_from_root(&root)
                .map_err(|error| anyhow::anyhow!("{error}"))
                .context("keying the audit queries' cursors")?;
        }
        // Sealed `access` and `operations` days older than `audit.retention` go; sealed
        // `security` ones only past `audit.retention_security`, kept for ever when it is unset
        // (owner decisions of 2026-10-07 and 2026-10-11).
        audit_engine.retain_for(config.audit_retention());
        if let Some(retention) = config.audit_retention_security() {
            audit_engine.retain_security_for(retention);
        }
        if let Some(witness) = &self.checkpoint_witness {
            audit_engine.witness_with(Arc::clone(witness));
        }
        Ok(audit_engine)
    }
}

/// What every security mutation of this Host is made through.
pub(super) struct Journal {
    pub(super) mutations: Arc<dyn mutation::Engine>,
    /// The same engine where files keep it, whose barrier a backup holds (WP-7.8).
    pub(super) file_mutations: Option<Arc<Mutations>>,
}

/// Opens it, each mutation recorded by `projection`; what a crash left open of the identity's and
/// of a restore's is resolved.
pub(super) fn opened_journal(
    backend: Backend<'_>,
    time: &Arc<TimeGuard>,
    host_identity: &Arc<Identity>,
    projection: Arc<dyn mutation::Projection>,
) -> Result<Journal> {
    let journal = match backend {
        Backend::Volume(volume) => {
            let engine = Arc::new(
                Mutations::open(volume, projection, Arc::clone(time)).with_context(|| {
                    format!(
                        "opening the mutation journal on {}",
                        volume.host().path().display()
                    )
                })?,
            );
            Journal {
                mutations: Arc::clone(&engine) as Arc<dyn mutation::Engine>,
                file_mutations: Some(engine),
            }
        }
        Backend::Shared(shared) => Journal {
            mutations: (shared.mutations)(projection),
            file_mutations: None,
        },
    };
    // A rotation of the identity a crash left open is resolved now; the grants are below.
    journal
        .mutations
        .recover(&permguard_host::identity::Identities(host_identity))
        .map_err(anyhow::Error::msg)
        .context("recovering the identity mutations a crash left open")?;
    // So is a settlement of `restore reconcile` a crash stopped once its marker was written: a
    // space takes no number while it stands open.
    if let Backend::Volume(volume) = backend {
        journal
            .mutations
            .recover(&permguard_host::restore::Restores(
                &permguard_host::restore::VolumeRestore(volume),
            ))
            .map_err(anyhow::Error::msg)
            .context("recovering the restore a crash left open")?;
        // And a removal of a space a crash stopped, which no Plane is there to ask about. Its
        // layouts went before the registry named it no more, so what is left is its directory.
        permguard_host::spaces::recover(
            journal.mutations.as_ref(),
            &permguard_host::spaces::VolumeSpaces::new(volume),
            &permguard_host::spaces::VolumeState {
                root: volume.root(),
                planes: &permguard_host::spaces::rules::PlaneRules::default(),
            },
            None,
        )
        .map_err(anyhow::Error::msg)
        .context("recovering the removal of a space a crash left open")?;
    }
    Ok(journal)
}

/// Records in the trail that this identity was provisioned, when no record says so yet.
pub(super) fn provisioning_recorded(
    audit_engine: &Engine,
    host_identity: &Identity,
    provisioned: bool,
) -> Result<()> {
    // The provisioning is recorded by the start that provisions, or, when that start was
    // refused before it could record it, by the next one: a Host identity never goes without
    // its record (BUG-0084). An identity a reset provisioned is recorded by the reset, under
    // `host:<host_id>`; a trail whose older part retention deleted is not second-guessed.
    let host_id = host_identity.host_id().hyphenated();
    let reset_target = format!("host:{host_id}");
    let unrecorded = !provisioned
        && audit_engine
            .holds(
                permguard_host::audit::Class::Security,
                permguard_host::audit::HOST,
                &[
                    (
                        permguard_host::identity::AUDIT_PROVISIONED,
                        host_id.as_str(),
                    ),
                    (
                        permguard_host::identity::reset::AUDIT_RESET,
                        reset_target.as_str(),
                    ),
                ],
            )
            .map_err(|error| anyhow::anyhow!("{error}"))
            .context("reading the record of the identity's provisioning")?
            == Some(false);
    if unrecorded {
        tracing::warn!(
            event.name = "host.identity_provisioning_recorded_late",
            component = "host",
            "the Host identity had no provisioning record: a start refused after it provisioned \
             the identity; recorded now"
        );
    }
    if provisioned || unrecorded {
        audit_engine
            .append(
                &permguard_core::AuditEvent::new(
                    permguard_host::identity::AUDIT_PROVISIONED,
                    permguard_core::Subject::System("host"),
                )
                .on(&host_identity.host_id().hyphenated()),
                None,
            )
            .map_err(|error| anyhow::anyhow!("{error}"))
            .context("recording the identity's provisioning")?;
    }
    Ok(())
}

/// Records in the trail what the identity's custody did at this start: its keys sealed in place or
/// rewrapped.
pub(super) fn custody_recorded(
    audit_engine: &Engine,
    host_identity: &Identity,
    identity_custody: &Prepared,
    time: &TimeGuard,
) {
    for (kind, slots) in [
        (
            permguard_host::keys::record::Kind::Sealed,
            &identity_custody.sealed,
        ),
        (
            permguard_host::keys::record::Kind::Rewrapped,
            &identity_custody.rewrapped,
        ),
    ] {
        for slot in slots {
            permguard_host::keys::ring::Recorder::record(
                audit_engine,
                permguard_host_core::rings::HOST_IDENTITY,
                &permguard_host::keys::record::Entry {
                    seq: 0,
                    kind,
                    kid: format!("{}:epoch-{slot}", permguard_host_core::rings::HOST_IDENTITY),
                    epoch: host_identity.epoch(),
                    at: time.now_secs(),
                    operation_id: None,
                    reason: None,
                    jwk: None,
                    compromised_at: None,
                },
            );
        }
    }
}
