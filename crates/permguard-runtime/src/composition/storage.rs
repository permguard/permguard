// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The second phase of a start: where this Host keeps its state. On files, the volume, claimed for
//! this process alone and judged before anything opens on it; else the backend it shares with its
//! other instances. Over it stand the Host's one clock and its single jobs, and beside it the
//! secrets its connections need.
//!
//! What it answers holds the claim or the connections until it is dropped.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use permguard_core::objectives::Objectives;
use permguard_core::planes::settings::EgressProxyPassword;
use permguard_core::volume::VolumeConfig;
use permguard_core::{Config, SecretStore};
use permguard_host::backend::Shared;
use permguard_host::composition::{Backend, Declaration};
use permguard_host::credential::HostedSpace;
use permguard_host::jobs::Jobs;
use permguard_host::time::TimeGuard;
use permguard_host_core::storage::gate;
use permguard_host_core::storage::qualify::Standing;
use permguard_host_core::storage::quota::Quota;
use permguard_host_core::storage::volume::Volume;

use super::{Composition, named_by_file};

/// The storage of a Host, open. Its fields go in the reverse of the order they were acquired in.
pub(super) struct OpenedStorage {
    /// The configuration, with what this phase found reported in it.
    pub(super) config: Config,
    /// The service objectives, judged under the profile.
    pub(super) objectives: Objectives,
    /// Who runs the single jobs (WP-28.2).
    pub(super) jobs: Jobs,
    /// The Host's one time service, over the mark the backend keeps.
    pub(super) time: Arc<TimeGuard>,
    pub(super) backend: HostBackend,
    /// What the Authority Plane presents to its egress proxy, when it names one.
    pub(super) egress_proxy_password: Option<Arc<EgressProxyPassword>>,
    /// The store the configuration names; the composition's own is used without it.
    resolved_secrets: Option<Box<dyn SecretStore>>,
}

/// Where the Host keeps its state: one of the two, for as long as it runs.
pub(super) enum HostBackend {
    Files(ClaimedVolume),
    Shared(Box<Shared>),
}

/// The volume this process claimed, and what was judged of it.
pub(super) struct ClaimedVolume {
    /// Its writes charged to its quota.
    _charged: gate::Installed,
    pub(super) quota: Quota,
    pub(super) standing: Standing,
    pub(super) volume: Volume,
}

impl HostBackend {
    /// The same as every store opens over it.
    pub(super) fn open(&self) -> Backend<'_> {
        match self {
            Self::Files(claimed) => Backend::Volume(&claimed.volume),
            Self::Shared(shared) => Backend::Shared(shared),
        }
    }

    pub(super) fn claimed(&self) -> Option<&ClaimedVolume> {
        match self {
            Self::Files(claimed) => Some(claimed),
            Self::Shared(_) => None,
        }
    }

    pub(super) fn shared(&self) -> Option<&Shared> {
        match self {
            Self::Files(_) => None,
            Self::Shared(shared) => Some(shared),
        }
    }
}

impl OpenedStorage {
    /// The secrets of this start: the store its configuration names, else the one `composition`
    /// was given.
    pub(super) fn secrets<'a>(
        &'a self,
        composition: &'a Composition,
    ) -> Option<&'a dyn SecretStore> {
        self.resolved_secrets
            .as_deref()
            .or(composition.secrets.as_deref())
    }
}

impl Composition {
    /// Opens the storage `config`, read from `config_file`, names, and reports in the configuration
    /// what it found: the qualification of the volume, the backups' recovery key and the
    /// objectives, judged against what each Plane states.
    pub(super) fn open_storage(
        &self,
        config: &Config,
        config_file: &Path,
    ) -> Result<OpenedStorage> {
        let settings = self
            .load(config_file)?
            .volume()
            .with_context(|| format!("in the configuration file {}", config_file.display()))?;
        // On files: the volume is claimed before anything writes to it — the provisioner, the
        // stores — and held until this returns: a second process on the same mount fails here
        // instead of writing beside this one. On the shared backend there is no volume: what
        // follows that judges one is the file backend's own.
        let on_files = config
            .storage_backend()
            .has_volume()
            .then(|| self.claim_volume(config, &settings))
            .transpose()?;
        let config = match &on_files {
            Some((claimed, _)) => {
                config
                    .clone()
                    .with_storage_report(permguard_core::volume::StorageReport {
                        qualification: claimed.standing.as_str().to_owned(),
                        evidence: claimed.standing.evidence().map(str::to_owned),
                    })
            }
            None => config.clone(),
        };

        if let Some(provisioner) = &self.provisioner {
            let planes: Vec<HostedSpace> = self
                .plane_configs(&config)
                .into_iter()
                .map(|(_, space, config)| HostedSpace { space, config })
                .collect();
            provisioner(&config, &planes).with_context(|| {
                format!("preparing the volume at {}", config.working_dir().display())
            })?;
        }
        validated(&config, config_file)?;

        // The store is built first: everything that needs a secret needs it to exist, the
        // key-encryption key of the `file` custody included (WP-3.2).
        let resolved_secrets = self.secrets_for(&config)?;
        let secrets = resolved_secrets.as_deref().or(self.secrets.as_deref());
        // The password of the Authority Plane's egress proxy (`req4-egress-proxy-otlp-tls.md`
        // Part 2, Credentials): resolved here, once, from the store the storage's passwords come
        // from, and handed to the Plane below as what it reads, never the store; a reference that
        // does not resolve refuses the start.
        let egress_proxy_password =
            permguard_core::planes::settings::authority_egress_proxy_password(&config, secrets)?
                .map(Arc::new);
        // The shared backend opened, once the secrets its connections need resolve: every store
        // of the Host below comes from it, and the time service from the mark it keeps.
        let (backend, time) = match on_files {
            Some((claimed, time)) => (HostBackend::Files(claimed), time),
            None => {
                let (shared, time) = self.open_shared(&config, secrets)?;
                (HostBackend::Shared(Box::new(shared)), time)
            }
        };
        // The single jobs (WP-28.2): on a volume this process runs them all; on the shared
        // backend the holder of each job's lease does.
        let jobs = backend
            .shared()
            .and_then(Shared::handle::<Jobs>)
            .map_or_else(Jobs::on_volume, |jobs| Jobs::clone(&jobs));
        let config = with_backup_policy(config, secrets)?;
        // The service objectives (TS-5): bounded whatever the profile; from `production` every one
        // declared and consistent with the subsystem bounds that act on it.
        let objectives = self
            .load(config_file)?
            .objectives()
            .with_context(|| format!("in the configuration file {}", config_file.display()))?;
        let validation = objectives_checked(
            &config,
            &self.declared_by_space(&config),
            &objectives,
            &settings,
        )?;
        let config = config.with_objectives_report(objectives.report(validation));

        Ok(OpenedStorage {
            config,
            objectives,
            jobs,
            time,
            backend,
            egress_proxy_password,
            resolved_secrets,
        })
    }

    /// The volume of `config`, claimed for this process and judged.
    fn claim_volume(
        &self,
        config: &Config,
        settings: &VolumeConfig,
    ) -> Result<(ClaimedVolume, Arc<TimeGuard>)> {
        let volume = Volume::claim(config.working_dir(), config.assurance().profile())
            .with_context(|| {
                format!("claiming the volume at {}", config.working_dir().display())
            })?;
        tracing::info!(
            event.name = "volume.claimed",
            volume_id = %volume.id_hex(),
            generation = volume.generation(),
            "this process holds the volume"
        );
        let (time, standing, quota, charged) = self.judged_volume(config, &volume, settings)?;
        Ok((
            ClaimedVolume {
                _charged: charged,
                quota,
                standing,
                volume,
            },
            time,
        ))
    }

    /// What the file backend judges of the volume it claimed before anything opens on it: a
    /// restore it must not serve, the clock's high-water mark it keeps, the filesystem's probe
    /// and the tuple's qualification, the Host's quota, and the layouts this build reads.
    fn judged_volume(
        &self,
        config: &Config,
        volume: &permguard_host_core::storage::volume::Volume,
        storage: &permguard_core::volume::VolumeConfig,
    ) -> Result<(
        Arc<permguard_host::time::TimeGuard>,
        permguard_host_core::storage::qualify::Standing,
        permguard_host_core::storage::quota::Quota,
        gate::Installed,
    )> {
        // A volume restored for forensics is never served, nor one a `clone` run left under way
        // (D-1166); another restore is logged (WP-7.9).
        if let Some(reason) = permguard_host::restore::serving_refused(volume)
            .with_context(|| format!("reading the restore of {}", config.working_dir().display()))?
        {
            bail!("{reason}");
        }
        if let Some(restored) = permguard_host::restore::marked(volume)
            .with_context(|| format!("reading the restore of {}", config.working_dir().display()))?
        {
            tracing::info!(
                event.name = "volume.restored",
                mode = restored.mode.as_str(),
                generation = restored.generation,
                "this volume was restored: every remote task opens its session for a fresh lease"
            );
        }

        // The Host's one time service (WP-2.12), opened against the high-water mark the volume
        // keeps: a clock set back across a restart is in anomaly from here on.
        let mark = permguard_host::time::files::FileClockMark::open(volume).with_context(|| {
            format!(
                "opening the clock's high-water mark on {}",
                volume.host().path().display()
            )
        })?;
        let time = time_guard(config, Arc::new(mark)).with_context(|| {
            format!(
                "opening the clock's high-water mark on {}",
                volume.host().path().display()
            )
        })?;

        // The filesystem prerequisites probed and the volume's tuple qualified (WP-1.3, TS-5): a
        // failed probe is refused under every profile, an unqualified, incomplete or stale record
        // from `production`. Discovery publishes the qualification and its evidence id only.
        let standing = qualify_volume(volume, storage, config.assurance().profile(), time.now())
            .with_context(|| {
                format!(
                    "qualifying the volume at {} for the `{}` profile",
                    config.working_dir().display(),
                    config.assurance().profile()
                )
            })?;

        // The Host's quota and emergency floor (BUG-0062): the volume measured now when the Host has
        // a quota, and judged by a pass once the Host serves.
        let host_quota = crate::storage_quota::for_volume(volume, storage).with_context(|| {
            format!(
                "opening the storage quota of the volume at {}",
                config.working_dir().display()
            )
        })?;
        // Every write of this volume through the storage primitives is charged to it from here
        // on, whichever crate writes (BUG-0062).
        let charged = gate::install(volume.root(), host_quota.clone());

        // No layout this build does not read is served at all (WP-1.9): the rings' own, which
        // this build lays out (WP-3.1), and those of the Planes it runs, each at the one version
        // it reads, and no other subsystem.
        let mut layouts = permguard_host::keys::home::layouts();
        layouts.extend(
            self.plane_declarations
                .iter()
                .filter_map(|declare| declare(config))
                .flat_map(|(_, _, declaration)| declaration.own_layouts().to_vec()),
        );
        permguard_host_core::storage::layout::check_servable(volume, &layouts).with_context(
            || format!("checking the layouts on {}", config.working_dir().display()),
        )?;
        Ok((time, standing, host_quota, charged))
    }

    /// The backend this Host shares with its other instances, never one a restore keeps from being
    /// served, and the time service over the mark it keeps.
    fn open_shared(
        &self,
        config: &Config,
        secrets: Option<&dyn SecretStore>,
    ) -> Result<(Shared, Arc<TimeGuard>)> {
        let open = self
            .shared_backend
            .as_ref()
            .context("this build registered no adapter for the shared backend")?;
        let shared = open(config, secrets).with_context(|| {
            format!(
                "opening the `{}` storage backend",
                config.storage_backend().as_str()
            )
        })?;
        // A shared backend restored for forensics is never served, nor one a `clone` run left
        // under way, as a volume is not (`req1-iam-community.md` Restore and clone; D-1166).
        if let Some(reason) = permguard_host::restore::refused_start(shared.restore.as_ref())
            .map_err(anyhow::Error::msg)
            .context("reading the restore of the shared backend")?
        {
            bail!("the `{}` backend: {reason}", shared.backend);
        }
        let marker = shared
            .restore
            .load()
            .map_err(anyhow::Error::msg)
            .context("reading the restore of the shared backend")?;
        if let Some(marker) = &marker {
            tracing::info!(
                event.name = "volume.restored",
                mode = marker.mode.as_str(),
                generation = marker.generation,
                "this backend was restored: every remote task opens its session for a fresh lease"
            );
        }
        let time = time_guard(config, Arc::clone(&shared.clock_mark))
            .context("opening the clock's high-water mark in the database")?;
        Ok((shared, time))
    }
}

/// A value refused from the file is named by its key there, as at load (BUG-0121): the merged
/// settings say which layer wrote each one, so one the environment or the command line set keeps
/// its own name (BUG-0379).
fn validated(config: &Config, config_file: &Path) -> Result<()> {
    config
        .validate()
        .map_err(|error| {
            let from_file: Vec<(String, String)> = config
                .supplied_settings()
                .filter(|(_, _, origin)| *origin == permguard_core::config::SettingOrigin::File)
                .map(|(key, value, _)| (key.to_owned(), value.to_owned()))
                .collect();
            named_by_file(error, Some(config_file), &from_file, &[], &[])
        })
        .with_context(|| {
            format!(
                "validating the configuration loaded from {}",
                config_file.display()
            )
        })
}

/// The backups' recovery key (TS-5): resolved, its id its fingerprint, which every snapshot
/// manifest binds from here on; from `production` the whole backup policy is declared. On a volume
/// and on `postgresql-s3` alike, whose backups bind it the same way (One semantics on both
/// backends).
fn with_backup_policy(config: Config, secrets: Option<&dyn SecretStore>) -> Result<Config> {
    let recovery_key_id = permguard_offline::volume::recovery_key_id_from(&config, secrets)
        .context("resolving the backups' recovery key")?;
    let shortfalls =
        permguard_offline::volume::backup_policy_shortfalls(&config, recovery_key_id.as_deref());
    if !shortfalls.is_empty() {
        if config
            .assurance()
            .profile()
            .at_least(permguard_core::assurance::AssuranceProfile::Production)
        {
            bail!(
                "{}: from the `{}` profile every backup is encrypted under a recovery key and \
                 kept under a tested retention and destruction policy; declare {}",
                permguard_core::codes::storage::BACKUP_POLICY_INCOMPLETE,
                config.assurance().profile(),
                shortfalls.join(", ")
            );
        }
        tracing::warn!(
            event.name = "host.backup_policy_incomplete",
            code = permguard_core::codes::storage::BACKUP_POLICY_INCOMPLETE,
            missing = %shortfalls.join(", "),
            "accepted under `development`, refused from `production`"
        );
    }
    Ok(match recovery_key_id {
        Some(id) => config.with_backup_recovery_key_id(id),
        None => config,
    })
}

/// The Host's one time service over `mark`, the high-water mark its backend keeps.
fn time_guard(
    config: &Config,
    mark: Arc<dyn permguard_host::time::ClockMark>,
) -> Result<Arc<permguard_host::time::TimeGuard>> {
    Ok(Arc::new(permguard_host::time::TimeGuard::open(
        mark,
        Arc::new(permguard_host::time::SystemClock),
        Arc::new(permguard_host::time::SystemMonotonic::new()),
        config.time_max_clock_skew(),
    )?))
}

/// Probes the filesystem under the volume's `host/state` and qualifies its tuple for `profile`
/// (WP-1.3, TS-5) at `now`, the Host's guarded time, logging what was found; the refusal carries
/// the reason's registered code.
fn qualify_volume(
    volume: &permguard_host_core::storage::volume::Volume,
    storage: &permguard_core::volume::VolumeConfig,
    profile: permguard_core::assurance::AssuranceProfile,
    now: i64,
) -> Result<permguard_host_core::storage::qualify::Standing> {
    use permguard_host_core::storage::{probe, qualify};

    let state = volume
        .host()
        .subdir("state", true)
        .context("opening the state directory the probe works in")?;
    let report = probe::probe(
        &state,
        &probe::Request {
            floors: storage.floors,
            reserve_bytes: 0,
        },
    )?;
    let tuple = qualify::running_tuple(&report.identity, storage);
    let standing = qualify::qualify(&report.identity, storage, profile, now)?;
    tracing::info!(
        event.name = "volume.qualified",
        qualification = standing.as_str(),
        evidence = standing.evidence().unwrap_or(""),
        storage_class = %tuple.storage_class,
        driver = %tuple.driver,
        filesystem = %tuple.filesystem,
        version = %tuple.version,
        device = %report.identity.device,
        "the volume passed the probe"
    );
    if !matches!(standing, qualify::Standing::Qualified { .. }) {
        tracing::warn!(
            event.name = "volume.unqualified",
            code = permguard_core::codes::storage::UNQUALIFIED,
            qualification = standing.as_str(),
            "the volume is not qualified: accepted below `production`, or under its published \
             compatibility mode, and never under `regulated`"
        );
    }
    Ok(standing)
}

/// The service objectives judged under the profile (TS-5): missing or inconsistent ones refused
/// from `production`, reported below. Answers the validation state discovery publishes.
fn objectives_checked(
    config: &Config,
    declared: &[(Declaration, &Config)],
    objectives: &permguard_core::objectives::Objectives,
    storage: &permguard_core::volume::VolumeConfig,
) -> Result<&'static str> {
    use permguard_core::codes::storage as codes;

    // What each member mirrors of its coordinator, and the spool of each Plane: the one that
    // alarms last, none at all before any, is the one an objective may find too late.
    let alarms_after = declared
        .iter()
        .filter(|(declaration, config)| {
            declaration.takes_part_as(permguard_host::membership::record::Role::Member)
                && config.mirrors_enabled()
        })
        .map(|(_, config)| config.mirrors_stale_after())
        .reduce(|one, other| Some(one?.max(other?)));
    let limits = permguard_core::objectives::Limits {
        mirrors_stale_after: alarms_after,
        decision_spool_age: declared
            .iter()
            .filter_map(|(declaration, _)| Some(declaration.spool()?.age))
            .max(),
        audit_ship_max_lag: config.audit_ship_max_lag(),
        audit_ship_interval: config.audit_ship_interval(),
        backup_retention: config.backup_retention(),
        host_quota_bytes: storage.quotas.host.bytes,
        ship_linger: Some(config.ship_linger()),
    };
    let missing = objectives.missing();
    let inconsistent = objectives.inconsistencies(&limits);
    let production = config
        .assurance()
        .profile()
        .at_least(permguard_core::assurance::AssuranceProfile::Production);
    if production && !missing.is_empty() {
        bail!(
            "{}: from the `{}` profile every service objective is declared; add {} to \
             `objectives`",
            codes::OBJECTIVES_INCOMPLETE,
            config.assurance().profile(),
            missing.join(", ")
        );
    }
    if production && !inconsistent.is_empty() {
        bail!(
            "{}: {}",
            codes::OBJECTIVES_INCONSISTENT,
            inconsistent.join("; ")
        );
    }
    if !missing.is_empty() {
        tracing::warn!(
            event.name = "host.objectives_incomplete",
            code = codes::OBJECTIVES_INCOMPLETE,
            missing = %missing.join(", "),
            "accepted under `development`, refused from `production`"
        );
    }
    for found in &inconsistent {
        tracing::warn!(
            event.name = "host.objectives_inconsistent",
            code = codes::OBJECTIVES_INCONSISTENT,
            detail = %found,
            "accepted under `development`, refused from `production`"
        );
    }
    Ok(if missing.is_empty() && inconsistent.is_empty() {
        "validated"
    } else {
        "incomplete"
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Weak;

    use super::super::testing::TestHost;
    use super::*;

    fn opened(host: &TestHost, composition: &Composition) -> Result<OpenedStorage> {
        let config = host.config(composition, &[]);
        composition.open_storage(&config, &host.file())
    }

    /// ISO-014: the storage of a Host is its own while it is open, and is given back when it is
    /// dropped: the claim on the volume and the clock over it.
    #[test]
    fn iso_014_a_storage_dropped_gives_back_the_claim_and_the_clock() {
        let host = TestHost::new("storage-opens");
        let composition = host.composition();

        let storage = opened(&host, &composition).expect("opens");

        let held = host.claimed().expect_err("claimed twice");
        assert!(format!("{held:#}").contains("LOCK is held"), "{held:#}");
        assert!(gate::scope_for(&host.volume()).is_some(), "not charged");
        assert_eq!(
            host.open_files().is_empty(),
            !cfg!(any(target_os = "linux", target_os = "macos")),
            "the files of a process are named on Linux and macOS"
        );
        let clock = Arc::downgrade(&storage.time);
        drop(storage);
        assert!(
            gate::scope_for(&host.volume()).is_none(),
            "still charged to the quota of a start that ended"
        );
        assert_eq!(Weak::strong_count(&clock), 0, "the clock is still held");
        assert_eq!(host.open_files(), [""; 0]);
        host.claimed().expect("the claim is given back");
        opened(&host, &composition).expect("opens again in the same process");
    }

    /// ISO-014: each refusal after the claim gives it back, and the same process opens the storage
    /// next.
    #[test]
    fn iso_014_a_storage_that_does_not_open_gives_back_the_claim() {
        let host = TestHost::new("storage-refuses");
        let refusals = [
            (
                "preparing the volume",
                host.composition()
                    .with_provisioner(|_, _| bail!("no material")),
            ),
            (
                "its secrets are not read",
                host.composition()
                    .with_secrets_factory(|_| bail!("its secrets are not read")),
            ),
        ];
        for (why, refusing) in refusals {
            let refused = opened(&host, &refusing).err().expect("refused");
            assert!(format!("{refused:#}").contains(why), "{refused:#}");
            assert!(
                gate::scope_for(&host.volume()).is_none(),
                "{why}: still charged to the quota of a start that failed"
            );
            assert_eq!(host.open_files(), [""; 0], "{why}");
            host.claimed().expect("the claim is given back");
        }

        opened(&host, &host.composition()).expect("the next start");
    }

    /// Several Data Planes of one Host (`req1-iam-community.md` Host): the objectives are judged
    /// against what each entry of the list states, the staleness it alarms at and the age of its
    /// spool, and never against the Host's own configuration, which holds none of them.
    #[test]
    fn the_objectives_are_judged_against_each_entry_of_a_list() {
        use permguard_core::config::{
            SETTING_LOG_SPOOL_AGE, SETTING_MIRRORS_ENABLED, SETTING_MIRRORS_STALE_AFTER,
        };

        let host = TestHost::new("storage-objectives");
        host.stating(
            "objectives:\n  data_loss: 1h\n  recovery_time: 4h\n  max_volume_size: 100G\n  \
             membership_offline_grace: 72h\n  mirror_staleness: 15m\n  evidence_shipping_lag: 1h\n  \
             spool_headroom: 20%\n  audit_ingestion_lag: 3h\n  audit_acknowledgement_lag: 3h\n  \
             audit_silence: 3h\n  backup_interval: 24h\n  restore_test_interval: 7d\n  \
             key_recovery_owner: security-operations\noperations:\n  backup:\n    retention: 30d\n\
             storage:\n  quotas:\n    host:\n      bytes: 50G\n",
        );
        let composition = host.composition().with_plane_declaration(|config| {
            let declaration = Declaration::new("data")
                .task(
                    &permguard_host::membership::contracts::POLICY_MIRROR,
                    permguard_host::membership::record::ContractRole::Consumer,
                )
                .spools(permguard_host::composition::Spool {
                    gauge: permguard_core::metrics::Metric::gauge("demo_spool_bytes", "Held."),
                    bytes: config.log_spool_bytes(),
                    age: config.log_spool_age(),
                });
            Some(("data", true, declaration))
        });
        let entry = |stale_after: &str, spool_age: &str| {
            Config::from_layers(
                permguard_core::BuildSettings::new("9.9.9", "2026", "Test Holder"),
                [
                    SETTING_MIRRORS_ENABLED,
                    SETTING_MIRRORS_STALE_AFTER,
                    SETTING_LOG_SPOOL_AGE,
                ],
                permguard_core::Layers::new().with_environment(vec![
                    (SETTING_MIRRORS_ENABLED.to_owned(), "true".to_owned()),
                    (
                        SETTING_MIRRORS_STALE_AFTER.to_owned(),
                        stale_after.to_owned(),
                    ),
                    (SETTING_LOG_SPOOL_AGE.to_owned(), spool_age.to_owned()),
                ]),
            )
            .expect("the configuration of an entry")
        };
        let validation = |entries: Vec<Config>| {
            let config = host
                .config(&composition, &[])
                .with_plane_instances("data", entries);
            let storage = composition
                .open_storage(&config, &host.file())
                .expect("opens");
            let report = storage.config.objectives_report().expect("reported");
            report.validation.clone()
        };

        assert_eq!(
            validation(vec![entry("12m", "48m"), entry("5m", "30m")]),
            "validated"
        );
        assert_eq!(
            validation(vec![entry("12m", "48m"), entry("13m", "30m")]),
            "incomplete",
            "the second alarms past the margin of `mirror_staleness`"
        );
        assert_eq!(
            validation(vec![entry("12m", "49m"), entry("5m", "30m")]),
            "incomplete",
            "the spool of the first ages past the margin of `evidence_shipping_lag`"
        );
        assert_eq!(
            validation(vec![entry("12m", "48m"), entry("0s", "30m")]),
            "incomplete",
            "the second alarms on no stale mirror"
        );
    }
}
