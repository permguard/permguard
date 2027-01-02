// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The offline commands on the `postgresql-s3` backend (iteration 03, WP-28.1): the stores a
//! stopped server keeps in its database and its bucket, opened from its configuration.
//!
//! The backend's adapter is the official binary's (`shared-backend`): a program that embeds the
//! command line as a library, Permguard Admin, links none and is told so.

use std::path::Path;

#[cfg(feature = "shared-backend")]
use permguard_core::identifier::{HostId, Uuid};
#[cfg(feature = "shared-backend")]
use permguard_host_postgres_s3::Owner;

#[cfg(feature = "shared-backend")]
use crate::backend::OWNERS;
use crate::failure::Failure;

/// The shared backend `config` names, opened, its schema the build's, for an offline command that
/// writes the Host it keeps; `config` is [`shared_config`]'s. A Host restored for forensics is refused: no offline command writes it, as none writes a forensic
/// volume; and so is one a `clone` run left under way, which only `restore run` completes
/// (D-1166).
pub(crate) fn open(
    config: &permguard_core::Config,
) -> Result<permguard_host::backend::Shared, Failure> {
    let shared = opened(config)?;
    let marker = shared
        .restore
        .load()
        .map_err(|error| Failure::unavailable(format!("reading the restore marker: {error}")))?;
    if marker.is_some_and(|marker| marker.mode == permguard_host::restore::Mode::Forensic) {
        return Err(forensic(shared.backend));
    }
    // The forensic refusal named above, only a `clone` run under way is left.
    if let Some(reason) = permguard_host::restore::refused_start(shared.restore.as_ref())
        .map_err(|error| Failure::unavailable(format!("reading the restore marker: {error}")))?
    {
        return Err(Failure::usage(format!(
            "the `{}` backend: {reason}; nothing is written to it",
            shared.backend
        )));
    }
    Ok(shared)
}

/// The refusal of an offline command that writes a Host restored for forensics on `backend`.
fn forensic(backend: &str) -> Failure {
    Failure::usage(format!(
        "the `{backend}` backend was restored for forensics: it is never served, and nothing is \
         written to it; read it with the offline tools"
    ))
}

#[cfg(feature = "shared-backend")]
fn opened(config: &permguard_core::Config) -> Result<permguard_host::backend::Shared, Failure> {
    let served = served(config)?;
    let secrets = permguard_offline::factories::secret_store_for(config)
        .map_err(|error| Failure::usage(format!("the secret store: {error:#}")))?;
    permguard_host_postgres_s3::connect(config, secrets.as_deref(), &served)
        .and_then(|connected| permguard_host_postgres_s3::shared(&connected, &served))
        .map_err(|error| {
            Failure::unavailable(format!(
                "opening the `{}` storage backend: {error:#}",
                config.storage_backend().as_str()
            ))
        })
}

/// The owners of what the server of `config` serves, of those the command line links: the tables
/// its start checks are the ones an offline command does.
///
/// Refused, before anything is connected to, when the configuration does not name its Planes: a
/// server serves then every Plane its binary carries, and the command line, which carries them all,
/// cannot tell which those are.
#[cfg(feature = "shared-backend")]
fn served(config: &permguard_core::Config) -> Result<Vec<Owner>, Failure> {
    use permguard_core::config::SETTING_RUNTIME_PLANES;

    if config.setting(SETTING_RUNTIME_PLANES).is_none() {
        return Err(Failure::usage(format!(
            "the configuration does not name the Planes its server runs, and the `{}` backend \
             keeps the tables of those alone: name them in `runtime.planes`, as in `runtime: \
             {{ planes: [control] }}`",
            config.storage_backend().as_str()
        )));
    }
    permguard_host_postgres_s3::served(config, OWNERS)
        .map_err(|error| Failure::usage(format!("{error:#}")))
}

/// The names `runtime.planes` gives in `config` that are no Plane this command line knows. One is a
/// Plane of another product, whose tables its own command keeps, or a name misspelt: a server would
/// say which at its start, and an offline command says it read nothing of it.
fn planes_not_known(config: &permguard_core::Config) -> Vec<String> {
    let named = config
        .setting(permguard_core::config::SETTING_RUNTIME_PLANES)
        .unwrap_or_default();
    let known = |name: &str| {
        let mut planes = config.planes().iter();
        planes.any(|plane| plane.id().as_str() == name)
    };
    named
        .split(',')
        .map(str::trim)
        .filter(|name| !name.is_empty() && !known(name))
        .map(str::to_owned)
        .collect()
}

/// Warns of [`planes_not_known`], so a refusal that follows is read beside it.
fn warn_of_planes_not_known(config: &permguard_core::Config) {
    let names = planes_not_known(config);
    if !names.is_empty() {
        crate::trace::warn(format!(
            "`runtime.planes` names `{}`, which this command line does not know: nothing of it is \
             read or changed; it is a Plane of another product, or a name misspelt",
            names.join("`, `")
        ));
    }
}

/// An offline command's answer, with [`planes_not_known`] beside it when it read `runtime.planes`.
#[derive(Debug, serde::Serialize)]
pub(crate) struct Answered<R> {
    #[serde(flatten)]
    report: R,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    planes_not_known: Vec<String>,
}

/// `report` as the command that read `config` answers it; `None` for a command on a volume, which
/// reads no Plane's name.
pub(crate) fn answered<R>(report: R, config: Option<&permguard_core::Config>) -> Answered<R> {
    Answered {
        report,
        planes_not_known: config.map(planes_not_known).unwrap_or_default(),
    }
}

impl<R> Answered<R> {
    pub(crate) fn report(&self) -> &R {
        &self.report
    }
}

impl<R: crate::output::Report> crate::output::Report for Answered<R> {
    /// The warning said it already ([`warn_of_planes_not_known`]).
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        self.report.render_terminal(out)
    }
}

/// Refuses, before anything is connected to, the command of `plane`, named `name`, when `config`
/// does not serve it: the backend it names keeps nothing of that Plane to act on.
#[cfg(feature = "shared-backend")]
pub(crate) fn serves(
    config: &permguard_core::Config,
    plane: &str,
    name: &str,
) -> Result<(), Failure> {
    if served(config)?
        .iter()
        .any(|owner| owner.schema.scope == plane)
    {
        return Ok(());
    }
    Err(Failure::usage(format!(
        "this is done on {name}, which the configuration does not serve: name the configuration \
         of the server that does, with `{plane}` in `runtime.planes` and the Plane's section \
         beside it"
    )))
}

/// A build that links no shared backend refuses the command when it opens one ([`unsupported`]).
#[cfg(all(feature = "authority-plane", not(feature = "shared-backend")))]
pub(crate) fn serves(
    _config: &permguard_core::Config,
    _plane: &str,
    _name: &str,
) -> Result<(), Failure> {
    Ok(())
}

#[cfg(not(feature = "shared-backend"))]
fn opened(config: &permguard_core::Config) -> Result<permguard_host::backend::Shared, Failure> {
    Err(unsupported(config))
}

/// The refusal of a build that links no shared backend: Permguard Admin's, which embeds the
/// command line as a library.
#[cfg(not(feature = "shared-backend"))]
pub(crate) fn unsupported(config: &permguard_core::Config) -> Failure {
    Failure::usage(permguard_core::volume::unsupported(
        config.storage_backend(),
        "this build of the command line",
    ))
    .named(
        "conflict",
        permguard_core::codes::storage::BACKEND_UNSUPPORTED,
    )
}

/// The configuration an offline command on the shared backend reads: `--server-config`, the
/// server's own file.
pub(crate) fn config_of(server_config: Option<&Path>) -> Result<permguard_core::Config, Failure> {
    super::offline_ops::server_config_of(server_config)
}

/// Whether the server `--server-config` names keeps its state in its database and its bucket
/// rather than on a volume: `false` without `--server-config`.
pub(crate) fn keeps_no_volume(server_config: Option<&Path>) -> Result<bool, Failure> {
    match server_config {
        Some(path) => Ok(!config_of(Some(path))?.storage_backend().has_volume()),
        None => Ok(false),
    }
}

/// Refuses an offline command `what` that acts on `--volume` when the server `--server-config`
/// names keeps no volume: the directory is not where that server holds its state, so a change
/// made there would be reported and never seen by it (BUG-0347).
pub(crate) fn on_volume(server_config: Option<&Path>, what: &str) -> Result<(), Failure> {
    let Some(path) = server_config else {
        return Ok(());
    };
    let config = config_of(Some(path))?;
    if config.storage_backend().has_volume() {
        return Ok(());
    }
    Err(Failure::usage(permguard_core::volume::unsupported(
        config.storage_backend(),
        what,
    ))
    .named(
        "conflict",
        permguard_core::codes::storage::BACKEND_UNSUPPORTED,
    ))
}

/// What `migrate import` answers: the deployment the database now keeps, and each store carried.
#[derive(Debug, serde::Serialize)]
pub(crate) struct Imported {
    /// The volume's id, which the deployment keeps and the Host identity names.
    deployment: String,
    stores: Vec<ImportedStore>,
    /// What stays on the volume, each warned of.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    left: Vec<StateLeft>,
}

#[derive(Debug, serde::Serialize)]
struct ImportedStore {
    store: &'static str,
    records: usize,
}

#[derive(Debug, serde::Serialize)]
struct StateLeft {
    /// The space it is of, by its plane id; absent for the Host's own.
    #[serde(skip_serializing_if = "Option::is_none")]
    space: Option<String>,
    what: String,
}

impl crate::output::Report for Imported {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(out, "Imported into postgresql-s3")?;
        writeln!(out, "deployment  {}", self.deployment)?;
        for store in &self.stores {
            writeln!(out, "{:<22}{}", store.store, store.records)?;
        }
        Ok(())
    }
}

/// `permguard migrate import` (iteration 03, WP-28.1): the stopped volume at `volume` into the
/// `postgresql-s3` backend the server's configuration names, its working directory the volume.
pub(crate) fn import(
    volume: &Path,
    server_config: Option<&Path>,
    trace: &crate::trace::Trace,
) -> Result<Answered<Imported>, Failure> {
    let config = shared_config(
        server_config,
        "name the server's configuration on `postgresql-s3`",
    )?;
    let same = |path: &Path| std::fs::canonicalize(path).ok();
    if same(volume).is_none() || same(volume) != same(config.working_dir()) {
        return Err(Failure::usage(format!(
            "the configuration's working directory is {}, not the volume {}: on `postgresql-s3` it \
             keeps the instance's own files, those of the volume it was, and the import reads the \
             volume's Planes from it",
            config.working_dir().display(),
            volume.display()
        )));
    }
    let imported = imported(&config, volume, trace)?;
    Ok(answered(imported, Some(&config)))
}

#[cfg(feature = "shared-backend")]
fn imported(
    config: &permguard_core::Config,
    volume: &Path,
    trace: &crate::trace::Trace,
) -> Result<Imported, Failure> {
    let served = served(config)?;
    let held = super::host::claim(volume, trace)?;
    let host_id = permguard_host::identity::host_id_of(&held)
        .map_err(|error| Failure::unavailable(format!("reading the Host identity: {error}")))?
        .ok_or_else(|| {
            Failure::usage(
                "the volume holds no Host identity: a server never started on it, and there is \
                 nothing to import",
            )
        })?;
    let custodian = permguard_offline::volume::custodian(config, &held)
        .map_err(|error| Failure::usage(format!("the custody of the keys: {error:#}")))?;
    let sealer = custodian
        .sealer(host_id)
        .map_err(|error| Failure::usage(format!("the custody of the secrets: {error}")))?;
    serves_every_space_of(&held, &served)?;
    let connected = connected(config, &served)?;
    let import = permguard_host_postgres_s3::import::Import {
        config,
        volume: &held,
        connected: &connected,
        sealer: &std::sync::Arc::new(sealer),
        actions: &permguard_host::membership::registry(),
    };
    let imported =
        permguard_host_postgres_s3::import::volume(&import, &served, crate::backend::OWNERS)
            .map_err(|error| Failure::unavailable(format!("importing the volume: {error:#}")))?;
    for left in &imported.left {
        crate::trace::warn(&left.what);
    }
    trace.say(format!(
        "imported {} store(s) of the volume",
        imported.stores.len()
    ));
    Ok(Imported {
        deployment: Uuid::from_bytes(imported.deployment).to_string(),
        stores: imported
            .stores
            .into_iter()
            .map(|(store, records)| ImportedStore { store, records })
            .collect(),
        left: imported
            .left
            .into_iter()
            .map(|left| StateLeft {
                space: left.space.map(|space| space.to_string()),
                what: left.what,
            })
            .collect(),
    })
}

/// Refuses a stopped volume that holds a space of a Plane that keeps its state on the backend and
/// is not among `served`: the import makes and reads the tables of what the server runs alone, and
/// leaves no space of a Host behind without being told.
#[cfg(feature = "shared-backend")]
fn serves_every_space_of(
    volume: &permguard_host_core::storage::volume::Volume,
    served: &[Owner],
) -> Result<(), Failure> {
    use permguard_host::spaces::SpaceStore as _;

    let spaces = permguard_host::spaces::VolumeSpaces::new(volume)
        .load()
        .map(Option::unwrap_or_default)
        .map_err(|error| Failure::unavailable(format!("reading the space registry: {error}")))?;
    match crate::backend::unserved(served, &spaces) {
        // The volume's alone: beside the configuration of a backend, the command would act on the
        // space of the backend.
        Some((space, scope)) => Err(space_not_served(
            "the volume",
            &format!("--volume {}", volume.root().display()),
            ", without `--server-config`, which would name the backend's space",
            space,
            scope,
        )),
        None => Ok(()),
    }
}

/// The refusal of a command on every space of a Host, `held_by` what keeps them, for `space`, whose
/// Plane `scope` the configuration does not serve: what to do for each reason it may be so. A space
/// gone for good is removed from what `target` names, as `beside` says.
#[cfg(feature = "shared-backend")]
fn space_not_served(
    held_by: &str,
    target: &str,
    beside: &str,
    space: &permguard_host::spaces::Space,
    scope: &str,
) -> Failure {
    Failure::usage(format!(
        "{held_by} keeps the space {}, and the configuration does not serve its Plane: nothing is \
         done to some of a Host's spaces alone. Name the configuration its server starts with, \
         `{scope}` in `runtime.planes` and the Plane's section beside it, with a listener: without \
         one the Plane is dormant, and not served. When the Plane is gone for good, remove its \
         space first, `permguard host spaces remove {target} --space {}`{beside}",
        space.identifier(),
        space.plane_id()
    ))
}

#[cfg(not(feature = "shared-backend"))]
fn imported(
    config: &permguard_core::Config,
    _volume: &Path,
    _trace: &crate::trace::Trace,
) -> Result<Imported, Failure> {
    Err(unsupported(config))
}

/// What `database status`, `plan` and `migrate` answer: each owner's tables against this build's
/// versions, and what the command did.
#[derive(Debug, serde::Serialize)]
pub(crate) struct Database {
    /// `status`, `plan` or `migrate`.
    action: &'static str,
    /// Who brings the tables to this build's versions at start under the configuration.
    mode: &'static str,
    /// Whether every owner is at this build's version (`status`), its plan is clear (`plan`), or
    /// was brought to it (`migrate`).
    current: bool,
    owners: Vec<DatabaseOwner>,
    /// What this build knows the tables of and the configuration does not serve: neither read nor
    /// changed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    not_served: Vec<&'static str>,
    /// The terminal's rendering, written as the Enterprise's `migrate` writes it.
    #[serde(skip)]
    text: String,
}

#[derive(Debug, serde::Serialize)]
struct DatabaseOwner {
    /// The scope of `schema_migrations`: `host` or a Plane's id.
    owner: &'static str,
    /// Whether the schema exists and its role can use it.
    exists: bool,
    /// The version its tables are at; none before the baseline.
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<u32>,
    /// The version this build knows.
    known: u32,
    /// The versions this build has that the tables lack.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    missing: Vec<u32>,
    /// Whether another release set the tables up, which this build reads nothing of; `changed` and
    /// `newer` are then empty.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    set_up_otherwise: bool,
    /// The versions recorded with other statements than this build's.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    changed: Vec<u32>,
    /// The versions a newer build recorded.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    newer: Vec<u32>,
    /// The versions this run applied.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    applied: Vec<u32>,
}

impl Database {
    pub(crate) fn current(&self) -> bool {
        self.current
    }
}

impl crate::output::Report for Database {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        out.write_all(self.text.as_bytes())
    }
}

/// `permguard database status`, `plan` or `migrate`: the `postgresql-s3` backend's tables against
/// this build's versions, owner by owner of what the configuration serves, the Host first
/// (`1-architecture/8` The schema, by owner).
pub(crate) fn database(
    server_config: Option<&Path>,
    action: crate::args::DatabaseAction,
    trace: &crate::trace::Trace,
) -> Result<Answered<Database>, Failure> {
    let config = shared_config(
        server_config,
        "its tables are the volume's, versioned with the build",
    )?;
    let database = database_on(&config, action, trace)?;
    Ok(answered(database, Some(&config)))
}

#[cfg(feature = "shared-backend")]
fn database_on(
    config: &permguard_core::Config,
    action: crate::args::DatabaseAction,
    trace: &crate::trace::Trace,
) -> Result<Database, Failure> {
    use crate::args::DatabaseAction;
    use permguard_database::schema;

    let served = served(config)?;
    let owners = permguard_host_postgres_s3::schemas(&served);
    let not_served: Vec<&'static str> = OWNERS
        .iter()
        .map(|owner| owner.schema.scope)
        .filter(|scope| !served.iter().any(|owner| owner.schema.scope == *scope))
        .collect();
    let mode = permguard_host_postgres_s3::mode(config)
        .map_err(|error| Failure::usage(format!("{error:#}")))?;
    let backup = match &action {
        DatabaseAction::Migrate {
            no_backup: true, ..
        } if config.assurance().profile()
            != permguard_core::assurance::AssuranceProfile::Development =>
        {
            return Err(Failure::usage(format!(
                "`--no-backup` is the `development` profile's alone; this one is `{}`: take a \
                 backup of the database and name it with `--backup`",
                config.assurance().profile()
            )));
        }
        DatabaseAction::Migrate { backup, .. } => Some(backup.clone()),
        _ => None,
    };
    let secrets = permguard_offline::factories::secret_store_for(config)
        .map_err(|error| Failure::usage(format!("the secret store: {error:#}")))?;
    let database = permguard_host_postgres_s3::database(config, secrets.as_deref())
        .map_err(|error| Failure::unavailable(format!("{error:#}")))?;
    let mut applied = Vec::new();
    if let Some(backup) = &backup {
        applied =
            permguard_host_postgres_s3::tables::migrate_all(&database, &owners, backup.as_deref())
                .map_err(|error| {
                    Failure::not_passed(
                        format!("nothing was migrated: {error:#}"),
                        "database_blocked",
                    )
                })?;
        for (owner, versions) in applied.iter().filter(|(_, versions)| !versions.is_empty()) {
            trace.say(format!("{owner}: applied {versions:?}"));
        }
    }
    let statuses = permguard_host_postgres_s3::tables::statuses(&database, &owners)
        .map_err(|error| Failure::unavailable(format!("{error:#}")))?;
    let mut text = Vec::new();
    let mut current = true;
    let write =
        |text: &mut Vec<u8>, status: &schema::Status, plan: bool| -> std::io::Result<bool> {
            if plan {
                schema::write_plan(text, status, permguard_host_postgres_s3::tables::COMMAND)
            } else {
                std::io::Write::write_fmt(text, format_args!("{}\n", status.label()))?;
                schema::write_status(text, status)
            }
        };
    let plan = matches!(action, DatabaseAction::Plan);
    for status in &statuses {
        current &= write(&mut text, status, plan)
            .map_err(|error| Failure::internal(format!("writing the report: {error}")))?;
    }
    // A plan's text is the statements, so what is no statement is a comment.
    let comment = if plan { "-- " } else { "" };
    for scope in &not_served {
        std::io::Write::write_fmt(
            &mut text,
            format_args!(
                "{comment}`{scope}` tables: not served by this configuration, neither read nor \
                 changed\n"
            ),
        )
        .map_err(|error| Failure::internal(format!("writing the report: {error}")))?;
    }
    let owners = statuses
        .iter()
        .map(|status| DatabaseOwner {
            owner: status.scope,
            exists: status.exists,
            version: status.current(),
            known: status.known,
            missing: status.pending.iter().map(|step| step.version).collect(),
            set_up_otherwise: status.set_up_otherwise,
            changed: status.changed.clone(),
            newer: status.unknown.clone(),
            applied: applied
                .iter()
                .find(|(owner, _)| *owner == status.scope)
                .map(|(_, versions)| versions.clone())
                .unwrap_or_default(),
        })
        .collect();
    Ok(Database {
        action: match action {
            DatabaseAction::Status => "status",
            DatabaseAction::Plan => "plan",
            DatabaseAction::Migrate { .. } => "migrate",
        },
        mode: mode.as_str(),
        current,
        owners,
        not_served,
        text: String::from_utf8_lossy(&text).into_owned(),
    })
}

#[cfg(not(feature = "shared-backend"))]
fn database_on(
    config: &permguard_core::Config,
    _action: crate::args::DatabaseAction,
    _trace: &crate::trace::Trace,
) -> Result<Database, Failure> {
    Err(unsupported(config))
}

/// The configuration of an offline command on the shared backend: `--server-config`, refused when
/// it keeps its state on a volume, where `on_files` says what to do instead. A command reads it
/// once, and first: the names of `runtime.planes` it does not know are warned of here.
pub(crate) fn shared_config(
    server_config: Option<&Path>,
    on_files: &str,
) -> Result<permguard_core::Config, Failure> {
    let config = config_of(server_config)?;
    if config.storage_backend().has_volume() {
        return Err(Failure::usage(format!(
            "the configuration keeps its state on a volume, `{}`: {on_files}",
            config.storage_backend().as_str()
        )));
    }
    warn_of_planes_not_known(&config);
    Ok(config)
}

/// The database and the bucket `config` names, connected, the tables of `owners` checked as a start
/// checks them.
#[cfg(feature = "shared-backend")]
fn connected(
    config: &permguard_core::Config,
    owners: &[Owner],
) -> Result<permguard_host_postgres_s3::Connected, Failure> {
    let secrets = permguard_offline::factories::secret_store_for(config)
        .map_err(|error| Failure::usage(format!("the secret store: {error:#}")))?;
    permguard_host_postgres_s3::connect(config, secrets.as_deref(), owners).map_err(|error| {
        Failure::unavailable(format!("opening the `postgresql-s3` backend: {error:#}"))
    })
}

/// `permguard backup verify --server-config <file>` (`req1-iam-community.md` CL Storage backends:
/// backup as on a volume): the database and the bucket `config` names, restored from a snapshot,
/// against the manifest of the backup it was taken in. The outer error is the command's own, the
/// inner one the verification's refusal.
#[cfg(feature = "shared-backend")]
pub(crate) fn backup_verified(
    config: &permguard_core::Config,
    manifest: &[u8],
    bundle_manifest: &[u8],
    bundle_items: &[Vec<u8>],
    pin: &str,
) -> Result<Result<permguard_host::operations::backup::Verdict, String>, Failure> {
    let connected = connected(config, &served(config)?)?;
    // Every owner the command line links: a manifest binds every row of the database, whichever
    // Plane's, and each says which of its tables a backup does not pause.
    Ok(permguard_host_postgres_s3::backup::verify(
        &connected,
        OWNERS,
        manifest,
        bundle_manifest,
        bundle_items,
        pin,
    ))
}

#[cfg(not(feature = "shared-backend"))]
pub(crate) fn backup_verified(
    config: &permguard_core::Config,
    _manifest: &[u8],
    _bundle_manifest: &[u8],
    _bundle_items: &[Vec<u8>],
    _pin: &str,
) -> Result<Result<permguard_host::operations::backup::Verdict, String>, Failure> {
    Err(unsupported(config))
}

/// What `host audit copy` answers.
#[derive(Debug, serde::Serialize)]
pub(crate) struct AuditCopied {
    trails: usize,
    /// The directory `audit verify --directory` reads.
    directory: String,
    /// The `host.operations` keys, the JWKS `audit verify --keys` reads.
    keys: String,
}

impl crate::output::Report for AuditCopied {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        writeln!(out, "Copied {} trail(s)", self.trails)?;
        writeln!(out, "trails  {}", self.directory)?;
        writeln!(out, "keys    {}", self.keys)
    }
}

/// `permguard host audit copy --out <dir>` (iteration 03, WP-28.1, decision X101): the trails a
/// stopped server keeps on `postgresql-s3`, laid out as on files, and the keys of the ring that
/// signs their checkpoints, for the server binary's `audit verify`.
pub(crate) fn audit_copy(
    globals: &crate::args::Globals,
    server_config: Option<&Path>,
    out: &Path,
    trace: &crate::trace::Trace,
) -> Result<std::process::ExitCode, Failure> {
    let config = shared_config(
        server_config,
        "`audit verify --directory <volume>` reads its trails where they are",
    )?;
    let out = super::host::rooted_file(globals, out);
    if std::fs::symlink_metadata(&out).is_ok() {
        return Err(Failure::usage(format!(
            "{} exists: name a new directory",
            out.display()
        )));
    }
    let copied = audit_copied(&config, &out)?;
    crate::session::render(&answered(copied, Some(&config)), globals.output, trace)?;
    Ok(std::process::ExitCode::SUCCESS)
}

#[cfg(feature = "shared-backend")]
fn audit_copied(config: &permguard_core::Config, out: &Path) -> Result<AuditCopied, Failure> {
    use permguard_host_core::storage::Dir;

    let connected = connected(config, &served(config)?)?;
    let (trails, ring) = permguard_host_postgres_s3::audit(&connected);
    let written = |what: &str, error: &dyn std::fmt::Display| {
        Failure::unavailable(format!("writing {what} to {}: {error}", out.display()))
    };
    let root = Dir::create_root(out).map_err(|error| written("the copy", &error))?;
    let directory = root
        .subdir("trails", true)
        .map_err(|error| written("the trails", &error))?;
    let copied = permguard_host::audit::store::export(trails.as_ref(), &directory)
        .map_err(|error| Failure::unavailable(format!("copying the trails: {error}")))?;
    let keys = permguard_host::keys::ring::export_of(
        ring.as_ref(),
        "the database's `host.operations` ring",
    )
    .map_err(|error| {
        Failure::unavailable(format!("reading the `host.operations` keys: {error}"))
    })?;
    permguard_host_core::storage::write::replace_bytes(&root, KEYS_FILE, keys.as_bytes())
        .map_err(|error| written("the keys", &error))?;
    Ok(AuditCopied {
        trails: copied,
        directory: directory.path().display().to_string(),
        keys: root.child_path(KEYS_FILE).display().to_string(),
    })
}

#[cfg(not(feature = "shared-backend"))]
fn audit_copied(config: &permguard_core::Config, _out: &Path) -> Result<AuditCopied, Failure> {
    Err(unsupported(config))
}

/// The file the copy keeps the `host.operations` keys in, beside its trails.
#[cfg(feature = "shared-backend")]
const KEYS_FILE: &str = "host.operations.keys.json";

/// What `evidence rotate-cursor-root` answers.
#[derive(Debug, serde::Serialize)]
pub(crate) struct CursorRootRotated {
    store: String,
    /// Whether the store held a root to rotate; none issues until the next ask mints one.
    rotated: bool,
}

impl crate::output::Report for CursorRootRotated {
    fn render_terminal(&self, out: &mut dyn std::io::Write) -> std::io::Result<()> {
        if self.rotated {
            writeln!(
                out,
                "The cursor root of `{}` rotated: the previous is still accepted",
                self.store
            )
        } else {
            writeln!(
                out,
                "`{}` holds no issuing root: nothing rotated, the next ask mints one",
                self.store
            )
        }
    }
}

/// `permguard evidence rotate-cursor-root --store <store>` (iteration 03, WP-28.1, decision
/// X110), offline, the servers stopped.
pub(crate) fn rotate_cursor_root(
    globals: &crate::args::Globals,
    server_config: Option<&Path>,
    store: &str,
    trace: &crate::trace::Trace,
) -> Result<std::process::ExitCode, Failure> {
    let config = shared_config(
        server_config,
        "on files the rotation is the move of `CURSOR_KEY` to `CURSOR_KEY.previous` beside the \
         store",
    )?;
    let rotated = rotated(&config, store)?;
    crate::session::render(
        &answered(
            CursorRootRotated {
                store: store.to_owned(),
                rotated,
            },
            Some(&config),
        ),
        globals.output,
        trace,
    )?;
    Ok(std::process::ExitCode::SUCCESS)
}

#[cfg(feature = "shared-backend")]
fn rotated(config: &permguard_core::Config, store: &str) -> Result<bool, Failure> {
    serves(config, "control", "the Control Plane")?;
    let connected = connected(config, &served(config)?)?;
    // An offline command that writes: never on a Host restored for forensics.
    let marker = permguard_host_postgres_s3::restore::marker(&connected)
        .map_err(|error| Failure::unavailable(format!("{error:#}")))?;
    if marker.is_some_and(|marker| marker.mode == permguard_host::restore::Mode::Forensic) {
        return Err(forensic(config.storage_backend().as_str()));
    }
    permguard_control_plane_postgres_s3::rotate_cursor_root(&connected, store).map_err(|error| {
        Failure::unavailable(format!("rotating the cursor root of `{store}`: {error:#}"))
    })
}

#[cfg(not(feature = "shared-backend"))]
fn rotated(config: &permguard_core::Config, _store: &str) -> Result<bool, Failure> {
    Err(unsupported(config))
}

/// `permguard host spaces remove` on the `postgresql-s3` backend `server_config` names
/// (`req1-iam-community.md` Configuration and runtime state): the Host opened offline, the space
/// confirmed by its identifier, then removed under the Host's lease, refused while an instance of
/// the Host holds it; its objects in the bucket go once the removal is committed. A removal stopped
/// between the two is finished by the same command, the space out of the registry by then.
#[cfg(feature = "shared-backend")]
pub(crate) fn remove_space(
    server_config: Option<&Path>,
    plane_id: permguard_host_core::ids::PlaneId,
    confirm: Option<&str>,
    trace: &crate::trace::Trace,
) -> Result<Answered<super::host::SpaceRemoved>, Failure> {
    use permguard_host_postgres_s3::restore;

    let host = SharedBackend::connect(server_config, trace)?.open()?;
    host.put_back_start()?;
    let unavailable = |error: anyhow::Error| Failure::unavailable(format!("{error:#}"));
    let answer = |identifier, objects| {
        let removed = super::host::SpaceRemoved {
            plane_id: plane_id.to_string(),
            identifier,
            objects: Some(objects),
        };
        answered(removed, Some(&host.config))
    };
    let registry = host.spaces()?;
    let Some(space) = registry.get(plane_id) else {
        // Only after a removal this Host recorded: another space's objects may be all that is left
        // of a registry lost.
        let left = if restore::removal_recorded(&host.connected, plane_id).map_err(unavailable)? {
            restore::retire_space_objects(&host.connected, plane_id).map_err(unavailable)?
        } else {
            0
        };
        return match left {
            0 => Err(Failure::usage(format!(
                "the Host's registry holds no space {plane_id}"
            ))),
            left => Ok(answer(None, left)),
        };
    };
    super::host::confirmed_space(space, confirm)?;
    // The Host's lease is an instance's for the moment it writes the registry, so a replica may be
    // giving tokens still: an Authority Plane's space goes in the turn of a change among them.
    let ordered = match space.kind() {
        permguard_core::identifier::Kind::AuthorityPlane => Some(
            host.mutations
                .in_turn(permguard_authority_plane::issuing::TABLE)
                .map_err(Failure::internal)?,
        ),
        _ => None,
    };
    let removed = restore::remove_space(
        &host.connected,
        crate::backend::OWNERS,
        ordered.as_deref().unwrap_or(host.mutations.as_ref()),
        plane_id,
        super::host::INITIATOR,
        &format!("cli-spaces-remove-{}", std::process::id()),
    )
    .map_err(|error| match error {
        permguard_host::operations::mutation::MutationError::Refused(why) => Failure::usage(why),
        other => Failure::unavailable(other.to_string()),
    })?;
    let objects = restore::retire_space_objects(&host.connected, plane_id).map_err(|error| {
        Failure::unavailable(format!(
            "the space {plane_id} is removed, and objects of it are left in the bucket: run the \
             same command again to remove them: {error:#}"
        ))
    })?;
    Ok(answer(Some(removed.identifier().to_string()), objects))
}

#[cfg(not(feature = "shared-backend"))]
pub(crate) fn remove_space(
    server_config: Option<&Path>,
    _plane_id: permguard_host_core::ids::PlaneId,
    _confirm: Option<&str>,
    _trace: &crate::trace::Trace,
) -> Result<Answered<super::host::SpaceRemoved>, Failure> {
    Err(unsupported(&config_of(server_config)?))
}

/// The registry of spaces the backend of `config` keeps, its tables neither made nor changed:
/// `None` when the Host's own are not at this build's.
#[cfg(feature = "shared-backend")]
fn registry_as_it_is(
    config: &permguard_core::Config,
) -> Result<Option<permguard_host::spaces::Spaces>, Failure> {
    let secrets = permguard_offline::factories::secret_store_for(config)
        .map_err(|error| Failure::usage(format!("the secret store: {error:#}")))?;
    let opening = |error: String| {
        Failure::unavailable(format!(
            "opening the `{}` storage backend: {error}",
            config.storage_backend().as_str()
        ))
    };
    let database = permguard_host_postgres_s3::database(config, secrets.as_deref())
        .map_err(|error| opening(format!("{error:#}")))?;
    let host = permguard_host_postgres_s3::schemas(&[]);
    let host = permguard_host_postgres_s3::tables::statuses(&database, &host)
        .map_err(|error| opening(format!("{error:#}")))?;
    if !host
        .iter()
        .all(permguard_database::schema::Status::current_with_build)
    {
        return Ok(None);
    }
    permguard_host_postgres_s3::SharedSpaces::read(&database)
        .map(Some)
        .map_err(|error| Failure::unavailable(format!("reading the space registry: {error}")))
}

/// The backend of a Host on `postgresql-s3`, connected from the server's configuration, the schema
/// brought to this build's, nothing of the Host opened yet: what an offline command holds the
/// Host's lease over before it opens the Host ([`SharedBackend::open`]), as a restore proves its
/// fence before the identity's open records a start.
#[cfg(feature = "shared-backend")]
pub(crate) struct SharedBackend {
    pub(crate) config: permguard_core::Config,
    pub(crate) shared: permguard_host::backend::Shared,
    pub(crate) connected: std::sync::Arc<permguard_host_postgres_s3::Connected>,
}

/// A Host on `postgresql-s3` opened offline, every instance stopped (`req1-iam-community.md`
/// Restore and clone, One semantics on both backends): its identity, opened and verified under
/// the configured custody, able to provision the one a reset makes; the audit engine over the
/// backend's trails, stamped with that open; the mutation engine projecting through it; and the
/// plans store. What a volume's offline commands open from the volume, for the commands that run
/// on the shared backend: `restore` and `restore reconcile`.
#[cfg(feature = "shared-backend")]
pub(crate) struct OfflineHost {
    pub(crate) config: permguard_core::Config,
    pub(crate) shared: permguard_host::backend::Shared,
    pub(crate) connected: std::sync::Arc<permguard_host_postgres_s3::Connected>,
    pub(crate) custodian: std::sync::Arc<permguard_host::keys::custody::Custodian>,
    pub(crate) time: std::sync::Arc<permguard_host::time::TimeGuard>,
    /// The Host's last start before this open recorded its own, as a volume's `BOOT` holds it:
    /// `None` when the Host never started.
    pub(crate) last_start: Option<permguard_host_core::records::Boot>,
    pub(crate) identity: std::sync::Arc<permguard_host::identity::Identity>,
    pub(crate) audit: std::sync::Arc<permguard_host::audit::Engine>,
    pub(crate) mutations: std::sync::Arc<dyn permguard_host::operations::mutation::Engine>,
    pub(crate) plans: permguard_host::api::Replay,
}

#[cfg(feature = "shared-backend")]
impl SharedBackend {
    /// The backend `--server-config` names, which must keep its state in its database and its
    /// bucket.
    pub(crate) fn connect(
        server_config: Option<&Path>,
        trace: &crate::trace::Trace,
    ) -> Result<Self, Failure> {
        Self::of(
            shared_config(server_config, "name the volume with --volume <dir>")?,
            trace,
        )
    }

    /// [`Self::connect`], for a command on every space the Host keeps, refused while the
    /// configuration does not serve the Plane of one: the stores of that one would not be open.
    ///
    /// Under `auto`, connecting makes the tables of what the configuration serves, so the registry
    /// is read before it does, whenever the Host's own tables are at this build's. Where they are
    /// not, they are brought to it first, with those of the Planes served: no older registry is
    /// read.
    pub(crate) fn connect_to_every_space(
        server_config: Option<&Path>,
        trace: &crate::trace::Trace,
    ) -> Result<Self, Failure> {
        let config = shared_config(server_config, "name the volume with --volume <dir>")?;
        let served = served(&config)?;
        if let Some(spaces) = registry_as_it_is(&config)?
            && let Some((space, scope)) = crate::backend::unserved(&served, &spaces)
        {
            return Err(Self::space_not_served(&config, space, scope));
        }
        let backend = Self::of(config, trace)?;
        backend.serves_every_space()?;
        Ok(backend)
    }

    /// The backend `config` names, for a command that connects again with what it read already.
    pub(crate) fn of(
        config: permguard_core::Config,
        trace: &crate::trace::Trace,
    ) -> Result<Self, Failure> {
        let shared = opened(&config)?;
        trace.say(format!("backend: {}", shared.backend));
        let connected = shared
            .host_handle::<permguard_host_postgres_s3::Connected>()
            .ok_or_else(|| Failure::internal("the shared backend names no connection"))?;
        Ok(Self {
            config,
            shared,
            connected,
        })
    }

    /// Refuses a backend that keeps a space of a Plane the configuration does not serve: a restore
    /// covers every space the Host keeps, and the stores of that one are not open.
    fn serves_every_space(&self) -> Result<(), Failure> {
        let spaces = (self.shared.spaces)()
            .load()
            .map(Option::unwrap_or_default)
            .map_err(|error| {
                Failure::unavailable(format!("reading the space registry: {error}"))
            })?;
        match crate::backend::unserved(&served(&self.config)?, &spaces) {
            Some((space, scope)) => Err(Self::space_not_served(&self.config, space, scope)),
            None => Ok(()),
        }
    }

    fn space_not_served(
        config: &permguard_core::Config,
        space: &permguard_host::spaces::Space,
        scope: &str,
    ) -> Failure {
        space_not_served(
            &format!("the `{}` backend", config.storage_backend().as_str()),
            "--server-config <file>",
            "",
            space,
            scope,
        )
    }

    /// Opens the Host the backend keeps. The identity's open records a start, as a volume's
    /// records a `BOOT`: the start before it is read first and kept in [`OfflineHost::last_start`].
    pub(crate) fn open(self) -> Result<OfflineHost, Failure> {
        use permguard_host::identity::{self, Home, Identity, IdentityError};
        use permguard_host_core::rings::HOST_IDENTITY;
        use std::sync::Arc;

        let Self {
            config,
            shared,
            connected,
        } = self;
        let last_start = permguard_host_postgres_s3::restore::last_start(&connected)
            .map_err(|error| Failure::unavailable(format!("{error:#}")))?;
        let custodian = custodian_of(&config, &shared)?;
        let provisioned = identity::provisioned_in(shared.identity.as_ref(), &shared.home)
            .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
            .ok_or_else(|| {
                Failure::usage(format!(
                    "{}: run `permguard host identity provision --server-config <file>` first",
                    IdentityError::NotProvisioned
                ))
            })?;
        let suite = provisioned
            .suite
            .unwrap_or(identity::Suite::Ed25519Sha256V1);
        let custodied = custodian
            .plan(
                HOST_IDENTITY,
                provisioned.host_id,
                Arc::clone(&shared.identity_slots),
                identity::stored_public_in(Arc::clone(&shared.identity)),
                suite,
            )
            .map_err(|error| Failure::unavailable(format!("the identity's keys: {error}")))?;
        // Sealing and rewrapping are the start's, which records them in the operations audit.
        if !custodied.plan.sealed.is_empty() || !custodied.plan.rewrapped.is_empty() {
            return Err(Failure::usage(
                "the identity's keys are still to be sealed, or rewrapped under the current \
                 key-encryption key: the server does it at its start and records it, so start it \
                 once before working on the backend offline",
            ));
        }
        let provisioner = provisioner_of(&custodian, &shared, suite);
        let opened = Identity::open_in(
            Arc::clone(&shared.identity),
            Home {
                id: shared.home,
                generation: 0,
            },
            custodied.provider,
        )
        .map_err(|error| Failure::unavailable(format!("opening the identity: {error}")))?;
        let identity = Arc::new(opened.with_provisioner(provisioner));
        let time = Arc::new(permguard_host::time::TimeGuard::system(
            config.time_max_clock_skew(),
        ));
        let audit = shared
            .offline_audit(
                permguard_host::membership::registry(),
                permguard_host::audit::Stamp {
                    host_id: identity.host_id(),
                    boot_id: identity.boot_id(),
                    build: permguard_core::build::VERSION.to_owned(),
                    config_revision: permguard_host::audit::config_revision(std::iter::empty()),
                },
                Arc::clone(&time),
            )
            .map_err(|error| Failure::unavailable(format!("opening the audit trails: {error}")))?;
        let mutations = (shared.mutations)(
            Arc::clone(&audit) as Arc<dyn permguard_host::operations::mutation::Projection>
        );
        let plans = permguard_host::api::Replay::new(Arc::clone(&shared.plans))
            .with_time(Arc::clone(&time));
        Ok(OfflineHost {
            config,
            shared,
            connected,
            custodian,
            time,
            last_start,
            identity,
            audit,
            mutations,
            plans,
        })
    }
}

/// A reset a crash stopped inside, completed: what it made, and the rings it retired.
#[cfg(feature = "shared-backend")]
pub(crate) type CompletedReset = (
    permguard_host::identity::reset::Reset,
    Vec<std::sync::Arc<permguard_host::keys::ring::Ring>>,
);

#[cfg(feature = "shared-backend")]
impl SharedBackend {
    /// Completes the identity reset a crash stopped inside, when one is under way, as a volume's
    /// `host identity reset run` does: no identity opens before it (D-1166). Answers what it made
    /// and the rings it retired with the identity.
    pub(crate) fn complete_reset(&self, now: u64) -> Result<Option<CompletedReset>, Failure> {
        use permguard_host::identity;
        use std::sync::Arc;

        let Some(marker) = self
            .shared
            .identity
            .resetting()
            .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
        else {
            return Ok(None);
        };
        let old = <[u8; 16]>::try_from(marker.as_slice())
            .map_err(|_| Failure::unavailable("the reset under way names no Host identity"))?;
        let custodian = custodian_of(&self.config, &self.shared)?;
        let suite = identity::provisioned_in(self.shared.identity.as_ref(), &self.shared.home)
            .map_err(|error| Failure::unavailable(format!("reading the identity: {error}")))?
            .and_then(|provisioned| provisioned.suite)
            .unwrap_or(identity::Suite::Ed25519Sha256V1);
        let time = Arc::new(permguard_host::time::TimeGuard::system(
            self.config.time_max_clock_skew(),
        ));
        // Every ring the database holds, under the identity the reset retires.
        let held = permguard_host_postgres_s3::restore::held_rings(&self.connected)
            .map_err(|error| Failure::unavailable(format!("{error:#}")))?;
        let opener = permguard_host::keys::registry::Opener {
            home: Box::new(Arc::clone(&self.shared.rings)),
            host_id: HostId::from_bytes(old),
            custodian: Arc::clone(&custodian),
            time: Arc::clone(&time),
            binder: None,
            recorder: None,
        };
        let spaces = (self.shared.spaces)()
            .load()
            .map(Option::unwrap_or_default)
            .map_err(|error| Failure::unavailable(format!("reading the space registry: {error}")))?
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        let rings = permguard_offline::keys::rings(&self.config, &opener, &spaces, &|ring| {
            held.iter().any(|name| name == ring)
        })
        .map_err(|error| Failure::unavailable(format!("the key rings: {error:#}")))?;
        let stamp = permguard_host::audit::Stamp::draw(
            HostId::from_bytes(self.shared.home),
            permguard_core::build::VERSION,
            permguard_host::audit::config_revision(std::iter::empty()),
        )
        .map_err(|error| Failure::unavailable(format!("opening the audit trails: {error}")))?;
        let audit = self
            .shared
            .offline_audit(
                permguard_host::membership::registry(),
                stamp,
                Arc::clone(&time),
            )
            .map_err(|error| Failure::unavailable(format!("opening the audit trails: {error}")))?;
        let mutations = (self.shared.mutations)(
            audit as Arc<dyn permguard_host::operations::mutation::Projection>,
        );
        let reset = identity::reset::resume_run_in(
            mutations.as_ref(),
            self.shared.identity.as_ref(),
            self.shared.home,
            &provisioner_of(&custodian, &self.shared, suite),
            &rings,
            suite,
            permguard_host::operations::journal::Initiator::System(
                super::host::INITIATOR.to_owned(),
            ),
            now,
        )
        .map_err(|error| Failure::unavailable(format!("completing the reset: {error}")))?;
        Ok(reset.map(|reset| (reset, rings)))
    }
}

/// The custody the configuration names for the keys of the Host `shared` keeps.
#[cfg(feature = "shared-backend")]
fn custodian_of(
    config: &permguard_core::Config,
    shared: &permguard_host::backend::Shared,
) -> Result<std::sync::Arc<permguard_host::keys::custody::Custodian>, Failure> {
    let secrets = permguard_offline::factories::secret_store_for(config)
        .map_err(|error| Failure::usage(format!("the secret store: {error:#}")))?;
    permguard_offline::keys::custodian_for(
        config,
        secrets.as_deref(),
        &permguard_host::secrets::Witnesses::new(std::sync::Arc::clone(&shared.witnesses)),
    )
    .map_err(|error| Failure::usage(format!("the custody of the keys: {error:#}")))
}

/// The identity a reset provisions on `shared`, its keys in the same slots under `custodian`.
#[cfg(feature = "shared-backend")]
fn provisioner_of(
    custodian: &std::sync::Arc<permguard_host::keys::custody::Custodian>,
    shared: &permguard_host::backend::Shared,
    suite: permguard_host::identity::Suite,
) -> permguard_host::identity::reset::Provisioner {
    use permguard_host::identity::{self, IdentityError};
    use permguard_host_core::rings::HOST_IDENTITY;
    use std::sync::Arc;

    let (custodian, slots, store) = (
        Arc::clone(custodian),
        Arc::clone(&shared.identity_slots),
        Arc::clone(&shared.identity),
    );
    Arc::new(move |host_id: &HostId| {
        custodian
            .provider(
                HOST_IDENTITY,
                *host_id,
                Arc::clone(&slots),
                identity::stored_public_in(Arc::clone(&store)),
                suite,
            )
            .map(|(provider, _)| provider)
            .map_err(IdentityError::from)
    })
}

#[cfg(feature = "shared-backend")]
impl OfflineHost {
    /// Every ring of the Host, opened as `serve` opens them: every ring the configuration
    /// enables and every ring the database holds, bound by the identity when `bound`.
    pub(crate) fn rings(
        &self,
        bound: bool,
    ) -> Result<Vec<std::sync::Arc<permguard_host::keys::ring::Ring>>, Failure> {
        use std::sync::Arc;

        let held = permguard_host_postgres_s3::restore::held_rings(&self.connected)
            .map_err(|error| Failure::unavailable(format!("{error:#}")))?;
        let opener = permguard_host::keys::registry::Opener {
            home: Box::new(Arc::clone(&self.shared.rings)),
            host_id: self.identity.host_id(),
            custodian: Arc::clone(&self.custodian),
            time: Arc::clone(&self.time),
            binder: bound
                .then(|| Arc::clone(&self.identity) as Arc<dyn permguard_host::keys::ring::Binder>),
            recorder: None,
        };
        let spaces = self.spaces()?;
        let spaces = spaces.iter().cloned().collect::<Vec<_>>();
        permguard_offline::keys::rings(&self.config, &opener, &spaces, &|ring| {
            held.iter().any(|name| name == ring)
        })
        .map_err(|error| Failure::unavailable(format!("the key rings: {error:#}")))
    }

    /// The space registry the backend holds.
    pub(crate) fn spaces(&self) -> Result<permguard_host::spaces::Spaces, Failure> {
        (self.shared.spaces)()
            .load()
            .map(Option::unwrap_or_default)
            .map_err(|error| Failure::unavailable(format!("reading the space registry: {error}")))
    }

    /// Puts back the start this open found, which the open replaced with its own: an offline
    /// command is not an incarnation of the Host.
    pub(crate) fn put_back_start(&self) -> Result<(), Failure> {
        let Some(found) = &self.last_start else {
            return Ok(());
        };
        let bytes = found
            .encode()
            .map_err(|error| Failure::internal(format!("the identity's last start: {error}")))?;
        self.shared
            .identity
            .record_start(&bytes)
            .map_err(|error| Failure::unavailable(format!("the identity's last start: {error}")))
    }
}
