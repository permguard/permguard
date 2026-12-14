// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Recording what this plane decided, as specified in `docs/decision-logs.md`.
//!
//! ```text
//! decide ──► HostLog ──► the Host's producer `data/decisions` (durable, local)
//!                            │
//!                            ▼  sealed, shipped over `decisions.ship`, at-least-once
//!                        coordinator
//! ```
//!
//! Two properties shape everything here:
//!
//! - **The decision path never waits on the *network*.** Not for a delivery, not for an
//!   acknowledgement, not in any mode. A plane that refuses rather than decides unrecorded checks
//!   its local stream, never a socket — so a coordinator down for a day costs disk, not
//!   availability.
//! - **A record is durable before its decision is answered** (`required`, WP-6.1). A restart loses
//!   nothing, and a decision that cannot be recorded is refused `unavailable`.
//!
//! The second one *is* on the decision path, deliberately, and it is not free: writing the record
//! durably is the dominant cost of a decision on this plane, and the price of an audit trail that
//! survives the process. `bench/decide.js` reports both numbers so the trade is a number rather
//! than a belief.
//!
//! [`host`] is the writing half since WP-6.1: the Host's engine owns the run, the sequence, the
//! flush, the reserve and the shipping over the membership. [`record`] is what a record is made
//! of, and [`measure`] what the log reports about itself.

pub mod host;
pub mod measure;
pub mod record;
pub mod service;

pub use host::{HostKeys, HostLog, RecordKeys};
pub use record::{Decided, Epoch, Written};
pub use service::DecisionService;

use std::sync::{Arc, OnceLock};

use permguard_core::PlaneContext;

/// What the decision path records a decision with (WP-6.1).
pub trait DecisionRecorder: Send + Sync {
    /// Records one decision, answering once it is durable or saying why it is not.
    fn record(&self, decided: &Decided<'_>) -> Result<Written, String>;

    /// Records one decision, and says where a written record sits (WP-6.6): what a response's
    /// evidence names, `None` where the recorder cannot name it.
    fn record_located(
        &self,
        decided: &Decided<'_>,
    ) -> Result<(Written, Option<permguard_languages::attestation::Position>), String>;

    /// Whether a decision that cannot be recorded must be refused.
    fn refuses_unrecorded(&self) -> bool;

    /// The keys a decision is recorded under now, which its subjects are pseudonymised with
    /// (BUG-0344): `None` where the recorder names none, the decider then pseudonymising with
    /// the handle it was given.
    fn keys(&self) -> Option<Arc<RecordKeys>> {
        None
    }
}

/// The log this plane records to, when it keeps one: a singleton, so one process marks each run
/// once and measures each stream once.
static HOST_LOG: OnceLock<Option<Arc<HostLog>>> = OnceLock::new();

/// The file naming every zone key version this plane has tagged a tenant's decisions under, with
/// the witness of that version's key (WP-3.3): one per tenant, in the tenant's data in the Plane's
/// space (`req1-iam-community.md` Files on the volume, Tenants on the volume).
pub const ZONE_KEYS_FILE: &str = permguard_decisions::archive::ZONE_KEYS;

/// Where `tenant`'s zone key witness lives in the Plane's data `data`, `spaces/<plane_id>/data/`:
/// `tenants/<tenant>/ZONE_KEYS`.
pub fn zone_keys_path(
    data: &std::path::Path,
    tenant: permguard_core::identifier::Tenant,
) -> std::path::PathBuf {
    permguard_host::spaces::tenants::tenant_directory(data, tenant).join(ZONE_KEYS_FILE)
}

/// The tenants whose zone key witness the Plane's data `data` holds.
pub fn witnessed_tenants(data: &std::path::Path) -> Vec<permguard_core::identifier::Tenant> {
    permguard_host::spaces::tenants::tenants_in(data)
        .unwrap_or_default()
        .into_iter()
        .filter(|tenant| zone_keys_path(data, *tenant).is_file())
        .collect()
}

/// Refuses a zone key version that would name two keys in this plane's decision log of `tenant`:
/// one the legacy records used with another scheme or another key, as their markers' `key_version`
/// says, in the spool at `spool` or in its archive at `archive`, or one witnessed under another
/// key in the tenant's `ZONE_KEYS` in the Plane's data `data`. Records the version and its witness
/// there the first time (owner decision of 2026-10-08).
///
/// The witness is the tag of a fixed input under the key of the nil zone and ledger: it names the
/// key without showing it. A Host holding only delivered keys cannot compute it and records `-`.
///
/// The witness is the Host's (BUG-0079): the zone keys derive from the `host_id`, so the Host an
/// identity reset provisions witnesses its own key under the configured version, and the retired
/// one's entries stay its own (`permguard_host::identity::witness`). With no `scope` entries are
/// by version alone.
pub fn check_zone_key_version(
    data: &std::path::Path,
    tenant: permguard_core::identifier::Tenant,
    spool: &std::path::Path,
    archive: &std::path::Path,
    keys: &permguard_host::secrets::ZoneHandle,
    scope: Option<&permguard_host::identity::witness::HostScope>,
) -> anyhow::Result<()> {
    use permguard_host::identity::witness::{self, Witnessed};

    let version = keys.version().to_string();
    let witness = keys
        .mac(
            &[0; 16],
            &[0; 16],
            &[permguard_core::domains::digest::SECRET_WITNESS.as_bytes()],
        )
        .map_or_else(
            || "-".to_owned(),
            |tag| tag.iter().map(|byte| format!("{byte:02x}")).collect(),
        );
    let path = zone_keys_path(data, tenant);
    // Nothing is recorded on a refusal (after the review).
    let held = read_witness(&path)?.unwrap_or_default();
    let mut entries: Vec<(String, String)> = held
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(version, witness)| (version.to_owned(), witness.to_owned()))
        .collect();
    let scoped = format!("{version}@");
    let known = entries
        .iter()
        .any(|(label, _)| *label == version || label.starts_with(&scoped));
    let (outcome, changed) =
        witness::check(&mut entries, &version, &witness, scope, |held, now| {
            held == "-" || now == "-" || held == now
        });
    match outcome {
        Witnessed::KeyChanged => anyhow::bail!(
            "the zone key version `{version}` names another key than the one the decisions of \
             the tenant `{tenant}` were recorded with: a new key takes a new \
             `operations.secrets.zone_key_version`"
        ),
        Witnessed::Recorded if !known => check_legacy_markers(spool, archive, &version)?,
        _ => {}
    }
    if changed {
        let text: String = entries
            .iter()
            .map(|(version, witness)| format!("{version}\t{witness}\n"))
            .collect();
        write_witness(&path, &text)?;
    }
    Ok(())
}

/// Refuses `version` when the legacy records of the spool at `spool`, or of its archive at
/// `archive`, name it in their markers: those were made under the commitment key before zone keys
/// (WP-3.3), so the version would name two keys.
pub fn check_legacy_markers(
    spool: &std::path::Path,
    archive: &std::path::Path,
    version: &str,
) -> anyhow::Result<()> {
    if marker_versions(spool)?.iter().any(|held| held == version)
        || marker_versions(archive)?.iter().any(|held| held == version)
    {
        anyhow::bail!(
            "this spool holds records whose markers name `{version}` under the commitment key \
             before zone keys (WP-3.3): raise `operations.secrets.zone_key_version` so one \
             version never names two keys"
        )
    }
    Ok(())
}

/// Whether a tenant's witness in the Plane's data `data` already names `version`.
fn witnessed_anywhere(data: &std::path::Path, version: &str) -> anyhow::Result<bool> {
    let scoped = format!("{version}@");
    for tenant in witnessed_tenants(data) {
        let held = read_witness(&zone_keys_path(data, tenant))?.unwrap_or_default();
        if held
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .any(|(label, _)| label == version || label.starts_with(&scoped))
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The witness file at `path`, when there is one.
fn read_witness(path: &std::path::Path) -> anyhow::Result<Option<String>> {
    use anyhow::Context as _;

    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", path.display())),
    }
}

/// Replaces the witness file at `path` with `text`.
fn write_witness(path: &std::path::Path, text: &str) -> anyhow::Result<()> {
    use anyhow::Context as _;

    let directory = path.parent().unwrap_or(path);
    std::fs::create_dir_all(directory)
        .with_context(|| format!("creating {}", directory.display()))?;
    let dir = permguard_host::storage::Dir::create_root(directory)
        .with_context(|| format!("opening {}", directory.display()))?;
    permguard_host::storage::write::replace_bytes(&dir, ZONE_KEYS_FILE, text.as_bytes())
        .with_context(|| format!("writing {}", path.display()))
}

/// The `commitments.key_version` of every marker in the spool's segments.
fn marker_versions(directory: &std::path::Path) -> anyhow::Result<Vec<String>> {
    use anyhow::Context as _;

    let mut versions = Vec::new();
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(versions),
        Err(error) => {
            return Err(error).with_context(|| format!("listing {}", directory.display()));
        }
    };
    for entry in entries {
        let path = entry
            .with_context(|| format!("listing {}", directory.display()))?
            .path();
        if path.extension().and_then(std::ffi::OsStr::to_str) != Some("jsonl") {
            continue;
        }
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        for line in text.lines() {
            let Ok(record) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            if record["kind"] == "marker"
                && let Some(version) = record["commitments"]["key_version"].as_str()
                && !versions.iter().any(|held| held == version)
            {
                versions.push(version.to_owned());
            }
        }
    }
    Ok(versions)
}

/// Renders a sampling rate the way it is written in configuration.
///
/// `1` and `1.0` are the same number and not the same claim: a reader of the
/// log is being told what the stream claims to be complete about, and a rate
/// that prints as an integer reads like a count.
fn rate(value: f64) -> String {
    let rendered = format!("{value}");
    if rendered.contains('.') {
        return rendered;
    }

    format!("{rendered}.0")
}

/// The epoch this process records under: its version, its engines and its permit sampling.
fn epoch_of(config: &permguard_core::Config) -> Epoch {
    Epoch {
        version: config.version().to_owned(),
        build: None,
        // What the manifest's load gate constrains as a range, the marker records as the build
        // that was actually inside it.
        engines: permguard_languages::lookup::languages()
            .iter()
            .map(|language| {
                (
                    language.name().to_owned(),
                    language.language_version().to_owned(),
                )
            })
            .collect(),
        sampling: rate(config.log_sample_permits()),
    }
}

/// The decision log on the Host's producer, from the plane's configuration, once (WP-6.1).
///
/// `None` when the log is off, or when it cannot be written — and the second is not silent: a
/// plane configured to record and unable to is a plane whose operator must hear about it, and
/// [`DecisionService`] refuses to start.
pub fn host_log(context: &PlaneContext<'_>) -> Option<Arc<HostLog>> {
    HOST_LOG
        .get_or_init(|| {
            let config = context.config();
            if !config.log_enabled() {
                return None;
            }
            let unavailable = |error: &str| {
                tracing::error!(
                    event.name = "decisions.unavailable",
                    component = "data-plane",
                    error = error,
                    "the decision log is configured and this plane cannot write it"
                );
            };
            let Some(producer) = crate::handles::decision_producer(context) else {
                unavailable("the Host composes no stream engine producing `data/decisions`");
                return None;
            };
            // How the engine rewrites a decision record it carries into the run the first
            // membership fences (BUG-0115).
            producer.carry_with(Arc::new(host::rebase_decision));
            let Some(host_id) = crate::handles::host_id(context) else {
                unavailable("the Host composes no identity to name the decision stream with");
                return None;
            };
            let Some(held) = crate::handles::zone_keys(context) else {
                unavailable("the Host composes no zone keys for this plane");
                return None;
            };
            let Some(data) = crate::handles::data_dir(context) else {
                unavailable("the Host gives this plane no space to witness its zone keys in");
                return None;
            };
            // The zone key version must never name two keys under this plane's decision log
            // (WP-3.3, owner decision of 2026-10-08), witnessed in each tenant's `ZONE_KEYS` in the
            // Plane's space the first time each version is used for the tenant.
            let spool = config.working_dir().join(config.log_spool_directory());
            let archive = config
                .working_dir()
                .join(permguard_decisions::archive::TARGET);
            let scope = permguard_host::identity::witness::HostScope::new(
                &host_id,
                permguard_host::identity::files::was_reset_at(config.working_dir()),
            );
            let witnessed = data.clone();
            let (legacy_data, legacy_spool, legacy_archive) =
                (data.clone(), spool.clone(), archive.clone());
            let witness = move |tenant, keys: &permguard_host::secrets::ZoneHandle| {
                check_zone_key_version(&data, tenant, &spool, &archive, keys, Some(&scope))
                    .map_err(|error| format!("{error:#}"))
            };
            // A version no tenant has witnessed yet is checked against the legacy records when it
            // is first read, before any record, so the start refuses it as it did.
            let legacy = move |keys: &permguard_host::secrets::ZoneHandle| {
                let version = keys.version().to_string();
                match witnessed_anywhere(&legacy_data, &version) {
                    Ok(true) => Ok(()),
                    Ok(false) => check_legacy_markers(&legacy_spool, &legacy_archive, &version),
                    Err(error) => Err(error),
                }
                .map_err(|error| format!("{error:#}"))
            };
            // The keys are the Host's at each use (iteration 05, decision C11): a member that
            // holds none yet starts, records nothing and is not ready until its coordinator
            // delivered them over `zone.secrets` (BUG-0344).
            let log = HostLog::following(
                producer,
                host_id,
                epoch_of(config),
                HostKeys {
                    held,
                    witness: Box::new(witness),
                    tenants: Box::new(move || witnessed_tenants(&witnessed)),
                    legacy: Box::new(legacy),
                },
                host::Bounds {
                    max_bytes: config.log_spool_bytes(),
                    max_age_secs: config.log_spool_age().as_secs(),
                },
                context.metrics().clone(),
            );
            log.refresh_keys();
            // A version naming another key than the one this spool recorded refuses the start.
            if let Some(refused) = log.key_refusal() {
                unavailable(&refused);
                return None;
            }
            Some(Arc::new(log))
        })
        .clone()
}

/// What the decision path records with: the [`host_log`].
pub fn recorder(context: &PlaneContext<'_>) -> Option<Arc<dyn DecisionRecorder>> {
    host_log(context).map(|log| log as Arc<dyn DecisionRecorder>)
}
