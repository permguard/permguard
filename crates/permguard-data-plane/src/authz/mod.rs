// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Answering decisions: the data plane's reason to exist.
//!
//! # What this is
//!
//! `permguard.api.pdp.native.v1`, Permguard's stateless policy decision interface, served over HTTP and gRPC
//! from the ledgers on this plane's volume. A PEP asks *may this subject do this to this?*; this
//! answers, out of memory, in microseconds, from policies whose whole chain of custody is
//! verifiable.
//!
//! # The files, and why each exists
//!
//! | File | Owns |
//! | --- | --- |
//! | [`wire`] | the payload: the interface's shape, its defaults and its boxcarring rules |
//! | [`store`] | which mirror a zone/ledger names — directories are identities, requests are names |
//! | [`snapshot`] | the volume walk: checkpoint, commit, manifest, load gate, partitions, compile |
//! | [`block`] | the memory of a refusal, so an unserveable ledger is refused once and not every round |
//! | [`cache`] | what stays compiled in memory, inside the two bounds a deployment sets |
//! | [`decide`] | the decision itself: one path, whatever transport arrived |
//! | [`configuration`] | what this PDP publishes about the interface it serves |
//! | `http` / `grpc` / `translate`, in `permguard-data-plane-server` | the two bindings, and the mapping that keeps them identical |
//! | [`measure`] | what it counts about itself |
//!
//! # The two properties that matter
//!
//! **Fast, because nothing on the decision path touches a policy file.** A
//! partition is read off the volume once, compiled into the engine's own
//! program, and kept; the commit is part of the cache key, so a
//! synchronization that advances a ledger is picked up without a flush and a
//! replaced commit is never served.
//!
//! **Fail-closed, everywhere.** A deny is an answer (`200`, `decision: false`).
//! An evaluation that failed is not one: it is refused as `indeterminate`, and
//! so is a ledger this engine may not serve — never a quiet deny, because a
//! PEP has to tell "no" from "ask somebody else".

pub mod audit;
/// The memory of a refusal, beside the mirror it is about: `permguard-mirror`'s.
pub use permguard_mirror::block;
pub mod cache;
pub mod configuration;
pub mod decide;
pub mod gate;
pub mod measure;
pub mod quarantine;
pub mod signing;
pub mod snapshot;
/// Which mirrors this plane holds, and which one a request names: `permguard-mirror`'s.
pub use permguard_mirror::held as store;
pub mod wire;

use std::sync::{Arc, OnceLock};

use permguard_core::PlaneContext;

use cache::Cache;
use decide::Decider;

/// The one decider each Data Plane of this process has, in its own space.
///
/// Deliberately one per Data Plane, and the reason is the cache: a plane hosts an
/// HTTP surface, a gRPC surface and a synchronization loop, and all three must
/// share one set of compiled partitions. Three caches inside one memory bound
/// would mean three times the bound — a plane that respects its container
/// limit only until the second transport is used. Two Data Planes of one Host
/// each decide from their own mirrors, so each has its own.
static DECIDER: crate::spaced::PerSpace<Arc<Decider>> = crate::spaced::PerSpace::new();

/// The executable this process's supervised workers start from, when it is not the process's
/// own: the dedicated worker an embedding application named. Set before the decider is built.
static WORKER: OnceLock<std::path::PathBuf> = OnceLock::new();

/// Names the dedicated worker `executable` for this process, checked before it is ever started:
/// an absolute path to a regular file its owner may execute and nobody else may write. What a
/// supervisor starts evaluates policies and reads requests, so a path somebody else can replace
/// is refused rather than trusted.
///
/// The first name holds for the process; naming another afterwards is refused, and so is naming
/// one once the decision path is built on the process's own executable.
pub fn name_worker(executable: &std::path::Path) -> anyhow::Result<()> {
    check_worker(executable)?;
    if let Some(held) = WORKER.get() {
        anyhow::ensure!(
            held == executable,
            "this process already starts its evaluation workers from {}",
            held.display()
        );
        return Ok(());
    }
    anyhow::ensure!(
        DECIDER.is_empty(),
        "the decision path of this process is already built: its evaluation workers start from \
         the process's own executable"
    );
    // A name another thread set first is judged by the comparison above on the next call.
    let _ = WORKER.set(executable.to_path_buf());
    Ok(())
}

/// Whether `executable` may be started as a worker.
fn check_worker(executable: &std::path::Path) -> anyhow::Result<()> {
    anyhow::ensure!(
        executable.is_absolute(),
        "the evaluation worker is named by an absolute path, and `{}` is relative",
        executable.display()
    );
    // The link itself, not what it points to: a link is a name somebody may point elsewhere.
    let found = std::fs::symlink_metadata(executable).map_err(|error| {
        anyhow::anyhow!(
            "the evaluation worker {} cannot be read: {error}",
            executable.display()
        )
    })?;
    anyhow::ensure!(
        found.is_file(),
        "the evaluation worker {} is not a regular file",
        executable.display()
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        let mode = found.permissions().mode();
        anyhow::ensure!(
            mode & 0o100 != 0,
            "the evaluation worker {} is not executable by its owner",
            executable.display()
        );
        anyhow::ensure!(
            mode & 0o022 == 0,
            "the evaluation worker {} may be written by its group or by anybody: whoever can \
             replace it evaluates every policy",
            executable.display()
        );
    }
    #[cfg(not(unix))]
    anyhow::bail!("this platform runs no supervised evaluation worker");
    #[cfg(unix)]
    Ok(())
}

/// The decision path, built from the plane's configuration on first use and
/// shared from then on.
/// How long one decision may spend evaluating: nine tenths of the transport's request timeout.
///
/// Under it on purpose. The two bounds answer different questions — the transport's is "how long
/// may a client wait", this one is "how long may a thread work" — and the second has to expire
/// first, or the work outlives the answer and holds a thread nobody is waiting for.
fn decision_budget(config: &permguard_core::Config) -> std::time::Duration {
    let timeout = config.limits().request_timeout();

    (timeout * 9 / 10).max(std::time::Duration::from_millis(100))
}

pub fn decider(context: &PlaneContext<'_>) -> Arc<Decider> {
    // The mirrors live in this Plane's space, by tenant: none where the Host gives it no space.
    let root = crate::handles::data_dir(context);
    // The aliases every lookup under that root resolves through (WP-7.2d, F-17), assigned on every
    // call rather than once, so the configuration asked about is the one in force.
    if let Some(root) = &root {
        store::assign_aliases(
            root,
            context
                .config()
                .mirror_aliases()
                .iter()
                .map(store::Alias::from_config)
                .collect(),
        );
    }
    DECIDER.get_or_init(context, || {
        // Where the decision path's refused network calls are counted (TS-4): published at zero,
        // read by the serving gate off the release candidate.
        permguard_core::egress::install(context.metrics().clone());
        let config = context.config();
        let cache = Arc::new(
            Cache::new(config.authz_cache_partitions(), config.authz_cache_bytes())
                .with_zone_bounds(
                    config.authz_cache_zone_partitions(),
                    config.authz_cache_zone_bytes(),
                ),
        );

        let decider = Decider::new(
            root,
            cache,
            context.metrics().clone(),
            None,
            config.authz_max_evaluations(),
        )
        .with_blocking(crate::blocking::shared(context))
        .with_evaluation(crate::blocking::evaluation(context))
        .with_evidence(crate::blocking::evidence(context))
        .with_audit(audit::decision_audit(context))
        // The log is opened once for the plane, not once per decider: one process marks each
        // run of a stream once and measures each stream once (WP-6.1).
        // Signed responses on request, when the deployment offers them and the Host composes
        // the `data.attest` ring that signs them (WP-6.6b).
        .with_response_signing(
            config
                .response_signing_enabled()
                .then(|| {
                    let signer = crate::handles::response_signer(context);
                    // Configured on with no ring to sign with: discovery says `disabled`, and
                    // the operator hears why.
                    if signer.is_none() {
                        tracing::warn!(
                            event.name = "authz.response_signing_unavailable",
                            component = "data-plane",
                            "response signing is enabled and this plane composes no \
                                 `data.attest` ring: requests for a signed response are refused"
                        );
                    }
                    signer
                })
                .flatten()
                .map(|signer| signing::ResponseSigning {
                    signer: Arc::new(signer),
                    validity: config.response_signing_validity(),
                    clock_skew: config.response_signing_clock_skew(),
                }),
        )
        .with_expiry(config.mirrors_expire_after())
        .with_fence_timeout(config.tenants_fence_ack_timeout())
        .with_staleness(config.mirrors_stale_after())
        // A little under the transport's own request timeout, so the work stops before the
        // answer is abandoned rather than after it — the gap is what makes the difference
        // between a plane that sheds load and one that accumulates it.
        .with_budget(Some(decision_budget(config)))
        .with_quarantine(
            config.authz_quarantine_overruns(),
            config.authz_quarantine_cooldown(),
        )
        // The configured assurance profile (WP-2.8): the floor every partition meets at load,
        // and whether its engine runs supervised. A manifest cannot lower it.
        .with_profile(config.assurance().profile())
        // The dedicated worker an embedding application named, in place of this executable.
        .with_supervisors(Arc::new(match WORKER.get() {
            Some(executable) => {
                permguard_languages::worker::Supervisors::default().started_from(executable.clone())
            }
            None => permguard_languages::worker::Supervisors::default(),
        }))
        // What this deployment has opted into. A ledger naming a provisional contract it has
        // not enabled is refused at load rather than served.
        .with_enabled(enabled(config))
        // Each decision counted for the Host's Inventory report, by space and tenant.
        .with_usage(crate::handles::usage(context));
        // The zone keys subjects are pseudonymised with are the log's, read from the Host at each
        // use: none of the decider's own (BUG-0344).
        #[cfg(feature = "decision-evidence")]
        let decider = decider.with_journal(
            crate::decisions::recorder(context),
            None,
            config.log_include().clone(),
        );

        Arc::new(decider)
    })
}

/// What this deployment serves: the experimental runtimes it opted into, and from `production` up
/// only runtimes whose conformance gate passes (TL-6).
pub fn enabled(config: &permguard_core::Config) -> permguard_languages::registry::Enabled {
    let enabled =
        permguard_languages::registry::Enabled::from_names(config.experimental_enabled_names());
    let floor = permguard_core::assurance::AssuranceProfile::Production;
    if config.assurance().profile().at_least(floor) {
        enabled.requiring_conformance()
    } else {
        enabled
    }
}

/// One runtime as the plane's discovery lists it (TL-6): `LanguageListing` in
/// `contracts/openapi/discovery.json`, whose members are exactly these.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct LanguageListing {
    pub name: &'static str,
    pub descriptor_digest: &'static str,
    pub experimental: bool,
    pub served: bool,
    pub conformance: permguard_languages::conformance::Summary,
}

/// The runtimes this build carries as the plane's discovery lists them (TL-6): each with its
/// descriptor's digest, whether it is experimental, whether this deployment serves it, and its
/// conformance gate's result.
pub fn listings(config: &permguard_core::Config) -> Vec<LanguageListing> {
    let enabled = enabled(config);
    permguard_languages::languages()
        .iter()
        .map(|language| LanguageListing {
            name: language.name(),
            descriptor_digest: permguard_languages::descriptor::descriptor_digest(language.name())
                .unwrap_or_default(),
            experimental: language.experimental(),
            served: enabled.serves(*language),
            conformance: permguard_languages::conformance::summary(language.name()),
        })
        .collect()
}

/// [`listings`] as the plane's document carries them.
pub fn languages(config: &permguard_core::Config) -> Vec<serde_json::Value> {
    listings(config)
        .into_iter()
        .filter_map(|listing| serde_json::to_value(listing).ok())
        .collect()
}

/// The base URL this plane publishes in its configuration document.
///
/// **One source**, shared with the plane's own discovery document, because two were one too many:
/// this used to read the *global* TLS setting while the listener bound with the *data plane's*,
/// so a plane serving HTTPS could publish `http://` endpoints — and it read the bind address
/// directly, so behind a Service it published `0.0.0.0`. Both are documents a client cannot
/// follow, and neither failure shows up anywhere except in a caller that cannot connect.
pub fn base_url(context: &PlaneContext<'_>) -> String {
    permguard_core::planes::discovery::plane_http_base(
        context.config(),
        permguard_core::planes::discovery::PlaneName::DATA,
    )
    .unwrap_or_default()
}

#[cfg(all(test, unix))]
mod worker_tests {
    #![allow(clippy::expect_used)]

    use std::os::unix::fs::PermissionsExt as _;
    use std::path::{Path, PathBuf};

    use super::check_worker;

    /// A file of the test's own, under `mode`.
    fn file(tag: &str, mode: u32) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "pg-worker-check-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the directory");
        let path = directory.join("worker");
        std::fs::write(&path, b"#!/bin/sh\n").expect("the file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
            .expect("its permissions");
        path
    }

    fn refusal(path: &Path) -> String {
        format!("{:#}", check_worker(path).expect_err("refused"))
    }

    #[test]
    fn test_a_worker_its_owner_alone_may_write_and_execute_is_accepted() {
        check_worker(&file("accepted", 0o700)).expect("owner-only and executable");
        check_worker(&file("readable", 0o755)).expect("readable by others, written by none");
    }

    #[test]
    fn test_a_worker_named_by_a_relative_path_is_refused() {
        assert!(refusal(Path::new("permguard-evaluation-worker")).contains("relative"));
    }

    #[test]
    fn test_a_worker_that_is_missing_a_directory_or_a_link_is_refused() {
        assert!(refusal(Path::new("/nonexistent/permguard-evaluation-worker")).contains("read"));

        let held = file("directory", 0o700);
        let directory = held.parent().expect("its directory");
        assert!(refusal(directory).contains("not a regular file"));

        let link = directory.join("link");
        std::os::unix::fs::symlink(&held, &link).expect("a link");
        assert!(refusal(&link).contains("not a regular file"));
    }

    #[test]
    fn test_a_worker_nobody_may_execute_is_refused() {
        assert!(refusal(&file("plain", 0o600)).contains("not executable"));
    }

    #[test]
    fn test_a_worker_another_may_replace_is_refused() {
        assert!(refusal(&file("group", 0o770)).contains("written by its group"));
        assert!(refusal(&file("anybody", 0o702)).contains("written by its group"));
    }
}
