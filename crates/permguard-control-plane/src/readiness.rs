// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the Control Plane verifies before it reports ready (BUG-0255), and keeps verifying.
//!
//! | Requirement      | Satisfied when                                                                  |
//! | ---------------- | ------------------------------------------------------------------------------- |
//! | `ledgers`        | every ledger of the catalog has this build's `FORMAT`, or holds nothing yet,    |
//! |                  | and every ref of it parses and names a head the store holds, its head statement |
//! |                  | cache at most one push behind it (BUG-0447)                                     |
//! | `control.attest` | the head-statement signer has an active key, when the git-like store is served  |
//!
//! Checked when the plane's services start, before the Host settles it, so a plane holding an
//! incompatible or damaged ledger, or a signing ring with no active key, stays in Load with the
//! reason instead of answering ready and failing the first request that touches it. Checked again
//! every [`EVERY`]: a repair promotes the plane without a restart, and a ledger damaged after the
//! plane serves is reported as degraded on that requirement, the phases never going back. A
//! catalog that cannot be listed is a failed check too. Reads only: nothing is written, no pin
//! included.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use anyhow::Result;
use permguard_core::catalog::{Catalog, Selector};
use permguard_core::{BoxFuture, PlaneContext, PlaneHealth, PlaneTask, ready};
use tokio::task::JoinHandle;

use crate::store::Ledgers;

/// How often the requirements are checked again.
pub const EVERY: Duration = Duration::from_secs(60);

/// The requirement on the catalog's ledgers.
pub const LEDGERS: &str = "ledgers";

/// The requirement on the head-statement signer's active key.
pub const ATTEST: &str = "control.attest";

/// The most damaged ledgers a reason names; the rest are counted.
const NAMED: usize = 5;

/// Why the catalog's ledgers do not all verify, or `Ok` with how many did.
pub fn ledgers(catalog: &dyn Catalog, stores: &dyn Ledgers) -> Result<usize, String> {
    let zones = catalog
        .all_zones()
        .map_err(|error| format!("the catalog could not be listed: {error}"))?;
    let mut verified = 0;
    let mut failed = Vec::new();
    for zone in &zones {
        let ledgers = match catalog.list_ledgers(zone.tenant, &Selector::Id(zone.id.clone())) {
            Ok(ledgers) => ledgers,
            Err(error) => {
                failed.push(format!(
                    "zone {}: its ledgers could not be listed: {error}",
                    zone.id
                ));
                continue;
            }
        };
        for ledger in &ledgers {
            let store = stores.ledger(zone.tenant, &zone.id, &ledger.id);
            match store
                .verify_at_load()
                .map_err(|error| error.to_string())
                .and_then(|_| statements(store.as_ref()))
            {
                Ok(()) => verified += 1,
                Err(error) => failed.push(format!("ledger {}/{}: {error}", zone.id, ledger.id)),
            }
        }
    }
    if failed.is_empty() {
        return Ok(verified);
    }
    let more = failed.len().saturating_sub(NAMED);
    Err(format!(
        "{} ledger(s) do not verify: {}{}",
        failed.len(),
        failed
            .iter()
            .take(NAMED)
            .cloned()
            .collect::<Vec<_>>()
            .join("; "),
        if more > 0 {
            format!("; and {more} more")
        } else {
            String::new()
        }
    ))
}

/// Whether every ref of `store` can be read: a ref whose cached head statement is more than one
/// push behind it is refused at every read, since a statement is signed again only for the state
/// signed last or one push past it (BUG-0481). The cache lags so only when it could not be written
/// (BUG-0447); a push once it can be written moves it on.
fn statements(store: &dyn crate::store::LedgerStore) -> Result<(), String> {
    for (name, state) in store.list_refs().map_err(|error| error.to_string())? {
        let Some(cached) = store
            .read_signature(&name)
            .map_err(|error| error.to_string())?
        else {
            continue;
        };
        let Some(statement) = permguard_objects::statement::SignedHead::decode(&cached)
            .ok()
            .and_then(|signed| signed.statement_unverified().ok())
        else {
            continue;
        };
        if statement.counter.saturating_add(1) < state.counter {
            return Err(format!(
                "the ref `{name}` is at counter {} and its head statement cache at {}: the cache \
                 could not be written, and the ref's reads are refused until it can be and the \
                 ref is pushed again",
                state.counter, statement.counter
            ));
        }
    }
    Ok(())
}

/// What one check needs, taken from the plane's context when its services start.
struct Checks {
    health: PlaneHealth,
    catalog: Option<Arc<dyn Catalog>>,
    /// The ledgers' stores, in the plane's data: none where the plane keeps no data.
    ledgers: Option<Arc<dyn Ledgers>>,
    signer:
        Option<permguard_host::composition::Signer<permguard_host::composition::HeadStatementV1>>,
    /// The last reason the ledgers were said not to verify.
    said: Mutex<Option<String>>,
}

impl Checks {
    /// Checks every requirement once and reports it to the plane's lifecycle.
    fn run(&self) {
        let now = SystemTime::now();
        if let (Some(catalog), Some(stores)) = (&self.catalog, &self.ledgers) {
            match ledgers(catalog.as_ref(), stores.as_ref()) {
                Ok(_) => {
                    *self
                        .said
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                    self.health.satisfy(LEDGERS);
                }
                Err(reason) => {
                    // Said once per reason, not once a minute.
                    let mut said = self
                        .said
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    if said.as_deref() != Some(reason.as_str()) {
                        *said = Some(reason.clone());
                        tracing::warn!(
                            event.name = "control.ledgers_unverified",
                            component = "control-plane",
                            reason = %reason,
                            "a ledger of the catalog does not verify: the plane is not ready on it"
                        );
                    }
                    drop(said);
                    self.health.wait(LEDGERS, reason, now);
                }
            }
        }
        if let Some(signer) = &self.signer {
            match signer.ready() {
                Ok(()) => self.health.satisfy(ATTEST),
                Err(error) => self.health.wait(
                    ATTEST,
                    format!("the head statements cannot be signed: {error}"),
                    now,
                ),
            }
        }
    }
}

/// The service the plane mounts.
pub struct ReadinessService {
    /// The stores this plane composed: the ledgers it verifies are the ones it serves.
    ledgers: crate::plane::ComposedStores,
    running: Mutex<Option<JoinHandle<()>>>,
}

impl ReadinessService {
    pub fn new(ledgers: crate::plane::ComposedStores) -> Self {
        Self {
            ledgers,
            running: Mutex::new(None),
        }
    }
}

impl PlaneTask for ReadinessService {
    fn name(&self) -> &'static str {
        "readiness"
    }

    fn start<'a>(&'a self, context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let catalog = context.catalog().cloned();
            // The ring is a requirement where the git-like store is served: a catalog to resolve
            // ledgers and a signer to attest heads.
            let signer = catalog
                .as_ref()
                .and_then(|_| crate::handles::head_signer(context));
            let checks = Arc::new(Checks {
                health: context.health(),
                catalog,
                ledgers: self.ledgers.under(context).map(|stores| stores.ledgers),
                signer,
                said: Mutex::new(None),
            });
            // Before the Host settles the plane: what does not verify keeps it in Load.
            let first = Arc::clone(&checks);
            tokio::task::spawn_blocking(move || first.run()).await?;
            let looping = Arc::clone(&checks);
            let handle = tokio::spawn(async move {
                let mut interval = tokio::time::interval(EVERY);
                interval.tick().await;
                loop {
                    interval.tick().await;
                    let checks = Arc::clone(&looping);
                    if tokio::task::spawn_blocking(move || checks.run())
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
            *self
                .running
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handle);
            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a PlaneContext<'a>) -> BoxFuture<'a, Result<()>> {
        if let Some(handle) = self
            .running
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            handle.abort();
        }
        ready(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::store::FileLedgers;
    use permguard_core::lifecycle::{Kind, Phase};
    use std::path::{Path, PathBuf};

    fn scratch(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "permguard-cp-readiness-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    /// A catalog with one zone and one ledger, and that ledger's directory.
    fn catalog(root: &Path) -> (Arc<dyn Catalog>, PathBuf) {
        let catalog = permguard_std::catalog::FileCatalog::new(root.join("zones"));
        let zone = catalog
            .create_zone("delivery", permguard_core::identifier::Tenant::Application)
            .expect("a zone");
        let ledger = catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Application,
                &Selector::Id(zone.id.clone()),
                "policies",
            )
            .expect("a ledger");
        let directory = root
            .join("zones")
            .join("tenants")
            .join("application")
            .join("zones")
            .join(&zone.id)
            .join("ledgers")
            .join(&ledger.id);
        (Arc::new(catalog), directory)
    }

    /// A `control.attest` ring under `root`, with an active key or none.
    fn signer(
        root: &Path,
        active: bool,
    ) -> permguard_host::composition::Signer<permguard_host::composition::HeadStatementV1> {
        use permguard_core::keys::KeyManager as _;

        let keys = Arc::new(permguard_std::keys::DirectoryKeyManager::new(
            root.join("keys"),
            permguard_std::keys::KeyPolicy {
                publish_ahead: Duration::ZERO,
                rotate_every: Duration::from_secs(3600),
                retain: Duration::from_secs(3600),
                verify_retain: Duration::from_secs(3600),
            },
        ));
        if active {
            keys.maintain().expect("an active key");
        }
        crate::handles::head_signer_for_tests(keys)
    }

    /// A Control Plane in Load, and its checks.
    fn plane(
        catalog: Option<Arc<dyn Catalog>>,
        zones_root: PathBuf,
        signer: Option<
            permguard_host::composition::Signer<permguard_host::composition::HeadStatementV1>,
        >,
    ) -> (permguard_core::Health, Checks) {
        let health = permguard_core::Health::default();
        health
            .lifecycle()
            .enter("control", Kind::Plane, true, Phase::Load);
        let checks = Checks {
            health: PlaneHealth::new(health.clone(), "control"),
            catalog,
            ledgers: Some(Arc::new(FileLedgers::new(zones_root))),
            signer,
            said: Mutex::new(None),
        };
        (health, checks)
    }

    /// BUG-0255: every ledger of the catalog verifies before the plane is ready: an empty one, or
    /// one pinned to this build's `FORMAT` whose refs parse and name heads the store holds.
    /// Another `FORMAT`, an unpinned store with content, or a ref that does not read names the
    /// ledger.
    #[test]
    fn a_ledger_that_does_not_verify_is_named() {
        let root = scratch("ledgers");
        let (catalog, directory) = catalog(&root);
        let zones = root.join("zones");
        assert_eq!(
            ledgers(catalog.as_ref(), &FileLedgers::new(&zones)),
            Ok(1),
            "an empty ledger"
        );

        std::fs::create_dir_all(&directory).expect("the directory");
        std::fs::write(directory.join("FORMAT"), "1\n").expect("pinned");
        assert_eq!(
            ledgers(catalog.as_ref(), &FileLedgers::new(&zones)),
            Ok(1),
            "a pinned, empty ledger"
        );

        let ledger = directory
            .file_name()
            .and_then(|name| name.to_str())
            .expect("its id")
            .to_owned();
        std::fs::write(directory.join("FORMAT"), "9\n").expect("another format");
        let why = ledgers(catalog.as_ref(), &FileLedgers::new(&zones)).expect_err("another format");
        assert!(why.contains(&ledger), "{why}");

        std::fs::remove_file(directory.join("FORMAT")).expect("unpinned");
        std::fs::create_dir_all(directory.join("objects")).expect("content");
        let why = ledgers(catalog.as_ref(), &FileLedgers::new(&zones))
            .expect_err("unpinned with content");
        assert!(
            why.contains(&ledger) && why.contains("unversioned"),
            "{why}"
        );

        std::fs::write(directory.join("FORMAT"), "1\n").expect("pinned");
        std::fs::create_dir_all(directory.join("refs")).expect("refs");
        std::fs::write(directory.join("refs").join("main"), "not a ref").expect("a broken ref");
        let why = ledgers(catalog.as_ref(), &FileLedgers::new(&zones))
            .expect_err("a ref that does not read");
        assert!(why.contains(&ledger), "{why}");
    }

    /// BUG-0447: a ref whose cached head statement is more than one push behind it, which every
    /// read refuses, names the ledger; one push behind, which a read signs again, does not.
    #[test]
    fn a_ref_its_statement_cache_lags_two_pushes_behind_is_named() {
        use crate::store::LedgerStore as _;

        let root = scratch("statements");
        let (_, directory) = catalog(&root);
        let store = crate::store::FileObjectStore::new(&directory);
        assert_eq!(statements(&store), Ok(()), "no ref");
        let head = permguard_objects::Digest::compute(b"a head");
        std::fs::create_dir_all(directory.join("refs")).expect("refs");
        std::fs::write(
            directory.join("refs").join("main"),
            format!(
                "{{\"version\":1,\"head\":\"{head}\",\"counter\":3,\"previous\":\"{head}\"}}\n"
            ),
        )
        .expect("a ref at counter 3");
        assert_eq!(statements(&store), Ok(()), "nothing cached");
        let cached = |counter: u64| {
            let statement = permguard_objects::statement::HeadStatement {
                zone: "zone".to_owned(),
                ledger: "ledger".to_owned(),
                r#ref: "main".to_owned(),
                digest: head.clone(),
                counter,
                signed_at: 0,
                authority_host_id: [0x11; 16],
                ref_digest: head.clone(),
                ring_epoch: 0,
                key_set_digest: head.clone(),
            };
            let signed = permguard_objects::statement::SignedHead::sign_with(
                &statement,
                permguard_objects::crypto::suite::Suite::Ed25519Sha256V1,
                b"kid",
                |_| Ok(vec![0; 64]),
            )
            .expect("signed");
            store
                .write_signature("main", &signed.encode().expect("encoded"))
                .expect("cached");
        };
        cached(2);
        assert_eq!(statements(&store), Ok(()), "one push behind");
        cached(1);
        let why = statements(&store).expect_err("two pushes behind");
        assert!(
            why.starts_with("the ref `main` is at counter 3 and its head statement cache at 1"),
            "{why}"
        );
    }

    /// BUG-0255: a plane holding a ledger that does not verify stays in Load with the reason, not
    /// ready; repaired, the next check promotes it, with no restart.
    #[test]
    fn a_plane_is_ready_only_once_its_ledgers_verify() {
        let root = scratch("promote");
        let (catalog, directory) = catalog(&root);
        std::fs::create_dir_all(&directory).expect("the directory");
        std::fs::write(directory.join("FORMAT"), "9\n").expect("another format");
        let (health, checks) = plane(Some(catalog), root.join("zones"), None);

        checks.run();
        health.lifecycle().settle("control");
        assert_eq!(health.lifecycle().phase("control"), Some(Phase::Load));
        let reason = health
            .lifecycle()
            .component("control")
            .and_then(|component| component.reason)
            .unwrap_or_default();
        assert!(reason.contains("do not verify"), "{reason}");

        std::fs::write(directory.join("FORMAT"), "1\n").expect("repaired");
        checks.run();
        assert_eq!(health.lifecycle().phase("control"), Some(Phase::Ready));
    }

    /// BUG-0255: where the git-like store is served the plane needs an active `control.attest`
    /// key: without one it stays in Load naming it; with one it is ready.
    #[test]
    fn the_head_signer_needs_an_active_key() {
        for (active, expected) in [(false, Phase::Load), (true, Phase::Ready)] {
            let root = scratch(&format!("attest-{active}"));
            let (catalog, _) = catalog(&root);
            let (health, checks) = plane(
                Some(catalog),
                root.join("zones"),
                Some(signer(&root, active)),
            );
            checks.run();
            health.lifecycle().settle("control");
            assert_eq!(
                health.lifecycle().phase("control"),
                Some(expected),
                "{active}"
            );
            if !active {
                let reason = health
                    .lifecycle()
                    .component("control")
                    .and_then(|component| component.reason)
                    .unwrap_or_default();
                assert!(reason.contains("cannot be signed"), "{reason}");
            }
        }
    }
}
