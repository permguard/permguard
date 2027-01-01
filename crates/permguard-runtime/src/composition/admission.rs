// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The first phase of a start: whether this build may serve this configuration at all, on a process
//! and a volume of its own. Nothing is claimed, opened or written here, but the stop is listened to
//! from here on.

use anyhow::{Context, Result, bail};
use permguard_core::{BoxFuture, Config};
use permguard_host::composition::Declaration;

use super::Composition;

/// What a start was admitted with.
pub(super) struct Admitted {
    /// Resolves when the process is asked to stop: listened to since this phase, awaited by the
    /// last one.
    pub(super) shutdown: BoxFuture<'static, ()>,
    /// What the selected Planes declare, read once.
    pub(super) declared: Vec<Declaration>,
}

impl Composition {
    /// Admits a start under `config`: the backend it names is one this build serves, the stop is
    /// listened to, and the process and the volume are private.
    pub(super) fn admit(&self, config: &Config) -> Result<Admitted> {
        // What the selected Planes declare, read once.
        let declared = self.declarations(config);
        self.backend_served(config, &declared)?;
        self.refuse_parts_of_one_name(config)?;

        // First, before anything that takes time. Preparing a volume generates keys and writes them
        // down, and a stop signal that arrives while that is happening is a stop signal the process
        // has to survive — the alternative is dying where it stands, halfway through writing the
        // material it will be asked for on the next start. What this resolves to is awaited far
        // below; that it is listening starts here.
        let shutdown = self.stop_listened_to(config)?;

        // An unfederated Host runs no space (`req1-iam-community.md` Trust: federated or
        // unfederated): a Plane that needs one is refused before the volume is touched.
        self.refuse_spaces_unfederated(config)?;
        judged_private(config)?;

        Ok(Admitted { shutdown, declared })
    }

    /// The backend is chosen here, per process (iteration 03, decision E7). A build that
    /// registered no adapter for the other backend serves from files alone: a configuration
    /// that names it is refused before anything is opened, never served from a volume it did
    /// not ask for. A Plane may keep its state on files alone (E6, decision X111).
    fn backend_served(&self, config: &Config, declared: &[Declaration]) -> Result<()> {
        if config.storage_backend().has_volume() {
            return Ok(());
        }
        if self.shared_backend.is_none() {
            bail!(
                "storage.backend is `{}`, and this build serves from `{}` alone",
                config.storage_backend().as_str(),
                permguard_core::volume::Backend::Files.as_str()
            );
        }
        let on_files_alone = declared
            .iter()
            .find(|declaration| declaration.is_on_files_alone())
            .map(Declaration::plane);
        if let Some(plane) = on_files_alone {
            let what = permguard_host::credential::Space::of_plane(plane).map_or_else(
                || format!("the plane `{plane}`"),
                |space| space.what.to_owned(),
            );
            bail!(
                "storage.backend is `{}`, and a process that runs {what} keeps its state on `{}`: \
                 run {what} in a process of its own",
                config.storage_backend().as_str(),
                permguard_core::volume::Backend::Files.as_str()
            );
        }
        Ok(())
    }

    /// The stop this process is asked for, listened to from now on.
    fn stop_listened_to(&self, config: &Config) -> Result<BoxFuture<'static, ()>> {
        Ok(match (&self.shutdown_factory, &self.process_shutdown) {
            (Some(factory), _) => factory(),
            // A recovery drain (TD-2) stops as soon as it has started: Load has resumed what an
            // earlier drain left, and the drain that follows ships the rest or says it did not.
            (None, _) if config.shutdown_recover_drain() => Box::pin(async {}),
            // The process's own stop signals, which whoever owns the process listens for: this
            // package installs no signal handler.
            (None, Some(listen)) => listen(),
            (None, None) => bail!(
                "this composition was given no way to be stopped: compose a shutdown signal, or \
                 the process's own"
            ),
        })
    }
}

/// The process and the volume are private before the claim writes or reads anything on it
/// (TS-5): core dumps disabled, no root, every entry the process's own and owner-only, no
/// link. A volume not yet created has nothing to judge, and is created owner-only. From
/// `production` a shortfall stops Bootstrap; below, each is logged with its code.
fn judged_private(config: &Config) -> Result<()> {
    let hardened =
        permguard_host::hardening::harden(config.working_dir(), config.assurance().profile())
            .with_context(|| {
                format!(
                    "verifying the process and the volume at {} are private",
                    config.working_dir().display()
                )
            })?;
    for shortfall in &hardened.reported {
        tracing::warn!(
            event.name = "host.hardening_reported",
            code = shortfall.code,
            detail = %shortfall.detail,
            "accepted under `development`, refused from `production`"
        );
    }
    tracing::info!(
        event.name = "host.hardened",
        directories = hardened.directories,
        files = hardened.files,
        reported = hardened.reported.len(),
        "the process and the volume were verified private"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use permguard_host::composition::{HostPart, HostState, OpenedPart};

    use super::super::testing::TestHost;
    use super::*;

    /// ISO-014: a start admitted listens to its stop and has made nothing yet; dropped, it listens
    /// no more.
    #[test]
    fn iso_014_a_start_admitted_listens_to_its_stop_and_touches_no_volume() {
        let host = TestHost::new("admission-admits");
        let composition = host.composition();
        let config = host.config(&composition, &[]);

        let admitted = composition.admit(&config).expect("admitted");

        assert_eq!(host.stops_listened_to(), 1);
        assert!(!host.volume().exists(), "the volume was created");
        drop(admitted);
        assert_eq!(host.stops_listened_to(), 0);
    }

    /// A part of its own name, which opens nothing.
    struct Named(&'static str);

    impl HostPart for Named {
        fn name(&self) -> &'static str {
            self.0
        }

        fn open(&self, _: &HostState<'_>) -> Result<Box<dyn OpenedPart>> {
            bail!("nothing opens it")
        }
    }

    /// Two different parts of one name are refused before anything is claimed, whichever comes
    /// first, and the same one brought by two Planes is one part.
    #[test]
    fn two_different_parts_of_one_name_refuse_the_start() {
        let host = TestHost::new("admission-parts");
        let brought: Arc<dyn HostPart> = Arc::new(Named("reports"));
        let composition = || host.composition().with_host_part(Arc::clone(&brought));
        let config = host.config(&composition(), &[]);

        composition()
            .with_host_part(Arc::clone(&brought))
            .admit(&config)
            .expect("the same part, brought twice");
        let refused = composition()
            .with_host_part(Arc::new(Named("reports")))
            .admit(&config)
            .err()
            .expect("another part of its name");

        assert!(
            format!("{refused:#}").contains("named `reports`"),
            "{refused:#}"
        );
        assert!(!host.volume().exists(), "the volume was created");
    }

    /// ISO-014: a start refused once it listens to its stop leaves nobody listening, and the same
    /// process admits the next one.
    #[test]
    fn iso_014_a_start_refused_listens_no_more_and_the_next_one_is_admitted() {
        let host = TestHost::unfederated("admission-refuses");
        let refusing = host
            .composition()
            .with_plane_declaration(|_| Some(("control", true, Declaration::new("control"))));
        let config = host.config(&refusing, &[]);

        let refused = refusing
            .admit(&config)
            .err()
            .expect("a Plane with no space");

        assert!(
            format!("{refused:#}").contains("unfederated"),
            "{refused:#}"
        );
        assert_eq!(host.stops_listened_to(), 0);
        assert!(!host.volume().exists(), "the volume was created");

        let composition = host.composition();
        composition
            .admit(&host.config(&composition, &[]))
            .expect("the next start");
    }
}
