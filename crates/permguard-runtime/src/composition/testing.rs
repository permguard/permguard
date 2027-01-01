// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Host whose start a test takes one phase at a time (ISO-014), and what is looked for once a
//! phase failed or was dropped:
//!
//! | What a start may leave      | Looked for with                 |
//! | --------------------------- | ------------------------------- |
//! | somebody waiting for a stop | [`TestHost::stops_listened_to`] |
//! | the claim on the volume     | [`TestHost::claimed`]           |

#![allow(clippy::expect_used)]

use std::path::PathBuf;
use std::sync::{Arc, Weak};

use anyhow::Result;
use permguard_core::{
    BoxFuture, BuildSettings, Config, ProductIdentity, ServerContext, ServerHost,
};
use permguard_host_core::storage::volume::Volume;
use permguard_std::audit::RecordingAuditSink;
use permguard_std::storage::MemoryStorage;

use super::Composition;

/// A server host that binds nothing and returns when it is asked to stop.
struct Headless;

impl ServerHost for Headless {
    fn name(&self) -> &'static str {
        "headless"
    }

    fn run<'a>(
        &'a self,
        _context: &'a ServerContext<'a>,
        shutdown: BoxFuture<'a, ()>,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            shutdown.await;
            Ok(())
        })
    }
}

/// A configuration file and the volume it names, in a directory of the test's own.
pub(super) struct TestHost {
    directory: PathBuf,
    /// Held by each future that waits for this Host's stop.
    stop: Arc<()>,
}

impl TestHost {
    /// A federated Host, which names its Platform Plane and its own credential.
    pub(super) fn new(name: &str) -> Self {
        let host = Self::at(name);
        let anchor = host.directory.join("anchor.pem");
        let ca = permguard_host_core::x509::testing::Ca::new("the test's platform anchor", None);
        std::fs::write(&anchor, ca.pem()).expect("the anchor");
        host.configured(&format!(
            "credential:\n  cert: {}\n  key: {}\nplatform:\n  url: https://platform.example:11443\n  \
             identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  \
             anchor: {}\n",
            host.directory.join("host.pem").display(),
            host.directory.join("host.key").display(),
            anchor.display()
        ));
        host
    }

    /// An unfederated Host, which names neither.
    pub(super) fn unfederated(name: &str) -> Self {
        let host = Self::at(name);
        host.configured(
            "host:\n  trust: unfederated\n  namespace: permguard://acme.com/global/eu-west-1/\n",
        );
        host
    }

    fn at(name: &str) -> Self {
        let directory =
            std::env::temp_dir().join(format!("permguard-start-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the test's directory");
        Self {
            directory,
            stop: Arc::default(),
        }
    }

    fn configured(&self, rest: &str) {
        std::fs::write(
            self.file(),
            format!(
                "assurance:\n  profile: development\nworking_dir: {}\npublic:\n  \
                 http: 127.0.0.1:0\n{rest}",
                self.volume().display()
            ),
        )
        .expect("the configuration file");
    }

    pub(super) fn file(&self) -> PathBuf {
        self.directory.join("config.yml")
    }

    pub(super) fn volume(&self) -> PathBuf {
        self.directory.join("volume")
    }

    /// What starts this Host: it is asked to stop by nobody, and reads nothing of its Platform
    /// Plane.
    pub(super) fn composition(&self) -> Composition {
        let stop = Arc::downgrade(&self.stop);
        Composition::new(
            ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>"),
            BuildSettings::new("9.9.9", "2026", "Test Holder"),
            Box::new(Headless),
            Box::new(MemoryStorage::new()),
            Box::new(RecordingAuditSink::new()),
        )
        .with_host_credential_provisioner(|config, host_id| {
            permguard_host::credential::testing::provision_host(config, host_id)
                .map_err(anyhow::Error::msg)
        })
        .with_authority_refresh(|_, _, _| Ok(Box::new(()) as Box<dyn std::any::Any + Send>))
        .with_shutdown_signal(move || {
            let waiting = Weak::upgrade(&stop);
            Box::pin(async move {
                let _waiting = waiting;
                std::future::pending::<()>().await;
            })
        })
    }

    /// The configuration `composition` reads for this Host, with `settings` over the file's.
    pub(super) fn config(&self, composition: &Composition, settings: &[(&str, &str)]) -> Config {
        let settings = settings
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()));
        composition
            .config_from(Some(&self.file()), settings)
            .expect("the configuration")
    }

    /// The volume, claimed as another process would: refused while a start still holds it.
    pub(super) fn claimed(&self) -> permguard_host_core::storage::Result<Volume> {
        Volume::claim(
            &self.volume(),
            permguard_core::assurance::AssuranceProfile::Development,
        )
    }

    /// How many futures wait for this Host's stop.
    pub(super) fn stops_listened_to(&self) -> usize {
        Arc::strong_count(&self.stop) - 1
    }
}

impl Drop for TestHost {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}
