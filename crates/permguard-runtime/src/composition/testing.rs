// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Host whose start a test takes one phase at a time (ISO-014), and what is looked for once a
//! phase failed or was dropped:
//!
//! | What a start may leave      | Looked for with                 |
//! | --------------------------- | ------------------------------- |
//! | somebody waiting for a stop | [`TestHost::stops_listened_to`] |
//! | the claim on the volume     | [`TestHost::claimed`]           |
//! | a file of the volume open   | [`TestHost::open_files`]        |
//! | a task running              | [`TestHost::left_nothing`]      |

#![allow(clippy::expect_used)]

// Said here too: the checks of the sources read a file as test code by what loads it.
#[cfg(test)]
mod memberships;
#[cfg(test)]
mod shared;

use std::path::PathBuf;
use std::sync::{Arc, Weak};

use anyhow::Result;
use permguard_core::planes::settings::DATA_CREDENTIAL;
use permguard_core::{
    BoxFuture, BuildSettings, Config, Layers, ProductIdentity, ServerContext, ServerHost,
};
use permguard_host::composition::{Declaration, HostPart};
use permguard_host::time::{Clock, ManualClock, ManualMonotonic, SystemClock, TimeGuard};
use permguard_host_core::storage::volume::Volume;
use permguard_membership::MembershipsPart;
use permguard_std::audit::RecordingAuditSink;
use permguard_std::storage::MemoryStorage;

use super::identity::Identified;
use super::storage::OpenedStorage;
use super::{Composition, StreamReadsPart};

#[cfg(target_os = "linux")]
fn open_files() -> Vec<PathBuf> {
    std::fs::read_dir("/proc/self/fd")
        .expect("the process's files")
        .filter_map(|held| std::fs::read_link(held.ok()?.path()).ok())
        .collect()
}

#[cfg(target_os = "macos")]
fn open_files() -> Vec<PathBuf> {
    let listed = std::process::Command::new("/usr/sbin/lsof")
        .args(["-n", "-P", "-F", "n", "-p", &std::process::id().to_string()])
        .output()
        .expect("lsof runs");
    String::from_utf8_lossy(&listed.stdout)
        .lines()
        .filter_map(|line| line.strip_prefix('n').map(PathBuf::from))
        .collect()
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn open_files() -> Vec<PathBuf> {
    Vec::new()
}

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

impl Composition {
    /// This composition with `part` in the place of the one of its name that [`TestHost`] gives.
    pub(super) fn with_its_part_replaced(self, part: Arc<dyn HostPart>) -> Self {
        self.without_its_part(part.name()).with_host_part(part)
    }

    /// This composition without the part named `name` that [`TestHost`] gives.
    pub(super) fn without_its_part(mut self, name: &str) -> Self {
        self.parts.retain(|held| held.part.name() != name);

        self
    }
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

    /// Writes `sections` after what the configuration file states.
    pub(super) fn stating(&self, sections: &str) {
        let stated = std::fs::read_to_string(self.file()).expect("the configuration file");
        std::fs::write(self.file(), stated + sections).expect("the configuration file");
    }

    /// Gives this Host an Operations API, which no test binds.
    pub(super) fn administered(&self) {
        let (cert, key) = (
            self.directory.join("listener.pem"),
            self.directory.join("listener.key"),
        );
        permguard_host::credential::testing::write_credential(
            &cert,
            &key,
            "permguard://cluster.local/global/local-region/platform/host/listener",
        )
        .expect("what its listener would show");
        self.stating(&format!(
            "admin:\n  addr: 127.0.0.1:0\n  tls:\n    cert: {}\n    key: {}\n    \
             client_auth: credential\n",
            cert.display(),
            key.display()
        ));
    }

    /// Keeps the state of this Host on a shared backend in the place of its volume, and gives it its
    /// own ring.
    pub(super) fn on_a_shared_backend(&self, composition: Composition) -> Composition {
        self.on_the_backend(composition, |_| ())
    }

    /// [`TestHost::on_a_shared_backend`], of a backend that gives the Host no `T`.
    pub(super) fn on_a_shared_backend_without<T: 'static>(
        &self,
        composition: Composition,
    ) -> Composition {
        self.on_the_backend(composition, |shared| {
            let held = shared.host_handles.len();
            shared.host_handles.retain(|handle| !handle.is::<T>());
            assert!(shared.host_handles.len() < held, "the backend gave none");
        })
    }

    /// `composition` on a backend other instances share, once `changed`.
    fn on_the_backend(
        &self,
        composition: Composition,
        changed: impl Fn(&mut permguard_host::backend::Shared) + Send + Sync + 'static,
    ) -> Composition {
        self.stating(shared::SECTIONS);
        let root = self.backend();
        composition
            .with_secrets(Box::new(shared::OneKey))
            .with_shared_backend(move |_, _| {
                let mut shared = shared::backend(&root);
                changed(&mut shared);
                Ok(shared)
            })
    }

    /// Where [`TestHost::on_a_shared_backend`] keeps that state.
    pub(super) fn backend(&self) -> PathBuf {
        self.directory.join("backend")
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
        .with_host_part(Arc::new(StreamReadsPart))
        .with_host_part(Arc::new(MembershipsPart::default()))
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

    /// What starts this Host with a Data Plane that declares what `declares` adds.
    pub(super) fn with_data_plane(
        &self,
        declares: impl Fn(Declaration) -> Declaration + Send + Sync + 'static,
    ) -> Composition {
        self.composition()
            .with_declared_settings(DATA_CREDENTIAL.settings())
            .with_plane_declaration(move |_| {
                Some(("data", true, declares(Declaration::new("data"))))
            })
    }

    /// The configuration `composition` reads for this Host's Data Plane `name`, whose credential it
    /// writes, with `settings` over the file's.
    pub(super) fn data_plane(
        &self,
        composition: &Composition,
        name: &str,
        settings: &[(&str, &str)],
    ) -> Config {
        let (cert, key) = self.credential(&format!("data-plane/{name}"));
        let named = [
            (DATA_CREDENTIAL.cert, cert.as_str()),
            (DATA_CREDENTIAL.key, key.as_str()),
        ];
        self.config(composition, &[&named[..], settings].concat())
    }

    /// Writes the credential of the Plane `named`, `<kind>/<name>`: its certificate and its key.
    pub(super) fn credential(&self, named: &str) -> (String, String) {
        let file = named.replace('/', "-");
        let (cert, key) = (
            self.directory.join(format!("{file}.pem")),
            self.directory.join(format!("{file}.key")),
        );
        permguard_host::credential::testing::write_credential(
            &cert,
            &key,
            &format!("permguard://cluster.local/global/local-region/platform/{named}"),
        )
        .expect("the Plane's credential");
        (cert.display().to_string(), key.display().to_string())
    }

    /// This Host with a Data Plane and its own ring, as the phases before its capabilities leave it.
    pub(super) fn identified(&self, composition: &Composition) -> (OpenedStorage, Identified) {
        self.signing();
        self.identified_with(composition, &self.data_plane(composition, "default", &[]))
    }

    /// Gives this Host its own ring.
    pub(super) fn signing(&self) {
        self.stating(
            "operations:\n  keys:\n    enabled: true\n    publish_ahead: 10m\n    \
             rotate_every: 1h\n    retain: 90d\n",
        );
    }

    /// This Host under `config`, as the phases before its capabilities leave it.
    pub(super) fn identified_with(
        &self,
        composition: &Composition,
        config: &Config,
    ) -> (OpenedStorage, Identified) {
        let storage = composition
            .open_storage(config, &self.file())
            .expect("the storage");
        let identified = composition
            .open_identity(&storage, &mut std::io::sink())
            .expect("the identity");
        (storage, identified)
    }

    /// [`TestHost::identified`], with `settings` over the file's, on a clock that moves only when
    /// the test moves it.
    pub(super) fn identified_at_will(
        &self,
        composition: &Composition,
        settings: &[(&str, &str)],
    ) -> (Arc<ManualClock>, OpenedStorage, Identified) {
        self.signing();
        let config = self.data_plane(composition, "default", settings);
        self.identified_with_at_will(composition, &config)
    }

    /// [`TestHost::identified_with`], on a clock that moves only when the test moves it.
    pub(super) fn identified_with_at_will(
        &self,
        composition: &Composition,
        config: &Config,
    ) -> (Arc<ManualClock>, OpenedStorage, Identified) {
        let mut storage = composition
            .open_storage(config, &self.file())
            .expect("the storage");
        let wall = Arc::new(ManualClock::at(SystemClock.now()));
        storage.time = Arc::new(TimeGuard::new(
            Arc::clone(&wall) as Arc<dyn Clock>,
            Arc::new(ManualMonotonic::default()),
            std::time::Duration::from_secs(1),
        ));
        let identified = composition
            .open_identity(&storage, &mut std::io::sink())
            .expect("the identity");
        (wall, storage, identified)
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

    /// The files of this Host the process holds open, in their order: where the system names them
    /// for a process of its own, which Linux and macOS do.
    pub(super) fn open_files(&self) -> Vec<String> {
        let root = self.directory.canonicalize().expect("the test's directory");
        let mut held = open_files()
            .into_iter()
            .filter(|path| path.starts_with(&root))
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>();
        held.sort();
        held
    }

    /// Waits until the runtime runs no more than `tasks` and the process holds no file of this Host
    /// open but those of `files`: a dropped phase aborts its tasks, which end at their next turn.
    pub(super) async fn left_nothing(&self, tasks: usize, files: &[String], why: &str) {
        let runtime = tokio::runtime::Handle::current().metrics();
        let left = || -> (usize, Vec<String>) {
            let held = self.open_files().into_iter();
            (
                runtime.num_alive_tasks().saturating_sub(tasks),
                held.filter(|file| !files.contains(file)).collect(),
            )
        };
        let mut now = left();
        for _ in 0..50 {
            if now == (0, Vec::new()) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            now = left();
        }
        panic!("{why}: {} tasks running, and open {:?}", now.0, now.1);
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

/// A space of this Host, `plane` its Plane or the Host's own, attested by the SVID `id` from
/// the Workload API when given, by nothing stated otherwise.
pub(super) fn space_of(
    plane: &'static str,
    svid: Option<&str>,
) -> (&'static str, permguard_host::credential::Space, Arc<Config>) {
    let space = if plane == permguard_core::server::HOST_IDENTIFIER {
        permguard_host::credential::HOST
    } else {
        permguard_host::credential::Space::of_plane(plane).expect("a Plane's space")
    };
    let stated: Vec<(String, String)> = svid
        .map(|id| {
            vec![
                (
                    space.keys.spiffe_socket.to_owned(),
                    "unix:///run/spire/sockets/agent.sock".to_owned(),
                ),
                (space.keys.spiffe_id.to_owned(), id.to_owned()),
            ]
        })
        .unwrap_or_default();
    let config = Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        space.keys.settings().map(str::to_owned).to_vec(),
        Layers::new().with_environment(stated),
    )
    .expect("the layers build a config");
    (plane, space, Arc::new(config))
}
