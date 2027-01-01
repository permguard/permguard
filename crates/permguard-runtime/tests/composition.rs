// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The composition of a Host with no server in the build (the crate boundaries refactoring,
//! RD-15): it opens the Host on its volume and runs the server host it was handed, on the caller's
//! runtime, and what reaches outside the process is refused by name until an adapter is composed.
//!
//! | What is composed                                  | What the start does                        |
//! | ------------------------------------------------- | ------------------------------------------ |
//! | a shutdown signal, a server host that binds none  | opens the Host, runs the host once, stops  |
//! | no shutdown signal and no process signal          | refuses before it touches the volume       |
//! | no client to read the Platform Plane with         | refuses: every Host reads its document     |
//! | no `platform`, or an `authority` section          | refuses, naming `platform`                 |
//! | what opens a Plane's own state                    | opens it in its space; its error refuses   |
//!
//! The server's own suites prove the same start with a server's adapters composed.

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use permguard_core::{BoxFuture, BuildSettings, ProductIdentity, ServerContext, ServerHost};
use permguard_runtime::Composition;
use permguard_std::audit::RecordingAuditSink;
use permguard_std::storage::MemoryStorage;

/// A server host that binds nothing: it counts its runs and returns when it is asked to stop.
struct Headless(Arc<AtomicUsize>);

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
            self.0.fetch_add(1, Ordering::SeqCst);
            shutdown.await;
            Ok(())
        })
    }
}

fn composition(runs: &Arc<AtomicUsize>) -> Composition {
    Composition::new(
        ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>"),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Box::new(Headless(Arc::clone(runs))),
        Box::new(MemoryStorage::new()),
        Box::new(RecordingAuditSink::new()),
    )
    // Every space starts with its credential, the Host's included: written once its identity
    // is open, where the fixture's configuration names it.
    .with_host_credential_provisioner(|config, host_id| {
        permguard_host::credential::testing::provision_host(config, host_id)
            .map_err(anyhow::Error::msg)
    })
}

/// A configuration file and the volume it names, each the test's own: its Platform Plane named,
/// under an anchor of the test's own.
fn fixture(name: &str) -> (PathBuf, PathBuf) {
    fixture_with(name, true)
}

fn fixture_with(name: &str, platform: bool) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "permguard-runtime-test-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the fixture directory");
    let volume = dir.join("volume");
    let file = dir.join("config.yml");
    let anchor = dir.join("anchor.pem");
    std::fs::write(
        &anchor,
        permguard_host_core::x509::testing::Ca::new("the test's platform anchor", None).pem(),
    )
    .expect("the anchor");
    let named = if platform {
        format!(
            "platform:\n  url: https://platform.example:11443\n  identifier: \
             permguard://cluster.local/global/local-region/platform/platform-plane\n  anchor: {}\n",
            anchor.to_str().expect("a UTF-8 path")
        )
    } else {
        String::new()
    };
    std::fs::write(
        &file,
        format!(
            "assurance:\n  profile: development\nworking_dir: {}\npublic:\n  http: 127.0.0.1:0\n\
             credential:\n  cert: {}\n  key: {}\n{named}",
            volume.to_str().expect("a UTF-8 path"),
            dir.join("host.pem").to_str().expect("a UTF-8 path"),
            dir.join("host.key").to_str().expect("a UTF-8 path")
        ),
    )
    .expect("the configuration file");
    (file, volume)
}

async fn start(composition: &Composition, file: &Path, inputs: &[(&str, &str)]) -> Result<()> {
    let config = composition.config_from(
        Some(file),
        inputs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
    )?;
    let mut out = Vec::new();
    composition.serve(&config, file, &mut out).await
}

/// The client that reads the Platform Plane's document, here one that reads nothing: what a
/// build composes from the client library.
fn reading_nothing(composition: Composition) -> Composition {
    composition.with_authority_refresh(|_, _, _| Ok(Box::new(()) as Box<dyn std::any::Any + Send>))
}

#[tokio::test]
async fn test_a_headless_host_opens_on_its_volume_and_runs_the_host_it_was_handed() {
    let runs = Arc::new(AtomicUsize::new(0));
    let composition = reading_nothing(composition(&runs))
        .with_shutdown_signal(|| Box::pin(std::future::ready(())));
    let (file, volume) = fixture("opens");

    start(&composition, &file, &[])
        .await
        .expect("the Host starts and stops");

    assert_eq!(runs.load(Ordering::SeqCst), 1, "the server host ran once");
    // The Host was opened on the volume: it is claimed, and holds the identity the start
    // provisioned under `development`.
    let claimed = permguard_host_core::storage::volume::Volume::claim(
        &volume,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("the volume is released once the start returns");
    assert!(
        permguard_host::identity::witness_of(&claimed)
            .expect("the identity is read")
            .is_some(),
        "the start provisioned no identity"
    );
}

#[tokio::test]
async fn test_a_start_nothing_can_stop_is_refused_before_the_volume_is_touched() {
    let runs = Arc::new(AtomicUsize::new(0));
    let composition = composition(&runs);
    let (file, volume) = fixture("unstoppable");

    let refused = start(&composition, &file, &[])
        .await
        .expect_err("no shutdown signal and no process signal");

    assert!(
        format!("{refused:#}").contains("no way to be stopped"),
        "{refused:#}"
    );
    assert_eq!(runs.load(Ordering::SeqCst), 0, "the server host never ran");
    assert!(!volume.exists(), "the volume was created");
}

/// SEC-047: every Host reads its Platform Plane, never an Authority Plane of its own naming: a
/// composition with no client to read the document is refused, and so is a configuration with
/// no `platform`, or with an `authority` section, each naming `platform`.
#[tokio::test]
async fn test_sec_047_a_host_names_its_platform_plane_and_reads_it() {
    let runs = Arc::new(AtomicUsize::new(0));
    let composition = composition(&runs).with_shutdown_signal(|| Box::pin(std::future::ready(())));
    let (file, _) = fixture("no-client");
    let refused = start(&composition, &file, &[])
        .await
        .expect_err("no client reads the document");
    assert!(
        format!("{refused:#}").contains("no client to read the Platform Plane's document"),
        "{refused:#}"
    );

    let composition = reading_nothing(composition);
    let (file, _) = fixture_with("no-platform", false);
    let refused = start(&composition, &file, &[])
        .await
        .expect_err("no platform");
    assert!(
        format!("{refused:#}").contains("`platform` names no Platform Plane"),
        "{refused:#}"
    );

    let (file, _) = fixture("authority-section");
    let text = std::fs::read_to_string(&file).expect("the configuration");
    std::fs::write(
        &file,
        format!("{text}authority:\n  url: https://sts.example\n"),
    )
    .expect("written");
    let refused = start(&composition, &file, &[])
        .await
        .expect_err("an authority section");
    assert!(format!("{refused:#}").contains("`platform`"), "{refused:#}");
    assert_eq!(runs.load(Ordering::SeqCst), 0, "the server host never ran");
}

/// `req1-iam-community.md` Run a Plane with its credential (Start): every space starts with its
/// credential, the Host's included; a configuration that gives the Host none stops the start,
/// naming the settings to give, and the server host never runs.
#[tokio::test]
async fn a_start_whose_host_has_no_credential_stops_naming_the_setting() {
    let runs = Arc::new(AtomicUsize::new(0));
    let composition = reading_nothing(composition(&runs))
        .with_shutdown_signal(|| Box::pin(std::future::ready(())));
    let (file, _) = fixture("without-credential");
    // The fixture's configuration with its `credential` section left out.
    let text = std::fs::read_to_string(&file).expect("the configuration");
    let (before, after) = text.split_once("credential:\n").expect("its credential");
    let after = after
        .split_once("platform:")
        .map(|(_, platform)| format!("platform:{platform}"))
        .expect("its platform");
    std::fs::write(&file, format!("{before}{after}")).expect("the configuration file");

    let refused = start(&composition, &file, &[])
        .await
        .expect_err("a Host without its credential");

    let said = format!("{refused:#}");
    assert!(
        said.contains("the Host has no credential")
            && said.contains("`credential.cert` and `credential.key`"),
        "{said}"
    );
    assert_eq!(runs.load(Ordering::SeqCst), 0, "the server host never ran");
}

/// `req1-iam-community.md` Host, Configuration and runtime state (CL-HOST-05): a start whose
/// configuration no longer names a space the Host's registry holds is refused `spaces_mismatch`,
/// naming the space: a space keeps its identifier for life, and removing one needs every
/// instance stopped. The server host never runs.
#[tokio::test]
async fn a_start_whose_configuration_drops_a_space_of_the_registry_stops_spaces_mismatch() {
    let runs = Arc::new(AtomicUsize::new(0));
    let composition = reading_nothing(composition(&runs))
        .with_shutdown_signal(|| Box::pin(std::future::ready(())));
    let (file, volume) = fixture("mismatch");
    start(&composition, &file, &[])
        .await
        .expect("the first start");
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    // An earlier start of this Host ran a Control Plane: its space is in the registry.
    let control = permguard_core::identifier::PermguardId::parse(
        "permguard://cluster.local/global/local-region/platform/control-plane/billing",
    )
    .expect("an identifier");
    {
        let claimed = permguard_host_core::storage::volume::Volume::claim(
            &volume,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("the volume is released once the start returns");
        permguard_host::spaces::open(
            &permguard_host::spaces::VolumeSpaces::new(&claimed),
            std::slice::from_ref(&control),
            permguard_core::time::unix_now() * 1000,
        )
        .expect("the space is recorded");
    }

    let refused = start(&composition, &file, &[])
        .await
        .expect_err("a configuration that no longer names the space");

    let said = format!("{refused:#}");
    assert!(
        said.contains(permguard_core::codes::iam::SPACES_MISMATCH)
            && said.contains(&control.to_string()),
        "{said}"
    );
    assert_eq!(
        runs.load(Ordering::SeqCst),
        1,
        "the server host did not run again"
    );
}

/// Listens as a server does, on a signal of the test's own, and keeps each listening task's handle,
/// so a test reads whether the start ended it.
#[derive(Clone)]
struct Hangups {
    signal: tokio::sync::broadcast::Sender<()>,
    listening: Arc<std::sync::Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl Hangups {
    fn new() -> Self {
        Self {
            signal: tokio::sync::broadcast::channel(8).0,
            listening: Arc::default(),
        }
    }

    /// `composition` hearing these hangups, each counted in `heard`.
    fn heard_by(&self, composition: Composition, heard: &Arc<AtomicUsize>) -> Composition {
        let (hangups, heard) = (self.clone(), Arc::clone(heard));
        composition
            .with_reload_handler(move || {
                heard.fetch_add(1, Ordering::SeqCst);
            })
            .with_hangup_listener(move |handler| {
                let mut signal = hangups.signal.subscribe();
                let task = tokio::spawn(async move {
                    while signal.recv().await.is_ok() {
                        handler();
                    }
                });
                hangups
                    .listening
                    .lock()
                    .expect("the listening tasks")
                    .push(task.abort_handle());
                task
            })
    }

    fn still_listening(&self) -> usize {
        let listening = self.listening.lock().expect("the listening tasks");
        listening.iter().filter(|task| !task.is_finished()).count()
    }
}

/// Runs what is ready: a task aborted ends at its next turn.
async fn settled() {
    for _ in 0..100 {
        tokio::task::yield_now().await;
    }
}

/// ISO-014: a start that fails after its reload listener is installed takes it down, and the next
/// start in the same process is the only one that hears a reload.
#[tokio::test]
async fn iso_014_a_start_that_fails_leaves_no_reload_listener() {
    let runs = Arc::new(AtomicUsize::new(0));
    let hangups = Hangups::new();
    let (failed, retried) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (file, _) = fixture("fails-listening");

    // No client reads the Platform Plane's document: refused once the listener is installed.
    let refusing = hangups
        .heard_by(composition(&runs), &failed)
        .with_shutdown_signal(|| Box::pin(std::future::ready(())));
    let refused = start(&refusing, &file, &[]).await.expect_err("no client");
    assert!(format!("{refused:#}").contains("no client"), "{refused:#}");
    settled().await;
    let left = hangups.still_listening();

    // The retry, asked to reload once while it serves.
    let retry = {
        let (signal, heard) = (hangups.signal.clone(), Arc::clone(&retried));
        hangups
            .heard_by(reading_nothing(composition(&runs)), &retried)
            .with_shutdown_signal(move || {
                let (signal, heard) = (signal.clone(), Arc::clone(&heard));
                Box::pin(async move {
                    signal.send(()).expect("somebody listens");
                    while heard.load(Ordering::SeqCst) == 0 {
                        tokio::task::yield_now().await;
                    }
                    settled().await;
                })
            })
    };
    start(&retry, &file, &[]).await.expect("the retry serves");

    assert_eq!(retried.load(Ordering::SeqCst), 1, "the retry reloaded once");
    assert_eq!(
        (left, failed.load(Ordering::SeqCst)),
        (0, 0),
        "(listeners the failed start left, reloads it still ran beside the retry)"
    );
}

/// The Platform Plane's client of a build, here one whose first document names no source of a
/// certificate, the kind of every credential of these Hosts: the platform asks the Host to stop
/// (SEC-054).
fn stopped_by_the_platform(composition: Composition) -> Composition {
    composition.with_authority_refresh(|_, source, _| {
        let named = permguard_host::platform::testing::record("https://localhost:8443")
            .map_err(anyhow::Error::msg)?;
        let spiffe_only = permguard_host::platform::document::sealed(
            named.platform().clone(),
            vec![permguard_core::platform::InfrastructureSource {
                name: "acme-spire".to_owned(),
                kind: permguard_core::platform::SourceKind::Spiffe,
            }],
            named.authority().clone(),
            named.audit().clone(),
            named.inventory().clone(),
        )
        .map_err(anyhow::Error::msg)?;
        source.platform.offer(spiffe_only);
        Ok(Box::new(()) as Box<dyn std::any::Any + Send>)
    })
}

/// ISO-014: a stop the platform asks for ends the reload listener, as any other stop does.
#[tokio::test]
async fn iso_014_a_stop_the_platform_asks_for_leaves_no_reload_listener() {
    let runs = Arc::new(AtomicUsize::new(0));
    let hangups = Hangups::new();
    let (file, _) = fixture("platform-stops-listening");
    let composition = hangups
        .heard_by(
            stopped_by_the_platform(composition(&runs)),
            &Arc::new(AtomicUsize::new(0)),
        )
        .with_shutdown_signal(|| Box::pin(std::future::pending()));

    let stopped = start(&composition, &file, &[])
        .await
        .expect_err("the platform asks for the stop");

    assert!(format!("{stopped:#}").contains("acme-spire"), "{stopped:#}");
    assert_eq!(runs.load(Ordering::SeqCst), 1, "the server host ran");
    settled().await;
    assert_eq!(hangups.still_listening(), 0, "reload listeners left");
}

/// A Data Plane that declares nothing, which makes the Host a member.
fn with_data_plane(composition: Composition) -> Composition {
    composition
        .with_declared_settings(permguard_core::planes::settings::DATA_CREDENTIAL.settings())
        .with_plane_declaration(|_| {
            Some((
                "data",
                true,
                permguard_host::composition::Declaration::new("data"),
            ))
        })
}

/// Writes the credential of the Data Plane of the Host `file` configures: its certificate and key.
fn data_credential(file: &Path) -> (String, String) {
    let dir = file.parent().expect("the fixture directory");
    let (cert, key) = (dir.join("data.pem"), dir.join("data.key"));
    permguard_host::credential::testing::write_credential(
        &cert,
        &key,
        "permguard://cluster.local/global/local-region/platform/data-plane/default",
    )
    .expect("the Data Plane's credential");
    (cert.display().to_string(), key.display().to_string())
}

/// Commits `volume` to a recovery principal, as `host grants bootstrap` leaves it.
fn commit_bootstrap(volume: &Path) {
    let fingerprint = "ab".repeat(32);
    let principal = permguard_host::authz::store::bootstrap_principal(&fingerprint)
        .expect("a principal")
        .to_string();
    // {1: principal, 2: fingerprint, 3: 10}, canonical CBOR.
    let mut bytes = vec![0xa3];
    for (key, text) in [(1, &principal), (2, &fingerprint)] {
        let length = u8::try_from(text.len()).expect("a short text");
        bytes.extend([key, 0x78, length]);
        bytes.extend(text.as_bytes());
    }
    bytes.extend([3, 10]);
    let authz = volume.join("host").join("authz");
    std::fs::create_dir_all(&authz).expect("the directory");
    std::fs::write(authz.join("bootstrap.cbor"), bytes).expect("the commitment");
}

/// The tasks of this runtime once what a start aborted has ended.
async fn tasks_left() -> usize {
    let runtime = tokio::runtime::Handle::current();
    let until = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while runtime.metrics().num_alive_tasks() > 0 && tokio::time::Instant::now() < until {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    runtime.metrics().num_alive_tasks()
}

/// ISO-014: on a member with a recovery principal, whose use a timer watches, every way out of a
/// start ends that timer: a stop asked of the process, one the platform asks for, and a Plane that
/// does not register.
#[tokio::test]
async fn iso_014_no_way_out_of_a_start_leaves_the_bootstrap_timer() {
    let runs = Arc::new(AtomicUsize::new(0));
    let (file, volume) = fixture("bootstrap-timer");
    let (cert, key) = data_credential(&file);
    let keys = permguard_core::planes::settings::DATA_CREDENTIAL;
    let space = [(keys.cert, cert.as_str()), (keys.key, key.as_str())];
    let at_once = || {
        with_data_plane(composition(&runs))
            .with_shutdown_signal(|| Box::pin(std::future::ready(())))
    };
    start(&reading_nothing(at_once()), &file, &space)
        .await
        .expect("the first start");
    commit_bootstrap(&volume);

    start(&reading_nothing(at_once()), &file, &space)
        .await
        .expect("a start with its recovery principal");
    let after_a_stop = tasks_left().await;

    let signs = |plane: &'static str| {
        move |_: &permguard_core::Config| {
            Some((
                plane,
                true,
                permguard_host::composition::Declaration::new(plane)
                    .signs::<permguard_host::composition::LedgerExportV1>(),
            ))
        }
    };
    let colliding = reading_nothing(at_once())
        .with_plane_declaration(signs("edge"))
        .with_plane_declaration(signs("other"));
    let refused = start(&colliding, &file, &space)
        .await
        .expect_err("two Planes declare one artifact");
    assert!(
        format!("{refused:#}").contains("registering the other plane"),
        "{refused:#}"
    );
    let after_a_refusal = tasks_left().await - after_a_stop;

    let stopped = start(
        &with_data_plane(stopped_by_the_platform(composition(&runs)))
            .with_shutdown_signal(|| Box::pin(std::future::pending())),
        &file,
        &space,
    )
    .await
    .expect_err("the platform asks for the stop");
    assert!(format!("{stopped:#}").contains("acme-spire"), "{stopped:#}");
    let after_the_platform = tasks_left().await - after_a_refusal - after_a_stop;

    assert_eq!(
        (after_a_stop, after_a_refusal, after_the_platform),
        (0, 0, 0),
        "tasks left by (a stop, a Plane that did not register, a stop the platform asked for)"
    );
}

/// What each Plane reads back of what it opened, by its name.
type ReadBack = Vec<(&'static str, Option<String>)>;

/// What a server host that binds nothing reads of what the Planes opened.
struct Reading(Arc<std::sync::Mutex<ReadBack>>);

impl ServerHost for Reading {
    fn name(&self) -> &'static str {
        "reading"
    }

    fn run<'a>(
        &'a self,
        context: &'a ServerContext<'a>,
        shutdown: BoxFuture<'a, ()>,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            for plane in ["data", "edge", "bare"] {
                let state = permguard_core::PlaneContext::new(context, plane).state::<String>();
                self.0
                    .lock()
                    .expect("not poisoned")
                    .push((plane, state.map(|state| (*state).clone())));
            }
            shutdown.await;
            Ok(())
        })
    }
}

/// ISO-007: each Plane opens what it keeps in each space it runs in, and it alone reads it back. A
/// Plane this release gives no space opens once, in the Host's own, and one that opens nothing
/// keeps nothing.
#[tokio::test]
async fn iso_007_each_plane_opens_its_own_state_and_reads_it_back() {
    let (file, volume) = fixture("plane-opens");
    let (cert, key) = data_credential(&file);
    let keys = permguard_core::planes::settings::DATA_CREDENTIAL;
    let space = [(keys.cert, cert.as_str()), (keys.key, key.as_str())];
    let declared = |plane: &'static str| {
        move |_: &permguard_core::Config| {
            Some((
                plane,
                false,
                permguard_host::composition::Declaration::new(plane),
            ))
        }
    };
    // What the Plane keeps: where, and of which kind of space.
    let open: permguard_host::composition::Open = Arc::new(|opening| {
        let kind = opening.space.map(|space| format!("{:?}", space.kind()));
        let data = opening.data().expect("on a volume");
        Ok(permguard_host::composition::Opened::with_state(format!(
            "{} {kind:?} {}",
            opening.plane,
            data.display()
        )))
    });
    let read = Arc::new(std::sync::Mutex::new(Vec::new()));
    let reading = Composition::new(
        ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>"),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Box::new(Reading(Arc::clone(&read))),
        Box::new(MemoryStorage::new()),
        Box::new(RecordingAuditSink::new()),
    )
    .with_host_credential_provisioner(|config, host_id| {
        permguard_host::credential::testing::provision_host(config, host_id)
            .map_err(anyhow::Error::msg)
    })
    .with_shutdown_signal(|| Box::pin(std::future::ready(())));
    let composed = reading_nothing(with_data_plane(reading))
        .with_plane_declaration(declared("edge"))
        .with_plane_declaration(declared("bare"))
        .with_plane_open("data", Arc::clone(&open))
        .with_plane_open("edge", Arc::clone(&open));

    start(&composed, &file, &space).await.expect("the start");

    let of_data =
        permguard_host::spaces::state_at(&volume, permguard_core::identifier::Kind::DataPlane)
            .expect("the registry")
            .expect("the Data Plane's space");
    let edge = volume
        .join("spaces")
        .join(permguard_host_core::ids::PlaneId::HOST.to_string())
        .join("data")
        .join("edge");
    assert_eq!(
        *read.lock().expect("not poisoned"),
        [
            (
                "data",
                Some(format!(
                    "data {:?} {}",
                    Some("DataPlane"),
                    of_data.display()
                ))
            ),
            ("edge", Some(format!("edge None {}", edge.display()))),
            ("bare", None),
        ]
    );
}

/// A Plane that cannot open what it keeps stops the start, which names it, before anything runs.
#[tokio::test]
async fn iso_007_a_plane_that_cannot_open_its_state_stops_the_start() {
    let runs = Arc::new(AtomicUsize::new(0));
    let (file, _) = fixture("plane-does-not-open");
    let composed = reading_nothing(composition(&runs))
        .with_shutdown_signal(|| Box::pin(std::future::ready(())))
        .with_plane_declaration(|_| {
            Some((
                "edge",
                false,
                permguard_host::composition::Declaration::new("edge"),
            ))
        })
        .with_plane_open("edge", Arc::new(|_| anyhow::bail!("its table is gone")));

    let refused = start(&composed, &file, &[])
        .await
        .expect_err("a state that does not open");

    let refused = format!("{refused:#}");
    assert!(
        refused.contains("opening what the edge plane keeps: its table is gone"),
        "{refused}"
    );
    assert_eq!(runs.load(Ordering::SeqCst), 0, "the server host never ran");
}

/// The gauge of the spool each Data Plane of a list keeps.
const SPOOL: permguard_core::metrics::Metric =
    permguard_core::metrics::Metric::gauge("demo_spool_bytes", "Bytes the spool holds.");

/// What a server host reads of the readiness once a spool holds so many bytes.
struct Spooling {
    /// The space of each Data Plane, by the bytes its entry lets its spool hold.
    spaces:
        Arc<std::sync::Mutex<std::collections::BTreeMap<u64, permguard_host_core::ids::PlaneId>>>,
    /// The spool that fills, by its capacity, and the bytes it holds.
    holds: (u64, f64),
    read: Arc<std::sync::Mutex<Option<String>>>,
}

impl ServerHost for Spooling {
    fn name(&self) -> &'static str {
        "spooling"
    }

    fn run<'a>(
        &'a self,
        context: &'a ServerContext<'a>,
        _shutdown: BoxFuture<'a, ()>,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            let space = self.spaces.lock().expect("not poisoned")[&self.holds.0];
            context.metrics().set_aggregated(
                &SPOOL,
                permguard_core::metrics::Aggregate::Max,
                &permguard_host::composition::Spool::stream(space, "the stream"),
                self.holds.1,
            );
            // Two looks of the monitor, whatever the first one saw.
            tokio::time::sleep(permguard_runtime::objectives::PASS * 2).await;
            let holds = context.health().lifecycle().holds();
            *self.read.lock().expect("not poisoned") = holds.get("spool_headroom").cloned();
            Ok(())
        })
    }
}

/// Several Data Planes of one Host (`req1-iam-community.md` Host): `spool_headroom` is judged on
/// the spool of each entry of the list against the bytes that entry gives it, never against the
/// Host's own configuration.
#[tokio::test(start_paused = true)]
async fn the_spool_of_each_entry_of_a_list_is_judged_against_its_own_bytes() {
    use permguard_core::config::SETTING_LOG_SPOOL_BYTES;

    for (name, holds, held) in [
        ("spool-small", (1_000, 900.0), true),
        ("spool-large", (1_000_000, 900.0), false),
    ] {
        let (file, _) = fixture(name);
        let stated = std::fs::read_to_string(&file).expect("the configuration");
        std::fs::write(&file, stated + "objectives:\n  spool_headroom: 20%\n")
            .expect("the configuration");
        let spaces = Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
        let read = Arc::new(std::sync::Mutex::new(None));
        let opened = Arc::clone(&spaces);
        let composed = reading_nothing(
            Composition::new(
                ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>"),
                BuildSettings::new("9.9.9", "2026", "Test Holder"),
                Box::new(Spooling {
                    spaces,
                    holds,
                    read: Arc::clone(&read),
                }),
                Box::new(MemoryStorage::new()),
                Box::new(RecordingAuditSink::new()),
            )
            .with_host_credential_provisioner(|config, host_id| {
                permguard_host::credential::testing::provision_host(config, host_id)
                    .map_err(anyhow::Error::msg)
            })
            .with_shutdown_signal(|| Box::pin(std::future::pending())),
        )
        .with_metrics(permguard_core::Metrics::new(Arc::new(
            permguard_std::metrics::Registry::new(),
        )))
        .with_declared_settings(permguard_core::planes::settings::DATA_CREDENTIAL.settings())
        .with_declared_settings([SETTING_LOG_SPOOL_BYTES])
        .with_plane_declaration(|config| {
            let spool = permguard_host::composition::Spool {
                gauge: SPOOL,
                bytes: config.log_spool_bytes(),
                age: config.log_spool_age(),
            };
            Some((
                "data",
                true,
                permguard_host::composition::Declaration::new("data").spools(spool),
            ))
        })
        .with_plane_open(
            "data",
            Arc::new(move |opening| {
                let space = opening.space.expect("a Data Plane runs in its space");
                opened
                    .lock()
                    .expect("not poisoned")
                    .insert(opening.config.log_spool_bytes(), space.plane_id());
                Ok(permguard_host::composition::Opened::default())
            }),
        );

        let entry = |plane: &str, bytes: &str| {
            let directory = file.parent().expect("the fixture directory");
            let (cert, key) = (
                directory.join(format!("{plane}.pem")),
                directory.join(format!("{plane}.key")),
            );
            permguard_host::credential::testing::write_credential(
                &cert,
                &key,
                &format!(
                    "permguard://cluster.local/global/local-region/platform/data-plane/{plane}"
                ),
            )
            .expect("the credential of the entry");
            let keys = permguard_core::planes::settings::DATA_CREDENTIAL;
            composed
                .config_from(
                    Some(&file),
                    [
                        (keys.cert, cert.display().to_string()),
                        (keys.key, key.display().to_string()),
                        (SETTING_LOG_SPOOL_BYTES, bytes.to_owned()),
                    ]
                    .map(|(key, value)| (key.to_owned(), value)),
                )
                .expect("the configuration of the entry")
        };
        let config = composed
            .config_from(Some(&file), [])
            .expect("the Host's configuration")
            .with_plane_instances("data", vec![entry("one", "1000"), entry("two", "1000000")]);

        composed
            .serve(&config, &file, &mut Vec::new())
            .await
            .expect("the start");

        let said = read.lock().expect("not poisoned").clone();
        assert_eq!(said.is_some(), held, "{name}: {said:?}");
    }
}
