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
