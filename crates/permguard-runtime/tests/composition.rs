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
//! | an Authority Plane named elsewhere, no client     | refuses: no token could ever be verified   |
//!
//! The server's own suites prove the same start with a server's adapters composed.

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::Result;
use permguard_core::planes::settings::SETTING_AUTHORITY_URL;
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
    // Every space starts with its attestation, the Host's included: written once its identity
    // is open, where the fixture's configuration names it.
    .with_host_attestation_provisioner(|config, host_id| {
        permguard_host::attestation::testing::provision_host(config, host_id)
            .map_err(anyhow::Error::msg)
    })
}

/// A configuration file and the volume it names, each the test's own.
fn fixture(name: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "permguard-runtime-test-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the fixture directory");
    let volume = dir.join("volume");
    let file = dir.join("config.yml");
    std::fs::write(
        &file,
        format!(
            "assurance:\n  profile: development\nworking_dir: {}\npublic:\n  http: 127.0.0.1:0\n\
             attestation:\n  cert: {}\n  key: {}\n",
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

#[tokio::test]
async fn test_a_headless_host_opens_on_its_volume_and_runs_the_host_it_was_handed() {
    let runs = Arc::new(AtomicUsize::new(0));
    let composition = composition(&runs).with_shutdown_signal(|| Box::pin(std::future::ready(())));
    let (file, volume) = fixture("opens");

    start(&composition, &file, &[])
        .await
        .expect("the Host starts and stops");

    assert_eq!(runs.load(Ordering::SeqCst), 1, "the server host ran once");
    // The Host was opened on the volume: it is claimed, and holds the identity the start
    // provisioned under `development`.
    let claimed = permguard_host::storage::volume::Volume::claim(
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

#[tokio::test]
async fn test_an_authority_plane_named_elsewhere_is_refused_without_a_client_to_fetch_its_keys() {
    let runs = Arc::new(AtomicUsize::new(0));
    let composition = composition(&runs)
        .with_declared_settings([SETTING_AUTHORITY_URL])
        .with_shutdown_signal(|| Box::pin(std::future::ready(())));
    let (file, _) = fixture("authority");

    let refused = start(
        &composition,
        &file,
        &[(SETTING_AUTHORITY_URL, "https://authority.example")],
    )
    .await
    .expect_err("no adapter fetches the key set");

    assert!(
        format!("{refused:#}").contains("no client to fetch its key set and status lists"),
        "{refused:#}"
    );
    assert_eq!(runs.load(Ordering::SeqCst), 0, "the server host never ran");
}

/// HX-4: an Authority Plane trusted elsewhere needs its issuer, and never beside this process's
/// own selected in `runtime.planes`; with both right, the start goes on to fetch its keys there.
#[tokio::test]
async fn test_an_authority_plane_trusted_elsewhere_needs_its_url_and_no_own_selected() {
    use permguard_core::planes::settings::{SETTING_AUTHORITY_EXTERNAL, SETTING_RUNTIME_PLANES};

    let runs = Arc::new(AtomicUsize::new(0));
    let composition = composition(&runs)
        .with_declared_settings([
            SETTING_AUTHORITY_URL,
            SETTING_AUTHORITY_EXTERNAL,
            SETTING_RUNTIME_PLANES,
        ])
        .with_shutdown_signal(|| Box::pin(std::future::ready(())));
    let (file, _) = fixture("authority-external");

    let no_url = start(&composition, &file, &[(SETTING_AUTHORITY_EXTERNAL, "true")])
        .await
        .expect_err("nothing to trust");
    assert!(
        format!("{no_url:#}").contains("authority.url names no Authority Plane"),
        "{no_url:#}"
    );

    let both = start(
        &composition,
        &file,
        &[
            (SETTING_AUTHORITY_EXTERNAL, "true"),
            (SETTING_AUTHORITY_URL, "https://sts.example"),
            (SETTING_RUNTIME_PLANES, "control,authority"),
        ],
    )
    .await
    .expect_err("two issuers");
    assert!(
        format!("{both:#}").contains("runtime.planes selects this process's own Authority Plane"),
        "{both:#}"
    );

    let not_a_boolean = start(
        &composition,
        &file,
        &[
            (SETTING_AUTHORITY_EXTERNAL, "maybe"),
            (SETTING_AUTHORITY_URL, "https://sts.example"),
        ],
    )
    .await
    .expect_err("not a boolean");
    assert!(
        format!("{not_a_boolean:#}").contains(SETTING_AUTHORITY_EXTERNAL),
        "{not_a_boolean:#}"
    );

    // Right: the issuer elsewhere is the one whose keys this composition must fetch.
    let elsewhere = start(
        &composition,
        &file,
        &[
            (SETTING_AUTHORITY_EXTERNAL, "true"),
            (SETTING_AUTHORITY_URL, "https://sts.example"),
        ],
    )
    .await
    .expect_err("no adapter fetches the key set here");
    assert!(
        format!("{elsewhere:#}").contains("no client to fetch its key set and status lists"),
        "{elsewhere:#}"
    );
    assert_eq!(runs.load(Ordering::SeqCst), 0, "the server host never ran");
}

/// A configuration that grants a write without a credential is refused before anything binds
/// under `production`, naming the entry (BUG-0318), and an administrative operation under any
/// profile (BUG-0202); under `development` the write stands and is published as relaxed.
#[test]
fn test_a_public_write_is_refused_from_production_and_published_under_development() {
    let runs = Arc::new(AtomicUsize::new(0));
    let composition = composition(&runs);
    let (file, volume) = fixture("public-grants");
    let grants = |profile: &str, operations: &str| {
        std::fs::write(
            &file,
            format!(
                "assurance:\n  profile: {profile}\nworking_dir: {}\npublic:\n  http: 127.0.0.1:0\n\
                 host:\n  authz:\n    public:\n      - operations: [catalog.read]\n        \
                 selector: plane/control/*\n      - operations: [{operations}]\n        \
                 selector: plane/control/*\n",
                volume.to_str().expect("a UTF-8 path")
            ),
        )
        .expect("the configuration file");
        composition.config_from(Some(&file), Vec::<(String, String)>::new())
    };

    let refused = grants("production", "catalog.write, policy.push")
        .expect_err("production refuses a public write");
    let refused = format!("{refused:#}");
    assert!(
        refused.contains("host.authz.public[1]") && refused.contains("catalog.write"),
        "{refused}"
    );
    for profile in ["development", "production", "regulated"] {
        let refused =
            grants(profile, "keys.admin").expect_err("an administrative operation is never public");
        let refused = format!("{refused:#}");
        assert!(refused.contains("never public"), "{profile}: {refused}");
    }

    let development = grants("development", "catalog.write, policy.push")
        .unwrap_or_else(|error| panic!("development permits a public write: {error:#}"));
    let relaxed = development.relaxations_in_force();
    for relaxation in [
        permguard_core::assurance::Relaxation::AuthzPublic,
        permguard_core::assurance::Relaxation::AuthzPublicWrite,
    ] {
        assert!(relaxed.contains(&relaxation), "{relaxation}: {relaxed:?}");
    }
    assert_eq!(runs.load(Ordering::SeqCst), 0, "nothing ran");
}

/// BUG-0121: a value refused from the configuration file is reported by the file and its YAML
/// key; the same value from the environment is reported by the variable, as before.
#[test]
fn a_value_refused_from_the_file_is_named_by_its_key() {
    let runs = Arc::new(AtomicUsize::new(0));
    let composition = composition(&runs);
    let (file, volume) = fixture("refused-from-file");
    std::fs::write(
        &file,
        format!(
            "working_dir: {}\nlog:\n  level: loud\n",
            volume.to_str().expect("a UTF-8 path")
        ),
    )
    .expect("the configuration file");
    let refused = composition
        .config_from(Some(&file), Vec::<(String, String)>::new())
        .expect_err("`loud` is no level");
    let said = format!("{refused:#}");
    assert!(
        said.contains("`log.level` in the configuration file")
            && said.contains("PERMGUARD_LOG_LEVEL"),
        "{said}"
    );
}

/// BUG-0177: a refusal that weighs two settings the file set names both by the keys the operator
/// wrote, not only the one it is about.
#[test]
fn every_setting_a_refusal_names_from_the_file_is_named_by_its_key() {
    let runs = Arc::new(AtomicUsize::new(0));
    // The two warm-state bounds, read from `dataPlane.events.warm` as the data plane reads them.
    let composition = composition(&runs).with_section_settings("dataPlane", |section| {
        let warm = &section["events"]["warm"];
        let mut pairs = Vec::new();
        for (key, setting) in [
            (
                "zone_bytes",
                permguard_core::config::SETTING_EVENTS_WARM_ZONE_BYTES,
            ),
            (
                "partition_bytes",
                permguard_core::config::SETTING_EVENTS_WARM_PARTITION_BYTES,
            ),
        ] {
            if let Some(value) = warm[key].as_str() {
                pairs.push((setting.to_owned(), value.to_owned()));
            }
        }
        Ok(pairs)
    });
    let (file, volume) = fixture("refused-two-keys");
    std::fs::write(
        &file,
        format!(
            "working_dir: {}\ndataPlane:\n  events:\n    warm:\n      zone_bytes: 16M\n      partition_bytes: 32M\n",
            volume.to_str().expect("a UTF-8 path")
        ),
    )
    .expect("the configuration file");
    let refused = composition
        .config_from(Some(&file), Vec::<(String, String)>::new())
        .expect_err("a partition's bound above its zone's");
    let said = format!("{refused:#}");
    for key in [
        "`dataPlane.events.warm.partition_bytes` in the configuration file",
        "`dataPlane.events.warm.zone_bytes` in the configuration file",
    ] {
        assert!(said.contains(key), "{key}: {said}");
    }
}

/// BUG-0422: a plane's own startup check that refuses a value the file set names it by the key
/// the operator wrote, as the layers' own refusals do.
#[test]
fn a_startup_check_refusing_a_file_value_names_it_by_its_key() {
    let runs = Arc::new(AtomicUsize::new(0));
    let composition = composition(&runs).with_startup_check(|config| {
        anyhow::ensure!(
            config.log_level().as_str() != "debug",
            "{} must not be `debug` here",
            permguard_core::config::SETTING_LOG_LEVEL
        );
        Ok(())
    });
    let (file, volume) = fixture("refused-by-startup-check");
    std::fs::write(
        &file,
        format!(
            "working_dir: {}\nlog:\n  level: debug\n",
            volume.to_str().expect("a UTF-8 path")
        ),
    )
    .expect("the configuration file");
    let refused = composition
        .config_from(Some(&file), Vec::<(String, String)>::new())
        .expect_err("the check refuses `debug`");
    let said = format!("{refused:#}");
    assert!(
        said.contains("`log.level` in the configuration file")
            && said.contains("PERMGUARD_LOG_LEVEL"),
        "{said}"
    );
}

/// The YAML key is found by the value and the setting's words, and only when one leaf answers.
#[test]
fn the_yaml_key_of_a_setting_is_found_by_its_value_and_words() {
    let text =
        "dataPlane:\n  decisions:\n    log:\n      spool:\n        bytes: \"0\"\n        age: 0\n";
    assert_eq!(
        permguard_core::config_file::yaml_key_of(text, "PERMGUARD_DECISIONS_LOG_SPOOL_BYTES", "0")
            .as_deref(),
        Some("dataPlane.decisions.log.spool.bytes")
    );
    assert_eq!(
        permguard_core::config_file::yaml_key_of(text, "PERMGUARD_DECISIONS_LOG_SPOOL_AGE", "0")
            .as_deref(),
        Some("dataPlane.decisions.log.spool.age")
    );
    assert_eq!(
        permguard_core::config_file::yaml_key_of(text, "PERMGUARD_DECISIONS_LOG_SPOOL_BYTES", "7"),
        None
    );
}

/// BUG-0422: a list is found by its entries, one per line or comma-separated as the file layer
/// carries a list, and the section the setting names wins over another holding the same list.
#[test]
fn the_yaml_key_of_a_list_setting_is_found_by_its_entries() {
    let text = "public:\n  trusted_proxies:\n    - 10.0.0.0/8\n    - 192.168.0.0/16\nlimits:\n  peer_exempt:\n    - 10.0.0.0/8\n    - 192.168.0.0/16\n";
    assert_eq!(
        permguard_core::config_file::yaml_key_of(
            text,
            "PERMGUARD_PUBLIC_TRUSTED_PROXIES",
            "10.0.0.0/8,192.168.0.0/16"
        )
        .as_deref(),
        Some("public.trusted_proxies")
    );
    assert_eq!(
        permguard_core::config_file::yaml_key_of(
            text,
            "PERMGUARD_LIMITS_PEER_EXEMPT",
            "10.0.0.0/8\n192.168.0.0/16"
        )
        .as_deref(),
        Some("limits.peer_exempt")
    );
    assert_eq!(
        permguard_core::config_file::yaml_key_of(
            text,
            "PERMGUARD_PUBLIC_TRUSTED_PROXIES",
            "10.0.0.0/8"
        ),
        None
    );
}

/// `req1-iam-community.md` Run a Plane with its attestation (Start): every space starts with its
/// attestation, the Host's included; a configuration that gives the Host none stops the start,
/// naming the settings to give, and the server host never runs.
#[tokio::test]
async fn a_start_whose_host_has_no_attestation_stops_naming_the_setting() {
    let runs = Arc::new(AtomicUsize::new(0));
    let composition = composition(&runs).with_shutdown_signal(|| Box::pin(std::future::ready(())));
    let (file, volume) = fixture("unattested");
    std::fs::write(
        &file,
        format!(
            "assurance:\n  profile: development\nworking_dir: {}\npublic:\n  http: 127.0.0.1:0\n",
            volume.to_str().expect("a UTF-8 path")
        ),
    )
    .expect("the configuration file");

    let refused = start(&composition, &file, &[])
        .await
        .expect_err("a Host without its attestation");

    let said = format!("{refused:#}");
    assert!(
        said.contains("the Host has no attestation")
            && said.contains("`attestation.cert` and `attestation.key`"),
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
    let composition = composition(&runs).with_shutdown_signal(|| Box::pin(std::future::ready(())));
    let (file, volume) = fixture("mismatch");
    start(&composition, &file, &[])
        .await
        .expect("the first start");
    assert_eq!(runs.load(Ordering::SeqCst), 1);

    // An earlier start of this Host ran a Control Plane: its space is in the registry.
    let control = permguard_core::identifier::Identifier::parse(
        "permguard://localhost/global/local/control-plane/billing",
    )
    .expect("an identifier");
    {
        let claimed = permguard_host::storage::volume::Volume::claim(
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
