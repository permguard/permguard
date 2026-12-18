// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How an application composes, and what each command does with what it was composed from.
//!
//! Here rather than beside the code because these need a configuration file on disk, a fake service,
//! a fake policy and a shutdown that resolves on command — that is a harness, and a harness in
//! `app.rs` would be longer than `App` itself.

use std::env;
use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result};
use clap::{CommandFactory, Parser};

use permguard_core::{
    BoxFuture, BuildSettings, Config, ConfigSection, ProductIdentity, Pseudonymizer, Secret,
    SecretRef, SecretStore, ServerContext, Service, Value,
};
use permguard_server::{Action, App, Cli, Command, DefaultServerHost};
use permguard_std::audit::{RecordingAuditSink, TracingAuditSink};
use permguard_std::storage::MemoryStorage;

const SERVABLE: &str = "public:\n  http: 0.0.0.0:5556\n";

/// A secret store of the kind a build outside this workspace would compose.
struct StubSecrets;

impl SecretStore for StubSecrets {
    fn name(&self) -> &'static str {
        "stub-secrets"
    }

    fn resolve(
        &self,
        _reference: &SecretRef,
    ) -> std::result::Result<Secret, permguard_core::SecretError> {
        Ok(Secret::new(b"0123456789abcdef0123456789abcdef".to_vec()))
    }
}

/// A secret store answering every reference with one value: a key-encryption key.
struct OneSecret(&'static [u8]);

impl SecretStore for OneSecret {
    fn name(&self) -> &'static str {
        "one-secret"
    }

    fn resolve(
        &self,
        _reference: &SecretRef,
    ) -> std::result::Result<Secret, permguard_core::SecretError> {
        Ok(Secret::new(self.0.to_vec()))
    }
}

/// What the services of a test observed, in the order they observed it.
#[derive(Clone, Default)]
struct Journal(Arc<Mutex<Vec<String>>>);

impl Journal {
    fn record(&self, entry: String) -> Result<()> {
        self.0
            .lock()
            .map_err(|_| anyhow::anyhow!("the journal lock is poisoned"))?
            .push(entry);

        Ok(())
    }

    fn entries(&self) -> Vec<String> {
        self.0
            .lock()
            .map(|entries| entries.clone())
            .unwrap_or_default()
    }
}

/// A service of the kind a build outside this workspace would register.
struct StubService {
    name: &'static str,
    journal: Journal,
}

impl StubService {
    /// A service that records nothing, for tests that only care that it was registered.
    fn new(name: &'static str) -> Self {
        Self {
            name,
            journal: Journal::default(),
        }
    }

    /// A service that writes each lifecycle step it goes through to a shared journal.
    fn recording(name: &'static str, journal: &Journal) -> Self {
        Self {
            name,
            journal: journal.clone(),
        }
    }
}

impl Service for StubService {
    fn name(&self) -> &'static str {
        self.name
    }

    fn start<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.journal.record(format!("{} started", self.name)) })
    }

    fn stop<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { self.journal.record(format!("{} stopped", self.name)) })
    }
}

fn identity() -> ProductIdentity {
    ProductIdentity::new(
        "demo-x",
        "Demo X",
        "A Demonstrated Tagline",
        "Demo X command line interface",
        "<art>",
    )
}

/// An app that is asked to stop as soon as it is up.
///
/// Without this every test that serves would sit waiting for a process signal that never comes.
fn app() -> App {
    app_waiting().with_shutdown_signal(|| Box::pin(std::future::ready(())))
}

fn app_waiting() -> App {
    App::new(
        identity(),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Box::new(DefaultServerHost::new()),
        Box::new(MemoryStorage::new()),
        Box::new(RecordingAuditSink::new()),
    )
    // Every space starts with its attestation, the Host's included: written once its identity
    // is open, where the test's configuration names it.
    .with_host_attestation_provisioner(|config, host_id| {
        permguard_host::attestation::testing::provision_host(config, host_id)
            .map_err(anyhow::Error::msg)
    })
}

/// Writes a configuration file under the test's own directory and returns its path.
fn config_file(name: &str, contents: &str) -> std::path::PathBuf {
    // Unique per process and per thread: a fixed name is shared with every other run.
    let dir = env::temp_dir().join(format!(
        "permguard-app-test-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    fs::create_dir_all(&dir).expect("creating the fixture directory");

    let path = dir.join(format!("{name}.yml"));
    // Its own volume too: the server holds the volume's lock while it serves, so two tests sharing
    // the default `.volume` would be two processes on one mount.
    // A test is a developer's machine: the profile says so, as the shipped development files do
    // (WP-2.8); `production`, the default, would want a volume claim first.
    let contents = if contents.contains("assurance:") {
        contents.to_owned()
    } else {
        format!("assurance:\n  profile: development\n{contents}")
    };
    let contents = if contents.contains("working_dir:") {
        contents.to_owned()
    } else {
        let volume = dir.join(format!("{name}-volume"));
        format!(
            "working_dir: {}\n{contents}",
            volume.to_str().expect("a UTF-8 path")
        )
    };
    // The Platform Plane every Host reads its Planes from, under an anchor of the test's own:
    // nobody answers there, and a Host that holds no record yet starts all the same.
    let contents = if contents.contains("\nplatform:") || contents.starts_with("platform:") {
        contents
    } else {
        let anchor = dir.join(format!("{name}-platform-anchor.pem"));
        fs::write(
            &anchor,
            permguard_host::x509::testing::Ca::new("the test's platform anchor", None).pem(),
        )
        .expect("writing the platform anchor");
        format!(
            "platform:\n  url: https://localhost:1\n  identifier: \
             permguard://localhost/global/local/platform-plane\n  anchor: {}\n{contents}",
            anchor.to_str().expect("a UTF-8 path")
        )
    };
    // The Host's attestation, which every start needs, beside the file.
    let contents = if contents.contains("\nattestation:") || contents.starts_with("attestation:") {
        contents
    } else {
        let at = |what: &str| dir.join(format!("{name}-host.{what}"));
        format!(
            "attestation:\n  cert: {}\n  key: {}\n{contents}",
            at("pem").to_str().expect("a UTF-8 path"),
            at("key").to_str().expect("a UTF-8 path")
        )
    };
    fs::write(&path, contents).expect("writing the fixture configuration file");

    path
}

fn serve_action(path: &Path) -> Action {
    serve_action_with(path, &[])
}

fn serve_action_with(path: &Path, extra: &[&str]) -> Action {
    let mut argv = vec!["demo-x", path.to_str().expect("a UTF-8 path")];
    argv.extend_from_slice(extra);

    Cli::try_parse_from(argv)
        .expect("the default action parses")
        .action()
        .expect("the invocation resolves to an action")
}

async fn output_of(app: &App, action: &Action) -> String {
    let mut out = Vec::new();

    app.dispatch_to(action, &mut out)
        .await
        .expect("the command runs");

    String::from_utf8(out).expect("the output is valid UTF-8")
}

/// Iteration 03, E7 and E19: the backend is the process's, from its configuration. This build
/// serves from files alone, so the other backend is refused before a volume is touched; and a
/// command that acts on a volume answers `storage_backend_unsupported` where the process keeps
/// none, instead of running on the directory it names.
#[tokio::test]
async fn test_a_backend_with_no_volume_serves_nothing_here_and_refuses_volume_commands() {
    // A named command reads no configuration file: its backend comes from the process's
    // environment, which a test sets only in a process of its own, this test run again there.
    if let Ok(volume) = env::var(NAMED_COMMAND_VOLUME) {
        a_migration_is_refused_where_the_environment_names_no_volume(Path::new(&volume)).await;
        return;
    }
    let path = config_file(
        "no-volume",
        &format!(
            "{SERVABLE}storage:\n  backend: postgresql-s3\n  postgresql:\n    host: db.internal\n    database: permguard\n    user: permguard\n  s3:\n    endpoint: https://s3.internal:9000\n    region: eu-west-1\n    bucket: permguard\n    access_key: AKIA\n    secret_ref: s3-secret\n"
        ),
    );
    let mut sink = Vec::new();
    let refused = app()
        .dispatch_to(&serve_action(&path), &mut sink)
        .await
        .expect_err("this build has one backend");
    assert!(
        format!("{refused:#}").contains("serves from `files` alone"),
        "{refused:#}"
    );

    let volume = path.with_file_name("no-volume-volume");
    let child = std::process::Command::new(env::current_exe().expect("the test binary is known"))
        .args([
            "--exact",
            "test_a_backend_with_no_volume_serves_nothing_here_and_refuses_volume_commands",
            "--nocapture",
        ])
        .env(NAMED_COMMAND_VOLUME, &volume)
        .envs([
            ("PERMGUARD_STORAGE_BACKEND", "postgresql-s3"),
            ("PERMGUARD_STORAGE_POSTGRESQL_HOST", "db.internal"),
            ("PERMGUARD_STORAGE_POSTGRESQL_DATABASE", "permguard"),
            ("PERMGUARD_STORAGE_POSTGRESQL_USER", "permguard"),
            ("PERMGUARD_STORAGE_S3_ENDPOINT", "https://s3.internal:9000"),
            ("PERMGUARD_STORAGE_S3_REGION", "eu-west-1"),
            ("PERMGUARD_STORAGE_S3_BUCKET", "permguard"),
            ("PERMGUARD_STORAGE_S3_ACCESS_KEY", "AKIA"),
            ("PERMGUARD_STORAGE_S3_SECRET_REF", "s3-secret"),
        ])
        .output()
        .expect("the test binary runs");
    let said = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && said.contains("1 passed"),
        "{said}{}",
        String::from_utf8_lossy(&child.stderr)
    );
    assert!(!volume.exists(), "nothing was claimed or created");
}

/// Where the child of [`test_a_backend_with_no_volume_serves_nothing_here_and_refuses_volume_commands`]
/// is told the volume its migration names: set only in that child, whose environment names the
/// backend. Outside `PERMGUARD_`, so the configuration never reads it.
const NAMED_COMMAND_VOLUME: &str = "APP_TEST_NAMED_COMMAND_VOLUME";

/// `migrate status --volume <volume>` in a process whose environment names `postgresql-s3`: refused
/// `storage_backend_unsupported`, nothing claimed or created.
async fn a_migration_is_refused_where_the_environment_names_no_volume(volume: &Path) {
    let migrate = Cli::try_parse_from([
        "demo-x",
        "migrate",
        "status",
        "--volume",
        volume.to_str().expect("a UTF-8 path"),
    ])
    .expect("the command parses")
    .action()
    .expect("the invocation resolves to an action");
    let refused = app()
        .dispatch_to(&migrate, &mut Vec::new())
        .await
        .expect_err("a migration acts on a volume");
    let said = format!("{refused:#}");
    assert!(
        said.starts_with(permguard_core::codes::storage::BACKEND_UNSUPPORTED)
            && said.contains("a migration"),
        "{said}"
    );
    assert!(!volume.exists(), "nothing was claimed or created");
}

/// Iteration 03, X111: with the backend's adapter registered, a process that serves the Data
/// Plane is refused on `postgresql-s3`, before anything is opened: the Data Plane keeps its state
/// on files. One that serves no Data Plane goes on to open the backend.
#[tokio::test]
async fn test_a_process_that_serves_the_data_plane_is_refused_on_the_shared_backend() {
    use permguard_host::composition::Declaration;

    let path = config_file(
        "shared-data-plane",
        &format!(
            "{SERVABLE}storage:\n  backend: postgresql-s3\n  postgresql:\n    host: db.internal\n    database: permguard\n    user: permguard\n  s3:\n    endpoint: https://s3.internal:9000\n    region: eu-west-1\n    bucket: permguard\n    access_key: AKIA\n    secret_ref: s3-secret\noperations:\n  keys:\n    custody: file\n    kek_ref: kek\n"
        ),
    );
    let adapter = |_: &permguard_core::Config,
                   _: Option<&dyn permguard_core::secrets::SecretStore>|
     -> anyhow::Result<permguard_host::backend::Shared> {
        anyhow::bail!("the adapter was asked to open the backend")
    };
    let refused = app()
        .with_shared_backend(adapter)
        .with_plane_declaration(|_| Some(("data", true, Declaration::new("data"))))
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("the Data Plane keeps its state on files");
    let said = format!("{refused:#}");
    assert!(
        said.contains("run the Data Plane in a process of its own"),
        "{said}"
    );

    let opened = app()
        .with_shared_backend(adapter)
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("the adapter refuses");
    let said = format!("{opened:#}");
    assert!(
        said.contains("the adapter was asked to open the backend"),
        "{said}"
    );
}

/// BUG-0379: a storage connection value refused from the configuration file is named by its key
/// there, as every other value the file sets (BUG-0121), not by a variable nobody set.
#[tokio::test]
async fn test_a_storage_value_refused_from_the_file_is_named_by_its_key() {
    let shared = |postgresql: &str, s3: &str| {
        format!(
            "{SERVABLE}storage:\n  backend: postgresql-s3\n  postgresql:\n    database: permguard\n    user: permguard\n{postgresql}  s3:\n    region: eu-west-1\n    bucket: permguard\n    access_key: AKIA\n    secret_ref: s3-secret\n{s3}operations:\n  keys:\n    custody: file\n    kek_ref: kek\n"
        )
    };
    let adapter = |_: &permguard_core::Config,
                   _: Option<&dyn permguard_core::secrets::SecretStore>|
     -> anyhow::Result<permguard_host::backend::Shared> {
        anyhow::bail!("the adapter was asked to open the backend")
    };
    for (tag, postgresql, s3, named) in [
        (
            "storage-endpoint",
            "    host: db.internal\n",
            "    endpoint: ftp://127.0.0.1:41691\n",
            "`storage.s3.endpoint` in the configuration file",
        ),
        (
            "storage-encryption",
            "    host: db.internal\n",
            "    endpoint: https://s3.internal:9000\n    encryption: aes\n",
            "`storage.s3.encryption` in the configuration file",
        ),
        (
            "storage-tls",
            "    host: db.example.com\n    tls: disabled\n",
            "    endpoint: https://s3.internal:9000\n",
            "`storage.postgresql.tls` in the configuration file",
        ),
    ] {
        let path = config_file(tag, &shared(postgresql, s3));
        let refused = app()
            .with_shared_backend(adapter)
            .dispatch_to(&serve_action(&path), &mut Vec::new())
            .await
            .expect_err("the value is refused");
        let said = format!("{refused:#}");
        assert!(said.contains(named), "{tag}: {said}");
        assert!(!said.contains("asked to open"), "{tag}: {said}");
    }

    // A key nobody wrote is named by its key and by its variable.
    let path = config_file(
        "storage-missing",
        &shared("", "    endpoint: https://s3.internal:9000\n"),
    );
    let refused = app()
        .with_shared_backend(adapter)
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("the host is missing");
    let said = format!("{refused:#}");
    assert!(
        said.contains(
            "needs `storage.postgresql.host` in the configuration file or \
             PERMGUARD_STORAGE_POSTGRESQL_HOST in the environment"
        ),
        "{said}"
    );
}

#[tokio::test]
async fn test_volume_claim_moves_the_generation_forward_and_never_back() {
    let volume = env::temp_dir().join(format!(
        "permguard-app-test-claim-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&volume);
    // A volume root exists before it is claimed, as a mount point does.
    fs::create_dir_all(&volume).expect("a volume root");
    let claim = |generation: &str| {
        Cli::try_parse_from([
            "demo-x",
            "volume",
            "claim",
            "--volume",
            volume.to_str().expect("a UTF-8 path"),
            "--generation",
            generation,
        ])
        .expect("the command parses")
        .action()
        .expect("the invocation resolves to an action")
    };

    let out = output_of(&app(), &claim("3")).await;
    assert!(out.contains("claimed at generation 3 (was 0)"), "{out}");

    let mut sink = Vec::new();
    let refused = app()
        .dispatch_to(&claim("2"), &mut sink)
        .await
        .expect_err("a claim never moves back");
    assert!(
        format!("{refused:#}").contains("must be higher"),
        "{refused:#}"
    );

    let out = output_of(&app(), &claim("4")).await;
    assert!(out.contains("claimed at generation 4 (was 3)"), "{out}");
}

#[tokio::test]
async fn test_volume_verify_reports_damage_startup_does_not_read_and_fails() {
    use permguard_host::storage::Dir;
    use permguard_host::storage::journal::{Journal, Options};

    let volume = env::temp_dir().join(format!(
        "permguard-app-test-verify-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&volume);
    // Owner-only, as a Host creates it: the check also judges that (BUG-0324).
    Dir::create_root(&volume).expect("a volume root");
    let verify = || {
        Cli::try_parse_from([
            "demo-x",
            "volume",
            "verify",
            "--volume",
            volume.to_str().expect("a UTF-8 path"),
        ])
        .expect("the command parses")
        .action()
        .expect("the invocation resolves to an action")
    };

    let mut sink = Vec::new();
    let refused = app()
        .dispatch_to(&verify(), &mut sink)
        .await
        .expect_err("no volume yet");
    assert!(
        format!("{refused:#}").contains("holds no volume"),
        "{refused:#}"
    );

    // A volume with one journal of several segments.
    permguard_host::storage::volume::set_claim(&volume, 1).expect("a volume");
    let journal = volume.join("data").join("journal");
    Dir::create_root(&journal).expect("journal dir");
    let (mut handle, _) = Journal::open(
        Dir::open(&journal).expect("dir"),
        Options {
            max_frame: 1024,
            segment_bytes: 200,
            ..Options::default()
        },
    )
    .expect("opens");
    for index in 0..6u8 {
        handle.append(1, &[index; 60]).expect("appended");
    }
    drop(handle);
    let out = output_of(&app(), &verify()).await;
    assert!(out.contains(", 0 findings"), "{out}");

    let mut segments: Vec<_> = fs::read_dir(&journal)
        .expect("listed")
        .map(|entry| entry.expect("entry").path())
        .collect();
    segments.sort();
    let mut bytes = fs::read(&segments[0]).expect("read");
    let at = bytes.len() - 40;
    bytes[at] ^= 0xff;
    fs::write(&segments[0], &bytes).expect("damaged");

    let mut out = Vec::new();
    let refused = app()
        .dispatch_to(&verify(), &mut out)
        .await
        .expect_err("a finding fails the command");
    assert!(
        format!("{refused:#}").contains("nothing was repaired"),
        "{refused:#}"
    );
    let out = String::from_utf8(out).expect("UTF-8");
    assert!(out.contains(segments[0].to_str().expect("UTF-8")), "{out}");
    assert_eq!(
        fs::read(&segments[0]).expect("read"),
        bytes,
        "left as it was"
    );
}

/// BUG-0324: `volume verify` reports an entry others can reach, as a start's hardening does, and
/// fails without changing it.
#[cfg(unix)]
#[tokio::test]
async fn test_volume_verify_reports_an_entry_others_can_reach_and_fails() {
    use std::os::unix::fs::PermissionsExt as _;

    let volume = env::temp_dir().join(format!(
        "permguard-app-test-verify-private-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&volume);
    permguard_host::storage::Dir::create_root(&volume).expect("a volume root");
    permguard_host::storage::volume::set_claim(&volume, 1).expect("a volume");
    let verify = Cli::try_parse_from([
        "demo-x",
        "volume",
        "verify",
        "--volume",
        volume.to_str().expect("a UTF-8 path"),
    ])
    .expect("the command parses")
    .action()
    .expect("the invocation resolves to an action");
    let out = output_of(&app(), &verify).await;
    assert!(out.contains(", 0 findings"), "{out}");

    let claim = volume.join("host").join("VOLUME-CLAIM");
    fs::set_permissions(&claim, fs::Permissions::from_mode(0o644)).expect("widened");
    let mut out = Vec::new();
    let refused = app()
        .dispatch_to(&verify, &mut out)
        .await
        .expect_err("an entry others can reach fails the command");
    assert!(
        format!("{refused:#}").contains("1 entries that are not its owner's alone"),
        "{refused:#}"
    );
    let out = String::from_utf8(out).expect("UTF-8");
    assert!(
        out.contains(&format!("storage_mode: {}: mode 0644", claim.display())),
        "{out}"
    );
    assert!(out.contains(", 1 findings"), "{out}");
    assert_eq!(
        fs::metadata(&claim).expect("read").permissions().mode() & 0o777,
        0o644,
        "left as it was"
    );
    let _ = fs::remove_dir_all(&volume);
}

#[tokio::test]
async fn test_version_renders_the_short_banner_of_the_supplied_identity() {
    let out = output_of(&app(), &Action::Named(Command::Version)).await;

    assert!(out.starts_with("The official Demo X - Copyright © 2022 Nitro Agility S.r.l.\n"));
    assert!(out.contains("A Demonstrated Tagline"));
    assert!(!out.contains("<art>"));
    assert!(out.trim_end().ends_with("9.9.9"));
}

#[tokio::test]
async fn test_the_terminal_format_renders_the_banner_and_nothing_else() {
    let path = config_file("servable", SERVABLE);
    let action = serve_action_with(&path, &["--log-format", "terminal"]);
    let out = output_of(&app(), &action).await;

    assert!(out.starts_with("<art>"));
    assert!(out.contains("The official Demo X - Copyright © 2022 Nitro Agility S.r.l."));
    // The lifecycle goes to the log, so the banner is all the command itself prints.
    assert!(out.trim_end().ends_with("Version 9.9.9 (build unknown)"));
}

#[tokio::test]
async fn test_the_json_format_prints_no_banner_at_all() {
    let path = config_file("servable-json", SERVABLE);
    let out = output_of(&app(), &serve_action(&path)).await;

    assert!(
        out.is_empty(),
        "json output belongs to the log pipeline: {out:?}"
    );
}

/// Whether a `production` start was refused for `reason`. Off Unix the `production` profile never
/// serves: Windows is a compatibility mode below it (8-architecture-storage-operations), and the
/// process cannot even be verified private, so the refusal names that, before any reason a Unix
/// start reaches. On Unix the reason itself is required, as it always was.
fn refused_for(message: &str, reason: &str) -> bool {
    if cfg!(unix) {
        message.contains(reason)
    } else {
        message.contains("the `production` profile does not serve this process and volume")
    }
}

/// Checked at start (WP-2.8): `production`, the default, wants the volume claimed by the
/// orchestrator before anything opens; a development machine says so and starts.
#[tokio::test]
async fn test_a_production_host_without_a_volume_claim_does_not_start() {
    let storage = production_storage("50G");
    let secrets = recovery_secrets();
    let path = config_file(
        "production-unclaimed",
        &format!(
            "assurance:\n  profile: production\n{storage}objectives:\n  data_loss: 0s\n  recovery_time: 1h\n  max_volume_size: 100G\n  membership_offline_grace: 24h\n  mirror_staleness: 1h\n  evidence_shipping_lag: 1d\n  spool_headroom: 20%\n  audit_ingestion_lag: 1d\n  audit_acknowledgement_lag: 1d\n  audit_silence: 1d\n  backup_interval: 1d\n  restore_test_interval: 30d\n  key_recovery_owner: security-team\noperations:\n  secrets:\n    provider: directory\n    directory: {secrets}\n  backup:\n    recovery_key: backup-recovery\n    encryption_profile: aes-256-gcm\n    retention: 90d\n    destruction: DESTROY-2026-01\n{SERVABLE}"
        ),
    );
    let refused = app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("production wants a claimed volume");
    assert!(
        refused_for(&format!("{refused:#}"), "VOLUME-CLAIM"),
        "{refused:#}"
    );

    let path = config_file(
        "development-unclaimed",
        &format!("assurance:\n  profile: development\n{SERVABLE}"),
    );
    app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect("a development machine needs no claim");
}

#[tokio::test]
async fn test_serve_runs_against_the_composed_collaborators() {
    let path = config_file("collaborators", SERVABLE);
    let app = app();

    app.dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect("the command runs");

    // The run went through the collaborators this app was composed with, not defaults of its own.
    assert_eq!(app.storage().name(), "memory");
    assert_eq!(app.audit().name(), "recording");
    assert_eq!(app.server().name(), "default");
}

#[tokio::test]
async fn test_serve_takes_every_registered_service_through_its_whole_lifecycle() {
    let path = config_file("lifecycle", SERVABLE);
    let journal = Journal::default();
    let app = app()
        .with_service(Box::new(StubService::recording("admin", &journal)))
        .with_service(Box::new(StubService::recording("discovery", &journal)));

    app.dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect("the command runs");

    assert_eq!(
        journal.entries(),
        vec![
            "admin started",
            "discovery started",
            "discovery stopped",
            "admin stopped",
        ]
    );
}

#[tokio::test]
async fn test_serve_starts_the_registered_services() {
    let path = config_file("services", SERVABLE);
    let app = app()
        .with_service(Box::new(StubService::new("admin")))
        .with_service(Box::new(StubService::new("discovery")));

    app.dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect("the command runs");

    assert_eq!(
        app.services()
            .iter()
            .map(|service| service.name())
            .collect::<Vec<_>>(),
        vec!["admin", "discovery"]
    );
}

#[test]
fn test_the_context_carries_the_registered_services() {
    let app = app().with_service(Box::new(StubService::new("admin")));
    let config = Config::default();

    let context = app.context(&config, None, None);

    assert_eq!(context.services().len(), 1);
}

#[tokio::test]
async fn test_two_planes_declaring_one_artifact_do_not_start() {
    use permguard_host::composition::{DecisionBatchV1, Declaration};

    let path = config_file("collision", SERVABLE);
    let app = app()
        .with_plane_declaration(|_| {
            Some((
                "edge",
                true,
                Declaration::new("edge").signs::<DecisionBatchV1>(),
            ))
        })
        .with_plane_declaration(|_| {
            Some((
                "other",
                true,
                Declaration::new("other").signs::<DecisionBatchV1>(),
            ))
        });

    let refused = app
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("the second declaration collides");
    let message = format!("{refused:#}");
    assert!(message.contains("registering the other plane"), "{message}");
    assert!(
        message.contains("declared by both `edge` and `other`"),
        "{message}"
    );
}

/// The settings of the IAM Host that the Authority Plane replaced, `host.principals`,
/// `host.authentication` and `host.setup`, are refused at start by name: a configuration written
/// for them never starts a Host that silently ignores them.
#[tokio::test]
async fn test_a_retired_credential_setting_is_refused_by_name() {
    for (tag, section, field) in [
        (
            "retired-principals",
            "host:\n  principals:\n    - san_uri: spiffe://acme/billing\n",
            "principals",
        ),
        (
            "retired-authentication",
            "host:\n  authentication:\n    methods: [password]\n",
            "authentication",
        ),
        (
            "retired-setup",
            "host:\n  setup:\n    code_ref: setup-code\n",
            "setup",
        ),
    ] {
        let path = config_file(tag, &format!("public:\n  http: 0.0.0.0:5557\n{section}"));
        let refused = app()
            .dispatch_to(&serve_action(&path), &mut Vec::new())
            .await
            .expect_err("a retired setting is refused");
        let message = format!("{refused:#}");
        assert!(
            message.contains(&format!("unknown field `{field}`")),
            "{field}: {message}"
        );
    }
}

#[tokio::test]
async fn test_serve_rejects_a_config_that_declares_no_listener_at_all() {
    // The Server Host surface defaults on, so a file has to opt out of it explicitly before the
    // process is left with no listener — and that is the configuration worth refusing.
    let path = config_file("no-listener", "host:\n  addr: off\n");

    let error = app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("a config with no listener at all is invalid");

    assert!(format!("{error:#}").contains("no listen address"));
}

#[tokio::test]
async fn test_a_config_that_declares_no_web_address_still_serves_the_host_surface() {
    // Zero planes, nothing public: the Server Host operations surface alone is a legal
    // deployment, on the default role port.
    let path = config_file("host-only", "host:\n  addr: 0.0.0.0:5443\n");
    let app = app();

    let config = app
        .config_for(&serve_action(&path))
        .expect("a host-only config assembles");

    assert_eq!(config.telemetry_addr(), Some("0.0.0.0:5443"));
    assert!(config.validate().is_ok());
}

#[tokio::test]
async fn test_an_unclaimed_configuration_section_is_rejected_with_the_file_path() {
    let path = config_file(
        "unclaimed",
        "public:\n  http: 0.0.0.0:5556\nsso:\n  issuer: x\n",
    );

    let error = app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("nobody claimed the section");

    let message = format!("{error:#}");
    assert!(message.contains("sso"));
    assert!(message.contains(path.to_str().expect("a UTF-8 path")));
}

#[tokio::test]
async fn test_a_claimed_configuration_section_is_accepted() {
    let path = config_file(
        "claimed",
        "public:\n  http: 0.0.0.0:5556\nsso:\n  issuer: x\n",
    );
    let app = app().with_claimed_sections(["sso"]);

    app.dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect("the claimed section is accepted");
}

/// A section reader of the kind a capability outside this workspace would register.
fn sso_settings(section: &Value) -> Result<Vec<(String, String)>> {
    let issuer = section
        .get("issuer")
        .and_then(|value| value.as_str())
        .context("the `sso` section declares no `issuer`")?;

    Ok(vec![("PERMGUARD_SSO_ISSUER".to_owned(), issuer.to_owned())])
}

const WITH_SSO: &str = "public:\n  http: 0.0.0.0:5556\nsso:\n  issuer: https://idp\n";

#[test]
fn test_a_claimed_section_feeds_a_declared_setting_through_the_file_layer() {
    let path = config_file("sso-declared", WITH_SSO);
    let app = app()
        .with_declared_settings(["PERMGUARD_SSO_ISSUER"])
        .with_section_settings("sso", sso_settings);

    let config = app
        .config_for(&serve_action(&path))
        .expect("the config builds");

    assert_eq!(config.setting("PERMGUARD_SSO_ISSUER"), Some("https://idp"));
}

#[test]
fn test_a_section_setting_the_build_never_declared_is_discarded() {
    let path = config_file("sso-undeclared", WITH_SSO);
    let app = app().with_section_settings("sso", sso_settings);

    let config = app
        .config_for(&serve_action(&path))
        .expect("the config builds");

    assert_eq!(config.setting("PERMGUARD_SSO_ISSUER"), None);
}

#[test]
fn test_a_failing_section_reader_names_the_section_and_the_file() {
    let path = config_file(
        "sso-broken",
        "public:\n  http: 0.0.0.0:5556\nsso:\n  wrong: x\n",
    );
    let app = app()
        .with_declared_settings(["PERMGUARD_SSO_ISSUER"])
        .with_section_settings("sso", sso_settings);

    let error = app
        .config_for(&serve_action(&path))
        .expect_err("the section reader rejects the section");

    let message = format!("{error:#}");
    assert!(message.contains("`sso`"));
    assert!(message.contains(path.to_str().expect("a UTF-8 path")));
}

const PSEUDONYM_ON: &str = "public:\n  http: 0.0.0.0:5556\noperations:\n  secrets:\n    provider: environment\n    env_prefix: PERMGUARD_APP_TEST\n  audit:\n    pseudonym:\n      enabled: true\n      key_ref: audit-pseudonym\n      key_version: \"v7\"\n";

/// A store holding the one secret these tests name.
fn secrets() -> Box<dyn SecretStore> {
    Box::new(StubSecrets)
}

/// A store whose material is too short to derive anything from.
struct ShortSecret;

impl SecretStore for ShortSecret {
    fn name(&self) -> &'static str {
        "short"
    }

    fn resolve(
        &self,
        _reference: &SecretRef,
    ) -> std::result::Result<Secret, permguard_core::SecretError> {
        Ok(Secret::new(b"tiny".to_vec()))
    }
}

/// A volume for the pseudonym root's witnesses, and the Host it belongs to.
fn pseudonym_volume(tag: &str) -> permguard_host::storage::volume::Volume {
    let root = env::temp_dir().join(format!(
        "permguard-app-pseudonym-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&root);
    permguard_host::storage::volume::Volume::claim(
        &root,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("claimed")
}

const HOST_ID: [u8; 16] = [1; 16];

#[test]
fn test_a_configuration_that_leaves_pseudonymisation_off_builds_no_policy() {
    let path = config_file("pseudonym-off", SERVABLE);
    let config = app()
        .config_for(&serve_action(&path))
        .expect("the config builds");

    assert!(!config.audit_pseudonym_enabled());
    assert!(
        app()
            .pseudonymizer_for(&config, None, &witnesses(&pseudonym_volume("off")), HOST_ID)
            .expect("no policy is needed")
            .is_none()
    );
}

/// WP-3.3: the policy is the Host-local key of the resource `host`, from the configured root and
/// version, and the root is witnessed under that version.
#[test]
fn test_the_policy_is_the_host_local_key_of_the_configured_root_and_version() {
    let path = config_file("pseudonym-on", PSEUDONYM_ON);
    let app = app();
    let config = app
        .config_for(&serve_action(&path))
        .expect("the config builds");
    let volume = pseudonym_volume("on");

    let store = secrets();
    let policy = app
        .pseudonymizer_for(&config, Some(store.as_ref()), &witnesses(&volume), HOST_ID)
        .expect("the policy builds")
        .expect("the configuration asked for one");

    assert_eq!(policy.key_version(), "v7");
    let expected = permguard_host::secrets::HostLocal::new(
        permguard_host::secrets::Root::from_material(
            b"0123456789abcdef0123456789abcdef",
            "v7".parse().expect("v7"),
        )
        .expect("a root"),
        HOST_ID,
    )
    .pseudonymizer(permguard_host::audit::HOST)
    .expect("derived");
    assert_eq!(policy.pseudonymize("alice"), expected.pseudonymize("alice"));
    assert!(
        volume
            .host()
            .path()
            .join("state/witness/audit-pseudonym/v7")
            .exists()
    );
}

#[test]
fn test_another_key_under_a_witnessed_version_is_refused() {
    let path = config_file("pseudonym-changed", PSEUDONYM_ON);
    let app = app();
    let config = app
        .config_for(&serve_action(&path))
        .expect("the config builds");
    let volume = pseudonym_volume("changed");
    let store = secrets();
    app.pseudonymizer_for(&config, Some(store.as_ref()), &witnesses(&volume), HOST_ID)
        .expect("first seen");
    let other: Box<dyn SecretStore> = Box::new(WideSecret32);
    let error =
        match app.pseudonymizer_for(&config, Some(other.as_ref()), &witnesses(&volume), HOST_ID) {
            Err(error) => error,
            Ok(_) => panic!("other material under v7"),
        };
    assert!(format!("{error:#}").contains("new version"), "{error:#}");
}

/// Other material of the right length.
struct WideSecret32;

impl SecretStore for WideSecret32 {
    fn name(&self) -> &'static str {
        "other"
    }

    fn resolve(
        &self,
        _reference: &SecretRef,
    ) -> std::result::Result<Secret, permguard_core::SecretError> {
        Ok(Secret::new(vec![0x5a; 32]))
    }
}

#[test]
fn test_asking_for_pseudonymisation_with_nowhere_to_resolve_the_key_refuses() {
    let path = config_file("pseudonym-no-store", PSEUDONYM_ON);
    let app = app();
    let config = app
        .config_for(&serve_action(&path))
        .expect("the config builds");

    // A build that can pseudonymise but has nowhere to get the key refuses, rather than deriving
    // pseudonyms from something it invented.
    let error = match app.pseudonymizer_for(
        &config,
        None,
        &witnesses(&pseudonym_volume("no-store")),
        HOST_ID,
    ) {
        Err(error) => error,
        Ok(_) => panic!("there is no secret store"),
    };

    assert!(format!("{error:#}").contains("no secret store"));
}

#[test]
fn test_a_secret_shorter_than_256_bits_is_refused() {
    let path = config_file("pseudonym-short", PSEUDONYM_ON);
    let app = app();
    let config = app
        .config_for(&serve_action(&path))
        .expect("the config builds");
    let store: Box<dyn SecretStore> = Box::new(ShortSecret);

    let error = match app.pseudonymizer_for(
        &config,
        Some(store.as_ref()),
        &witnesses(&pseudonym_volume("short")),
        HOST_ID,
    ) {
        Err(error) => error,
        Ok(_) => panic!("the secret is too short"),
    };

    let message = format!("{error:#}");
    assert!(message.contains("at least 32"), "{message}");
    // The reference may be named; what it resolved to may not.
    assert!(!message.contains("tiny"), "{message}");
}

const COORDINATING: &str = "public:\n  http: 0.0.0.0:5556\noperations:\n  secrets:\n    provider: environment\n    env_prefix: PERMGUARD_APP_TEST\n    coordinator_root_ref: coordinator-root\n    zone_key_version: \"v4\"\n";

/// WP-3.3, D-617: no configured root keys a zone. A configuration that still names
/// `operations.secrets.coordinator_root_ref` is refused at start, naming the zone roots each Control
/// Plane's space mints per tenant, which replace it: no fallback, no alias (S-001).
#[test]
fn test_a_configured_coordinator_root_is_refused_naming_what_replaces_it() {
    let path = config_file("coordinating", COORDINATING);
    let refused = app()
        .config_for(&serve_action(&path))
        .err()
        .map(|error| format!("{error:#}"))
        .expect("refused at start");
    assert!(
        refused.contains("coordinator_root_ref")
            && refused.contains("removed")
            && refused.contains("spaces/<plane_id>/secrets/tenants/<tenant>/zone-root"),
        "{refused}"
    );
    app()
        .config_for(&serve_action(&config_file("not-coordinating", SERVABLE)))
        .expect("without it the configuration builds");
}

/// A section of the kind a crate outside this workspace would define — and not about keys.
#[derive(Debug, serde::Deserialize)]
struct RateLimit {
    requests_per_minute: u32,
    #[serde(default)]
    burst: Option<u32>,
}

impl ConfigSection for RateLimit {
    const NAME: &'static str = "rate_limit";

    fn validate(&self) -> Result<()> {
        if self.requests_per_minute == 0 {
            anyhow::bail!("a rate limit of zero requests per minute stops everything");
        }

        Ok(())
    }
}

const WITH_RATE_LIMIT: &str =
    "public:\n  http: 0.0.0.0:5556\nrate_limit:\n  requests_per_minute: 600\n  burst: 50\n";

#[test]
fn test_a_registered_section_arrives_typed_and_nested() {
    let path = config_file("section-typed", WITH_RATE_LIMIT);
    let app = app().with_config_section::<RateLimit>();

    let config = app
        .config_for(&serve_action(&path))
        .expect("the config builds");
    let limit = config
        .section::<RateLimit>()
        .expect("the section was declared");

    assert_eq!(limit.requests_per_minute, 600);
    assert_eq!(limit.burst, Some(50));
}

#[test]
fn test_registering_a_section_claims_its_name() {
    let path = config_file("section-claimed", WITH_RATE_LIMIT);

    // Unregistered, the section is an unknown one and the file is refused.
    assert!(app().config_for(&serve_action(&path)).is_err());

    // Registered, the same file is accepted.
    assert!(
        app()
            .with_config_section::<RateLimit>()
            .config_for(&serve_action(&path))
            .is_ok()
    );
}

#[test]
fn test_a_registered_section_a_file_leaves_out_reads_back_as_absent() {
    let path = config_file("section-absent", SERVABLE);

    let config = app()
        .with_config_section::<RateLimit>()
        .config_for(&serve_action(&path))
        .expect("the config builds");

    assert!(config.section::<RateLimit>().is_none());
}

#[test]
fn test_a_section_that_does_not_parse_names_itself_and_the_file() {
    let path = config_file(
        "section-malformed",
        "public:\n  http: 0.0.0.0:5556\nrate_limit:\n  requests_per_minute: plenty\n",
    );

    let error = app()
        .with_config_section::<RateLimit>()
        .config_for(&serve_action(&path))
        .expect_err("`plenty` is not a number");

    let message = format!("{error:#}");
    assert!(message.contains("rate_limit"));
    assert!(message.contains(path.to_str().expect("a UTF-8 path")));
}

#[test]
fn test_a_section_that_does_not_validate_stops_the_start() {
    let path = config_file(
        "section-invalid",
        "public:\n  http: 0.0.0.0:5556\nrate_limit:\n  requests_per_minute: 0\n",
    );

    let error = app()
        .with_config_section::<RateLimit>()
        .config_for(&serve_action(&path))
        .expect_err("a rate limit of zero is refused");

    assert!(format!("{error:#}").contains("stops everything"));
}

#[test]
fn test_decorate_stamps_the_identity_onto_a_parser() {
    let app = app();
    let command = app.decorate(Cli::command());

    assert_eq!(command.get_name(), "demo-x");
    assert_eq!(
        command.get_about().map(ToString::to_string),
        Some("Demo X command line interface".to_owned())
    );
    assert_eq!(
        command.get_version().map(ToString::to_string),
        Some("9.9.9".to_owned())
    );
}

#[test]
fn test_the_app_hands_back_exactly_the_collaborators_it_was_composed_with() {
    let app = App::new(
        identity(),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Box::new(DefaultServerHost::new()),
        Box::new(MemoryStorage::new()),
        Box::new(TracingAuditSink::new("demo-x", "9.9.9")),
    );

    assert_eq!(app.identity().binary_name(), "demo-x");
    assert_eq!(app.build_settings().version(), "9.9.9");
    assert_eq!(app.server().name(), "default");
    assert_eq!(app.storage().name(), "memory");
    assert_eq!(app.audit().name(), "tracing");
    assert!(app.secrets().is_none());
    assert!(app.services().is_empty());
}

/// Keeps the action of every audit record where the test can read it after the app is gone.
struct SharedActions(Arc<Mutex<Vec<String>>>);

impl permguard_core::AuditSink for SharedActions {
    fn name(&self) -> &'static str {
        "shared"
    }

    fn record<'a>(
        &'a self,
        event: &'a permguard_core::AuditEvent<'a>,
        _: Option<&'a dyn Pseudonymizer>,
    ) -> BoxFuture<'a, std::result::Result<(), permguard_core::AuditError>> {
        if let Ok(mut actions) = self.0.lock() {
            actions.push(event.action().to_owned());
        }
        permguard_core::ready(Ok(()))
    }
}

/// Writes down, at start, the capabilities the Host reports degraded.
struct DegradedAtStart(Journal);

impl Service for DegradedAtStart {
    fn name(&self) -> &'static str {
        "degraded-at-start"
    }

    fn start<'a>(&'a self, context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            for degraded in context
                .health()
                .lifecycle()
                .report(permguard_core::lifecycle::HOST)
                .degraded
            {
                self.0.record(degraded.capability)?;
            }
            Ok(())
        })
    }

    fn stop<'a>(&'a self, _context: &'a ServerContext<'a>) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move { Ok(()) })
    }
}

/// WP-2.12: a volume whose clock mark lies an hour ahead of the wall clock — the clock was set
/// back across the restart — serves with `degraded: time` and records the anomaly.
#[tokio::test]
async fn test_a_clock_set_back_across_a_restart_degrades_time_and_is_recorded() {
    use permguard_host::time::{ManualMonotonic, SystemClock, TimeGuard};

    let path = config_file("clock-set-back", SERVABLE);
    let config = fs::read_to_string(&path).expect("the file reads");
    let volume_root = config
        .lines()
        .find_map(|line| line.strip_prefix("working_dir: "))
        .expect("the fixture names its volume")
        .to_owned();
    let _ = fs::remove_dir_all(&volume_root);
    {
        // A previous run, an hour in the future: it leaves its high-water mark behind.
        use permguard_core::time::Clock as _;
        let volume = permguard_host::storage::volume::Volume::claim(
            Path::new(&volume_root),
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        TimeGuard::open(
            Arc::new(
                permguard_host::time::files::FileClockMark::open(&volume).expect("the mark opens"),
            ),
            Arc::new(permguard_core::time::ManualClock::at(
                SystemClock.now() + 3_600,
            )),
            Arc::new(ManualMonotonic::default()),
            std::time::Duration::from_secs(30),
        )
        .expect("the mark is written");
    }
    let actions = Arc::new(Mutex::new(Vec::new()));
    let journal = Journal::default();
    let app = App::new(
        identity(),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Box::new(DefaultServerHost::new()),
        Box::new(MemoryStorage::new()),
        Box::new(SharedActions(Arc::clone(&actions))),
    )
    .with_host_attestation_provisioner(|config, host_id| {
        permguard_host::attestation::testing::provision_host(config, host_id)
            .map_err(anyhow::Error::msg)
    })
    .with_shutdown_signal(|| Box::pin(std::future::ready(())))
    .with_service(Box::new(DegradedAtStart(journal.clone())));

    app.dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect("the server serves through the anomaly");

    assert_eq!(journal.entries(), vec!["time"]);
    for _ in 0..50 {
        if actions
            .lock()
            .expect("held")
            .iter()
            .any(|action| action == "host.clock_anomaly")
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!(
        "the anomaly was not recorded: {:?}",
        actions.lock().expect("held")
    );
}

/// WP-1.9: the `migrate` commands run offline on a held volume, and a server refuses to start
/// while a migration is between two sides or over a layout it does not read.
#[tokio::test]
async fn test_migrate_commands_land_a_migration_and_a_pending_one_stops_the_server() {
    use permguard_core::assurance::AssuranceProfile;
    use permguard_host::storage::migrate::testing::{NotesV2, SUBSYSTEM, write_note};
    use permguard_host::storage::migrate::{Layout, Phase, Preflight, Reads};
    use permguard_host::storage::volume::Volume;

    const NOW: u64 = 1_800_000_000;
    let path = config_file("migrate", SERVABLE);
    let config = fs::read_to_string(&path).expect("the file reads");
    let volume_root = config
        .lines()
        .find_map(|line| line.strip_prefix("working_dir: "))
        .expect("the fixture names its volume")
        .to_owned();
    let _ = fs::remove_dir_all(&volume_root);
    let command = |words: &[&str]| {
        let mut argv = vec!["demo-x", "migrate"];
        argv.extend_from_slice(words);
        argv.extend_from_slice(&["--volume", &volume_root]);
        Cli::try_parse_from(argv)
            .expect("the command parses")
            .action()
            .expect("the invocation resolves to an action")
    };
    let migrated = |interrupt: bool| {
        let volume =
            Volume::claim(Path::new(&volume_root), AssuranceProfile::Development).expect("claimed");
        let layout = Layout::open(&volume, SUBSYSTEM).expect("opens");
        if layout.manifest().expect("read").is_none() {
            layout.declare(1, "data/notes/g1", NOW).expect("declared");
            let old = layout.active(&Reads::only(1)).expect("active");
            write_note(&old, "alpha", b"first note");
        }
        layout
            .migrate(
                &NotesV2 {
                    tamper: false,
                    write_old: false,
                    omit: false,
                },
                Preflight::new(AssuranceProfile::Development, "data/notes/g2", None, NOW),
            )
            .expect("migrated");
        if interrupt {
            // As a crash between the switch and the commit leaves it.
            fs::remove_file(Path::new(&volume_root).join("host/layout/notes/COMMIT"))
                .expect("the commit is gone");
        }
    };

    // A volume with nothing laid out yet: status says so.
    drop(Volume::claim(Path::new(&volume_root), AssuranceProfile::Development).expect("created"));
    let out = output_of(&app(), &command(&["status"])).await;
    assert!(out.contains("no subsystem is laid out"), "{out}");

    // A migration committed and left between two sides: the server refuses, status names it,
    // recover lands it forward.
    migrated(true);
    let mut sink = Vec::new();
    let refused = app()
        .with_layouts(vec![(SUBSYSTEM, Reads::from(1, 2))])
        .dispatch_to(&serve_action(&path), &mut sink)
        .await
        .expect_err("a pending migration");
    assert!(
        format!("{refused:#}").contains("migrate status"),
        "{refused:#}"
    );
    let out = output_of(&app(), &command(&["status"])).await;
    assert!(
        out.contains("notes: version 2 generation 2 in data/notes/g2 (switched"),
        "{out}"
    );
    let out = output_of(&app(), &command(&["recover", "--subsystem", "notes"])).await;
    assert!(out.contains("found switched, now committed"), "{out}");

    // Committed: a build that does not read version 2 refuses, one that does serves.
    let refused = app()
        .with_layouts(vec![(SUBSYSTEM, Reads::only(1))])
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("a layout this build does not read");
    assert!(
        format!("{refused:#}").contains("reads versions 1 to 1"),
        "{refused:#}"
    );
    let refused = app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("a subsystem this build does not know");
    assert!(
        format!("{refused:#}").contains("does not know"),
        "{refused:#}"
    );
    app()
        .with_layouts(vec![(SUBSYSTEM, Reads::from(1, 2))])
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect("a committed migration serves");

    // Rollback, then finalize after migrating again.
    let out = output_of(&app(), &command(&["rollback", "--subsystem", "notes"])).await;
    assert!(out.contains("rolled back"), "{out}");
    assert!(!Path::new(&volume_root).join("data/notes/g2").exists());
    migrated(false);
    let out = output_of(&app(), &command(&["finalize", "--subsystem", "notes"])).await;
    assert!(out.contains("finalized"), "{out}");
    assert!(!Path::new(&volume_root).join("data/notes/g1").exists());
    {
        let volume =
            Volume::claim(Path::new(&volume_root), AssuranceProfile::Development).expect("claimed");
        let status = Layout::open(&volume, SUBSYSTEM)
            .expect("opens")
            .status()
            .expect("status")
            .expect("laid out");
        assert_eq!(status.phase, Phase::Idle);
        assert_eq!(status.manifest.active.version, 2);
    }
    let refused = app()
        .dispatch_to(
            &command(&["finalize", "--subsystem", "notes"]),
            &mut Vec::new(),
        )
        .await
        .expect_err("nothing to finalize");
    assert!(
        format!("{refused:#}").contains("no committed migration"),
        "{refused:#}"
    );
    let _ = fs::remove_dir_all(&volume_root);
}

/// WP-3.5: a server run leaves its records in the engine's trails on the volume, whatever the
/// destination: the lifecycle in `operations:host`, chained and verifiable.
#[tokio::test]
async fn test_a_run_leaves_its_records_in_verified_trails_on_the_volume() {
    use permguard_host::audit::trail;

    let path = config_file("audit-trails", SERVABLE);
    let config = fs::read_to_string(&path).expect("the file reads");
    let volume_root = config
        .lines()
        .find_map(|line| line.strip_prefix("working_dir: "))
        .expect("the fixture names its volume")
        .to_owned();
    let _ = fs::remove_dir_all(&volume_root);
    let actions = Arc::new(Mutex::new(Vec::new()));
    let app = App::new(
        identity(),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Box::new(DefaultServerHost::new()),
        Box::new(MemoryStorage::new()),
        Box::new(SharedActions(Arc::clone(&actions))),
    )
    .with_host_attestation_provisioner(|config, host_id| {
        permguard_host::attestation::testing::provision_host(config, host_id)
            .map_err(anyhow::Error::msg)
    })
    .with_shutdown_signal(|| Box::pin(std::future::ready(())));
    app.dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect("the server serves");

    let operations = Path::new(&volume_root)
        .join("host/audit/trails/operations")
        .join(trail::resource_digest(permguard_host::audit::HOST));
    let dir = permguard_host::storage::Dir::open(&operations).expect("the trail exists");
    let checked = trail::verify(&dir).expect("the trail verifies");
    assert!(
        checked >= 2,
        "server.start and server.stop at least: {checked}"
    );
    let records: Vec<String> = trail::days(&dir)
        .expect("listed")
        .iter()
        .flat_map(|day| trail::read_day(&dir, day).expect("read"))
        .map(|record| record.action)
        .collect();
    assert!(records.contains(&"server.start".to_owned()), "{records:?}");
    assert!(records.contains(&"server.stop".to_owned()), "{records:?}");
    // The destination saw them too: the log stream by default.
    let seen = actions.lock().expect("held").clone();
    assert!(seen.contains(&"server.start".to_owned()), "{seen:?}");
    let _ = fs::remove_dir_all(&volume_root);
}

/// The volume a fixture configuration names.
fn volume_of(path: &Path) -> std::path::PathBuf {
    let config = fs::read_to_string(path).expect("the file reads");
    std::path::PathBuf::from(
        config
            .lines()
            .find_map(|line| line.strip_prefix("working_dir: "))
            .expect("the fixture names its volume"),
    )
}

/// The `security` actions the Host trail recorded.
fn host_security_records(volume: &Path) -> Vec<permguard_host::audit::record::AuditRecord> {
    use permguard_host::audit::trail;
    let security = volume
        .join("host/audit/trails/security")
        .join(trail::resource_digest(permguard_host::audit::HOST));
    let Ok(dir) = permguard_host::storage::Dir::open(&security) else {
        return Vec::new();
    };
    trail::days(&dir)
        .expect("listed")
        .iter()
        .flat_map(|day| trail::read_day(&dir, day).expect("read"))
        .collect()
}

/// BUG-0084: a first start refused after it provisioned the identity, and before its audit engine
/// opened, left an identity with no provisioning record, and no later start wrote it.
#[tokio::test]
async fn test_an_identity_without_its_provisioning_record_has_it_written_at_the_next_start() {
    use permguard_host::identity::record::Init;

    let path = config_file("identity-unrecorded", SERVABLE);
    let volume = volume_of(&path);
    let _ = fs::remove_dir_all(&volume);
    let serve = || async {
        app()
            .dispatch_to(&serve_action(&path), &mut Vec::new())
            .await
            .expect("the server serves")
    };
    serve().await;
    let host_id = Init::decode(&fs::read(volume.join("host/identity/INIT")).expect("INIT"))
        .expect("reads")
        .host_id;
    // What the refused start leaves: the identity, and no audit at all.
    fs::remove_dir_all(volume.join("host/audit")).expect("removed");
    serve().await;
    let provisioned = |volume: &Path| {
        host_security_records(volume)
            .into_iter()
            .filter(|record| record.action == permguard_host::identity::AUDIT_PROVISIONED)
            .collect::<Vec<_>>()
    };
    let recorded = provisioned(&volume);
    assert_eq!(
        recorded.len(),
        1,
        "recorded at the next start: {recorded:?}"
    );
    assert_eq!(recorded[0].host_id, host_id);
    // And only once.
    serve().await;
    assert_eq!(provisioned(&volume).len(), 1);
    let _ = fs::remove_dir_all(&volume);
}

#[tokio::test]
async fn test_a_development_volume_provisions_its_identity_at_the_first_start_and_keeps_it() {
    use permguard_host::identity::record::Init;

    let path = config_file("identity-development", SERVABLE);
    let volume = volume_of(&path);
    let _ = fs::remove_dir_all(&volume);
    let serve = || async {
        app()
            .dispatch_to(&serve_action(&path), &mut Vec::new())
            .await
            .expect("the server serves")
    };
    serve().await;
    let init = fs::read(volume.join("host/identity/INIT")).expect("INIT written");
    let host_id = Init::decode(&init).expect("reads").host_id;
    let boot = |volume: &Path| {
        permguard_host::identity::record::Boot::decode(
            &fs::read(volume.join("host/identity/BOOT")).expect("BOOT written"),
        )
        .expect("reads")
        .boot_id
    };
    let first_boot = boot(&volume);
    serve().await;
    assert_ne!(
        boot(&volume),
        first_boot,
        "a new incarnation at every start"
    );
    assert_eq!(
        fs::read(volume.join("host/identity/INIT")).expect("INIT kept"),
        init,
        "the same Host on the second start"
    );
    let records = host_security_records(&volume);
    let provisioned: Vec<_> = records
        .iter()
        .filter(|record| record.action == permguard_host::identity::AUDIT_PROVISIONED)
        .collect();
    assert_eq!(provisioned.len(), 1, "provisioned once: {records:?}");
    assert_eq!(
        provisioned[0].host_id, host_id,
        "records name the identity's host_id"
    );
    assert_eq!(
        provisioned[0].boot_id, first_boot,
        "and the boot id of the start that made them"
    );
}

/// BUG-0079: after an identity reset the server starts with its configuration unchanged and
/// serves the new `host_id`, although the audit pseudonym key it derives per Host is another key
/// under the same configured version; the witness of the retired identity stays apart. The volume
/// here is what a reset leaves: the old identity under `retired/<old host_id>/`, the next one
/// provisioned at the start, and a witness written before witnesses named their Host.
#[tokio::test]
async fn test_after_an_identity_reset_the_server_starts_with_the_configuration_unchanged() {
    use permguard_host::identity::record::Init;

    let path = config_file(
        "identity-reset-start",
        &format!(
            "public:\n  http: 0.0.0.0:5556\noperations:\n  secrets:\n    provider: directory\n    \
             directory: {}\n  audit:\n    pseudonym:\n      enabled: true\n      key_ref: \
             audit-pseudonym\n      key_version: \"v1\"\n",
            recovery_secrets()
        ),
    );
    let volume = volume_of(&path);
    let _ = fs::remove_dir_all(&volume);
    let serve = || async {
        app()
            .with_secrets(Box::new(StubSecrets))
            .dispatch_to(&serve_action(&path), &mut Vec::new())
            .await
    };
    serve().await.expect("the first start");
    let host_of = |volume: &Path| {
        Init::decode(&fs::read(volume.join("host/identity/INIT")).expect("INIT"))
            .expect("reads")
            .host_id
    };
    let old = host_of(&volume);
    let witness = volume.join("operations/state/audit-pseudonym-versions");
    let written = fs::read_to_string(&witness).expect("the pseudonym key is witnessed");
    let old_text = permguard_host::identity::record::uuid_text(&old);
    assert!(written.contains(&format!("@{old_text}\t")), "{written}");
    // As a release before witnesses named their Host left it.
    fs::write(&witness, written.replace(&format!("@{old_text}"), "")).expect("legacy");

    // What a reset leaves: the old identity retired, the next one provisioned at the start.
    let identity = volume.join("host/identity");
    let aside = volume.join("identity-aside");
    fs::rename(&identity, &aside).expect("moved");
    let retired = identity.join("retired").join(&old_text);
    fs::create_dir_all(&retired).expect("created");
    fs::copy(aside.join("INIT"), retired.join("INIT")).expect("kept");
    // A new Host is attested anew: the old Host's attestation names its `host_id`.
    let attested = path.with_file_name("identity-reset-start-host.pem");
    fs::remove_file(&attested).expect("the old Host's attestation");

    serve()
        .await
        .expect("the reset's new Host starts with the configuration unchanged");
    let new = host_of(&volume);
    assert_ne!(new, old, "a new host_id");
    let witnessed = fs::read_to_string(&witness).expect("the witness");
    assert!(witnessed.contains("@retired\t"), "{witnessed}");
    assert!(
        witnessed.contains(&format!(
            "@{}\t",
            permguard_host::identity::record::uuid_text(&new)
        )),
        "{witnessed}"
    );
    serve().await.expect("and starts again");
    let _ = fs::remove_dir_all(&volume);
}

#[tokio::test]
async fn test_a_production_volume_without_an_identity_refuses_to_start_and_mints_nothing() {
    let storage = production_storage("50G");
    let secrets = recovery_secrets();
    let path = config_file(
        "identity-production-unprovisioned",
        &format!(
            "assurance:\n  profile: production\n{storage}objectives:\n  data_loss: 0s\n  recovery_time: 1h\n  max_volume_size: 100G\n  membership_offline_grace: 24h\n  mirror_staleness: 1h\n  evidence_shipping_lag: 1d\n  spool_headroom: 20%\n  audit_ingestion_lag: 1d\n  audit_acknowledgement_lag: 1d\n  audit_silence: 1d\n  backup_interval: 1d\n  restore_test_interval: 30d\n  key_recovery_owner: security-team\noperations:\n  secrets:\n    provider: directory\n    directory: {secrets}\n  backup:\n    recovery_key: backup-recovery\n    encryption_profile: aes-256-gcm\n    retention: 90d\n    destruction: DESTROY-2026-01\n{SERVABLE}"
        ),
    );
    let volume = volume_of(&path);
    let _ = fs::remove_dir_all(&volume);
    fs::create_dir_all(&volume).expect("the mount point");
    // The volume directory is the process's own and private from `production` (TS-5).
    owner_only(&volume);
    permguard_host::storage::volume::set_claim(&volume, 1).expect("claimed");
    let refused = production_app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("production needs a provisioned identity");
    assert!(
        refused_for(&format!("{refused:#}"), "permguard host identity provision"),
        "{refused:#}"
    );
    assert!(
        !volume.join("host/identity/INIT").exists(),
        "nothing minted"
    );
}

#[tokio::test]
async fn test_a_production_volume_holds_no_plaintext_identity_key() {
    use permguard_host::identity::{self, Identity, Suite};

    let storage = production_storage("50G");
    let secrets = recovery_secrets();
    let path = config_file(
        "identity-production-plaintext",
        &format!(
            "assurance:\n  profile: production\n{storage}objectives:\n  data_loss: 0s\n  recovery_time: 1h\n  max_volume_size: 100G\n  membership_offline_grace: 24h\n  mirror_staleness: 1h\n  evidence_shipping_lag: 1d\n  spool_headroom: 20%\n  audit_ingestion_lag: 1d\n  audit_acknowledgement_lag: 1d\n  audit_silence: 1d\n  backup_interval: 1d\n  restore_test_interval: 30d\n  key_recovery_owner: security-team\noperations:\n  secrets:\n    provider: directory\n    directory: {secrets}\n  backup:\n    recovery_key: backup-recovery\n    encryption_profile: aes-256-gcm\n    retention: 90d\n    destruction: DESTROY-2026-01\n{SERVABLE}"
        ),
    );
    let volume = volume_of(&path);
    let _ = fs::remove_dir_all(&volume);
    let witness = {
        let held = permguard_host::storage::volume::Volume::claim(
            &volume,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let keys = identity::directories(&held).expect("dirs").1;
        Identity::provision(
            &held,
            Arc::new(permguard_host::keys::FileKeyProvider::new(keys)),
            Suite::Ed25519Sha256V1,
            1_800_000_000,
            1_800_000_000_000,
        )
        .expect("provisioned")
        .witness()
    };
    permguard_host::storage::volume::set_claim(&volume, 1).expect("claimed");
    let storage = production_storage("50G");
    let secrets = recovery_secrets();
    let path = config_file(
        "identity-production-plaintext",
        &format!(
            "assurance:\n  profile: production\n{storage}objectives:\n  data_loss: 0s\n  recovery_time: 1h\n  max_volume_size: 100G\n  membership_offline_grace: 24h\n  mirror_staleness: 1h\n  evidence_shipping_lag: 1d\n  spool_headroom: 20%\n  audit_ingestion_lag: 1d\n  audit_acknowledgement_lag: 1d\n  audit_silence: 1d\n  backup_interval: 1d\n  restore_test_interval: 30d\n  key_recovery_owner: security-team\noperations:\n  secrets:\n    provider: directory\n    directory: {secrets}\n  backup:\n    recovery_key: backup-recovery\n    encryption_profile: aes-256-gcm\n    retention: 90d\n    destruction: DESTROY-2026-01\nworking_dir: {}\nhost:\n  identity:\n    witness: {witness}\n{SERVABLE}",
            volume.display()
        ),
    );
    // WP-3.2: production defaults to the `file` custody, which seals the plaintext key under a
    // key-encryption key; without one it refuses and leaves the key as it was.
    let refused = production_app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("no key-encryption key");
    let message = format!("{refused:#}");
    assert!(refused_for(&message, "key-encryption key"), "{message}");
    let key = fs::read(volume.join("host/identity/keys/1.key")).expect("the key is kept");
    assert_eq!(
        key.first(),
        Some(&0x30),
        "left in plaintext, not half-sealed"
    );

    // Stating the `development` custody is the plaintext relaxation, refused by name.
    let storage = production_storage("50G");
    let secrets = recovery_secrets();
    let path = config_file(
        "identity-production-plaintext",
        &format!(
            "assurance:\n  profile: production\n{storage}objectives:\n  data_loss: 0s\n  recovery_time: 1h\n  max_volume_size: 100G\n  membership_offline_grace: 24h\n  mirror_staleness: 1h\n  evidence_shipping_lag: 1d\n  spool_headroom: 20%\n  audit_ingestion_lag: 1d\n  audit_acknowledgement_lag: 1d\n  audit_silence: 1d\n  backup_interval: 1d\n  restore_test_interval: 30d\n  key_recovery_owner: security-team\noperations:\n  secrets:\n    provider: directory\n    directory: {secrets}\n  backup:\n    recovery_key: backup-recovery\n    encryption_profile: aes-256-gcm\n    retention: 90d\n    destruction: DESTROY-2026-01\n  keys:\n    custody: development\nworking_dir: {}\nhost:\n  identity:\n    witness: {witness}\n{SERVABLE}",
            volume.display()
        ),
    );
    let refused = production_app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("plaintext custody is not production's");
    let message = format!("{refused:#}");
    assert!(refused_for(&message, "custody.plaintext"), "{message}");
}

#[tokio::test]
async fn test_a_witness_that_does_not_match_the_volume_refuses_the_start() {
    let path = config_file("identity-witness", SERVABLE);
    let volume = volume_of(&path);
    let _ = fs::remove_dir_all(&volume);
    app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect("provisioned at the first start");
    let path = config_file(
        "identity-witness-wrong",
        &format!(
            "working_dir: {}\nhost:\n  identity:\n    witness: sha256:{}\n{SERVABLE}",
            volume.display(),
            "00".repeat(32)
        ),
    );
    let refused = app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("another volume's witness");
    assert!(
        format!("{refused:#}").contains("does not match"),
        "{refused:#}"
    );
}

#[tokio::test]
async fn test_a_witness_required_by_an_added_control_must_be_given() {
    let path = config_file("identity-witness-required", SERVABLE);
    let volume = volume_of(&path);
    let _ = fs::remove_dir_all(&volume);
    app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect("provisioned at the first start");
    let path = config_file(
        "identity-witness-required-again",
        &format!(
            "assurance:\n  profile: development\n  added_controls: [identity.witness]\nworking_dir: {}\n{SERVABLE}",
            volume.display()
        ),
    );
    let refused = app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("the witness is required now");
    let message = format!("{refused:#}");
    assert!(
        message.contains("requires `host.identity.witness`"),
        "{message}"
    );
    assert!(
        !message.contains("sha256:"),
        "the witness is never printed: {message}"
    );
}

/// TS-10: a replica reads its witness from the file its orchestrator mounts: a file not there yet
/// is a witness not recorded yet, and its path is named; a witness that is not this volume's, or
/// no witness at all, refuses the start.
#[tokio::test]
async fn test_the_witness_is_read_from_its_file() {
    let path = config_file("identity-witness-file", SERVABLE);
    let volume = volume_of(&path);
    let _ = fs::remove_dir_all(&volume);
    app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect("provisioned at the first start");
    let file = volume.with_extension("witness");
    let _ = fs::remove_file(&file);
    let configured = |tag: &str| {
        config_file(
            tag,
            &format!(
                "assurance:\n  profile: development\n  added_controls: [identity.witness]\nworking_dir: {}\nhost:\n  identity:\n    witness_file: {}\n{SERVABLE}",
                volume.display(),
                file.display()
            ),
        )
    };
    let refused = app()
        .dispatch_to(
            &serve_action(&configured("identity-witness-file-missing")),
            &mut Vec::new(),
        )
        .await
        .expect_err("no witness recorded yet");
    let message = format!("{refused:#}");
    assert!(
        message.contains("requires `host.identity.witness`"),
        "{message}"
    );
    assert!(message.contains(&file.display().to_string()), "{message}");
    fs::write(&file, "not a witness\n").expect("written");
    let refused = app()
        .dispatch_to(
            &serve_action(&configured("identity-witness-file-bad")),
            &mut Vec::new(),
        )
        .await
        .expect_err("no witness in it");
    assert!(
        format!("{refused:#}").contains("holds no witness"),
        "{refused:#}"
    );
    fs::write(&file, format!("sha256:{}\n", "00".repeat(32))).expect("written");
    let refused = app()
        .dispatch_to(
            &serve_action(&configured("identity-witness-file-other")),
            &mut Vec::new(),
        )
        .await
        .expect_err("another volume's witness");
    assert!(
        format!("{refused:#}").contains("does not match"),
        "{refused:#}"
    );
    // A directory, or a file longer than a witness, holds none.
    fs::remove_file(&file).expect("removed");
    fs::create_dir_all(&file).expect("a directory");
    let refused = app()
        .dispatch_to(
            &serve_action(&configured("identity-witness-file-dir")),
            &mut Vec::new(),
        )
        .await
        .expect_err("a directory");
    assert!(
        format!("{refused:#}").contains("is not a file holding one witness"),
        "{refused:#}"
    );
    fs::remove_dir(&file).expect("removed");
    fs::write(&file, "x".repeat(4096)).expect("written");
    assert!(
        app()
            .dispatch_to(
                &serve_action(&configured("identity-witness-file-long")),
                &mut Vec::new(),
            )
            .await
            .is_err(),
        "a file longer than a witness"
    );
    // This volume's witness, recorded: the Host starts.
    let witness = {
        let held = permguard_host::storage::volume::Volume::claim(
            &volume,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("opened");
        permguard_host::identity::witness_of(&held)
            .expect("read")
            .expect("provisioned")
    };
    fs::write(&file, format!("{witness}\n")).expect("written");
    app()
        .dispatch_to(
            &serve_action(&configured("identity-witness-file-ok")),
            &mut Vec::new(),
        )
        .await
        .expect("its own witness starts it");
    // Stated twice, by value and by file, it is refused: one source names the witness.
    let both = config_file(
        "identity-witness-file-both",
        &format!(
            "working_dir: {}\nhost:\n  identity:\n    witness: {witness}\n    witness_file: {}\n{SERVABLE}",
            volume.display(),
            file.display()
        ),
    );
    let refused = app()
        .dispatch_to(&serve_action(&both), &mut Vec::new())
        .await
        .expect_err("both");
    assert!(
        format!("{refused:#}").contains("both name the witness"),
        "{refused:#}"
    );
}

/// WP-3.2: under the `file` custody the Host identity's key is sealed at rest under the KEK the
/// secret store holds, and the Host opens with it at the next start.
#[tokio::test]
async fn test_the_file_custody_seals_the_identity_key_under_the_kek() {
    let path = config_file(
        "custody-file",
        "public:\n  http: 0.0.0.0:5556\noperations:\n  secrets:\n    provider: environment\n    env_prefix: KEKTEST\n  keys:\n    custody: file\n    kek_ref: host-kek\n",
    );
    let volume = volume_of(&path);
    let _ = fs::remove_dir_all(&volume);
    // The store the configuration names, holding `host-kek`: given whole, so no test sets the
    // process's environment another reads.
    let custodied =
        |kek: &'static [u8]| app().with_secrets(Box::new(OneSecret(kek)) as Box<dyn SecretStore>);
    for _ in 0..2 {
        custodied(b"0123456789abcdef0123456789abcdef")
            .dispatch_to(&serve_action(&path), &mut Vec::new())
            .await
            .expect("the server serves under the file custody");
    }
    let key = fs::read(volume.join("host/identity/keys/1.key")).expect("the identity key");
    assert_ne!(key.first(), Some(&0x30), "never PKCS#8 at rest");
    permguard_host::keys::custody::Sealed::decode(&key).expect("a sealed key");

    // Another KEK under the same version is refused by its witness, and nothing is replaced.
    let refused = custodied(b"fedcba9876543210fedcba9876543210")
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("another KEK under v1");
    assert!(
        format!("{refused:#}").contains("key-encryption"),
        "{refused:#}"
    );
    assert_eq!(
        fs::read(volume.join("host/identity/keys/1.key")).expect("kept"),
        key
    );
}

/// WP-7.9: a volume restored for forensics is never served: the server refuses to start on it,
/// naming why, and starts on one restored for disaster recovery.
#[tokio::test]
async fn test_a_forensic_volume_is_never_served() {
    use permguard_core::assurance::AssuranceProfile;
    use permguard_host::operations::journal::Initiator;
    use permguard_host::operations::mutation::Mutations;
    use permguard_host::restore::{Marker, Mode, VolumeRestore, record};
    use permguard_host::storage::volume::Volume;

    let path = config_file("forensic", SERVABLE);
    let config = fs::read_to_string(&path).expect("the file reads");
    let volume_root = config
        .lines()
        .find_map(|line| line.strip_prefix("working_dir: "))
        .expect("the fixture names its volume")
        .to_owned();
    let _ = fs::remove_dir_all(&volume_root);
    let mark = |mode: Mode| {
        let volume =
            Volume::claim(Path::new(&volume_root), AssuranceProfile::Development).expect("claimed");
        let mutations = Mutations::open_offline(&volume, "test").expect("the journal");
        record(
            &mutations,
            &VolumeRestore(&volume),
            &Marker {
                mode,
                at: 1_800_000_000,
                generation: volume.generation(),
                previous_boot_id: [7; 16],
                plan_id: [8; 16],
                awaiting: Vec::new(),
                settled: Vec::new(),
                plans: Vec::new(),
            },
            Initiator::System("test".to_owned()),
        )
        .expect("recorded");
    };

    mark(Mode::Forensic);
    let refused = app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("a forensic volume");
    assert!(
        format!("{refused:#}").contains("restored for forensics"),
        "{refused:#}"
    );

    mark(Mode::Dr);
    app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect("a volume restored for disaster recovery serves");
}

#[cfg(unix)]
#[tokio::test]
async fn test_drain_is_dispatched_without_a_configuration() {
    // A server already gone: the command answers without reading any configuration file.
    let mut server = std::process::Command::new("sh")
        .args(["-c", "exit 0"])
        .spawn()
        .expect("the stand-in starts");
    let pid = server.id();
    server.wait().expect("it exits and is reaped");

    let out = output_of(&app(), &Action::Named(Command::Drain { pid, wait: 0 })).await;

    assert_eq!(
        out,
        format!("no server is running as process {pid}: nothing to drain\n")
    );
}

/// Narrows a directory a test made to its owner, as an operator prepares a volume.
fn owner_only(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).expect("owner-only");
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// TS-5: from `production` a volume another user may reach stops Bootstrap before anything is
/// read from it, with its registered code; nothing is minted on it.
#[cfg(unix)]
#[tokio::test]
async fn test_a_production_volume_others_may_reach_refuses_to_start() {
    use std::os::unix::fs::PermissionsExt as _;

    let storage = production_storage("50G");
    let secrets = recovery_secrets();
    let path = config_file(
        "hardening-production-open",
        &format!(
            "assurance:\n  profile: production\n{storage}objectives:\n  data_loss: 0s\n  recovery_time: 1h\n  max_volume_size: 100G\n  membership_offline_grace: 24h\n  mirror_staleness: 1h\n  evidence_shipping_lag: 1d\n  spool_headroom: 20%\n  audit_ingestion_lag: 1d\n  audit_acknowledgement_lag: 1d\n  audit_silence: 1d\n  backup_interval: 1d\n  restore_test_interval: 30d\n  key_recovery_owner: security-team\noperations:\n  secrets:\n    provider: directory\n    directory: {secrets}\n  backup:\n    recovery_key: backup-recovery\n    encryption_profile: aes-256-gcm\n    retention: 90d\n    destruction: DESTROY-2026-01\n{SERVABLE}"
        ),
    );
    let volume = volume_of(&path);
    let _ = fs::remove_dir_all(&volume);
    fs::create_dir_all(&volume).expect("the mount point");
    permguard_host::storage::volume::set_claim(&volume, 1).expect("claimed");
    fs::set_permissions(&volume, fs::Permissions::from_mode(0o755)).expect("opened up");
    let refused = app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("a volume others may reach is not served from production");
    let said = format!("{refused:#}");
    assert!(said.contains("storage_mode"), "{said}");
    assert!(said.contains("mode 0755"), "{said}");
    assert!(
        !volume.join("host/identity").exists(),
        "nothing minted: {said}"
    );
}

/// TS-5: from `production` a volume whose tuple is not qualified, without the published
/// compatibility mode, stops Bootstrap with `storage_unqualified`, naming the tuple the probe
/// observed; nothing is minted on it.
#[cfg(unix)]
#[tokio::test]
async fn test_a_production_volume_on_an_unqualified_tuple_refuses_to_start() {
    let path = config_file(
        "qualification-production-unqualified",
        &format!("assurance:\n  profile: production\n{SERVABLE}"),
    );
    let volume = volume_of(&path);
    let _ = fs::remove_dir_all(&volume);
    fs::create_dir_all(&volume).expect("the mount point");
    owner_only(&volume);
    permguard_host::storage::volume::set_claim(&volume, 1).expect("claimed");
    let refused = app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("an unqualified tuple is not served from production");
    let said = format!("{refused:#}");
    assert!(said.contains("storage_unqualified"), "{said}");
    assert!(said.contains("storage class `undeclared`"), "{said}");
    assert!(
        !volume.join("host/identity").exists(),
        "nothing minted: {said}"
    );
    assert!(
        !volume
            .join("host/state/fs-probe")
            .read_dir()
            .is_ok_and(|mut entries| entries.next().is_some()),
        "the probe left nothing behind: {said}"
    );
}

/// TS-5: from `production` a deployment that declares no backup policy — recovery key, encryption
/// profile, retention, destruction — stops Bootstrap with `backup_policy_incomplete`, naming each.
#[cfg(unix)]
#[tokio::test]
async fn test_a_production_deployment_without_a_backup_policy_refuses_to_start() {
    let storage = production_storage("50G");
    let path = config_file(
        "backup-policy-production",
        &format!(
            "assurance:\n  profile: production\n{storage}objectives:\n  data_loss: 0s\n  recovery_time: 1h\n  max_volume_size: 100G\n  membership_offline_grace: 24h\n  mirror_staleness: 1h\n  evidence_shipping_lag: 1d\n  spool_headroom: 20%\n  audit_ingestion_lag: 1d\n  audit_acknowledgement_lag: 1d\n  audit_silence: 1d\n  backup_interval: 1d\n  restore_test_interval: 30d\n  key_recovery_owner: security-team\noperations:\n  backup:\n    encryption_profile: aes-256-gcm\n{SERVABLE}"
        ),
    );
    let volume = volume_of(&path);
    let _ = fs::remove_dir_all(&volume);
    fs::create_dir_all(&volume).expect("the mount point");
    owner_only(&volume);
    permguard_host::storage::volume::set_claim(&volume, 1).expect("claimed");
    let refused = app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("no backup policy");
    let said = format!("{refused:#}");
    assert!(said.contains("backup_policy_incomplete"), "{said}");
    for missing in ["recovery_key", "retention", "destruction"] {
        assert!(said.contains(missing), "{missing}: {said}");
    }
    assert!(!said.contains("encryption_profile,"), "declared: {said}");
    assert!(
        !volume.join("host/identity").exists(),
        "nothing minted: {said}"
    );
}

/// The production configuration the objectives tests vary: everything else in order.
fn production_with(storage_quota: &str, objectives: &str) -> String {
    let storage = production_storage(storage_quota);
    let secrets = recovery_secrets();
    format!(
        "assurance:\n  profile: production\n{storage}operations:\n  secrets:\n    provider: directory\n    directory: {secrets}\n  backup:\n    recovery_key: backup-recovery\n    encryption_profile: aes-256-gcm\n    retention: 90d\n    destruction: DESTROY-2026-01\nobjectives:\n{objectives}{SERVABLE}"
    )
}

const OBJECTIVES_BUT_THE_OWNER: &str = "  data_loss: 0s\n  recovery_time: 1h\n  max_volume_size: 100G\n  membership_offline_grace: 24h\n  mirror_staleness: 1h\n  evidence_shipping_lag: 1d\n  spool_headroom: 20%\n  audit_ingestion_lag: 1d\n  audit_acknowledgement_lag: 1d\n  audit_silence: 1d\n  backup_interval: 1d\n  restore_test_interval: 30d\n";

async fn refused_with(tag: &str, text: &str) -> String {
    let path = config_file(tag, text);
    let volume = volume_of(&path);
    let _ = fs::remove_dir_all(&volume);
    fs::create_dir_all(&volume).expect("the mount point");
    owner_only(&volume);
    permguard_host::storage::volume::set_claim(&volume, 1).expect("claimed");
    let refused = production_app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("refused at Bootstrap");
    assert!(!volume.join("host/identity").exists(), "nothing minted");
    format!("{refused:#}")
}

/// TS-5: from `production` an objective left out stops Bootstrap, naming it.
#[cfg(unix)]
#[tokio::test]
async fn test_a_production_deployment_missing_an_objective_refuses_to_start() {
    let said = refused_with(
        "objectives-missing",
        &production_with("50G", OBJECTIVES_BUT_THE_OWNER),
    )
    .await;
    assert!(said.contains("objectives_incomplete"), "{said}");
    assert!(said.contains("key_recovery_owner"), "{said}");
}

/// TS-5: from `production` an objective a subsystem bound contradicts stops Bootstrap: a host
/// quota above the volume size the recovery time was sized for.
#[cfg(unix)]
#[tokio::test]
async fn test_a_production_deployment_with_an_inconsistent_objective_refuses_to_start() {
    let said = refused_with(
        "objectives-inconsistent",
        &production_with(
            "200G",
            &format!("{OBJECTIVES_BUT_THE_OWNER}  key_recovery_owner: security-team\n"),
        ),
    )
    .await;
    assert!(said.contains("objectives_inconsistent"), "{said}");
    assert!(said.contains("storage.quotas.host.bytes"), "{said}");
}

/// A `storage` section qualifying the filesystem these tests run on (TS-5): from `production` the
/// Host runs only on a qualified tuple, so the tuple is the one the probe observes here, with a
/// complete record, and `host_quota` as the Host's quota.
fn production_storage(host_quota: &str) -> String {
    static OBSERVED: std::sync::OnceLock<(String, String)> = std::sync::OnceLock::new();
    let (filesystem, version) = OBSERVED.get_or_init(|| {
        let root = std::env::temp_dir().join(format!("permguard-app-probe-{}", std::process::id()));
        let dir = permguard_host::storage::Dir::create_root(&root).expect("a probe directory");
        let report = permguard_host::storage::probe::probe(
            &dir,
            &permguard_host::storage::probe::Request::default(),
        )
        .expect("the test volume passes the probe");
        let _ = fs::remove_dir_all(&root);
        (report.identity.filesystem, report.identity.version)
    });
    format!(
        "storage:\n  volume:\n    storage_class: test-class\n    driver: test.csi\n  qualified:\n    - storage_class: test-class\n      driver: test.csi\n      filesystem: {filesystem}\n      version: \"{version}\"\n      evidence: QUAL-TEST\n      encryption: test-encryption\n      revision: \"1\"\n      expires_at: \"2099-01-01T00:00:00Z\"\n  quotas:\n    host:\n      bytes: {host_quota}\n"
    )
}

/// A secrets directory holding the backups' recovery key (TS-5): from `production` the key is
/// named by reference and resolved, never a bare id.
fn recovery_secrets() -> String {
    static DIRECTORY: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    DIRECTORY
        .get_or_init(|| {
            let directory =
                std::env::temp_dir().join(format!("permguard-app-secrets-{}", std::process::id()));
            fs::create_dir_all(&directory).expect("the secrets directory");
            let key = directory.join("backup-recovery");
            fs::write(&key, "a recovery key of 32 bytes......").expect("the recovery key");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))
                    .expect("owner-only");
                fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).expect("owner-only");
            }
            directory
        })
        .display()
        .to_string()
}

/// The server under a secret store that resolves every reference (TS-5): from `production` the
/// backups' recovery key is resolved at Bootstrap, and these tests are about what comes after.
fn production_app() -> App {
    app().with_secrets(Box::new(StubSecrets))
}

/// The witnesses of `volume`, as a start opens them before it resolves a root.
fn witnesses(
    volume: &permguard_host::storage::volume::Volume,
) -> permguard_host::secrets::Witnesses {
    permguard_host::secrets::Witnesses::open(volume).expect("the witnesses open")
}

/// Every space starts with its own attestation, the Host's included (`req1-iam-community.md` Run a
/// Plane with its attestation): a Host without one does not start, and says which setting.
#[tokio::test]
async fn test_a_host_without_its_attestation_does_not_start() {
    let path = config_file("unattested", SERVABLE);
    let text = fs::read_to_string(&path).expect("written");
    let unattested: Vec<&str> = text.lines().skip(3).collect();
    assert!(text.starts_with("attestation:"), "{text}");
    fs::write(&path, unattested.join("\n") + "\n").expect("rewritten");

    let refused = app()
        .dispatch_to(&serve_action(&path), &mut Vec::new())
        .await
        .expect_err("no attestation, no start");
    let message = format!("{refused:#}");
    assert!(
        message.contains("the Host has no attestation") && message.contains("attestation.cert"),
        "{message}"
    );
}
