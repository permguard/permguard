// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's backups on `postgresql-s3` (`req1-iam-community.md` CL Storage backends: "Backup,
//! restore, clone and reconciliation on these backends as on a volume"; One semantics on both
//! backends; SEC-042): the barrier holds the mutations of every instance until the backup ends or
//! expires, a cut-off passes it and spoils the backup; the manifest binds the database's rows and
//! the bucket's objects and the recovery key, `backup verify --server-config` checks a restored
//! database and bucket against it, and a restore checks the key the backup bound and lowers the
//! barrier the snapshot was taken in.
//!
//! The tests need a PostgreSQL and an S3 server: `scripts/test-s3.sh --then
//! scripts/test-postgres.sh` sets both up, and there a test that would skip fails.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use permguard_core::identifier::PermguardId;
use permguard_host::identity::Identity;
use permguard_host::keys::ring::Ring;
use permguard_host::operations::backup::{self, BackupStore as _, Refused, Signing};
use permguard_host::operations::journal::Initiator;
use permguard_host::operations::mutation::{Applied, Begin, Engine, Failure, MutationError};
use permguard_host_postgres_s3::backup::SharedBackups;

const AUTHORITY: &str = "permguard://cluster.local/global/local-region/platform/authority-plane";
const CONTROL: &str = "permguard://cluster.local/global/local-region/platform/control-plane/test";

const KEK: &str = "0123456789abcdef0123456789abcdef";
/// The backups' recovery key (TS-5), and another one.
const RECOVERY_KEY: &[u8] = b"the right recovery key";
const OTHER_KEY: &[u8] = b"another recovery key, not the backup's";
/// A barrier's lifetime where a test watches one expire: short, and still longer than the
/// inventory takes on a loaded machine, past which a prepare is refused.
const LIFETIME: Duration = Duration::from_secs(60);

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json(output: &Output) -> serde_json::Value {
    assert!(output.status.success(), "{}", stderr(output));
    serde_json::from_slice(&output.stdout).expect("the JSON output parses")
}

/// A Host on `postgresql-s3` that started once, in a schema of the test's own, and the commands
/// run on it; its database and bucket are what a restore of a snapshot leaves.
struct Deployment {
    dir: PathBuf,
    config: PathBuf,
    schema: permguard_host_postgres::testing::Scratch,
}

/// A Host opened as a start opens it: its configuration, its backend, its identity and its
/// `host.operations` ring.
struct Opened {
    shared: permguard_host::backend::Shared,
    identity: Arc<Identity>,
    operations: Arc<Ring>,
}

impl Deployment {
    fn new(test: &str) -> Option<Self> {
        let (Some(server), Some(bucket)) = (
            permguard_host_postgres::testing::server(test),
            permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled),
        ) else {
            return None;
        };
        let dir = std::env::temp_dir().join(format!(
            "permguard-cli-backup-shared-{test}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");
        let schema = permguard_postgres::testing::scratch_with(&server, 2);
        let database =
            permguard_host_postgres::testing::config(&server, Some(schema.schema.clone()), 2);
        let bucket = permguard_s3::Config {
            prefix: format!("backup-{}-{}/", std::process::id(), schema.schema),
            ..bucket
        };
        let secrets = dir.join("secrets");
        std::fs::create_dir_all(&secrets).expect("the secrets directory");
        for (name, value) in [
            (
                "postgres-password",
                database.password.clone().unwrap_or_default().into_bytes(),
            ),
            ("s3-secret", bucket.secret.as_bytes().to_vec()),
            ("kek", KEK.as_bytes().to_vec()),
            ("recovery", RECOVERY_KEY.to_vec()),
            ("other", OTHER_KEY.to_vec()),
        ] {
            std::fs::write(secrets.join(name), value).expect("a secret");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            for entry in std::fs::read_dir(&secrets).expect("the secrets") {
                std::fs::set_permissions(
                    entry.expect("a secret").path(),
                    std::fs::Permissions::from_mode(0o600),
                )
                .expect("owner-only");
            }
            std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700))
                .expect("owner-only");
        }
        let (scheme, ca) = match std::env::var("PERMGUARD_TEST_S3_CA") {
            Ok(ca) => ("https", format!("    ca: {ca}\n")),
            Err(_) => ("http", String::new()),
        };
        let text = |recovery: &str| {
            format!(
                "development_mode: true\nassurance:\n  profile: development\npublic:\n  http: 0.0.0.0:5556\n\
                 runtime:\n  planes: [authority, control, audit, inventory]\n\
                 authorityPlane:\n  public:\n    http:\n      addr: 127.0.0.1:8443\n\
                 auditPlane:\n  public:\n    http:\n      addr: 127.0.0.1:9443\n\
                 inventoryPlane:\n  public:\n    http:\n      addr: 127.0.0.1:10443\n\
                 storage:\n  backend: postgresql-s3\n  postgresql:\n    host: {host}\n    \
                 port: {port}\n    database: {name}\n    user: {user}\n    \
                 password_ref: postgres-password\n    schema: {schema}\n    tls: disabled\n  \
                 s3:\n    endpoint: {scheme}://{s3host}:{s3port}\n    region: {region}\n    \
                 bucket: {bucket_name}\n    prefix: {prefix}\n    access_key: {access}\n    \
                 secret_ref: s3-secret\n    encryption: none\n{ca}\
                 operations:\n  secrets:\n    provider: directory\n    directory: {secrets}\n  \
                 keys:\n    custody: file\n    kek_ref: kek\n  backup:\n    recovery_key: {recovery}\n",
                host = database.host,
                port = database.port,
                name = database.database,
                user = database.user,
                schema = schema.schema,
                s3host = bucket.host,
                s3port = bucket.port,
                region = bucket.region,
                bucket_name = bucket.bucket,
                prefix = bucket.prefix,
                access = bucket.access_key,
                secrets = secrets.display(),
            )
        };
        let config = dir.join("server.yml");
        std::fs::write(&config, text("recovery")).expect("the configuration writes");
        std::fs::write(dir.join("other-key.yml"), text("other")).expect("the configuration");
        let deployment = Self {
            dir,
            config,
            schema,
        };
        json(&deployment.run_with(&deployment.config, &["host", "identity", "provision"]));
        Some(deployment)
    }

    fn run_with(&self, config: &std::path::Path, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_permguard"))
            .arg("-w")
            .arg(&self.dir)
            .arg("-o")
            .arg("json")
            .args(args)
            .arg("--server-config")
            .arg(config)
            .env("PERMGUARD_CONFIG", self.dir.join("cli-config.yml"))
            .env("NO_COLOR", "1")
            .output()
            .expect("the binary runs")
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_with(&self.config, args)
    }

    /// `backup verify` of the backup `manifest`, as a prepare answered it, under `bundle` and `pin`.
    fn verify(&self, manifest: &[u8], bundle: &std::path::Path, pin: &str) -> Output {
        let file = self.dir.join("manifest.txt");
        std::fs::write(&file, URL_SAFE_NO_PAD.encode(manifest)).expect("written");
        self.run(&[
            "backup",
            "verify",
            "--manifest",
            file.to_str().expect("utf-8"),
            "--bundle",
            bundle.to_str().expect("utf-8"),
            "--pin",
            pin,
        ])
    }

    /// The backend, opened as an instance opens it.
    fn backend(&self) -> permguard_host::backend::Shared {
        backend_of(&self.config)
    }

    fn start(&self, identifiers: &[&str]) -> Opened {
        start(&self.config, identifiers)
    }

    /// Another instance of the Host: its engine, and the backups it serves through it.
    fn instance(&self) -> (Arc<dyn Engine>, SharedBackups) {
        let shared = self.backend();
        let engine = shared
            .offline_engine(permguard_host::membership::registry(), "test")
            .expect("the engine");
        let connected = shared
            .host_handle::<permguard_host_postgres_s3::Connected>()
            .expect("the connection");
        let backups = SharedBackups::new(
            (*connected).clone(),
            permguard_cli::backend::OWNERS,
            shared.home,
            Arc::clone(&engine),
        );
        (engine, backups)
    }

    /// Whether a barrier holds now, as every instance reads it.
    fn barrier_held(&self) -> bool {
        permguard_host_postgres::backups::barrier(&self.schema.database)
            .expect("read")
            .is_some()
    }

    /// Waits until the barrier held now expires. Its time is the database's, whose clock is not
    /// this process's: a server in a virtual machine under load may run a few seconds late.
    fn wait_expired(&self) {
        std::thread::sleep(LIFETIME);
        let late = std::time::Instant::now() + Duration::from_secs(15);
        while self.barrier_held() {
            assert!(
                std::time::Instant::now() < late,
                "a barrier expires at its own time"
            );
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

fn config_of(path: &std::path::Path) -> permguard_core::Config {
    permguard_server::offline::config(env!("CARGO_PKG_VERSION"), Some(path)).expect("the config")
}

/// The backend the configuration at `path` names, opened as an instance opens it.
fn backend_of(path: &std::path::Path) -> permguard_host::backend::Shared {
    let config = config_of(path);
    let secrets =
        permguard_offline::factories::secret_store_for(&config).expect("the secret store");
    permguard_host_postgres_s3::open_with(permguard_cli::backend::OWNERS)(
        &config,
        secrets.as_deref(),
    )
    .expect("the backend opens")
}

/// What a start of an instance of the Host the configuration at `path` names does: its identity
/// opened, `host.operations` given its first key, the spaces of `identifiers` registered.
fn start(path: &std::path::Path, identifiers: &[&str]) -> Opened {
    use permguard_host::identity::{self, Home};
    use permguard_host_core::rings::HOST_IDENTITY;

    let config = config_of(path);
    let shared = backend_of(path);
    let secrets =
        permguard_offline::factories::secret_store_for(&config).expect("the secret store");
    let custodian = permguard_offline::keys::custodian_for(
        &config,
        secrets.as_deref(),
        &permguard_host::secrets::Witnesses::new(Arc::clone(&shared.witnesses)),
    )
    .expect("the custody");
    let provisioned = identity::provisioned_in(shared.identity.as_ref(), &shared.home)
        .expect("read")
        .expect("provisioned");
    let custodied = custodian
        .plan(
            HOST_IDENTITY,
            provisioned.host_id,
            Arc::clone(&shared.identity_slots),
            identity::stored_public_in(Arc::clone(&shared.identity)),
            identity::Suite::Ed25519Sha256V1,
        )
        .expect("the identity's custody");
    let opened = Arc::new(
        Identity::open_in(
            Arc::clone(&shared.identity),
            Home {
                id: shared.home,
                generation: 0,
            },
            custodied.provider,
        )
        .expect("the identity opens"),
    );
    let opener = permguard_host::keys::registry::Opener {
        home: Box::new(Arc::clone(&shared.rings)),
        host_id: provisioned.host_id,
        custodian,
        time: Arc::new(permguard_host::time::TimeGuard::system(
            config.time_max_clock_skew(),
        )),
        binder: Some(Arc::clone(&opened) as Arc<dyn permguard_host::keys::ring::Binder>),
        recorder: None,
    };
    let operations = permguard_offline::factories::key_manager_for(&config, &opener)
        .expect("host.operations")
        .expect("configured");
    operations.maintain_now().expect("its first key");
    let configured: Vec<PermguardId> = identifiers
        .iter()
        .map(|text| PermguardId::parse(text).expect("an identifier"))
        .collect();
    let store = (shared.spaces)();
    permguard_host::spaces::open(
        store.as_ref(),
        &configured,
        permguard_core::time::unix_now() * 1000,
    )
    .expect("the spaces open");
    Opened {
        shared,
        identity: opened,
        operations,
    }
}

impl Drop for Deployment {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Opened {
    /// The backups an instance of this Host serves, through `engine`.
    fn backups(&self, engine: Arc<dyn Engine>) -> SharedBackups {
        let connected = self
            .shared
            .host_handle::<permguard_host_postgres_s3::Connected>()
            .expect("the connection");
        SharedBackups::new(
            (*connected).clone(),
            permguard_cli::backend::OWNERS,
            self.shared.home,
            engine,
        )
    }

    fn engine(&self) -> Arc<dyn Engine> {
        self.shared
            .offline_engine(permguard_host::membership::registry(), "test")
            .expect("the engine")
    }

    fn signing(&self) -> Signing<'_> {
        Signing {
            ring: &self.operations,
            host_id: self.identity.host_id(),
            recovery_key_id: Some(backup::recovery_key_id(RECOVERY_KEY)),
            encryption_profile: Some("aes-256-gcm".to_owned()),
        }
    }

    /// The Host's verification bundle for `host`, as `host keys bundle export` writes it, and the
    /// identity's pin.
    fn bundle(&self, at: &std::path::Path) -> String {
        use permguard_host::keys::bundle;

        let rings = [Arc::clone(&self.operations)];
        let source = bundle::Source {
            identity: &self.identity,
            rings: &rings,
            peers: None,
        };
        let now = permguard_core::time::unix_now();
        let frontier = source.frontier("host", now).expect("a frontier");
        let built = source.build("host", &frontier, now).expect("a bundle");
        let manifest = bundle::sign(&self.operations, &built).expect("signed");
        std::fs::write(
            at,
            serde_json::json!({
                "resource": "host",
                "manifest": URL_SAFE_NO_PAD.encode(manifest),
                "items": built.items.iter().map(|item| URL_SAFE_NO_PAD.encode(item)).collect::<Vec<_>>(),
            })
            .to_string(),
        )
        .expect("the bundle writes");
        self.identity.first_fingerprint().to_owned()
    }
}

/// An ordinary mutation of the Host, as any domain runs one.
fn mutate(engine: &dyn Engine) -> Result<(), MutationError<String>> {
    engine
        .run(
            Begin {
                domain: permguard_host::restore::DOMAIN,
                operation: permguard_host::restore::PLAN,
                action: permguard_host::restore::AUDIT_PLANNED,
                initiator: Initiator::System("test".to_owned()),
                request: None,
                target: None,
            },
            |_| {
                Ok::<_, Failure<String>>(Applied {
                    revision: 1,
                    target: None,
                    value: (),
                })
            },
        )
        .map(|_| ())
}

/// A credential cut off: a token revoked, which never waits for a backup (BUG-0389).
fn cut_off(engine: &dyn Engine) -> Result<(), MutationError<String>> {
    engine
        .run(
            Begin {
                domain: "authority",
                operation: "authority.tokens.revoke",
                action: "authority.token.revoked",
                initiator: Initiator::System("test".to_owned()),
                request: None,
                target: None,
            },
            |_| {
                Ok::<_, Failure<String>>(Applied {
                    revision: 1,
                    target: None,
                    value: (),
                })
            },
        )
        .map(|_| ())
}

fn now() -> u64 {
    permguard_core::time::unix_now()
}

/// SEC-042 (One semantics on both backends; Restore and clone, application-consistent snapshot):
/// a prepare on one instance holds the mutations of every instance, refused `quiesced` before
/// anything is written, until the backup is finalized; a second prepare is refused while it holds;
/// another token is not the backup's; any instance finalizes it with its token, binding the
/// snapshot id, and the mutations resume. A cut-off passes the barrier and spoils it: the finalize
/// is refused and the backup aborted. The manifest names the deployment, the Host and the
/// recovery key, over the roots `bucket` and `database`. The finalize's receipt names the audit
/// record of its intent, its sequence and digest, as on a volume.
#[test]
fn sec_042_a_backup_holds_every_mutation_of_every_instance_until_it_ends_on_postgresql_and_s3() {
    let test = "sec_042_a_backup_holds_every_mutation_of_every_instance_until_it_ends_on_postgresql_and_s3";
    let Some(deployment) = Deployment::new(test) else {
        return;
    };
    let host = deployment.start(&[AUTHORITY, CONTROL]);
    let one = host.engine();
    let first = host.backups(Arc::clone(&one));
    let (two, second) = deployment.instance();
    let initiator = || Initiator::System("operator".to_owned());

    let prepared = first
        .prepare(initiator(), &host.signing(), now())
        .expect("prepared");
    let manifest = backup::SnapshotManifest::decode(
        permguard_objects::cose::Sign1::decode(&prepared.manifest)
            .expect("an envelope")
            .payload_unverified(),
    )
    .expect("a manifest");
    assert_eq!(manifest.volume_id, host.shared.home, "the deployment's id");
    assert_eq!(manifest.host_id, host.identity.host_id());
    assert_eq!(
        manifest.recovery_key_id,
        Some(backup::recovery_key_id(RECOVERY_KEY))
    );
    assert_eq!(
        manifest
            .roots
            .iter()
            .map(|root| root.name.as_str())
            .collect::<Vec<_>>(),
        ["bucket", "database"]
    );
    assert!(
        manifest.roots[1].files > 0,
        "every row of the database is bound"
    );
    assert!(deployment.barrier_held());
    for engine in [&one, &two] {
        assert!(
            matches!(mutate(engine.as_ref()), Err(MutationError::Quiesced(_))),
            "every instance's mutations wait"
        );
        assert!(engine.quiesced());
    }
    assert_eq!(
        second
            .prepare(initiator(), &host.signing(), now())
            .map(|_| ())
            .expect_err("one backup at a time"),
        Refused::Busy
    );
    assert_eq!(
        second
            .finalize(
                initiator(),
                &URL_SAFE_NO_PAD.encode([7u8; 32]),
                "snap-1",
                now()
            )
            .expect_err("another token"),
        Refused::Unknown
    );

    // The other instance finalizes it: the barrier lowers for every instance.
    let ended = second
        .finalize(
            initiator(),
            &prepared.token,
            "pitr:2026-12-15T10:00:00Z",
            now(),
        )
        .expect("finalized");
    assert_eq!(ended.backup, prepared.operation_id);
    // Its receipt names the record of its intent, its sequence and digest, as on a volume.
    let recorded = two
        .intent_recorded(&ended.operation_id)
        .expect("the finalize's intent record is named, as on a volume");
    assert!(
        recorded.trail.starts_with("security:") && recorded.seq > 0,
        "{recorded:?}"
    );
    assert!(!deployment.barrier_held());
    mutate(one.as_ref()).expect("mutations resume");
    let listed = first.list().expect("listed");
    assert_eq!(listed[0].state, backup::FINALIZED);
    assert_eq!(
        listed[0].snapshot_id.as_deref(),
        Some("pitr:2026-12-15T10:00:00Z")
    );
    assert_eq!(
        second
            .finalize(initiator(), &prepared.token, "again", now())
            .expect_err("the token is spent"),
        Refused::Unknown
    );

    // A cut-off passes a barrier and spoils it.
    let spoiled = first
        .prepare(initiator(), &host.signing(), now())
        .expect("prepared again");
    cut_off(two.as_ref()).expect("a cut-off never waits for a backup");
    assert_eq!(
        first
            .finalize(initiator(), &spoiled.token, "snap-2", now())
            .expect_err("its snapshot may not hold the cut-off"),
        Refused::Spoiled
    );
    assert!(!deployment.barrier_held());
    let listed = first.list().expect("listed");
    assert_eq!(listed[0].operation_id, spoiled.operation_id.to_string());
    assert_eq!(listed[0].state, backup::ABORTED);
    mutate(two.as_ref()).expect("mutations resume");
}

/// SEC-042 (CL Storage backends: backup as on a volume): a barrier nobody ends expires at its own
/// time, an instance having prepared it or not: the mutations of every instance resume, and the
/// next call of any instance records its backup aborted; the token that went with it finalizes
/// nothing.
#[test]
fn a_barrier_nobody_ends_expires_and_its_backup_is_aborted_on_postgresql_and_s3() {
    let test = "a_barrier_nobody_ends_expires_and_its_backup_is_aborted_on_postgresql_and_s3";
    let Some(deployment) = Deployment::new(test) else {
        return;
    };
    let host = deployment.start(&[CONTROL]);
    let engine = host.engine();
    let backups = host.backups(Arc::clone(&engine)).with_lifetime(LIFETIME);
    let prepared = backups
        .prepare(
            Initiator::System("operator".to_owned()),
            &host.signing(),
            now(),
        )
        .expect("prepared");
    assert!(matches!(
        mutate(engine.as_ref()),
        Err(MutationError::Quiesced(_))
    ));
    deployment.wait_expired();
    mutate(engine.as_ref()).expect("mutations resume");
    let ended = deployment
        .instance()
        .1
        .expire(now())
        .expect("recorded aborted");
    assert_eq!(ended.backup, prepared.operation_id);
    assert_eq!(backups.list().expect("listed")[0].state, backup::ABORTED);
    assert_eq!(
        backups
            .finalize(
                Initiator::System("operator".to_owned()),
                &prepared.token,
                "late",
                now()
            )
            .expect_err("expired"),
        Refused::Unknown
    );
}

/// SEC-042 (Restore and clone; CL Offline restore: backup manifests): the database and the bucket
/// restored from a snapshot taken inside the barrier verify against the backup's manifest,
/// `application_consistent`, the prepare's own records past it named as information; a row the
/// snapshot holds and the manifest does not, or an object missing, makes it `crash_consistent`
/// (exit 2), each difference named; a bundle under another pin verifies nothing.
#[test]
fn sec_042_a_restored_database_and_bucket_verify_against_the_backup_on_postgresql_and_s3() {
    let test =
        "sec_042_a_restored_database_and_bucket_verify_against_the_backup_on_postgresql_and_s3";
    let Some(deployment) = Deployment::new(test) else {
        return;
    };
    let host = deployment.start(&[AUTHORITY, CONTROL]);
    let connected = host
        .shared
        .host_handle::<permguard_host_postgres_s3::Connected>()
        .expect("the connection");
    connected
        .bucket
        .put_new("objects/kept", b"an object a row names")
        .expect("an object");
    let backups = host.backups(host.engine());
    let prepared = backups
        .prepare(
            Initiator::System("operator".to_owned()),
            &host.signing(),
            now(),
        )
        .expect("prepared");
    let bundle = deployment.dir.join("bundle.json");
    let pin = host.bundle(&bundle);
    let verify = |pin: &str| deployment.verify(&prepared.manifest, &bundle, pin);

    // The snapshot as the barrier left it: consistent, the prepare's own records information.
    let verified = json(&verify(&pin));
    assert_eq!(
        verified["consistency"], "application_consistent",
        "{verified}"
    );
    assert_eq!(
        verified["deployment"],
        permguard_core::encoding::hex(&host.shared.home)
    );
    assert!(verified.get("volume_id").is_none(), "{verified}");
    assert!(verified.get("planes_not_known").is_none(), "{verified}");
    assert!(
        verified["started"]
            .as_array()
            .expect("the rows started past the prepare")
            .iter()
            .any(|path| path
                .as_str()
                .is_some_and(|path| path.starts_with("database/permguard_mutations/"))),
        "{verified}"
    );

    // A Plane of another product in the configuration is said, and refuses nothing.
    let text = std::fs::read_to_string(&deployment.config).expect("the configuration");
    std::fs::write(
        &deployment.config,
        text.replace("planes: [", "planes: [edge, "),
    )
    .expect("the configuration writes");
    let named = json(&verify(&pin));
    assert_eq!(named["planes_not_known"], serde_json::json!(["edge"]));

    // A row no writer outside the barrier adds, past the prepare, and an object gone.
    deployment
        .schema
        .database
        .write(|unit| {
            unit.execute(
                "INSERT INTO permguard_restore (marker) VALUES ('\\x00'::bytea)",
                &[],
            )
        })
        .expect("written");
    connected.bucket.delete("objects/kept").expect("removed");
    let differs = verify(&pin);
    assert_eq!(differs.status.code(), Some(2), "{}", stderr(&differs));
    let said = String::from_utf8_lossy(&differs.stdout);
    assert!(said.contains("bucket/objects/kept: missing"), "{said}");
    assert!(
        said.contains("database/permguard_restore/") && said.contains("not in the manifest"),
        "{said}"
    );

    // Another pin verifies nothing.
    let refused = verify("sha256:AAAA");
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains(permguard_core::codes::client::BACKUP_UNVERIFIED),
        "{}",
        stderr(&refused)
    );
}

/// A task session that opens or closes while a backup is taken says what runs now and is no
/// difference in the snapshot (D-029): no inventory binds the sessions, as none binds the leases.
/// Another table of the memberships is bound as before.
#[test]
fn sec_042_a_task_session_opened_or_closed_during_a_backup_is_no_difference_on_postgresql_and_s3() {
    use permguard_host::membership::task::{Live, SessionStore as _};
    use permguard_membership_postgres::sessions::PostgresSessions;

    let test = "sec_042_a_task_session_opened_or_closed_during_a_backup_is_no_difference_on_postgresql_and_s3";
    let Some(deployment) = Deployment::new(test) else {
        return;
    };
    let host = deployment.start(&[CONTROL]);
    let spaces = (host.shared.spaces)().load().expect("read").expect("kept");
    let control = spaces.iter().next().expect("the space").plane_id();
    let sessions = PostgresSessions::new(deployment.schema.database.as_ref().clone(), control);
    let open = |task: &str| {
        let live = Live {
            task_id: task.to_owned(),
            epoch: 1,
            member_plane_id: [7; 16],
            member_boot_id: [8; 16],
            coordinator_boot_id: [9; 16],
            opened_at: 1,
            expires_at: u64::from(u32::MAX),
        };
        sessions.open(&[5; 16], &live, 1, 1).expect("opened")
    };
    let closed = open("policy");

    let backups = host.backups(host.engine());
    let prepared = backups
        .prepare(
            Initiator::System("operator".to_owned()),
            &host.signing(),
            now(),
        )
        .expect("prepared");
    let bundle = deployment.dir.join("bundle.json");
    let pin = host.bundle(&bundle);
    sessions.close(&[5; 16], &closed);
    open("secrets");

    let verified = json(&deployment.verify(&prepared.manifest, &bundle, &pin));
    assert_eq!(
        verified["consistency"], "application_consistent",
        "{verified}"
    );
    assert!(
        !verified.to_string().contains("permguard_task_sessions"),
        "{verified}"
    );

    deployment
        .schema
        .database
        .write(|unit| {
            unit.execute(
                "INSERT INTO permguard_zone_roots
                     (plane_id, tenant, version, kek_ref, kek_version, wrap_algorithm, wrapped)
                 VALUES ($1, 'platform', 1, 'kek', 1, 'a', '\\x00'::bytea)",
                &[&control.as_bytes().as_slice()],
            )
        })
        .expect("written");
    let differs = deployment.verify(&prepared.manifest, &bundle, &pin);
    assert_eq!(differs.status.code(), Some(2), "{}", stderr(&differs));
    let said = String::from_utf8_lossy(&differs.stdout);
    assert!(said.contains("database/permguard_zone_roots/"), "{said}");
}

/// What a coordinator keeps of its members at work is told as on a volume (SEC-042;
/// `req-005-plane-isolation.md`, D-055).
#[test]
fn sec_042_a_backup_tells_what_members_at_work_wrote_on_postgresql_and_s3() {
    use permguard_host::membership::store::MemberStore;
    use permguard_host::membership::suite::{Told, a_backup_tells_what_members_at_work_wrote};
    use permguard_membership_postgres::members::PostgresMembers;

    let test = "sec_042_a_backup_tells_what_members_at_work_wrote_on_postgresql_and_s3";
    let Some(deployment) = Deployment::new(test) else {
        return;
    };
    let host = deployment.start(&[CONTROL]);
    let spaces = (host.shared.spaces)().load().expect("read").expect("kept");
    let control = spaces.iter().next().expect("the space").plane_id();
    let members = PostgresMembers::new(deployment.schema.database.as_ref().clone(), control);
    let deployment = &deployment;
    a_backup_tells_what_members_at_work_wrote(&members.clone(), || {
        let prepared = host
            .backups(host.engine())
            .prepare(
                Initiator::System("operator".to_owned()),
                &host.signing(),
                now(),
            )
            .expect("prepared");
        let bundle = deployment.dir.join("bundle.json");
        let pin = host.bundle(&bundle);
        let snapshot: Arc<dyn MemberStore> = Arc::new(members);
        let verify = move || {
            let output = deployment.verify(&prepared.manifest, &bundle, &pin);
            let verdict: serde_json::Value = serde_json::from_slice(&output.stdout)
                .unwrap_or_else(|_| panic!("no verdict: {}", stderr(&output)));
            let list = |name: &str| -> Vec<String> {
                // An empty one may not be printed.
                verdict.get(name).map_or_else(Vec::new, |list| {
                    serde_json::from_value(list.clone()).expect("a list")
                })
            };
            let told = Told {
                differences: list("differences"),
                refreshed: list("refreshed"),
            };
            assert_eq!(
                output.status.code(),
                Some(if told.differences.is_empty() { 0 } else { 2 }),
                "{verdict}"
            );
            told
        };
        (snapshot, Box::new(verify))
    });
}

/// SEC-042 and SEC-007 (Restore and clone: TS-5, `clone` starts no copied space): a restore of a
/// snapshot taken inside a backup's barrier checks the recovery key the backup's manifest bound,
/// before anything is written: another key is refused `recovery_key_mismatch`; with the key the
/// plan lowers the barrier the snapshot holds, which no instance of the restored Host prepared, so
/// its mutations, its own first, are not held; a `clone` then retires every copied space.
#[test]
fn sec_007_a_restore_of_a_backup_checks_its_recovery_key_and_lowers_its_barrier_on_postgresql_and_s3()
 {
    let test = "sec_007_a_restore_of_a_backup_checks_its_recovery_key_and_lowers_its_barrier_on_postgresql_and_s3";
    let Some(deployment) = Deployment::new(test) else {
        return;
    };
    let host = deployment.start(&[CONTROL]);
    let backups = host.backups(host.engine());
    // The snapshot is taken here, inside the barrier: the database as it stands is the restored one.
    backups
        .prepare(
            Initiator::System("operator".to_owned()),
            &host.signing(),
            now(),
        )
        .expect("prepared");
    drop(host);

    let plan = deployment.dir.join("restore.plan");
    let other = deployment.dir.join("other-key.yml");
    let refused = deployment.run_with(
        &other,
        &[
            "restore",
            "plan",
            "--mode",
            "clone",
            "--reason",
            "a drill",
            "--out",
            plan.to_str().expect("utf-8"),
        ],
    );
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains(permguard_core::codes::storage::RECOVERY_KEY_MISMATCH),
        "{}",
        stderr(&refused)
    );
    assert!(
        deployment.barrier_held(),
        "nothing written before the key is checked"
    );

    json(&deployment.run(&[
        "restore",
        "plan",
        "--mode",
        "clone",
        "--reason",
        "a drill",
        "--out",
        plan.to_str().expect("utf-8"),
    ]));
    assert!(
        !deployment.barrier_held(),
        "the snapshot's barrier is lowered"
    );
    json(&deployment.run(&[
        "restore",
        "run",
        "--mode",
        "clone",
        "--confirm-file",
        plan.to_str().expect("utf-8"),
    ]));
    assert!(
        permguard_host_postgres::host_state::SharedSpaces::read(&deployment.schema.database)
            .expect("the registry reads")
            .iter()
            .next()
            .is_none(),
        "a clone starts no copied space"
    );
}

/// CL Offline restore and CL Verification (crash points; D-WP85-47): a backup on `postgresql-s3`
/// interrupted between any two of its durable steps leaves a state the next call resolves. A child
/// of this binary runs the step and aborts at the point
/// `permguard_host_postgres_s3::backup::CRASH_POINTS` names; the parent then requires: past `backup.barrier_raised`, a barrier with no backup, holding every
/// mutation until it expires at its own time, after which a backup is prepared and finalized again;
/// past `backup.prepared`, the backup prepared and the manifest a restore reads, its token gone
/// with the child, aborted once its barrier expires; past `backup.ended`, the backup finalized and
/// the barrier lowered.
#[cfg(all(unix, feature = "crash-points"))]
mod crashing {
    use super::*;

    use permguard_host_core::storage::crash::CRASH_AT;

    const CONFIG: &str = "PERMGUARD_BACKUP_CRASH_CONFIG";
    const TOKEN: &str = "PERMGUARD_BACKUP_CRASH_TOKEN";

    /// The child: prepares a backup on the Host the configuration names, or finalizes the one
    /// whose token the parent wrote, and dies at the point it was told.
    #[test]
    #[ignore = "started by its parent, with a crash point"]
    fn child_backup() {
        let config = PathBuf::from(std::env::var(CONFIG).expect("the configuration"));
        let host = start(&config, &[CONTROL]);
        let backups = host.backups(host.engine()).with_lifetime(LIFETIME);
        let initiator = Initiator::System("operator".to_owned());
        match std::env::var(TOKEN) {
            Ok(token) => {
                let token = std::fs::read_to_string(token).expect("the token");
                backups
                    .finalize(initiator, &token, "snap-crash", now())
                    .expect("finalized");
            }
            Err(_) => {
                backups
                    .prepare(initiator, &host.signing(), now())
                    .expect("prepared");
            }
        }
    }

    /// Runs the child told to abort at `point`; answers whether it died of that abort.
    fn crash(deployment: &Deployment, point: &str, token: Option<&std::path::Path>) -> bool {
        use std::os::unix::process::ExitStatusExt as _;

        let mut child = Command::new(std::env::current_exe().expect("this binary names itself"));
        child
            .args([
                "--ignored",
                "--exact",
                "crashing::child_backup",
                "--test-threads",
                "1",
            ])
            .env(CRASH_AT, point)
            .env(CONFIG, &deployment.config)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        if let Some(token) = token {
            child.env(TOKEN, token);
        }
        child.status().expect("the child runs").signal() == Some(6)
    }

    #[test]
    fn every_crash_point_of_a_backup_recovers_on_postgresql_and_s3() {
        let test = "every_crash_point_of_a_backup_recovers_on_postgresql_and_s3";
        let Some(deployment) = Deployment::new(test) else {
            return;
        };
        let host = deployment.start(&[CONTROL]);
        let engine = host.engine();
        let backups = host.backups(Arc::clone(&engine));
        let initiator = || Initiator::System("operator".to_owned());
        assert_eq!(permguard_host_postgres_s3::backup::CRASH_POINTS.len(), 3);

        // A barrier raised, no backup kept.
        assert!(crash(&deployment, "backup.barrier_raised", None));
        assert!(deployment.barrier_held());
        assert!(backups.list().expect("listed").is_empty());
        assert!(matches!(
            mutate(engine.as_ref()),
            Err(MutationError::Quiesced(_))
        ));
        deployment.wait_expired();
        mutate(engine.as_ref()).expect("mutations resume");
        let prepared = backups
            .prepare(initiator(), &host.signing(), now())
            .expect("prepared again");
        backups
            .finalize(initiator(), &prepared.token, "snap-1", now())
            .expect("finalized");

        // A backup prepared, its token gone with the child.
        assert!(crash(&deployment, "backup.prepared", None));
        assert!(deployment.barrier_held());
        let connected = host
            .shared
            .host_handle::<permguard_host_postgres_s3::Connected>()
            .expect("the connection");
        let restored = permguard_host_postgres_s3::backup::snapshot_manifest(&connected)
            .expect("read")
            .expect("what a restore of this state reads");
        assert_eq!(
            restored.recovery_key_id,
            Some(backup::recovery_key_id(RECOVERY_KEY))
        );
        deployment.wait_expired();
        let aborted = backups.expire(now()).expect("recorded aborted");
        assert_eq!(aborted.backup.as_bytes(), &restored.operation_id);
        mutate(engine.as_ref()).expect("mutations resume");

        // A finalize committed, the child gone before it answered.
        let prepared = backups
            .prepare(initiator(), &host.signing(), now())
            .expect("prepared");
        let token = deployment.dir.join("token");
        std::fs::write(&token, &prepared.token).expect("the token");
        assert!(crash(&deployment, "backup.ended", Some(&token)));
        assert!(!deployment.barrier_held());
        let listed = backups.list().expect("listed");
        assert_eq!(listed[0].operation_id, prepared.operation_id.to_string());
        assert_eq!(listed[0].state, backup::FINALIZED);
        mutate(engine.as_ref()).expect("mutations resume");
    }
}
