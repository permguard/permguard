// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the tests of a server on this backend share: its `storage` section on the test servers, and
//! a server's own binary started on a database and a prefix of the test's own, for the tables its
//! start makes there.
//!
//! The servers are those `permguard_postgres::testing` and `permguard_s3::testing` name:
//! `scripts/test-s3.sh --then scripts/test-postgres.sh` starts both.

#![allow(clippy::expect_used, clippy::panic)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use permguard_host_postgres::testing::{Scratch, tables_in};

/// How long a start, or its refusal, may take on a loaded machine.
const WITHIN: Duration = Duration::from_secs(120);

/// A server's binary as it runs on an empty database and an empty prefix of the test servers, in a
/// directory of its own: stopped and removed when dropped.
pub struct Served {
    server: Running,
    schema: Scratch,
}

impl Served {
    /// Starts `binary`, a server's, with `sections` in its configuration beside its Host's and the
    /// storage's, and waits until it says it started; `None`, said, where `test` has no test
    /// servers. A `deployment` tells apart what one test starts.
    pub fn start(test: &str, deployment: &str, binary: &str, sections: &str) -> Option<Self> {
        let server = permguard_host_postgres::testing::server(test)?;
        let tls = permguard_s3::testing::roots()
            .map_or(permguard_s3::Tls::Disabled, permguard_s3::Tls::Verified);
        let prefix = format!("served-{deployment}-{}/", std::process::id());
        let bucket = permguard_s3::testing::config(test, &prefix, tls)?;
        let schema = permguard_postgres::testing::scratch_with(&server, 1);
        assert!(tables_in(&schema).is_empty(), "nothing made its tables yet");
        let database =
            permguard_host_postgres::testing::config(&server, Some(schema.schema.clone()), 4);

        let mut server = Running::start(deployment, binary, &database, &bucket, sections);
        server.wait_for("its start", |said, ended| {
            assert!(ended.is_none(), "{deployment} ended, {ended:?}:\n{said}");
            said.contains("\"server.started\"")
        });
        Some(Self { server, schema })
    }

    /// Every table of its database while it serves, in name order, as the catalog has them.
    pub fn tables(&mut self) -> Vec<String> {
        let tables = tables_in(&self.schema);
        let ended = self.server.process.try_wait().expect("the server's state");
        assert!(ended.is_none(), "the server serves still: {ended:?}");
        tables
    }
}

/// What `binary`, a server's that does not serve this backend with `sections`, says as its start is
/// refused. The database and the bucket it is given are at an address nothing listens on, so a
/// start that went as far as opening them says that instead.
pub fn refused(deployment: &str, binary: &str, sections: &str) -> String {
    let wait = Duration::from_secs(5);
    let database = permguard_postgres::Config {
        host: "127.0.0.1".to_owned(),
        port: 1,
        database: "nowhere".to_owned(),
        user: "nobody".to_owned(),
        password: Some("unused".to_owned()),
        schema: Some("nowhere".to_owned()),
        tls: permguard_postgres::Tls::Disabled,
        pool: 1,
        wait,
        scope_wait: wait,
    };
    let bucket = permguard_s3::Config {
        host: "127.0.0.1".to_owned(),
        port: 1,
        tls: permguard_s3::Tls::Disabled,
        region: "nowhere".to_owned(),
        bucket: "nowhere".to_owned(),
        prefix: "nowhere/".to_owned(),
        access_key: "nobody".to_owned(),
        secret: "unused".to_owned().into(),
        session_token: None,
        encryption: None,
        timeout: wait,
    };
    let mut server = Running::start(deployment, binary, &database, &bucket, sections);
    server.wait_for("its end", |said, ended| {
        assert!(!said.contains("\"server.started\""), "it serves:\n{said}");
        ended.is_some_and(|status| {
            assert!(!status.success(), "{deployment}, {status}:\n{said}");
            true
        })
    })
}

/// A server's process in a working directory of its own: ended, and the directory removed, when
/// dropped.
struct Running {
    process: Child,
    dir: PathBuf,
}

impl Running {
    /// Starts `binary` in development on `database` and `bucket`, its Host's own listener off.
    fn start(
        deployment: &str,
        binary: &str,
        database: &permguard_postgres::Config,
        bucket: &permguard_s3::Config,
        sections: &str,
    ) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "permguard-served-{deployment}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the working directory");
        let storage = shared_storage(&dir, database, bucket);
        let config = dir.join("config.yml");
        std::fs::write(
            &config,
            format!(
                "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
                 log:\n  level: info\n  format: json\n\
                 host:\n  addr: \"off\"\n{storage}{sections}"
            ),
        )
        .expect("the configuration");

        let said = std::fs::File::create(dir.join("said.log")).expect("the log");
        let mut command = Command::new(binary);
        // The server refuses a `PERMGUARD_*` variable that is no setting of its own.
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("PERMGUARD_") {
                command.env_remove(name);
            }
        }
        let process = command
            .arg(&config)
            .env("PERMGUARD_WORKING_DIR", &dir)
            .stdin(Stdio::null())
            .stdout(said.try_clone().expect("the log again"))
            .stderr(said)
            .spawn()
            .expect("the server's process");
        Self { process, dir }
    }

    /// Waits until `done` holds of what the server said and of how it ended, if it did: what it
    /// said then.
    fn wait_for(&mut self, what: &str, done: impl Fn(&str, Option<ExitStatus>) -> bool) -> String {
        let deadline = Instant::now() + WITHIN;
        loop {
            // How it ended first: what it said before it did is then all in the log.
            let ended = self.process.try_wait().expect("the server's state");
            let said = std::fs::read_to_string(self.dir.join("said.log")).expect("what it said");
            if done(&said, ended) {
                return said;
            }
            assert!(
                Instant::now() < deadline,
                "{what}, not seen after {WITHIN:?}:\n{said}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The `storage` section of a Host on the test's PostgreSQL schema and its bucket's prefix, and the
/// secrets it names, written to the volume's secret directory, owner-only: the database's password,
/// the bucket's secret, and the key-encryption key that seals the Host's keys in the database.
pub fn shared_storage(
    dir: &Path,
    database: &permguard_postgres::Config,
    bucket: &permguard_s3::Config,
) -> String {
    let secrets = dir.join("operations/secrets");
    std::fs::create_dir_all(&secrets).expect("the secret directory");
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).expect("owner-only");
    // 32 bytes, as the sealing of the keys wants: the characters a drawn name has.
    let kek = crate::drawn().expect("a key-encryption key");
    for (name, value) in [
        (
            "postgres-password",
            database.password.clone().unwrap_or_default().into_bytes(),
        ),
        ("s3-secret", bucket.secret.as_bytes().to_vec()),
        ("kek", kek.into_bytes()),
    ] {
        let path = secrets.join(name);
        std::fs::write(&path, value).expect("a secret");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only");
    }
    let (scheme, ca) = match std::env::var("PERMGUARD_TEST_S3_CA") {
        Ok(ca) => ("https", format!("    ca: {ca}\n")),
        Err(_) => ("http", String::new()),
    };
    format!(
        "storage:\n  backend: postgresql-s3\n  postgresql:\n    host: {host}\n    port: {port}\n    \
         database: {name}\n    user: {user}\n    password_ref: postgres-password\n    \
         schema: {schema}\n    tls: disabled\n  s3:\n    endpoint: {scheme}://{s3host}:{s3port}\n    \
         region: {region}\n    bucket: {bucket_name}\n    prefix: {prefix}\n    \
         access_key: {access}\n    secret_ref: s3-secret\n    encryption: none\n{ca}\
         operations:\n  secrets: {{ provider: directory }}\n  keys: {{ custody: file, kek_ref: kek }}\n",
        host = database.host,
        port = database.port,
        name = database.database,
        user = database.user,
        schema = database
            .schema
            .as_deref()
            .expect("a schema of the test's own"),
        s3host = bucket.host,
        s3port = bucket.port,
        region = bucket.region,
        bucket_name = bucket.bucket,
        prefix = bucket.prefix,
        access = bucket.access_key,
    )
}
