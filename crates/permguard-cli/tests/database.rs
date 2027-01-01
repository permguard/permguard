// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard database` on the `postgresql-s3` backend (`1-architecture/8` The schema, by owner):
//! each owner's tables read against this build's versions, the statements a run would execute,
//! and the run itself, the Host first and every Plane after it, recorded as the command's.
//!
//! The tests need a PostgreSQL, as `permguard_host_postgres::testing` says; the command never
//! reaches the bucket, so none is needed.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The owners of the deployment's schema, in the order the command reads them, and the version
/// this build knows of each.
const OWNERS: [(&str, u64); 5] = [
    ("host", 2),
    ("authority", 1),
    ("control", 2),
    ("audit", 1),
    ("inventory", 1),
];

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("the JSON output parses: {error}: {}", stderr(output)))
}

/// A configuration of the backend on a schema of the test's own, still empty.
struct Deployment {
    dir: PathBuf,
    config: PathBuf,
    schema: permguard_postgres::testing::Scratch,
}

impl Deployment {
    fn new(test: &str) -> Option<Self> {
        let server = permguard_host_postgres::testing::server(test)?;
        let dir = std::env::temp_dir().join(format!(
            "permguard-cli-database-{test}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let secrets = dir.join("secrets");
        std::fs::create_dir_all(&secrets).expect("the secrets directory");
        let schema = permguard_postgres::testing::scratch_with(&server, 1);
        let database =
            permguard_host_postgres::testing::config(&server, Some(schema.schema.clone()), 1);
        for (name, value) in [
            (
                "postgres-password",
                database.password.clone().unwrap_or_default(),
            ),
            ("s3-secret", "unused".to_owned()),
            ("kek", "0123456789abcdef0123456789abcdef".to_owned()),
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
        let config = dir.join("server.yml");
        std::fs::write(
            &config,
            format!(
                "development_mode: true\nassurance:\n  profile: development\npublic:\n  http: 0.0.0.0:5556\n\
                 storage:\n  backend: postgresql-s3\n  postgresql:\n    host: {host}\n    \
                 port: {port}\n    database: {name}\n    user: {user}\n    \
                 password_ref: postgres-password\n    schema: {schema}\n    tls: disabled\n  \
                 s3:\n    endpoint: http://127.0.0.1:9\n    region: local\n    bucket: unused\n    \
                 access_key: unused\n    secret_ref: s3-secret\n    encryption: none\n\
                 operations:\n  secrets:\n    provider: directory\n    directory: {secrets}\n  \
                 keys:\n    custody: file\n    kek_ref: kek\n",
                host = database.host,
                port = database.port,
                name = database.database,
                user = database.user,
                schema = schema.schema,
                secrets = secrets.display(),
            ),
        )
        .expect("the configuration writes");
        Some(Self {
            dir,
            config,
            schema,
        })
    }

    fn run(&self, format: Option<&str>, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_permguard"));
        command.arg("-w").arg(&self.dir);
        if let Some(format) = format {
            command.arg("-o").arg(format);
        }
        command
            .args(args)
            .arg("--server-config")
            .arg(&self.config)
            .env("PERMGUARD_CONFIG", self.dir.join("cli-config.yml"))
            .env("NO_COLOR", "1")
            .output()
            .expect("the binary runs")
    }

    fn database(&self, args: &[&str]) -> (Option<i32>, serde_json::Value) {
        let output = self.run(Some("json"), &[&["database"], args].concat());
        (output.status.code(), json(&output))
    }
}

impl Drop for Deployment {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn owners(answer: &serde_json::Value) -> Vec<&str> {
    answer["owners"]
        .as_array()
        .expect("the owners")
        .iter()
        .map(|owner| owner["owner"].as_str().expect("an owner's name"))
        .collect()
}

/// The versions a schema at `known` holds, the version table's own among them.
fn every_version(known: u64) -> serde_json::Value {
    (0..=known).collect::<Vec<_>>().into()
}

/// An empty schema reads as every owner behind, exit 2; the plan prints each owner's statements
/// and changes nothing; a run brings every owner to this build's version, the Host first, and a
/// second run finds nothing to do and records nothing.
#[test]
fn the_database_command_reads_plans_and_migrates_every_owner_on_postgresql() {
    let Some(deployment) =
        Deployment::new("the_database_command_reads_plans_and_migrates_every_owner_on_postgresql")
    else {
        return;
    };

    let (code, status) = deployment.database(&["status"]);
    assert_eq!(code, Some(2), "{status}");
    assert_eq!(status["action"], "status");
    assert_eq!(status["mode"], "auto", "development migrates at start");
    assert_eq!(status["current"], false);
    assert_eq!(owners(&status), OWNERS.map(|(name, _)| name));
    for (owner, (_, known)) in status["owners"].as_array().unwrap().iter().zip(OWNERS) {
        assert!(owner["version"].is_null(), "{owner}");
        assert_eq!(owner["missing"], every_version(known), "{owner}");
    }

    let plan = deployment.run(None, &["database", "plan"]);
    assert_eq!(plan.status.code(), Some(0), "{}", stderr(&plan));
    let plan = String::from_utf8_lossy(&plan.stdout);
    assert!(
        plan.contains("CREATE TABLE IF NOT EXISTS schema_migrations"),
        "{plan}"
    );
    for table in [
        "permguard_leases",
        "permguard_authority_identities",
        "permguard_zones",
        "permguard_inventory_hosts",
    ] {
        assert!(plan.contains(table), "the plan creates {table}");
    }
    let (code, unchanged) = deployment.database(&["status"]);
    assert_eq!(code, Some(2), "the plan changed nothing: {unchanged}");

    let (code, run) = deployment.database(&["migrate", "--no-backup"]);
    assert_eq!(code, Some(0), "{run}");
    assert_eq!(run["action"], "migrate");
    assert_eq!(run["current"], true);
    assert_eq!(owners(&run), OWNERS.map(|(name, _)| name));
    for (owner, (_, known)) in run["owners"].as_array().unwrap().iter().zip(OWNERS) {
        assert_eq!(owner["version"], known, "{owner}");
        assert_eq!(owner["applied"], every_version(known), "{owner}");
        assert!(owner.get("missing").is_none(), "{owner}");
    }

    let (code, again) = deployment.database(&["migrate", "--backup", "snap-1"]);
    assert_eq!(code, Some(0), "{again}");
    for owner in again["owners"].as_array().unwrap() {
        assert!(
            owner.get("applied").is_none(),
            "nothing left to apply: {owner}"
        );
    }
    let (code, status) = deployment.database(&["status"]);
    assert_eq!(code, Some(0), "{status}");
    assert_eq!(status["current"], true);

    let text = deployment.run(None, &["database", "status"]);
    let text = String::from_utf8_lossy(&text.stdout);
    assert!(text.contains("`host` tables"), "{text}");
    for known in [1, 2] {
        assert!(
            text.contains(&format!("at version {known}, this build knows {known}")),
            "{text}"
        );
    }
    assert!(
        text.contains("migrate"),
        "the run is recorded as the command's: {text}"
    );
}

/// A database an earlier release set up is told as one: `status` and `plan` report it, exit 2,
/// `migrate` refuses it with what to do instead, exit 2, and no owner gets a table.
#[test]
fn a_database_of_an_earlier_release_is_told_and_not_migrated_on_postgresql() {
    use permguard_database::{Migration, Schema, schema};

    let Some(deployment) =
        Deployment::new("a_database_of_an_earlier_release_is_told_and_not_migrated_on_postgresql")
    else {
        return;
    };
    let earlier = Schema {
        scope: "host",
        name: "",
        migrations: &[Migration {
            version: 1,
            name: "the host",
            statements: include_str!(
                "../../permguard-host-postgres/tests/data/v0.4.0/0001_host.sql"
            ),
        }],
    };
    schema::migrate(&deployment.schema.database, &earlier, schema::Origin::Start)
        .expect("set up as 0.4.0 does");

    let (code, status) = deployment.database(&["status"]);
    assert_eq!(code, Some(2), "{status}");
    let host = &status["owners"][0];
    assert_eq!(host["owner"], "host");
    assert_eq!(host["set_up_otherwise"], true, "{host}");
    for absent in ["missing", "changed", "newer"] {
        assert!(host.get(absent).is_none(), "{absent}: {host}");
    }
    let (code, plan) = deployment.database(&["plan"]);
    assert_eq!(code, Some(2), "{plan}");

    let refused = deployment.run(None, &["database", "migrate", "--backup", "snap-1"]);
    assert_eq!(refused.status.code(), Some(2), "{}", stderr(&refused));
    let said = stderr(&refused);
    assert!(
        said.contains("set up by Permguard 0.4.4 or earlier"),
        "{said}"
    );
    assert!(said.contains("Nothing was changed"), "{said}");

    let (_, after) = deployment.database(&["status"]);
    assert_eq!(after, status, "the command changed nothing");
}

/// `database migrate` names the backup taken before it, or says `--no-backup`: neither is a usage
/// error, exit 64, and nothing is read.
#[test]
fn a_run_names_its_backup() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-cli-database-backup-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("the scratch directory");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_permguard"))
            .arg("-w")
            .arg(&dir)
            .args(args)
            .env("PERMGUARD_CONFIG", dir.join("cli-config.yml"))
            .env("NO_COLOR", "1")
            .output()
            .expect("the binary runs")
    };
    let config = Path::new("/nonexistent/server.yml").display().to_string();
    for args in [
        vec!["database", "migrate", "--server-config", &config],
        vec![
            "database",
            "migrate",
            "--backup",
            "x",
            "--no-backup",
            "--server-config",
            &config,
        ],
    ] {
        let refused = run(&args);
        assert_eq!(
            refused.status.code(),
            Some(64),
            "{args:?}: {}",
            stderr(&refused)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
