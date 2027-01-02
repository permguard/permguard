// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard database` on the `postgresql-s3` backend (`1-architecture/8` The schema, by owner):
//! each owner's tables read against this build's versions, the statements a run would execute,
//! and the run itself, the Host first and every Plane the configuration serves after it, recorded
//! as the command's.
//!
//! The tests need a PostgreSQL, as `permguard_host_postgres::testing` says; the command never
//! reaches the bucket, so none is needed.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// What a configuration says to serve every Plane that keeps tables: those that are dormant without
/// a listener have one.
const SERVING_ALL: &str = "runtime:\n  planes: [authority, control, audit, inventory]\n\
     authorityPlane:\n  public:\n    http:\n      addr: 127.0.0.1:8443\n\
     auditPlane:\n  public:\n    http:\n      addr: 127.0.0.1:9443\n\
     inventoryPlane:\n  public:\n    http:\n      addr: 127.0.0.1:10443\n";

/// The owners of the schema of a deployment that serves them all, in the order the command reads
/// them, and the version this build knows of each.
const OWNERS: [(&str, u64); 7] = [
    ("host", 1),
    ("memberships", 1),
    ("streams", 1),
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
    /// A deployment whose server serves what `serving`, sections of its configuration, says.
    fn new(test: &str, serving: &str) -> Option<Self> {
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
                 {serving}storage:\n  backend: postgresql-s3\n  postgresql:\n    host: {host}\n    \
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
        self.run_with(&self.config, format, args)
    }

    fn run_with(&self, config: &Path, format: Option<&str>, args: &[&str]) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_permguard"));
        command.arg("-w").arg(&self.dir);
        if let Some(format) = format {
            command.arg("-o").arg(format);
        }
        command
            .args(args)
            .arg("--server-config")
            .arg(config)
            .env("PERMGUARD_CONFIG", self.dir.join("cli-config.yml"))
            .env("NO_COLOR", "1")
            .output()
            .expect("the binary runs")
    }

    /// What a query of one column of text answers, in its order.
    fn listed(&self, sql: &str) -> Vec<String> {
        self.schema
            .database
            .write(|unit| Ok(unit.query(sql, &[])?.iter().map(|row| row.get(0)).collect()))
            .expect("read")
    }

    /// Every table of the schema.
    fn tables(&self) -> Vec<String> {
        self.listed(
            "SELECT table_name::text FROM information_schema.tables \
             WHERE table_schema = current_schema() ORDER BY 1",
        )
    }

    /// Every version recorded, of each owner.
    fn recorded(&self) -> Vec<String> {
        self.listed(
            "SELECT scope || ' ' || version || ' ' || checksum || ' ' || applied_at \
             FROM schema_migrations ORDER BY scope, version",
        )
    }

    /// A volume a server on files provisioned, holding nothing else, for what is moved from one; the
    /// configuration on the backend names it from here on, as an import asks.
    fn volume(&self) -> String {
        let root = self.dir.join("volume").display().to_string();
        let text = std::fs::read_to_string(&self.config).expect("the configuration");
        let text = format!("working_dir: {root}\n{text}");
        let (host, rest) = text.split_once("storage:\n").expect("the backend");
        let (_, operations) = rest.split_once("operations:\n").expect("the custody");
        let on_files = self.dir.join("files.yml");
        std::fs::write(&on_files, format!("{host}operations:\n{operations}"))
            .expect("the configuration writes");
        std::fs::write(&self.config, &text).expect("the configuration writes");
        let provisioned = self.run_with(
            &on_files,
            None,
            &["host", "identity", "provision", "--volume", &root],
        );
        assert!(provisioned.status.success(), "{}", stderr(&provisioned));
        root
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
    let Some(deployment) = Deployment::new(
        "the_database_command_reads_plans_and_migrates_every_owner_on_postgresql",
        SERVING_ALL,
    ) else {
        return;
    };

    let (code, status) = deployment.database(&["status"]);
    assert_eq!(code, Some(2), "{status}");
    assert_eq!(status["action"], "status");
    assert_eq!(status["mode"], "auto", "development migrates at start");
    assert_eq!(status["current"], false);
    assert_eq!(owners(&status), OWNERS.map(|(name, _)| name));
    assert!(status.get("not_served").is_none(), "{status}");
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
        "permguard_member_entries",
        "permguard_stream_runs",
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

/// A run brings the tables of what the configuration serves to this build's versions and makes no
/// other's: none of a Plane `runtime.planes` leaves out, nor of one it names and gives no listener,
/// which its start would not open. The report names those it left alone.
#[test]
fn the_database_command_makes_the_tables_of_what_is_served_alone_on_postgresql() {
    let Some(deployment) = Deployment::new(
        "the_database_command_makes_the_tables_of_what_is_served_alone_on_postgresql",
        "runtime:\n  planes: [authority, audit]\n\
         auditPlane:\n  public:\n    grpc:\n      addr: 127.0.0.1:9443\n",
    ) else {
        return;
    };
    let left = serde_json::json!([
        "memberships",
        "streams",
        "authority",
        "control",
        "inventory"
    ]);
    let (code, status) = deployment.database(&["status"]);
    assert_eq!(code, Some(2), "{status}");
    assert!(status.get("planes_not_known").is_none(), "{status}");
    assert_eq!(owners(&status), ["host", "audit"]);
    assert_eq!(status["not_served"], left);

    let (code, run) = deployment.database(&["migrate", "--no-backup"]);
    assert_eq!(code, Some(0), "{run}");
    assert_eq!(run["current"], true);
    assert_eq!(owners(&run), ["host", "audit"]);
    assert_eq!(run["not_served"], left);
    let recorded = deployment.listed("SELECT DISTINCT scope FROM schema_migrations ORDER BY 1");
    assert_eq!(recorded, ["audit", "host"]);

    for (action, line) in [
        (
            "status",
            "`control` tables: not served by this configuration",
        ),
        (
            "plan",
            "-- `control` tables: not served by this configuration",
        ),
    ] {
        let text = deployment.run(None, &["database", action]);
        assert_eq!(text.status.code(), Some(0), "{}", stderr(&text));
        let text = String::from_utf8_lossy(&text.stdout);
        assert!(
            text.lines().any(|written| written.starts_with(line)),
            "{action}: {text}"
        );
    }
}

/// The tables of each server are the Host's and those of its Plane, and a Control Plane's are also
/// those of the memberships and of the streams, which no other has (ISO-005): the tables found are
/// compared with what the first step of each owner expected creates, so one more is a failure too.
#[test]
fn a_server_has_the_tables_of_its_own_plane_alone_on_postgresql() {
    const LISTENER: &str = "    http:\n      addr: 127.0.0.1:9443\n";
    let alone = |plane: &str, section: &str| {
        let listening = if section.is_empty() {
            String::new()
        } else {
            format!("{section}:\n  public:\n{LISTENER}")
        };
        format!("runtime:\n  planes: [{plane}]\n{listening}")
    };
    for (serving, expected) in [
        (alone("platform", ""), &["host"][..]),
        (alone("authority", "authorityPlane"), &["host", "authority"]),
        (alone("audit", "auditPlane"), &["host", "audit"]),
        (alone("inventory", "inventoryPlane"), &["host", "inventory"]),
        (
            alone("control", ""),
            &["host", "memberships", "streams", "control"],
        ),
        (
            SERVING_ALL.to_owned(),
            &[
                "host",
                "memberships",
                "streams",
                "authority",
                "control",
                "audit",
                "inventory",
            ],
        ),
    ] {
        let Some(deployment) = Deployment::new(
            "a_server_has_the_tables_of_its_own_plane_alone_on_postgresql",
            &serving,
        ) else {
            return;
        };
        let (code, run) = deployment.database(&["migrate", "--no-backup"]);
        assert_eq!(code, Some(0), "{run}");
        assert_eq!(owners(&run), expected, "{serving}");
        let mut created: Vec<String> = std::iter::once(&permguard_host_postgres::SCHEMA)
            .chain(
                permguard_cli::backend::OWNERS
                    .iter()
                    .map(|owner| &owner.schema),
            )
            .filter(|schema| expected.contains(&schema.scope))
            .flat_map(|schema| schema.migrations)
            .flat_map(|step| created_by(step.statements))
            .chain(["schema_migrations".to_owned()])
            .collect();
        created.sort_unstable();
        let found = deployment.tables();
        assert_eq!(found, created, "{serving}");
        for of_a_capability in [
            "permguard_member_entries",
            "permguard_task_sessions",
            "permguard_zone_roots",
            "permguard_delivered_keys",
            "permguard_stream_runs",
        ] {
            assert_eq!(
                found.iter().any(|table| table == of_a_capability),
                expected.contains(&"control"),
                "{of_a_capability}: {serving}"
            );
        }
    }
}

/// The tables `statements` creates.
fn created_by(statements: &str) -> Vec<String> {
    statements
        .lines()
        .filter_map(|line| line.strip_prefix("CREATE TABLE "))
        .filter_map(|rest| rest.split([' ', '(']).next())
        .map(str::to_owned)
        .collect()
}

/// What each shipped configuration says of its Planes, read by an offline command, serves the
/// tables of those it names that keep any: what the start of its server checks. The sections of
/// the Host are left out, whose TLS files an offline command checks and the repository lacks.
#[test]
fn an_offline_command_serves_what_each_shipped_configuration_names() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let scratch = std::env::temp_dir().join(format!(
        "permguard-cli-database-shipped-{}.yml",
        std::process::id()
    ));
    let mut read = 0;
    for plane in [
        "permguard-platform-plane",
        "permguard-authority-plane",
        "permguard-audit-plane",
        "permguard-inventory-plane",
        "permguard-control-plane",
        "permguard-all-in-one",
    ] {
        for entry in std::fs::read_dir(crates.join(plane)).expect("the crate is readable") {
            let path = entry.expect("the entry is readable").path();
            let name = path.file_name().and_then(|name| name.to_str());
            if !name.is_some_and(|name| name.starts_with("config.") && name.ends_with(".yml")) {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("the file reads");
            let mut sections: serde_norway::Mapping =
                serde_norway::from_str(&text).expect("the file parses");
            sections.retain(|name, _| {
                name.as_str()
                    .is_some_and(|name| name == "runtime" || name.ends_with("Plane"))
            });
            std::fs::write(
                &scratch,
                serde_norway::to_string(&sections).expect("the sections are written"),
            )
            .expect("the configuration writes");
            let config =
                permguard_offline::volume::config(env!("CARGO_PKG_VERSION"), Some(&scratch))
                    .unwrap_or_else(|error| panic!("{}: {error:#}", path.display()));
            let named = config
                .setting(permguard_core::config::SETTING_RUNTIME_PLANES)
                .unwrap_or_else(|| panic!("{} names its Planes", path.display()));
            let named: Vec<&str> = named.split(',').map(str::trim).collect();
            let served: Vec<&str> =
                permguard_host_postgres_s3::served(&config, permguard_cli::backend::OWNERS)
                    .expect("every capability is linked")
                    .iter()
                    .map(|owner| owner.schema.scope)
                    .collect();
            // What the Control Plane needs comes with it, and with no other Plane.
            let expected: Vec<&str> = [
                ("memberships", "control"),
                ("streams", "control"),
                ("authority", "authority"),
                ("control", "control"),
                ("audit", "audit"),
                ("inventory", "inventory"),
            ]
            .into_iter()
            .filter(|(_, plane)| named.contains(plane))
            .map(|(scope, _)| scope)
            .collect();
            assert_eq!(served, expected, "{}", path.display());
            read += 1;
        }
    }
    let _ = std::fs::remove_file(&scratch);
    assert!(read >= 20, "every shipped configuration: {read}");
}

/// A database an earlier release set up is told as one: `status` and `plan` report it, exit 2;
/// `migrate`, `backup verify`, `restore plan` and `migrate import` refuse it with what to do
/// instead; no owner gets a table, and every version stays recorded as it was.
#[test]
fn a_database_of_an_earlier_release_is_told_and_not_migrated_on_postgresql() {
    use permguard_database::{Migration, Schema, schema};

    const V0_4_0: &[Migration] = &[Migration {
        version: 1,
        name: "the host",
        statements: include_str!("../../permguard-host-postgres/tests/data/v0.4.0/0001_host.sql"),
    }];
    const V0_4_4: &[Migration] = &[
        Migration {
            version: 1,
            name: "the host",
            statements: include_str!(
                "../../permguard-host-postgres/tests/data/v0.4.4/0001_host.sql"
            ),
        },
        Migration {
            version: 2,
            name: "the audit queries' cursor root",
            statements: include_str!(
                "../../permguard-host-postgres/tests/data/v0.4.4/0002_audit_cursor_roots.sql"
            ),
        },
    ];
    for migrations in [V0_4_0, V0_4_4] {
        let Some(deployment) = Deployment::new(
            "a_database_of_an_earlier_release_is_told_and_not_migrated_on_postgresql",
            SERVING_ALL,
        ) else {
            return;
        };
        let earlier = Schema {
            scope: "host",
            name: "",
            migrations,
        };
        schema::migrate(&deployment.schema.database, &earlier, schema::Origin::Start)
            .expect("set up as that release does");
        let held = (deployment.tables(), deployment.recorded());

        let (code, status) = deployment.database(&["status"]);
        assert_eq!(code, Some(2), "{status}");
        let host = &status["owners"][0];
        assert_eq!(host["owner"], "host");
        assert_eq!(host["set_up_otherwise"], true, "{host}");
        for absent in ["missing", "changed", "newer"] {
            assert!(host.get(absent).is_none(), "{absent}: {host}");
        }
        let plan = deployment.run(None, &["database", "plan"]);
        assert_eq!(plan.status.code(), Some(2), "{}", stderr(&plan));
        let plan = String::from_utf8_lossy(&plan.stdout);
        assert!(
            plan.contains("`permguard database status` says what blocks it"),
            "{plan}"
        );

        let file = |name: &str| deployment.dir.join(name).display().to_string();
        let (manifest, bundle) = (file("manifest.txt"), file("bundle.json"));
        std::fs::write(&manifest, "AA").expect("a manifest");
        std::fs::write(&bundle, r#"{"resource":"host","manifest":"AA","items":[]}"#)
            .expect("a bundle");
        let (volume, out) = (deployment.volume(), file("restore.plan"));
        for args in [
            vec!["database", "migrate", "--backup", "snap-1"],
            vec![
                "backup",
                "verify",
                "--manifest",
                &manifest,
                "--bundle",
                &bundle,
                "--pin",
                "sha256:AAAA",
            ],
            vec![
                "restore", "plan", "--mode", "dr", "--reason", "a drill", "--out", &out,
            ],
            vec!["migrate", "import", "--volume", &volume],
        ] {
            let refused = deployment.run(None, &args);
            let said = stderr(&refused);
            assert!(!refused.status.success(), "{args:?}: {said}");
            assert!(
                said.contains("set up by Permguard 0.4.4 or earlier"),
                "{args:?}: {said}"
            );
            assert!(said.contains("Nothing was changed"), "{args:?}: {said}");
            if args[0] == "database" {
                assert_eq!(refused.status.code(), Some(2), "{said}");
            }
        }
        assert_eq!(
            (deployment.tables(), deployment.recorded()),
            held,
            "nothing was changed"
        );
    }
}

/// A schema the configuration names and nobody created: `status` says it does not exist, exit 2, and
/// `migrate` that the database's administrator creates it, exit 2.
#[test]
fn a_schema_nobody_created_is_told_as_one_on_postgresql() {
    let Some(deployment) = Deployment::new(
        "a_schema_nobody_created_is_told_as_one_on_postgresql",
        SERVING_ALL,
    ) else {
        return;
    };
    let text = std::fs::read_to_string(&deployment.config).expect("the configuration");
    let named = format!("schema: {}\n", deployment.schema.schema);
    let absent = text.replace(
        &named,
        &format!("schema: {}_absent\n", deployment.schema.schema),
    );
    assert_ne!(text, absent);
    std::fs::write(&deployment.config, absent).expect("the configuration writes");

    let (code, status) = deployment.database(&["status"]);
    assert_eq!(code, Some(2), "{status}");
    assert_eq!(status["current"], false);
    for owner in status["owners"].as_array().unwrap() {
        assert_eq!(owner["exists"], false, "{owner}");
        assert!(owner.get("set_up_otherwise").is_none(), "{owner}");
    }
    let migrated = deployment.run(None, &["database", "migrate", "--backup", "snap-1"]);
    let said = stderr(&migrated);
    assert_eq!(migrated.status.code(), Some(2), "{said}");
    assert!(
        said.contains("the schema does not exist, or its role cannot use it"),
        "{said}"
    );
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
