// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An all-in-one loses its Authority Plane and keeps its volume (`req1-iam-community.md`
//! Configuration and runtime state: `permguard host spaces remove`), as an upgrade does that moves
//! the Authority Plane to a workload of its own, or starts it again empty:
//!
//! 1. the Platform, the Authority and the Control Plane start on one volume, and stop;
//! 2. the Authority Plane's space is removed, its layout with it: the Platform and the Control
//!    Plane start on the volume, and the Control Plane answers;
//! 3. the configuration names an Authority Plane again: it starts beside them in a new space, its
//!    store laid out anew.
//!
//! A Host that follows the Authority Plane keeps the epoch of each of its key sets and the revision
//! of its Identity Sources, by the Host that publishes them, and refuses what goes back: the
//! Authority Plane added after the removal publishes above the one removed, and one restored for
//! disaster recovery above what it published past its snapshot, on a volume and on a database and a
//! bucket.

#![allow(clippy::expect_used)]
#![cfg(unix)]

mod support;

use std::collections::BTreeMap;
use std::path::Path;

use permguard_core::assurance::AssuranceProfile;
use permguard_host::spaces::{SpaceStore as _, VolumeSpaces};
use permguard_host_core::storage::volume::Volume;
use support::hosts::{self, ADMINISTRATOR, AUTHORITY, Cli, PREFIX, Scratch};

/// The test an offline command line runs in ([`hosts::offline_entry`]).
#[test]
fn offline_line() {
    hosts::offline_entry();
}

/// The plane id of each space the stopped Host on `dir` holds, by its Plane's identifier.
fn spaces(dir: &Path) -> BTreeMap<String, String> {
    let volume = Volume::claim(dir, AssuranceProfile::Development).expect("the server stopped");
    VolumeSpaces::new(&volume)
        .load()
        .expect("read")
        .expect("a registry")
        .iter()
        .map(|space| (space.identifier().to_string(), space.plane_id().to_string()))
        .collect()
}

#[test]
fn a_volume_that_loses_its_authority_plane_serves_the_others_and_takes_a_new_one() {
    let scratch = Scratch::new("authority-removed");
    let dir = scratch.volume("volume");
    let [platform, authority, control] = [(); 3].map(|()| hosts::free_port());
    let configure = |with_authority: bool| {
        let (planes, section) = if with_authority {
            (
                "[platform, authority, control]",
                format!(
                    "authorityPlane:\n  public:\n    {}\n",
                    hosts::public(authority, "authority-plane", "none", "    ")
                ),
            )
        } else {
            ("[platform, control]", String::new())
        };
        let text = format!(
            "{}{section}controlPlane:\n  public:\n    {}\n",
            hosts::host_config(
                hosts::free_port(),
                None,
                planes,
                &support::platform(
                    platform,
                    &format!("https://localhost:{authority}"),
                    &support::SHARED
                ),
            ),
            hosts::public(control, "control-plane", "none", "    "),
        );
        std::fs::write(dir.join("config.yml"), text).expect("written");
    };
    let manifest = dir.join("host/layout/authority/MANIFEST");

    configure(true);
    hosts::start(&dir).stop();
    assert!(manifest.is_file());
    let before = spaces(&dir);
    let removed = before[AUTHORITY].clone();
    hosts::offline(
        "offline_line",
        &dir,
        &serde_json::json!([
            "permguard",
            "host",
            "spaces",
            "remove",
            "--volume",
            dir,
            "--space",
            removed,
            "--confirm",
            AUTHORITY
        ]),
    );
    assert!(!manifest.exists());
    assert!(!dir.join("spaces").join(&removed).exists());

    configure(false);
    let running = hosts::start(&dir);
    let health = support::http::exchange(
        "GET",
        &format!("https://localhost:{control}/health"),
        &[],
        None,
        Some(&dir.join("tls/ca.pem")),
    )
    .expect("the Control Plane answers");
    assert_eq!(health.status, 200, "{}", health.body);
    running.stop();
    let mut kept = before.clone();
    kept.remove(AUTHORITY);
    assert_eq!(
        spaces(&dir),
        kept,
        "the other spaces are the ones they were"
    );

    configure(true);
    hosts::start(&dir).stop();
    let after = spaces(&dir);
    assert_ne!(after[AUTHORITY], removed, "a new space");
    assert_eq!(after.len(), before.len());
    assert!(manifest.is_file(), "its store laid out anew");
}

const BILLING: &str =
    "permguard://cluster.local/global/local-region/platform/control-plane/billing";

/// The plane id of the space of the Authority Plane the Host on `dir` added last, as its log says.
fn added(dir: &Path) -> String {
    hosts::logged(dir)
        .lines()
        .filter(|line| line.contains("\"host.space_added\"") && line.contains(AUTHORITY))
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .filter_map(|line| line["plane_id"].as_str().map(str::to_owned))
        .next_back()
        .expect("the Authority Plane's space added")
}

/// What the Host on `dir` keeps of the Authority Plane it follows: the epoch of its `tokens` and
/// of its `trust`, and the revision of its Identity Sources; `None` until it holds the three.
fn kept(dir: &Path) -> Option<[u64; 3]> {
    let bytes = std::fs::read(dir.join("host/authority/keys.json")).ok()?;
    let kept: permguard_host::authz::held::KeptKeys = serde_json::from_slice(&bytes).ok()?;
    let sets = kept.sets?;
    Some([
        sets.tokens.epoch,
        sets.trust.epoch,
        sets.identity_sources?.revision,
    ])
}

/// A database and a bucket of the test's own, and the schema each snapshot of the database is in. The
/// bucket takes none: an object is named by what it holds, so those of a snapshot are in it still.
struct Shared {
    database: permguard_postgres::Config,
    bucket: permguard_s3::Config,
    schema: permguard_host_postgres::testing::Scratch,
    snapshots: std::cell::RefCell<Vec<String>>,
}

impl Shared {
    /// `None` with no server to run `test` on.
    fn of(test: &str) -> Option<Self> {
        let server = permguard_host_postgres::testing::server(test)?;
        let bucket = permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled)?;
        let owners: Vec<_> = permguard_cli::backend::OWNERS
            .iter()
            .map(|owner| owner.schema)
            .collect();
        let schema = permguard_host_postgres::testing::scratch_for(&server, 2, &owners);
        Some(Self {
            database: permguard_host_postgres::testing::config(
                &server,
                Some(schema.schema.clone()),
                2,
            ),
            bucket: permguard_s3::Config {
                prefix: format!("followed-{}-{}/", std::process::id(), schema.schema),
                ..bucket
            },
            schema,
            snapshots: std::cell::RefCell::default(),
        })
    }

    fn run(&self, statements: impl Fn(&[String]) -> String) {
        let schema = self.schema.schema.as_str();
        let ran = self.schema.database.write(|unit| {
            let tables = unit.query(
                "SELECT table_name::text FROM information_schema.tables
                 WHERE table_schema = $1 AND table_type = 'BASE TABLE'",
                &[&schema],
            )?;
            let tables: Vec<String> = tables.iter().map(|row| row.get(0)).collect();
            unit.batch_execute(&statements(&tables))
        });
        ran.expect("the statements run");
    }

    fn snapshot(&self, name: &str) {
        let (of, to) = (
            &self.schema.schema,
            format!("{}_{name}", self.schema.schema),
        );
        self.snapshots.borrow_mut().push(to.clone());
        self.run(|tables| {
            let copies = tables
                .iter()
                .map(|table| format!("CREATE TABLE {to}.{table} AS TABLE {of}.{table};"));
            format!("CREATE SCHEMA {to};{}", copies.collect::<String>())
        });
    }

    /// The database as the snapshot `name` holds it, whatever it holds now.
    fn restore(&self, name: &str) {
        let (to, of) = (
            &self.schema.schema,
            format!("{}_{name}", self.schema.schema),
        );
        self.run(|tables| {
            let all: Vec<String> = tables.iter().map(|table| format!("{to}.{table}")).collect();
            let copies = tables.iter().map(|table| {
                format!("INSERT INTO {to}.{table} OVERRIDING SYSTEM VALUE TABLE {of}.{table};")
            });
            format!(
                "SET LOCAL session_replication_role = replica; TRUNCATE {};{}",
                all.join(", "),
                copies.collect::<String>()
            )
        });
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        for schema in self.snapshots.borrow().iter() {
            let drop = format!("DROP SCHEMA IF EXISTS {schema} CASCADE");
            let _ = self.schema.database.write(|unit| unit.batch_execute(&drop));
        }
    }
}

/// A trust root, and a Control Plane on another Host that follows its Authority Plane.
struct Followed {
    root: std::path::PathBuf,
    cluster: std::path::PathBuf,
    cli: Cli,
    control: u16,
    shared: Option<Shared>,
    _following: hosts::Running,
    scratch: Scratch,
}

impl Followed {
    /// Both started, the trust root on `shared` or on its volume, and the trust root with what it
    /// runs: the Control Plane took a token of the Authority Plane and keeps what it published.
    fn started(tag: &str, shared: Option<Shared>) -> (Self, hosts::Running) {
        let scratch = Scratch::new(tag);
        let [root, cluster] = ["root", "cluster"].map(|name| scratch.volume(name));
        let [platform, authority, control] = [(); 3].map(|()| hosts::free_port());
        let storage = shared.as_ref().map(|shared| {
            permguard_host_postgres_s3::testing::shared_storage(
                &root,
                &shared.database,
                &shared.bucket,
            )
        });
        std::fs::write(
            root.join("config.yml"),
            hosts::trust_root(platform, authority, storage.as_deref()),
        )
        .expect("written");
        let running = hosts::start(&root);
        let cli = Cli {
            first: root.clone(),
            platform,
        };
        administer(&cli);
        // More changes than the next Authority Plane is given: its own revisions stay below.
        for (kind, resource, permission) in [
            ("host", BILLING, "hosts.enroll@plane/control/*"),
            ("control-plane", AUTHORITY, "key-reporter@plane/authority"),
        ] {
            cli.attach(&format!("{PREFIX}/{kind}/"), resource, &[permission]);
        }

        hosts::share_authority(&root, &cluster);
        hosts::issue_credential(&root, &cluster, "billing", BILLING);
        std::fs::write(
            cluster.join("config.yml"),
            format!(
                "{}controlPlane:\n{}",
                hosts::host_config(
                    hosts::free_port(),
                    Some(hosts::free_port()),
                    "[control]",
                    &hosts::platform_reader(platform)
                ),
                hosts::control_plane("billing", control),
            ),
        )
        .expect("written");
        let followed = Self {
            _following: hosts::start(&cluster),
            root,
            cluster,
            cli,
            control,
            shared,
            scratch,
        };
        followed.takes_a_token("the first Authority Plane");
        followed.wait_until("its Identity Sources kept", || {
            kept(&followed.cluster).is_some()
        });
        (followed, running)
    }

    fn wait_until(&self, what: &str, done: impl FnMut() -> bool) {
        hosts::wait_until(&[self.root.as_path(), self.cluster.as_path()], what, done);
    }

    fn takes_a_token(&self, of: &str) {
        self.wait_until(
            &format!("a token of {of} taken by the Control Plane"),
            || {
                self.cli
                    .toward(BILLING, self.control, &["zones", "list"])
                    .status
                    == 0
            },
        );
    }

    /// Waits until the Control Plane keeps, of each thing the Authority Plane publishes, a number
    /// above `before`.
    fn keeps_above(&self, what: &str, before: [u64; 3]) {
        self.keeps(&format!("{what}, {before:?}"), |kept| {
            kept.iter().zip(before).all(|(now, then)| *now > then)
        });
    }

    fn keeps(&self, what: &str, these: impl Fn(&[u64; 3]) -> bool) {
        self.wait_until(what, || kept(&self.cluster).as_ref().is_some_and(&these));
    }

    /// An offline command on the stopped trust root, which finds its state at the arguments added.
    fn offline(&self, args: &[&str]) {
        let mut line = serde_json::json!(["permguard"]);
        let named = match &self.shared {
            Some(_) => ["--server-config".into(), self.root.join("config.yml")],
            None => ["--volume".into(), self.root.clone()],
        };
        let line_of = line.as_array_mut().expect("a line");
        line_of.extend(args.iter().map(|argument| serde_json::json!(argument)));
        line_of.extend(named.map(|argument| serde_json::json!(argument)));
        hosts::offline("offline_line", &self.root, &line);
    }

    /// What `started` runs is stopped: what the Control Plane keeps then.
    fn stopped(&self, started: hosts::Running) -> [u64; 3] {
        started.stop();
        kept(&self.cluster).expect("kept")
    }

    /// An operator rotates both key sets of the Authority Plane: each epoch goes up.
    fn rotated(&self) {
        let before = kept(&self.cluster).expect("kept");
        let operations = std::fs::read_to_string(self.root.join("config.yml"))
            .expect("read")
            .lines()
            .skip_while(|line| *line != "admin:")
            .nth(1)
            .and_then(|line| line.rsplit(':').next()?.parse().ok())
            .expect("its Operations API");
        let (host, _) = hosts::host_of(&self.root);
        let on_host = |args: &[&str]| {
            let args = [&["host", "--host", &host], args].concat();
            let answered = self.cli.host(operations, &args);
            assert_eq!(answered.status, 0, "{args:?}: {}", answered.said);
            answered.report
        };
        for kind in ["authority.tokens", "authority.trust"] {
            let ring = format!("{}.{kind}", added(&self.root));
            let epoch = on_host(&["keys", "show", &ring])["epoch"].to_string();
            on_host(&["keys", "rotate", &ring, "--expected-epoch", &epoch]);
        }
        self.keeps("both key sets rotated", |now| {
            now[0] > before[0] && now[1] > before[1]
        });
    }

    /// The state of the stopped trust root, as `name`.
    fn snapshot(&self, name: &str) {
        match &self.shared {
            Some(shared) => shared.snapshot(name),
            None => copied(&self.root, &self.scratch.0.join(name)),
        }
    }

    /// The stopped trust root loses its state: the snapshot `name` is restored in its place, for
    /// disaster recovery, and its Planes reconciled with no Audit Plane to read.
    fn restored(&self, name: &str) {
        match &self.shared {
            Some(shared) => shared.restore(name),
            None => {
                let root = &self.root;
                std::fs::remove_dir_all(root).expect("the volume is lost");
                copied(&self.scratch.0.join(name), root);
                let boot = std::fs::read(root.join("host/identity/BOOT")).expect("a start");
                let boot = permguard_host_core::records::Boot::decode(&boot).expect("a BOOT");
                permguard_host_core::storage::volume::set_claim(root, boot.generation + 1)
                    .expect("claimed");
            }
        }
        let plan = self.scratch.0.join("restore.plan").display().to_string();
        let _ = std::fs::remove_file(&plan);
        let dr = ["--mode", "dr"];
        for (step, more) in [
            ("plan", [&dr[..], &["--reason", "lost", "--out", &plan]]),
            ("run", [&dr[..], &["--confirm-file", &plan]]),
            (
                "reconcile",
                [
                    &["--accept-risk", "no Audit Plane"],
                    &["--operator", "mario"],
                ],
            ),
        ] {
            self.restore_step(&[&["restore", step], &more.concat()[..]].concat());
        }
    }

    /// A step of a restore, which takes the configuration on both backends.
    fn restore_step(&self, args: &[&str]) {
        let config = self.root.join("config.yml").display().to_string();
        let line = [&["permguard"], args, &["--server-config", &config]].concat();
        if self.shared.is_some() {
            return hosts::offline("offline_line", &self.root, &serde_json::json!(line));
        }
        let volume = self.root.display().to_string();
        let line = [&line[..], &["--volume", &volume]].concat();
        hosts::offline("offline_line", &self.root, &serde_json::json!(line));
    }
}

fn copied(from: &Path, to: &Path) {
    let status = std::process::Command::new("cp")
        .arg("-Rp")
        .args([from, to])
        .status();
    assert!(status.expect("cp runs").success());
}

fn administer(cli: &Cli) {
    cli.attach(ADMINISTRATOR, BILLING, &["zone-manager@plane/control/*"]);
}

/// The trust root loses its Authority Plane and runs another one in its place, its state on `shared`
/// or on its volume, while the Control Plane of another Host goes on.
fn added_again(tag: &str, shared: Option<Shared>) {
    let (followed, running) = Followed::started(tag, shared);
    let before = followed.stopped(running);
    let _running = replaced(&followed);
    followed.takes_a_token("the second Authority Plane");
    followed.keeps_above(
        "the Identity Sources of the second kept in place of the first's",
        before,
    );
}

/// The space of the Authority Plane removed, and another one started in its place.
fn replaced(followed: &Followed) -> hosts::Running {
    let removed = added(&followed.root);
    followed.offline(&[
        "host",
        "spaces",
        "remove",
        "--space",
        &removed,
        "--confirm",
        AUTHORITY,
    ]);
    let running = hosts::start(&followed.root);
    assert_ne!(added(&followed.root), removed, "a new space");
    administer(&followed.cli);
    running
}

#[test]
fn a_host_that_knew_the_authority_plane_removed_takes_the_one_added_since() {
    added_again("authority-added-again", None);
}

#[test]
fn a_host_that_knew_the_authority_plane_removed_takes_the_one_added_since_on_postgresql_and_s3() {
    let test = "a_host_that_knew_the_authority_plane_removed_takes_the_one_added_since_on_postgresql_and_s3";
    if let Some(shared) = Shared::of(test) {
        added_again("authority-added-again-shared", Some(shared));
    }
}

/// D-060: the trust root is restored for disaster recovery, its state on `shared` or on its volume,
/// while the Control Plane of another Host goes on, which keeps what the Authority Plane published
/// past the snapshot, and refuses anything below:
///
/// | The restore                               | The snapshot misses                      |
/// | ----------------------------------------- | ---------------------------------------- |
/// | the first                                 | a rotation of both key sets, two changes |
/// | a second one of the same snapshot         | the first restore, and a rotation since  |
/// | one after the Authority Plane was removed | a rotation of the one added since        |
fn restored(tag: &str, shared: Option<Shared>) {
    let (followed, running) = Followed::started(tag, shared);
    let (root, cli) = (&followed.root, &followed.cli);
    let operator = |cli: &Cli| {
        cli.attach(
            ADMINISTRATOR,
            &format!("{PREFIX}/host/"),
            &["operator@host"],
        );
    };
    operator(cli);
    followed.stopped(running);
    followed.snapshot("before");

    let running = hosts::start(root);
    cli.attach(
        ADMINISTRATOR,
        BILLING,
        &["membership-manager@plane/control/*"],
    );
    cli.attach(ADMINISTRATOR, AUTHORITY, &["auditor@plane/authority"]);
    followed.rotated();
    let mut past = followed.stopped(running);
    for restore in ["the Authority Plane restored", "the one restored again"] {
        followed.restored("before");
        let running = hosts::start(root);
        followed.takes_a_token(restore);
        followed.keeps_above(restore, past);
        followed.rotated();
        past = followed.stopped(running);
    }

    let running = replaced(&followed);
    operator(cli);
    followed.takes_a_token("the one added after a restore");
    followed.keeps_above("the one added after a restore", past);
    followed.stopped(running);
    followed.snapshot("replaced");
    let running = hosts::start(root);
    followed.rotated();
    let past = followed.stopped(running);
    followed.restored("replaced");
    let _running = hosts::start(root);
    followed.takes_a_token("the one added, restored");
    followed.keeps_above("the one added, restored", past);
}

#[test]
fn a_host_that_knew_what_an_authority_plane_published_past_its_snapshot_takes_it_restored() {
    restored("authority-restored", None);
}

#[test]
fn a_host_that_knew_what_an_authority_plane_published_past_its_snapshot_takes_it_restored_on_postgresql_and_s3()
 {
    let test = "a_host_that_knew_what_an_authority_plane_published_past_its_snapshot_takes_it_restored_on_postgresql_and_s3";
    if let Some(shared) = Shared::of(test) {
        restored("authority-restored-shared", Some(shared));
    }
}
