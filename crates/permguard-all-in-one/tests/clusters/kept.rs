// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a server keeps of a member at work, on a volume and on `postgresql-s3`, as a test reads it,
//! changes it and puts it back.

use std::path::Path;

use super::files;
use super::followed::Followed;
use crate::support::hosts::Scratch;

/// What the server keeps of a member at work on one backend, read and rewritten by the test once the
/// server is killed: a mirror round by its Host and its replica, a view of a received run by the
/// run and the view's name.
pub trait Kept {
    /// What is kept at one moment, whole.
    type Snapshot;
    /// What `backup verify` names the replay slots, the mirror rounds and the views of a run by: a
    /// part of each path.
    const NAMED: [&'static str; 3];
    /// The flag and its value `backup verify` reads what is kept with.
    fn snapshot(&self) -> [String; 2];
    fn slots(&self) -> std::collections::BTreeMap<String, Vec<u8>>;
    /// The one replica's round, as its record says it.
    fn round(&self) -> Option<serde_json::Value>;
    /// Keeps `record` as the round of `host_id` and `replica`, or none.
    fn keep_round(&self, host_id: &str, replica: &str, record: Option<&str>);
    /// A run of decisions received.
    fn run(&self) -> String;
    fn view(&self, run: &str, name: &str) -> Option<Vec<u8>>;
    /// Keeps `bytes` as the view `name` of `run`, or none.
    fn keep_view(&self, run: &str, name: &str, bytes: Option<&[u8]>);
    /// Takes what is kept, the server stopped.
    fn take(&self) -> Self::Snapshot;
    /// Puts `snapshot` back in place of what is kept, the server stopped, as the storage of a lost
    /// one is restored: its fence raised, for the restore that follows.
    fn put_back(&self, snapshot: Self::Snapshot);
}

/// [`Kept`] on the volume: a run named by its directory below `spaces`.
pub struct OnAVolume(pub std::path::PathBuf);

impl OnAVolume {
    pub fn spaces(&self) -> std::path::PathBuf {
        self.0.join("spaces")
    }

    pub fn rounds(&self) -> Option<std::path::PathBuf> {
        let kept = files(&self.spaces())
            .into_iter()
            .find(|path| path.contains("/data/fences/rounds/") && path.ends_with(".json"))?;
        Some(self.spaces().join(kept))
    }

    pub fn run_at(&self, run: &str) -> permguard_host_core::storage::Dir {
        permguard_host_core::storage::Dir::open(&self.spaces().join(run)).expect("its directory")
    }

    /// The directories of the volume the server writes, apart from what this test gives it.
    pub fn held(&self) -> Vec<String> {
        let entries = std::fs::read_dir(&self.0).expect("the volume");
        entries
            .flatten()
            .filter(|entry| entry.path().is_dir())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| !matches!(name.as_str(), "tls" | "cli"))
            .collect()
    }
}

impl Kept for OnAVolume {
    type Snapshot = std::path::PathBuf;
    const NAMED: [&'static str; 3] = ["/members/replay/", "/data/fences/rounds/", "/consumer/"];

    fn snapshot(&self) -> [String; 2] {
        ["--volume".to_owned(), self.0.display().to_string()]
    }

    fn slots(&self) -> std::collections::BTreeMap<String, Vec<u8>> {
        files(&self.spaces())
            .into_iter()
            .filter(|path| path.contains(Self::NAMED[0]) && !path.contains("/.tmp-"))
            .filter_map(|path| Some((path.clone(), std::fs::read(self.spaces().join(path)).ok()?)))
            .collect()
    }

    fn round(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&std::fs::read(self.rounds()?).ok()?).ok()
    }

    fn keep_round(&self, host_id: &str, replica: &str, record: Option<&str>) {
        let space = files(&self.spaces())
            .into_iter()
            .find_map(|path| Some(path.split_once("/data/fences/")?.0.to_owned()))
            .expect("the Control Plane's space");
        let rounds = self.spaces().join(space).join("data/fences/rounds");
        let at = rounds.join(format!("{host_id}.{replica}.json"));
        match record {
            Some(record) => std::fs::write(at, record).expect("written"),
            None => std::fs::remove_file(at).expect("removed"),
        }
    }

    fn run(&self) -> String {
        files(&self.spaces())
            .into_iter()
            .filter(|path| path.contains("/streams/decisions/") && path.contains(Self::NAMED[2]))
            .find_map(|path| Some(path.strip_suffix("/STATE")?.to_owned()))
            .expect("a run received")
    }

    fn view(&self, run: &str, name: &str) -> Option<Vec<u8>> {
        permguard_host_core::storage::write::read_view(
            &self.run_at(run),
            name,
            permguard_host_core::storage::format::VIEW,
        )
        .expect("read")
    }

    fn keep_view(&self, run: &str, name: &str, bytes: Option<&[u8]>) {
        match bytes {
            Some(bytes) => permguard_host_core::storage::write::replace_view(
                &self.run_at(run),
                name,
                permguard_host_core::storage::format::VIEW,
                bytes,
            )
            .expect("written"),
            None => std::fs::remove_file(self.spaces().join(run).join(name)).expect("removed"),
        }
    }

    fn take(&self) -> Self::Snapshot {
        let snapshot = self.0.with_extension("snapshot");
        for held in self.held() {
            copied(&self.0.join(&held), &snapshot.join(&held));
        }
        snapshot
    }

    fn put_back(&self, snapshot: Self::Snapshot) {
        for held in self.held() {
            std::fs::remove_dir_all(self.0.join(held)).expect("removed");
        }
        copied(&snapshot, &self.0);
        let boot = permguard_host_core::records::Boot::decode(
            &std::fs::read(self.0.join("host/identity/BOOT")).expect("a start recorded"),
        )
        .expect("a BOOT");
        permguard_host_core::storage::volume::set_claim(&self.0, boot.generation + 1)
            .expect("claimed");
    }
}

/// Copies the tree `from` to `to`.
pub fn copied(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("its directory");
    for entry in std::fs::read_dir(from).expect("the tree").flatten() {
        let (from, to) = (entry.path(), to.join(entry.file_name()));
        if from.is_dir() {
            copied(&from, &to);
        } else {
            std::fs::copy(&from, &to).expect("copied");
        }
    }
}

/// [`Kept`] in the tables of a schema of its own, under the configuration at `config`.
pub struct InTables {
    pub database: std::sync::Arc<permguard_postgres::Database>,
    pub config: std::path::PathBuf,
}

impl InTables {
    /// Runs one statement that changes one row.
    pub fn change(&self, sql: &str, params: &[&(dyn permguard_postgres::ToSql + Sync)]) {
        let changed = self.database.write(|unit| unit.execute(sql, params));
        assert_eq!(changed.expect("written"), 1, "{sql}");
    }
}

impl Kept for InTables {
    /// The rows of each table, as JSON.
    type Snapshot = Vec<(String, String)>;
    const NAMED: [&'static str; 3] = [
        "database/permguard_member_documents/",
        "database/permguard_fence_rounds/",
        "database/permguard_stream_views/",
    ];

    fn snapshot(&self) -> [String; 2] {
        [
            "--server-config".to_owned(),
            self.config.display().to_string(),
        ]
    }

    fn slots(&self) -> std::collections::BTreeMap<String, Vec<u8>> {
        let rows = self.database.write(|unit| {
            unit.query(
                "SELECT encode(owner, 'hex') || '/' || scope || '/' || name, record
                 FROM permguard_member_documents WHERE kind = 'replay_slot'",
                &[],
            )
        });
        let rows = rows.expect("read");
        rows.iter().map(|row| (row.get(0), row.get(1))).collect()
    }

    fn round(&self) -> Option<serde_json::Value> {
        let row = self
            .database
            .write(|unit| unit.query_opt("SELECT record FROM permguard_fence_rounds", &[]));
        serde_json::from_str(row.expect("read")?.get(0)).ok()
    }

    fn keep_round(&self, host_id: &str, replica: &str, record: Option<&str>) {
        match record {
            Some(record) => self.change(
                "INSERT INTO permguard_fence_rounds (plane_id, host_id, replica, record)
                 SELECT DISTINCT plane_id, $1, $2, $3 FROM permguard_fences
                 ON CONFLICT (plane_id, host_id, replica) DO UPDATE SET record = EXCLUDED.record",
                &[&host_id, &replica, &record],
            ),
            None => self.change(
                "DELETE FROM permguard_fence_rounds WHERE host_id = $1 AND replica = $2",
                &[&host_id, &replica],
            ),
        }
    }

    fn run(&self) -> String {
        let row = self.database.write(|unit| {
            unit.query_one(
                "SELECT run FROM permguard_stream_views
                 WHERE name = 'STATE' AND consumer LIKE 'decisions%' ORDER BY run LIMIT 1",
                &[],
            )
        });
        row.expect("a run received").get(0)
    }

    fn view(&self, run: &str, name: &str) -> Option<Vec<u8>> {
        let row = self.database.write(|unit| {
            unit.query_opt(
                "SELECT bytes FROM permguard_stream_views WHERE run = $1 AND name = $2",
                &[&run, &name],
            )
        });
        row.expect("read").map(|row| row.get(0))
    }

    fn keep_view(&self, run: &str, name: &str, bytes: Option<&[u8]>) {
        match bytes {
            Some(bytes) => self.change(
                "INSERT INTO permguard_stream_views
                     (plane_id, tenant, consumer, component, producer, run, name, bytes)
                 SELECT plane_id, tenant, consumer, component, producer, run, $2, $3
                 FROM permguard_stream_runs WHERE run = $1
                 ON CONFLICT (plane_id, tenant, consumer, component, producer, run, name)
                     DO UPDATE SET bytes = EXCLUDED.bytes",
                &[&run, &name, &bytes],
            ),
            None => self.change(
                "DELETE FROM permguard_stream_views WHERE run = $1 AND name = $2",
                &[&run, &name],
            ),
        }
    }

    fn take(&self) -> Self::Snapshot {
        let taken = self.database.write(|unit| {
            let tables = unit.query(
                "SELECT table_name::text FROM information_schema.tables
                 WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'",
                &[],
            )?;
            let rows = |table: String| {
                let row = unit.query_one(
                    &format!("SELECT coalesce(jsonb_agg(t), '[]')::text FROM \"{table}\" t"),
                    &[],
                )?;
                Ok((table, row.get(0)))
            };
            tables.iter().map(|row| rows(row.get(0))).collect()
        });
        taken.expect("read")
    }

    fn put_back(&self, snapshot: Self::Snapshot) {
        let put = self.database.write(|unit| {
            // As a dump is loaded: no foreign key is checked row by row.
            unit.batch_execute("SET LOCAL session_replication_role = replica")?;
            for (table, _) in &snapshot {
                unit.execute(&format!("DELETE FROM \"{table}\""), &[])?;
            }
            for (table, rows) in &snapshot {
                unit.execute(
                    &format!(
                        "INSERT INTO \"{table}\" OVERRIDING SYSTEM VALUE
                         SELECT * FROM jsonb_populate_recordset(NULL::\"{table}\", $1::text::jsonb)"
                    ),
                    &[rows],
                )?;
            }
            Ok(())
        });
        put.expect("written");
    }
}

/// [`Followed::start`] on `postgresql-s3`, in a schema and under a prefix of the test's own, for
/// `test`: `None` where no server is given to it. The schema goes away with the last of them.
pub fn followed_in_tables(
    scratch: &Scratch,
    test: &str,
) -> Option<(
    Followed,
    InTables,
    permguard_host_postgres::testing::Scratch,
)> {
    let server = permguard_host_postgres::testing::server(test)?;
    let bucket = permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled)?;
    let schema = permguard_host_postgres::testing::scratch_for(
        &server,
        2,
        &permguard_cli::backend::OWNERS
            .iter()
            .map(|owner| owner.schema)
            .collect::<Vec<_>>(),
    );
    let database =
        permguard_host_postgres::testing::config(&server, Some(schema.schema.clone()), 2);
    let bucket = permguard_s3::Config {
        prefix: format!("followed-{}-{}/", std::process::id(), schema.schema),
        ..bucket
    };
    let followed = Followed::start_on(scratch, &|volume| {
        // The keys' and the secrets' section is the one every Host of these tests has.
        let storage =
            permguard_host_postgres_s3::testing::shared_storage(volume, &database, &bucket);
        let keys = storage.find("operations:\n").expect("its section");
        storage[..keys].to_owned()
    });
    let kept = InTables {
        database: schema.database.clone(),
        config: followed.first.join("config.yml"),
    };
    Some((followed, kept, schema))
}
