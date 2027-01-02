// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard restore plan|run` on `postgresql-s3` (`req1-iam-community.md` Restore and clone, One
//! semantics on both backends): the Host's lease is the fence, taken at the plan with every
//! instance stopped and bound in it, held to the run's end; the identity's last start proves no
//! instance started since; the registry and the tenants' rows are scanned; then `dr`, `forensic`
//! or `clone` as on a volume.
//!
//! The tests need a PostgreSQL and an S3 server: `scripts/test-s3.sh --then
//! scripts/test-postgres.sh` sets both up, and there a test that would skip fails.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use permguard_core::identifier::PermguardId;
use permguard_host::spaces::Spaces;
use permguard_host_core::ids::PlaneId;

#[path = "support/credential.rs"]
mod credential;

const AUTHORITY: &str = "permguard://cluster.local/global/local-region/platform/authority-plane";
const CONTROL: &str = "permguard://cluster.local/global/local-region/platform/control-plane/test";
const DATA: &str = "permguard://cluster.local/global/local-region/platform/data-plane/test";

const KEK: &str = "0123456789abcdef0123456789abcdef";
/// The backups' recovery key (TS-5).
const RECOVERY_KEY: &[u8] = b"the right recovery key";

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn json(output: &Output) -> serde_json::Value {
    assert!(output.status.success(), "{}", stderr(output));
    serde_json::from_slice(&output.stdout).expect("the JSON output parses")
}

fn identifier(text: &str) -> PermguardId {
    PermguardId::parse(text).expect("an identifier")
}

/// A Host on `postgresql-s3` that started once: its identity provisioned in a schema of the test's
/// own, its rings given their first keys, its spaces registered; and the commands run on it.
struct Snapshot {
    dir: PathBuf,
    config: PathBuf,
    schema: permguard_host_postgres::testing::Scratch,
    bucket: permguard_s3::Bucket,
}

impl Snapshot {
    /// The snapshot of the test `test`, or `None` when the run names no servers.
    fn new(test: &str) -> Option<Self> {
        Self::serving(test, "authority, control, audit, inventory")
    }

    /// The same, of a server that runs `planes`: the database holds their tables alone.
    fn serving(test: &str, planes: &str) -> Option<Self> {
        let (Some(server), Some(bucket)) = (
            permguard_host_postgres::testing::server(test),
            permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled),
        ) else {
            return None;
        };
        let dir = std::env::temp_dir().join(format!(
            "permguard-cli-restore-shared-{test}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");
        let schema = permguard_postgres::testing::scratch_with(&server, 2);
        let database =
            permguard_host_postgres::testing::config(&server, Some(schema.schema.clone()), 2);
        let bucket = permguard_s3::Config {
            prefix: format!("restore-{}-{}/", std::process::id(), schema.schema),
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
        let config = dir.join("server.yml");
        std::fs::write(
            &config,
            format!(
                "development_mode: true\nassurance:\n  profile: development\npublic:\n  http: 0.0.0.0:5556\n\
                 runtime:\n  planes: [{planes}]\n\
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
                 keys:\n    custody: file\n    kek_ref: kek\n  backup:\n    recovery_key: recovery\n",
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
            ),
        )
        .expect("the configuration writes");
        let tls = permguard_s3::testing::roots().map_or(permguard_s3::Tls::Disabled, |roots| {
            permguard_s3::Tls::Verified(roots)
        });
        let bucket = permguard_s3::Bucket::connect(permguard_s3::Config { tls, ..bucket })
            .expect("a client of the test bucket");
        let snapshot = Self {
            dir,
            config,
            schema,
            bucket,
        };
        json(&snapshot.run(&["host", "identity", "provision"]));
        Some(snapshot)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.runner(args).output().expect("the binary runs")
    }

    /// The command `args` on this Host, not started yet.
    fn runner(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_permguard"));
        command
            .arg("-w")
            .arg(&self.dir)
            .arg("-o")
            .arg("json")
            .args(args)
            .arg("--server-config")
            .arg(&self.config)
            .env("PERMGUARD_CONFIG", self.dir.join("cli-config.yml"))
            .env("NO_COLOR", "1");
        command
    }

    fn plan(&self, mode: &str, out: &Path) -> Output {
        self.run(&[
            "restore",
            "plan",
            "--mode",
            mode,
            "--reason",
            "a drill",
            "--out",
            out.to_str().expect("utf-8"),
        ])
    }

    fn restore(&self, mode: &str, plan: &Path) -> Output {
        self.run(&[
            "restore",
            "run",
            "--mode",
            mode,
            "--confirm-file",
            plan.to_str().expect("utf-8"),
        ])
    }

    fn backend(&self) -> (permguard_core::Config, permguard_host::backend::Shared) {
        let config =
            permguard_server::offline::config(env!("CARGO_PKG_VERSION"), Some(&self.config))
                .expect("the config");
        let secrets =
            permguard_offline::factories::secret_store_for(&config).expect("the secret store");
        let shared = permguard_host_postgres_s3::open_with(permguard_cli::backend::OWNERS)(
            &config,
            secrets.as_deref(),
        )
        .expect("the backend opens");
        (config, shared)
    }

    /// What a start of an instance does: its identity opened, which records its start; every ring
    /// given its first key, the Authority Plane space's `tokens` set among them; the spaces of
    /// `identifiers` registered.
    /// Answers the registry.
    fn start(&self, identifiers: &[&str]) -> Spaces {
        use permguard_host::identity::{self, Home, Identity};
        use permguard_host_core::rings::HOST_IDENTITY;

        let (config, shared) = self.backend();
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
        let time = Arc::new(permguard_host::time::TimeGuard::system(
            config.time_max_clock_skew(),
        ));
        let opener = permguard_host::keys::registry::Opener {
            home: Box::new(Arc::clone(&shared.rings)),
            host_id: provisioned.host_id,
            custodian,
            time,
            binder: Some(opened as Arc<dyn permguard_host::keys::ring::Binder>),
            recorder: None,
        };
        permguard_offline::factories::key_manager_for(&config, &opener)
            .expect("host.operations")
            .expect("configured")
            .maintain_now()
            .expect("its first key");
        let configured: Vec<PermguardId> =
            identifiers.iter().map(|text| identifier(text)).collect();
        let store = (shared.spaces)();
        let spaces = permguard_host::spaces::open(
            store.as_ref(),
            &configured,
            permguard_core::time::unix_now() * 1000,
        )
        .expect("the spaces open")
        .spaces;
        // The Authority Plane's space signs with its own two sets.
        use permguard_host::composition::{AUTHORITY_TOKENS, AUTHORITY_TRUST, RingCustody};
        for authority in spaces
            .iter()
            .filter(|space| space.kind() == permguard_core::identifier::Kind::AuthorityPlane)
        {
            for set in [AUTHORITY_TOKENS, AUTHORITY_TRUST] {
                let ring = permguard_host_core::rings::in_space(authority.plane_id(), set.as_str());
                permguard_offline::factories::plane_ring_for(
                    &config,
                    &opener,
                    ring,
                    set,
                    RingCustody::Tokens,
                )
                .expect("the ring")
                .maintain_now()
                .expect("its first key");
            }
        }
        spaces
    }

    /// The Host the identity the database holds names.
    fn host_id(&self) -> String {
        let (_, shared) = self.backend();
        permguard_host::identity::provisioned_in(shared.identity.as_ref(), &shared.home)
            .expect("read")
            .expect("provisioned")
            .host_id
            .hyphenated()
    }

    /// The registry the database holds now.
    fn registry(&self) -> Spaces {
        permguard_host_postgres::host_state::SharedSpaces::read(&self.schema.database)
            .expect("the registry reads")
    }

    fn marker(&self) -> Option<permguard_host::restore::Marker> {
        use permguard_host::restore::RestoreStore as _;
        permguard_host_postgres::host_state::SharedRestore::new(
            self.schema.database.as_ref().clone(),
            "test",
        )
        .load()
        .expect("the marker reads")
    }

    /// The boot id of the last start the identity recorded.
    fn last_start(&self) -> [u8; 16] {
        let bytes = permguard_host_postgres::identity::PostgresIdentity::new(
            self.schema.database.as_ref().clone(),
        )
        .last_start()
        .expect("read")
        .expect("a start recorded");
        permguard_host_core::records::Boot::decode(&bytes)
            .expect("a boot")
            .boot_id
    }

    /// Takes `n` numbers of `space`'s `security_seq`, each in an operation of its own.
    fn number(&self, space: PlaneId, n: usize) {
        use permguard_host::operations::journal::Initiator;
        use permguard_host::operations::mutation::{Applied, Begin, Failure};

        let (_, shared) = self.backend();
        let engine = shared
            .offline_engine(permguard_host::membership::registry(), "test")
            .expect("the engine");
        for _ in 0..n {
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
                    |applying| {
                        engine
                            .security_seq(applying, &space)
                            .map_err(Failure::Refused)?
                            .expect("numbered");
                        Ok(Applied {
                            revision: 1,
                            target: None,
                            value: (),
                        })
                    },
                )
                .expect("numbered");
        }
    }

    /// The Authority Plane's tokens of the space `space`.
    fn tokens(&self, space: PlaneId) -> Arc<dyn permguard_authority_plane::tokens::TokenStore> {
        let (_, shared) = self.backend();
        let stores = shared
            .handle::<permguard_authority_plane::plane::AuthorityStores>()
            .expect("the Authority Plane's stores");
        (stores.space)(space).expect("the space's stores").tokens
    }

    /// How many rows of `table` are keyed by a space other than the Host's own.
    fn rows_of_spaces(&self, table: &str) -> i64 {
        let statement = format!(
            "SELECT count(*) FROM {table} WHERE plane_id <> '\\x00000000000000000000000000000000'::bytea"
        );
        self.schema
            .database
            .write(|unit| Ok(unit.query_one(&statement, &[])?.get(0)))
            .expect("counted")
    }

    /// The columns of the whole database that name the space `plane_id` in some row, as
    /// `table.column`: by its plane id, or by a text that holds it, as a ring's name does.
    fn naming(&self, plane_id: PlaneId) -> Vec<String> {
        let text = format!("%{plane_id}%");
        self.schema
            .database
            .write(|unit| {
                let mut naming = Vec::new();
                for row in unit.query(
                    "SELECT c.table_name::text, c.column_name::text, c.data_type = 'bytea'
                     FROM information_schema.columns c
                     JOIN information_schema.tables t
                       ON t.table_schema = c.table_schema AND t.table_name = c.table_name
                     WHERE c.table_schema = current_schema() AND t.table_type = 'BASE TABLE'
                       AND c.data_type IN ('bytea', 'text')
                     ORDER BY 1, 2",
                    &[],
                )? {
                    let (table, column): (String, String) = (row.get(0), row.get(1));
                    let named = if row.get(2) {
                        unit.query_opt(
                            &format!("SELECT 1 FROM {table} WHERE {column} = $1 LIMIT 1"),
                            &[&plane_id.as_bytes().as_slice()],
                        )?
                    } else {
                        unit.query_opt(
                            &format!("SELECT 1 FROM {table} WHERE {column} LIKE $1 LIMIT 1"),
                            &[&text],
                        )?
                    };
                    if named.is_some() {
                        naming.push(format!("{table}.{column}"));
                    }
                }
                Ok(naming)
            })
            .expect("read")
    }

    /// The epoch the `tokens` key set of the Authority Plane's space `plane_id` is published at.
    fn epoch_of_tokens(&self, plane_id: PlaneId) -> u64 {
        use permguard_host::keys::ring::store::RingStore as _;

        let ring = permguard_host_core::rings::in_space(
            plane_id,
            permguard_host_core::rings::AUTHORITY_TOKENS,
        );
        let ring = permguard_host_postgres::ring::PostgresRing::new(
            self.schema.database.as_ref().clone(),
            ring,
        );
        let last = ring.entries().expect("read").pop().expect("a key");
        permguard_host::keys::record::Entry::decode(last)
            .expect("an entry")
            .epoch
    }

    /// Publishes the Identity Sources of the Authority Plane's space `plane_id` at `revision`.
    fn publish(&self, plane_id: PlaneId, revision: u64) {
        let (_, shared) = self.backend();
        let stores = shared
            .handle::<permguard_authority_plane::plane::AuthorityStores>()
            .expect("the Authority Plane's stores");
        (stores.space)(plane_id)
            .expect("the space's stores")
            .published
            .change(
                None,
                vec![permguard_authority_plane::state::Written::put(
                    permguard_authority_plane::authority::Published {
                        revision,
                        issued_at: 1,
                        compact: "signed".to_owned(),
                    },
                )],
                "test",
                1,
            )
            .expect("published");
    }

    /// Whether the bucket holds the object `key`.
    fn holds(&self, key: &str) -> bool {
        self.bucket
            .list("")
            .expect("listed")
            .iter()
            .any(|object| object.key == key)
    }

    /// Sets the Host's lease as another holder took it since: what an instance's start does.
    fn lease_taken_since(&self) {
        self.schema
            .database
            .write(|unit| {
                unit.execute(
                    "UPDATE permguard_leases SET holder = 'instance-b', generation = generation + 1
                     WHERE name = $1",
                    &[&permguard_host_postgres::host_state::HOST_LEASE],
                )
            })
            .expect("taken");
    }

    /// The generation of the Host's lease, raised by each holder that takes it.
    fn lease_generation(&self) -> Option<i64> {
        self.schema
            .database
            .write(|unit| {
                Ok(unit
                    .query_opt(
                        "SELECT generation FROM permguard_leases WHERE name = $1",
                        &[&permguard_host_postgres::host_state::HOST_LEASE],
                    )?
                    .map(|row| row.get(0)))
            })
            .expect("read")
    }

    /// Whether an instance takes the Host's lease now.
    fn lease_free(&self) -> bool {
        let taken = permguard_postgres::lease::acquire(
            &self.schema.database,
            permguard_host_postgres::host_state::HOST_LEASE,
            "instance-c",
            Duration::from_secs(30),
        )
        .expect("answered");
        if let Some(lease) = &taken {
            permguard_postgres::lease::release(&self.schema.database, lease).expect("released");
        }
        taken.is_some()
    }
}

impl Drop for Snapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn plane(spaces: &Spaces, text: &str) -> PlaneId {
    spaces.of(&identifier(text)).expect("held").plane_id()
}

/// SEC-007 and SEC-042 on `postgresql-s3` (Restore and clone; One semantics on both backends): a
/// `dr` keeps every space and its identifier; the `authority.tokens` keys are revoked and the
/// Authority Plane's status lists retired, so no token issued before verifies and no entry is
/// drawn twice; the marker leaves the Authority and Control Planes awaiting `restore reconcile`
/// after the last number the database holds of each, never the Data Plane; the Host's lease is
/// free again after the run, and the plan is spent.
#[test]
fn sec_007_a_dr_keeps_every_space_and_leaves_the_authority_and_control_planes_awaiting_reconcile_on_postgresql_and_s3()
 {
    let test = "sec_007_a_dr_keeps_every_space_and_leaves_the_authority_and_control_planes_awaiting_reconcile_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    let spaces = snapshot.start(&[AUTHORITY, CONTROL, DATA]);
    snapshot.number(plane(&spaces, CONTROL), 2);
    snapshot
        .tokens(plane(&spaces, AUTHORITY))
        .issue(
            permguard_authority_plane::tokens::TokenDraft {
                details: vec![permguard_core::authz::AuthorizationDetail {
                    actions: std::iter::once("policy.mirror".to_owned()).collect(),
                    selector: permguard_core::authz::Selector::parse("plane/control/*")
                        .expect("a selector"),
                }],
                expires_at: 4_000_000_000,
                ..permguard_authority_plane::tokens::TokenDraft::to(
                    permguard_core::identifier::PermguardId::parse(DATA).expect("an identifier"),
                    permguard_core::identifier::PermguardId::parse(CONTROL).expect("an identifier"),
                )
            },
            1_800_000_000,
        )
        .expect("a token");
    let previous = snapshot.last_start();

    let plan = snapshot.dir.join("restore.plan");
    let planned = json(&snapshot.plan("dr", &plan));
    assert_eq!(
        planned["spaces"].as_array().map(Vec::len),
        Some(3),
        "{planned}"
    );
    assert_eq!(planned["previous_boot_id"], hex(&previous), "{planned}");
    assert!(planned["deployment"].is_string(), "{planned}");
    assert!(planned.get("volume_id").is_none(), "{planned}");
    assert!(
        !snapshot.lease_free(),
        "the plan holds the Host's lease to the run"
    );
    let planned_start = snapshot.last_start();
    assert_ne!(
        planned_start, previous,
        "the plan's open recorded its own start"
    );

    let restored = json(&snapshot.restore("dr", &plan));
    assert_eq!(restored["status_lists_retired"], 1, "{restored}");
    assert!(
        !restored["token_keys_revoked"]
            .as_array()
            .expect("the keys revoked")
            .is_empty(),
        "{restored}"
    );
    assert_eq!(
        restored["awaiting_reconcile"].as_array().map(Vec::len),
        Some(2),
        "{restored}"
    );
    let registry = snapshot.registry();
    assert!(registry.iter().eq(spaces.iter()), "every space kept");
    // D-060: what the Authority Plane publishes goes on above the instant of the restore, both key
    // sets with a key made now.
    assert_eq!(
        restored["trust_keys_revoked"].as_array().map(Vec::len),
        Some(1),
        "{restored}"
    );
    let instant = restored["published_above"].as_u64().expect("an instant");
    let names = ["authority.tokens", "authority.trust", "identity-sources"];
    assert!(
        registry
            .floors()
            .iter()
            .eq(names.map(|name| (name, instant)))
    );
    let published = permguard_host_postgres::ring::published_in(
        &snapshot.schema.database,
        plane(&spaces, AUTHORITY),
    )
    .expect("read");
    for set in &names[..2] {
        assert_eq!(published.of(set), instant + 1, "{set}");
    }
    let marker = snapshot.marker().expect("recorded");
    assert_eq!(marker.mode, permguard_host::restore::Mode::Dr);
    assert_eq!(
        marker.generation,
        planned["generation"].as_u64().expect("a generation")
    );
    assert_eq!(marker.previous_boot_id, previous);
    let mut awaiting: Vec<_> = marker
        .awaiting
        .iter()
        .map(|space| (space.plane_id, space.last))
        .collect();
    awaiting.sort();
    // The Host's own space too, whose records reconcile replays; no Plane of it waits.
    let mut expected = vec![
        (plane(&spaces, AUTHORITY), None),
        (
            plane(&spaces, CONTROL),
            permguard_core::security::SecuritySeq::new(0, 2),
        ),
        (PlaneId::HOST, None),
    ];
    expected.sort();
    assert_eq!(awaiting, expected);
    assert!(
        !marker.awaits(plane(&spaces, DATA)),
        "a Data Plane awaits nothing"
    );
    assert!(
        snapshot
            .tokens(plane(&spaces, AUTHORITY))
            .list_ids()
            .expect("read")
            .is_empty(),
        "no list of the snapshot is drawn from again"
    );
    assert_eq!(
        snapshot.last_start(),
        planned_start,
        "a run is no incarnation: the plan's start stays the last"
    );
    assert!(snapshot.lease_free(), "the run released the Host's lease");

    // The plan is spent, and the Host restored under its fence.
    let again = snapshot.restore("dr", &plan);
    assert!(!again.status.success());
}

/// SEC-042 and SEC-010 on `postgresql-s3` (CL Storage backends: "reconciliation on these backends
/// as on a volume"; D-WP85-24): `restore reconcile --server-config` runs on the shared Host under
/// the Host's lease, released at its end. With no Audit Plane to read the trails at, nothing is
/// proved: every space stays awaiting, `recovery_uncertain`; the operator's confirmation settles
/// each as `risk_accepted`, never as reconciled, its next epoch opened on the space's row.
#[test]
fn sec_042_restore_reconcile_runs_on_postgresql_and_s3_under_the_hosts_lease() {
    let test = "sec_042_restore_reconcile_runs_on_postgresql_and_s3_under_the_hosts_lease";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    let spaces = snapshot.start(&[AUTHORITY, CONTROL, DATA]);
    let control = plane(&spaces, CONTROL);
    snapshot.number(control, 2);
    let plan = snapshot.dir.join("restore.plan");
    json(&snapshot.plan("dr", &plan));
    json(&snapshot.restore("dr", &plan));

    let uncertain = snapshot.run(&["restore", "reconcile"]);
    assert!(!uncertain.status.success(), "nothing is proved");
    let said = stderr(&uncertain);
    assert!(
        said.contains("restore_not_reconciled") && said.contains("recovery_uncertain"),
        "{said}"
    );
    assert!(
        snapshot.lease_free(),
        "the reconcile released the Host's lease"
    );
    let marker = snapshot.marker().expect("recorded");
    assert!(marker.awaits(control) && marker.awaits(plane(&spaces, AUTHORITY)));

    let accepted = json(&snapshot.run(&[
        "restore",
        "reconcile",
        "--accept-risk",
        "no Audit Plane in this test",
        "--operator",
        "mario",
    ]));
    let states: Vec<&str> = accepted
        .as_array()
        .expect("a report a space")
        .iter()
        .filter_map(|space| space["state"].as_str())
        .collect();
    // The Authority and Control Planes, and the Host's own space.
    assert_eq!(
        states,
        ["risk_accepted", "risk_accepted", "risk_accepted"],
        "{accepted}"
    );
    let marker = snapshot.marker().expect("recorded");
    let settled = marker.settled(control).expect("the Control Plane settled");
    assert_eq!(settled.settlement.as_str(), "risk_accepted");
    assert_eq!(settled.by, "mario");
    assert_eq!(
        settled.watermark,
        permguard_core::security::SecuritySeq::new(1, 1),
        "the next epoch opened at 1"
    );
    assert!(!marker.awaits(control));
    assert!(
        snapshot.lease_free(),
        "the reconcile released the Host's lease"
    );
    // Settled: run again, nothing awaits.
    json(&snapshot.run(&["restore", "reconcile"]));
}

/// A restore and a reconcile cover every space of the Host: with a configuration that leaves out
/// the Plane of one the database keeps, neither opens its stores, so both are refused as usage,
/// naming the space and the setting, before anything is written and with the lease never taken: its
/// generation, which fences who held it before, is as it was.
#[test]
fn a_restore_is_refused_a_space_of_a_plane_not_served_on_postgresql_and_s3() {
    let test = "a_restore_is_refused_a_space_of_a_plane_not_served_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    let spaces = snapshot.start(&[AUTHORITY, CONTROL, DATA]);
    let full = std::fs::read_to_string(&snapshot.config).expect("the configuration");
    let control_alone = full.replace(
        "planes: [authority, control, audit, inventory]",
        "planes: [control]",
    );
    assert_ne!(full, control_alone);
    let refused = |args: &[&str]| {
        let generation = snapshot.lease_generation();
        let output = snapshot.run(args);
        let said = stderr(&output);
        assert_eq!(output.status.code(), Some(64), "{said}");
        assert!(
            said.contains(AUTHORITY)
                && said.contains("`authority` in `runtime.planes`")
                && said.contains("`permguard host spaces remove --server-config <file> --space "),
            "{said}"
        );
        assert_eq!(snapshot.lease_generation(), generation, "{args:?}");
        assert!(snapshot.lease_free(), "the lease is free");
    };
    let plan = snapshot.dir.join("restore.plan");

    std::fs::write(&snapshot.config, &control_alone).expect("the configuration writes");
    let path = plan.to_str().expect("utf-8");
    refused(&[
        "restore", "plan", "--mode", "dr", "--reason", "a drill", "--out", path,
    ]);
    assert!(!plan.exists(), "nothing is planned");
    assert_eq!(snapshot.marker(), None);

    std::fs::write(&snapshot.config, &full).expect("the configuration writes");
    json(&snapshot.plan("dr", &plan));
    std::fs::write(&snapshot.config, &control_alone).expect("the configuration writes");
    let generation = snapshot.lease_generation();
    let run = snapshot.restore("dr", &plan);
    assert_eq!(run.status.code(), Some(64), "{}", stderr(&run));
    assert!(stderr(&run).contains(AUTHORITY), "{}", stderr(&run));
    assert_eq!(snapshot.lease_generation(), generation, "the plan's fence");
    assert_eq!(snapshot.marker(), None, "nothing is restored");

    std::fs::write(&snapshot.config, &full).expect("the configuration writes");
    json(&snapshot.restore("dr", &plan));
    let marker = snapshot.marker().expect("recorded");
    std::fs::write(&snapshot.config, &control_alone).expect("the configuration writes");
    let started = snapshot.last_start();
    refused(&[
        "restore",
        "reconcile",
        "--accept-risk",
        "no Audit Plane in this test",
        "--operator",
        "mario",
    ]);
    assert_eq!(snapshot.marker(), Some(marker), "nothing is settled");
    assert_eq!(snapshot.last_start(), started);
    assert!(
        snapshot.registry().iter().eq(spaces.iter()),
        "every space kept"
    );
}

/// Under `auto`, which brings the tables of what the configuration serves to this build's as it
/// connects, the refusal comes first: the registry is read before any table is made, so the
/// database gains none of a Plane it kept nothing of.
#[test]
fn a_restore_refused_a_space_makes_no_table_first_on_postgresql_and_s3() {
    let test = "a_restore_refused_a_space_makes_no_table_first_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::serving(test, "authority") else {
        return;
    };
    let scopes = || {
        snapshot
            .schema
            .database
            .write(|unit| {
                Ok(unit
                    .query(
                        "SELECT DISTINCT scope FROM schema_migrations ORDER BY 1",
                        &[],
                    )?
                    .iter()
                    .map(|row| row.get(0))
                    .collect::<Vec<String>>())
            })
            .expect("read")
    };
    snapshot.start(&[AUTHORITY]);
    let made = scopes();
    assert!(!made.contains(&"control".to_owned()), "{made:?}");

    let authority = std::fs::read_to_string(&snapshot.config).expect("the configuration");
    let control = authority.replace("planes: [authority]", "planes: [control]");
    assert_ne!(authority, control);
    std::fs::write(&snapshot.config, control).expect("the configuration writes");
    let (plan, unread) = (
        snapshot.dir.join("restore.plan"),
        snapshot.dir.join("unread"),
    );
    std::fs::write(&unread, "unread").expect("a file");
    let (plan, unread) = (
        plan.to_str().expect("utf-8"),
        unread.to_str().expect("utf-8"),
    );
    for args in [
        &[
            "restore", "plan", "--mode", "dr", "--reason", "a drill", "--out", plan,
        ][..],
        &["restore", "run", "--mode", "dr", "--confirm-file", unread][..],
        &["restore", "reconcile"][..],
    ] {
        let refused = snapshot.run(args);
        let said = stderr(&refused);
        assert_eq!(refused.status.code(), Some(64), "{args:?}: {said}");
        assert!(said.contains(AUTHORITY), "{args:?}: {said}");
        assert_eq!(scopes(), made, "{args:?}");
    }
}

/// A name of `runtime.planes` this command line does not know is in the answer of every offline
/// command that reads them on a backend, and refuses none: another product's Plane is legitimate.
#[test]
fn every_answer_names_the_planes_not_known_on_postgresql_and_s3() {
    let test = "every_answer_names_the_planes_not_known_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    let spaces = snapshot.start(&[AUTHORITY, CONTROL, DATA]);
    let data = plane(&spaces, DATA).to_string();
    let credential = credential::section_of(AUTHORITY, &snapshot.dir);
    let anchor = std::fs::read_to_string(snapshot.dir.join("ca.pem")).expect("the CA");
    let anchor = serde_json::to_string(&anchor).expect("a JSON string");
    let administrator = "permguard://cluster.local/global/local-region/platform/identity-pool/\
                         default/identity/mario";
    let bundle = snapshot.dir.join("bundle.yaml");
    std::fs::write(
        &bundle,
        format!(
            "version: 1\ntenant: platform\nidentity_sources:\n  - name: people\n    \
             type: administration\n    kind: x509\n    anchor: {{ pem: {anchor} }}\n\
             identities:\n  - name: mario\n    type: administration\n    \
             identifier: {administrator}\n    subject: {administrator}\n    \
             sources: [people]\n    permissions:\n      - resource: {AUTHORITY}\n        \
             assignments: [\"authority-admin@plane/authority\"]\n"
        ),
    )
    .expect("the bundle");
    let (copy, plan) = (
        snapshot.dir.join("trails"),
        snapshot.dir.join("restore.plan"),
    );
    let [bundle, copy, plan] = [&bundle, &copy, &plan].map(|path| path.to_str().expect("utf-8"));
    let fingerprint = "ab".repeat(32);
    let commands = [
        &["host", "identity", "provision", "--if-missing"][..],
        &["host", "grants", "bootstrap", "--fingerprint", &fingerprint][..],
        &["authority", "bootstrap", "--file", bundle][..],
        &["host", "audit", "copy", "--out", copy][..],
        &["evidence", "rotate-cursor-root", "--store", "decisions"][..],
        &[
            "host",
            "spaces",
            "remove",
            "--space",
            &data,
            "--confirm",
            DATA,
        ][..],
        &["database", "status"][..],
        &["database", "migrate", "--no-backup"][..],
        &[
            "restore", "plan", "--mode", "dr", "--reason", "a drill", "--out", plan,
        ][..],
        &["restore", "run", "--mode", "dr", "--confirm-file", plan][..],
    ];

    let known = std::fs::read_to_string(&snapshot.config).expect("the configuration");
    let known = known.replace(
        "authorityPlane:\n",
        &format!("authorityPlane:\n{credential}"),
    );
    let others = known.replace("planes: [authority,", "planes: [contrl, edge, authority,");
    assert_ne!(known, others);
    std::fs::write(&snapshot.config, others).expect("the configuration writes");
    for args in commands {
        let answer = json(&snapshot.run(args));
        assert_eq!(
            answer["planes_not_known"],
            serde_json::json!(["contrl", "edge"]),
            "{args:?}: {answer}"
        );
    }
    std::fs::write(&snapshot.config, known).expect("the configuration writes");
    let answer = json(&snapshot.run(commands[0]));
    assert!(answer.get("planes_not_known").is_none(), "{answer}");
}

/// SEC-027 on `postgresql-s3` (Restore and clone: a snapshot taken after a settlement carries the
/// record it judged): the database holds the marker of the restore before, so a later `dr` leaves
/// each space awaiting with what was judged of its trails then, and names the Audit Plane the
/// snapshot's platform record held as active.
#[test]
fn sec_027_a_dr_carries_what_the_settlement_before_it_judged_on_postgresql_and_s3() {
    use permguard_host::platform::PlatformStore as _;
    use permguard_host::restore::RestoreStore as _;

    let test = "sec_027_a_dr_carries_what_the_settlement_before_it_judged_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    let spaces = snapshot.start(&[CONTROL]);
    let control = plane(&spaces, CONTROL);
    let platform = permguard_host::platform::testing::record("https://localhost:9444")
        .expect("a platform record");
    let database = snapshot.schema.database.as_ref().clone();
    permguard_host_postgres::host_state::SharedPlatform::new(database.clone(), "test")
        .store(&platform)
        .expect("the platform record kept");
    let dr = |plan: &str| {
        let plan = snapshot.dir.join(plan);
        json(&snapshot.plan("dr", &plan));
        json(&snapshot.restore("dr", &plan));
        snapshot.marker().expect("recorded")
    };
    let first = dr("first.plan");
    assert_eq!(
        first.audit_plane.as_ref(),
        Some(&platform.audit().identifier)
    );
    json(&snapshot.run(&[
        "restore",
        "reconcile",
        "--accept-risk",
        "no Audit Plane in this test",
        "--operator",
        "mario",
    ]));

    // What a settlement records of a trail the Audit Plane showed it.
    let judged = permguard_host::restore::reconcile::Judged {
        place: (7, permguard_objects::digest::Digest::compute(b"judged")),
        audit_plane: platform.audit().identifier.to_string(),
    };
    let mut settled = snapshot.marker().expect("recorded");
    settled
        .settled
        .iter_mut()
        .find(|space| space.plane_id == control)
        .expect("the Control Plane settled")
        .judged
        .insert("security:zone/z".to_owned(), judged.clone());
    permguard_host_postgres::host_state::SharedRestore::new(database, "test")
        .store(&settled)
        .expect("the marker kept");

    let second = dr("second.plan");
    let awaiting = second
        .awaiting
        .iter()
        .find(|space| space.plane_id == control)
        .expect("the Control Plane awaits");
    let known = awaiting
        .trails
        .iter()
        .flatten()
        .find(|known| known.name == "security:zone/z")
        .expect("the trail judged is known");
    assert_eq!(known.judged, Some(judged));
}

/// SEC-007 on `postgresql-s3` (Restore and clone: `clone` starts no copied space): a clone is a new
/// Host, its identity reset; every row keyed by a copied space and its objects in the bucket are
/// retired, the registry emptied with them, while the Host's own rows and objects stay; a start
/// after it registers its Planes in new spaces under new plane ids.
#[test]
fn sec_007_a_clone_retires_every_copied_space_on_postgresql_and_s3() {
    use permguard_host::membership::task::{Live, SessionStore as _};

    let test = "sec_007_a_clone_retires_every_copied_space_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    let spaces = snapshot.start(&[AUTHORITY, CONTROL, DATA]);
    let (authority, control) = (plane(&spaces, AUTHORITY), plane(&spaces, CONTROL));
    let held = snapshot.naming(authority);
    for column in KEYS_OF_A_SPACE {
        assert!(held.iter().any(|named| named == column), "{held:?}");
    }
    let floors = || {
        snapshot
            .schema
            .database
            .write(|unit| {
                unit.query_one("SELECT count(*) FROM permguard_floors", &[])
                    .map(|row| row.get::<_, i64>(0))
            })
            .expect("counted")
    };
    snapshot
        .schema
        .database
        .write(|unit| {
            unit.execute(
                "INSERT INTO permguard_floors VALUES ('authority.tokens', 5)",
                &[],
            )
        })
        .expect("held of a space removed before");
    snapshot.number(control, 1);
    let copied = format!("{control}/tenants/platform/zones/z/objects/ab");
    snapshot
        .bucket
        .put_new(&copied, b"a copied object")
        .expect("written");
    // A task session the copied Host had open, as its coordinating space keeps it.
    permguard_membership_postgres::sessions::PostgresSessions::new(
        snapshot.schema.database.as_ref().clone(),
        control,
    )
    .open(
        &[5; 16],
        &Live {
            task_id: "policy".to_owned(),
            epoch: 1,
            member_plane_id: [7; 16],
            member_boot_id: [8; 16],
            coordinator_boot_id: [9; 16],
            opened_at: 1,
            expires_at: u64::from(u32::MAX),
        },
        1,
        1,
    )
    .expect("opened");
    assert_eq!(snapshot.rows_of_spaces("permguard_task_sessions"), 1);
    let host_object = "audit/trails/security/kept";
    snapshot
        .bucket
        .put_new(host_object, b"the Host's own")
        .expect("written");
    let old_host = snapshot.host_id();

    // The run opens the backend twice, and says once what it does not know.
    let text = std::fs::read_to_string(&snapshot.config).expect("the configuration");
    std::fs::write(
        &snapshot.config,
        text.replace("planes: [", "planes: [edge, "),
    )
    .expect("the configuration writes");
    let plan = snapshot.dir.join("restore.plan");
    json(&snapshot.plan("clone", &plan));
    let ran = snapshot.restore("clone", &plan);
    let restored = json(&ran);
    assert_eq!(restored["planes_not_known"], serde_json::json!(["edge"]));
    assert_eq!(stderr(&ran).matches("does not know").count(), 1);
    let mut retired: Vec<String> = restored["spaces_retired"]
        .as_array()
        .expect("the spaces retired")
        .iter()
        .map(|space| space.as_str().expect("text").to_owned())
        .collect();
    retired.sort();
    let mut expected: Vec<String> = spaces
        .iter()
        .map(|space| format!("{} {}", space.plane_id(), space.identifier()))
        .collect();
    expected.sort();
    assert_eq!(retired, expected);
    assert_ne!(
        restored["host_id"],
        old_host.as_str(),
        "a new Host: {restored}"
    );
    assert_ne!(
        snapshot.host_id(),
        old_host,
        "the backend holds the new identity"
    );
    assert!(snapshot.registry().is_empty(), "the registry is emptied");
    assert_eq!(floors(), 0, "what the other Host published is its own");
    for table in [
        "permguard_spaces",
        "permguard_security_seq",
        "permguard_task_sessions",
    ] {
        assert_eq!(snapshot.rows_of_spaces(table), 0, "{table}");
    }
    for space in spaces.iter() {
        assert_eq!(
            snapshot.naming(space.plane_id()),
            [""; 0],
            "nothing of {} is left, its keys first",
            space.identifier()
        );
    }
    let keys: Vec<String> = snapshot
        .bucket
        .list("")
        .expect("listed")
        .into_iter()
        .map(|object| object.key)
        .collect();
    assert!(!keys.contains(&copied), "{keys:?}");
    assert!(keys.contains(&host_object.to_owned()), "{keys:?}");
    let marker = snapshot.marker().expect("recorded");
    assert_eq!(marker.mode, permguard_host::restore::Mode::Clone);
    assert!(marker.awaiting.is_empty());

    let started = snapshot.start(&[CONTROL, DATA]);
    for space in started.iter() {
        assert!(
            spaces.get(space.plane_id()).is_none(),
            "{} starts in a new space",
            space.identifier()
        );
    }
}

/// D-1166 and SEC-042 on `postgresql-s3` (Restore and clone: `clone` starts no copied space): a
/// `clone` run aborted once its receipt is spent, at each operation it commits, leaves a backend no
/// instance starts on and no other plan runs on; the same receipt completes it, from the step it
/// reached, under the holding the plan bound: one clone, every copied space retired, the snapshot's
/// identity reset once.
#[test]
fn d_1166_a_clone_stopped_after_its_receipt_is_spent_is_completed_by_it_on_postgresql_and_s3() {
    let mut crashed = 0;
    for hit in 1..=8 {
        let test = format!("d_1166_a_clone_stopped_{hit}");
        let Some(snapshot) = Snapshot::new(&test) else {
            return;
        };
        let spaces = snapshot.start(&[CONTROL, DATA]);
        let old_host = snapshot.host_id();
        let plan = snapshot.dir.join("restore.plan");
        let planned = json(&snapshot.plan("clone", &plan));
        let stopped = snapshot
            .runner(&[
                "restore",
                "run",
                "--mode",
                "clone",
                "--confirm-file",
                plan.to_str().expect("utf-8"),
            ])
            .env(
                permguard_host_core::storage::crash::CRASH_AT,
                "postgres.mutation.committed",
            )
            .env(
                permguard_host_core::storage::crash::CRASH_HIT,
                hit.to_string(),
            )
            .output()
            .expect("the binary runs");
        if !aborted(stopped.status) {
            json(&stopped);
            break;
        }
        crashed += 1;
        let at = format!("operation {hit}");
        let (_, shared) = snapshot.backend();
        let under_way = permguard_host::restore::under_way(shared.restore.as_ref()).expect("reads");
        let resumed = under_way.is_some();
        if let Some(spent) = under_way {
            let refused = permguard_host::restore::refused_start(shared.restore.as_ref())
                .expect("reads")
                .unwrap_or_else(|| panic!("{at}: no instance starts"));
            assert!(
                refused.contains("`restore run --mode clone`"),
                "{at}: {refused}"
            );
            drop(shared);
            let other = snapshot.dir.join("dr.plan");
            let said = stderr(&snapshot.plan("dr", &other));
            assert!(
                said.contains("only `restore run --mode clone`"),
                "{at}: {said}"
            );
            let said = stderr(&snapshot.restore("dr", &plan));
            assert!(
                said.contains("only `restore run --mode clone`"),
                "{at}: {said}"
            );

            let resumed = json(&snapshot.restore("clone", &plan));
            assert_eq!(
                resumed["resumed_after"].as_str(),
                Some(spent.step.as_str()),
                "{at}: {resumed}"
            );
            assert_eq!(resumed["plan_id"], planned["plan_id"], "{at}");
        } else {
            // Stopped once its marker committed: the run is done, and runs nothing more.
            drop(shared);
            let said = stderr(&snapshot.restore("clone", &plan));
            assert!(said.contains("this plan was already run"), "{at}: {said}");
        }
        let marker = snapshot.marker().expect("recorded");
        assert_eq!(marker.mode, permguard_host::restore::Mode::Clone, "{at}");
        assert_eq!(
            hex(&marker.plan_id),
            planned["plan_id"].as_str().expect("an id"),
            "{at}"
        );
        assert!(snapshot.registry().is_empty(), "{at}: the registry");
        assert_eq!(snapshot.rows_of_spaces("permguard_spaces"), 0, "{at}");
        assert_ne!(snapshot.host_id(), old_host, "{at}: a new Host");
        let (_, shared) = snapshot.backend();
        assert_eq!(
            permguard_host::restore::refused_start(shared.restore.as_ref()).expect("reads"),
            None,
            "{at}: served"
        );
        drop(shared);
        // A run stopped after its marker keeps its holding of the Host's lease until it expires,
        // as any run a crash stopped: an instance starts then. The resumed run released it.
        if resumed {
            let started = snapshot.start(&[CONTROL, DATA]);
            for space in started.iter() {
                assert!(spaces.get(space.plane_id()).is_none(), "{at}: a new space");
            }
        }
    }
    assert!(crashed >= 5, "only {crashed} operations of the run crashed");
}

/// SEC-007 on `postgresql-s3` (Restore and clone: a copy never takes over by itself): a plan is
/// refused while an instance holds the Host's lease, writing nothing, its start record left as it
/// was; a run is refused when an instance started since the plan, and when one held the lease
/// since; no marker is written by any of them.
#[test]
fn sec_007_a_restore_runs_only_with_every_instance_stopped_on_postgresql_and_s3() {
    let test = "sec_007_a_restore_runs_only_with_every_instance_stopped_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    snapshot.start(&[CONTROL]);
    let plan = snapshot.dir.join("restore.plan");

    let running = permguard_postgres::lease::acquire(
        &snapshot.schema.database,
        permguard_host_postgres::host_state::HOST_LEASE,
        "instance-a",
        Duration::from_secs(600),
    )
    .expect("answered")
    .expect("an instance holds the lease");
    let before = snapshot.last_start();
    let refused = snapshot.plan("dr", &plan);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("lease"), "{}", stderr(&refused));
    assert!(!plan.exists());
    assert_eq!(snapshot.last_start(), before, "nothing was opened");
    permguard_postgres::lease::release(&snapshot.schema.database, &running).expect("stopped");

    // An instance started since the plan.
    json(&snapshot.plan("dr", &plan));
    snapshot.start(&[CONTROL]);
    let refused = snapshot.restore("dr", &plan);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("since the plan"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(snapshot.marker(), None);

    // An instance held the lease since the plan.
    std::fs::remove_file(&plan).expect("removed");
    json(&snapshot.plan("dr", &plan));
    snapshot.lease_taken_since();
    let refused = snapshot.restore("dr", &plan);
    assert!(!refused.status.success());
    assert!(stderr(&refused).contains("lease"), "{}", stderr(&refused));
    assert_eq!(snapshot.marker(), None);
}

/// Restore and clone on `postgresql-s3`: a `forensic` restore records its marker, which a start
/// reads and refuses; no later restore but a forensic one is planned.
#[test]
fn a_forensic_restore_is_never_made_servable_on_postgresql_and_s3() {
    let test = "a_forensic_restore_is_never_made_servable_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    snapshot.start(&[CONTROL]);
    let plan = snapshot.dir.join("restore.plan");
    json(&snapshot.plan("forensic", &plan));
    json(&snapshot.restore("forensic", &plan));
    let marker = snapshot.marker().expect("recorded");
    assert_eq!(marker.mode, permguard_host::restore::Mode::Forensic);
    assert!(marker.awaiting.is_empty());

    let again = snapshot.dir.join("again.plan");
    let refused = snapshot.plan("dr", &again);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("restored for forensics"),
        "{}",
        stderr(&refused)
    );
    assert!(!again.exists());
    assert!(
        snapshot.lease_free(),
        "a refused plan leaves the lease free"
    );

    // No offline command writes the Host it restored.
    let refused = snapshot.run(&[
        "host",
        "grants",
        "bootstrap",
        "--fingerprint",
        &"ab".repeat(32),
    ]);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("restored for forensics"),
        "{}",
        stderr(&refused)
    );
}

/// Restore and clone on `postgresql-s3` (the scan covers every space and its tenants): a row of a
/// tenant's data keyed by a text that names no tenant refuses the plan before anything is written.
#[test]
fn a_damaged_shared_layout_is_not_restored_on_postgresql_and_s3() {
    let test = "a_damaged_shared_layout_is_not_restored_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    let spaces = snapshot.start(&[CONTROL]);
    let control = plane(&spaces, CONTROL);
    snapshot
        .schema
        .database
        .write(|unit| {
            unit.execute(
                "INSERT INTO permguard_fences (plane_id, tenant, generation, record)
                 VALUES ($1, 'nobody', 0, '{}')",
                &[&control.as_bytes().as_slice()],
            )
        })
        .expect("written");
    let plan = snapshot.dir.join("restore.plan");
    let refused = snapshot.plan("dr", &plan);
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("names no tenant"),
        "{}",
        stderr(&refused)
    );
    assert!(!plan.exists());
    assert!(
        snapshot.lease_free(),
        "a refused plan leaves the lease free"
    );
}

/// D-884 on `postgresql-s3` (Configuration and runtime state: `permguard host spaces remove`):
/// refused while an instance holds the Host's lease, and without the space's identifier as its
/// confirmation; then every row keyed by the space, its registry row among them, and its objects
/// in the bucket go, the other spaces and the Host's own stay, and the removal is numbered in the
/// Host's own `security_seq`; a second removal finds no space.
#[test]
fn d_884_a_space_is_removed_offline_under_the_hosts_lease_on_postgresql_and_s3() {
    let test = "d_884_a_space_is_removed_offline_under_the_hosts_lease_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    let spaces = snapshot.start(&[CONTROL, DATA]);
    let (control, data) = (plane(&spaces, CONTROL), plane(&spaces, DATA));
    snapshot.number(data, 1);
    let removed_object = format!("{data}/tenants/platform/zones/z/mirror");
    let kept_object = format!("{control}/tenants/platform/zones/z/objects/ab");
    for key in [&removed_object, &kept_object] {
        snapshot.bucket.put_new(key, b"bytes").expect("written");
    }
    let data_text = data.to_string();
    let remove = |confirm: Option<&str>| {
        let mut args = vec!["host", "spaces", "remove", "--space", data_text.as_str()];
        if let Some(confirm) = confirm {
            args.extend(["--confirm", confirm]);
        }
        snapshot.run(&args)
    };

    let running = permguard_postgres::lease::acquire(
        &snapshot.schema.database,
        permguard_host_postgres::host_state::HOST_LEASE,
        "instance-a",
        Duration::from_secs(600),
    )
    .expect("answered")
    .expect("an instance holds the lease");
    let refused = remove(Some(DATA));
    assert_eq!(refused.status.code(), Some(64), "{}", stderr(&refused));
    assert!(stderr(&refused).contains("lease"), "{}", stderr(&refused));
    permguard_postgres::lease::release(&snapshot.schema.database, &running).expect("stopped");

    for confirm in [None, Some(CONTROL)] {
        let refused = remove(confirm);
        assert_eq!(refused.status.code(), Some(64), "{}", stderr(&refused));
        assert!(stderr(&refused).contains(DATA), "{}", stderr(&refused));
    }
    assert!(
        snapshot.registry().get(data).is_some(),
        "nothing was removed"
    );
    let before = permguard_host_postgres::host_state::security_seqs(&snapshot.schema.database)
        .expect("read")
        .get(&PlaneId::HOST)
        .copied();

    let removed = json(&remove(Some(DATA)));
    assert_eq!(removed["plane_id"], data_text.as_str(), "{removed}");
    assert_eq!(removed["identifier"], DATA, "{removed}");
    let registry = snapshot.registry();
    assert!(registry.get(data).is_none(), "out of the registry");
    assert!(registry.get(control).is_some(), "the other space stays");
    let keyed = |plane: PlaneId| -> i64 {
        snapshot
            .schema
            .database
            .write(|unit| {
                Ok(unit
                    .query_one(
                        "SELECT count(*) FROM permguard_security_seq WHERE plane_id = $1",
                        &[&plane.as_bytes().as_slice()],
                    )?
                    .get(0))
            })
            .expect("counted")
    };
    assert_eq!(keyed(data), 0, "its rows are gone");
    let keys: Vec<String> = snapshot
        .bucket
        .list("")
        .expect("listed")
        .into_iter()
        .map(|object| object.key)
        .collect();
    assert!(!keys.contains(&removed_object), "{keys:?}");
    assert!(keys.contains(&kept_object), "{keys:?}");
    let after = permguard_host_postgres::host_state::security_seqs(&snapshot.schema.database)
        .expect("read")
        .get(&PlaneId::HOST)
        .copied();
    assert!(
        after > before,
        "numbered in the Host's own space: {before:?} {after:?}"
    );

    let again = remove(Some(DATA));
    assert_eq!(again.status.code(), Some(64), "{}", stderr(&again));
    assert!(
        stderr(&again).contains("holds no space"),
        "{}",
        stderr(&again)
    );
}

/// The columns a space with a ring of its own is named by in the tables of its rings and of their
/// keys.
const KEYS_OF_A_SPACE: [&str; 5] = [
    "permguard_key_slots.scope",
    "permguard_ring_entries.ring",
    "permguard_ring_kept_bindings.ring",
    "permguard_ring_public_keys.ring",
    "permguard_ring_records.ring",
];

/// WP-10: a space removed leaves nothing of its own in the database, its private keys first: they
/// and its rings are keyed by their set's name, which holds the plane id, and by no plane id of
/// their own. What names it still is the operation that removed it. The keys of the other spaces
/// and the Host's stay.
#[test]
fn a_space_removed_leaves_no_key_behind_on_postgresql_and_s3() {
    let test = "a_space_removed_leaves_no_key_behind_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    let spaces = snapshot.start(&[AUTHORITY, CONTROL]);
    let (authority, control) = (plane(&spaces, AUTHORITY), plane(&spaces, CONTROL));
    let held = snapshot.naming(authority);
    for column in KEYS_OF_A_SPACE {
        assert!(held.iter().any(|named| named == column), "{held:?}");
    }
    let kept = snapshot.naming(control);
    let rings =
        || permguard_host_postgres::ring::held(&snapshot.schema.database).expect("the rings read");
    let of_the_host: Vec<String> = rings()
        .into_iter()
        .filter(|ring| permguard_host_core::rings::space_of(ring).is_none())
        .collect();
    assert!(!of_the_host.is_empty(), "the Host signs with a ring");

    let space = authority.to_string();
    json(&snapshot.run(&[
        "host",
        "spaces",
        "remove",
        "--space",
        &space,
        "--confirm",
        AUTHORITY,
    ]));
    assert_eq!(
        snapshot.naming(authority),
        ["permguard_mutations.target"],
        "rows are left"
    );
    assert_eq!(snapshot.naming(control), kept);
    assert_eq!(rings(), of_the_host);
}

/// D-039 on `postgresql-s3`: a space added after one was removed publishes its key sets above those
/// of the one removed, or every Host would refuse them, after one removal and after two.
#[test]
fn a_space_added_after_a_removal_publishes_above_the_one_removed_on_postgresql_and_s3() {
    let test = "a_space_added_after_a_removal_publishes_above_the_one_removed_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    for epoch in 1..=3 {
        let spaces = snapshot.start(&[AUTHORITY, CONTROL]);
        let authority = plane(&spaces, AUTHORITY);
        assert_eq!(snapshot.epoch_of_tokens(authority), epoch);
        // Each published fewer changes than the one before it: what is kept is the highest.
        snapshot.publish(authority, 40 - epoch);
        let space = authority.to_string();
        json(&snapshot.run(&[
            "host",
            "spaces",
            "remove",
            "--space",
            &space,
            "--confirm",
            AUTHORITY,
        ]));
        assert_eq!(
            snapshot.registry().floors().of("identity-sources"),
            39,
            "the revision of its Identity Sources is kept"
        );
    }
}

/// WP-10: the objects of a space removed go once its removal is committed, so a removal stopped
/// there leaves none that a row names and that is gone. The same command removes what is left and
/// says how many; of a space whose removal the Host never recorded, it removes nothing.
#[test]
fn a_removal_stopped_before_the_bucket_is_finished_by_the_same_command_on_postgresql_and_s3() {
    let test =
        "a_removal_stopped_before_the_bucket_is_finished_by_the_same_command_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    let spaces = snapshot.start(&[CONTROL, DATA]);
    let data = plane(&spaces, DATA);
    let objects = ["a", "b"].map(|zone| format!("{data}/tenants/platform/zones/{zone}/mirror"));
    let never_removed = format!(
        "{}/tenants/platform/zones/z/mirror",
        PlaneId::from_bytes([7; 16])
    );
    for key in objects.iter().chain([&never_removed]) {
        snapshot.bucket.put_new(key, b"bytes").expect("written");
    }
    let remove = |plane_id: PlaneId| {
        let plane_id = plane_id.to_string();
        snapshot.runner(&[
            "host",
            "spaces",
            "remove",
            "--space",
            &plane_id,
            "--confirm",
            DATA,
        ])
    };

    let stopped = remove(data)
        .env(
            permguard_host_core::storage::crash::CRASH_AT,
            "postgres.mutation.committed",
        )
        .output()
        .expect("the binary runs");
    assert!(aborted(stopped.status), "{}", stderr(&stopped));
    assert!(snapshot.registry().get(data).is_none(), "removed");
    for object in &objects {
        assert!(snapshot.holds(object), "{object}");
    }

    let finished = json(&remove(data).output().expect("the binary runs"));
    assert_eq!(
        finished["plane_id"],
        data.to_string().as_str(),
        "{finished}"
    );
    assert_eq!(finished["objects"], 2, "{finished}");
    assert_eq!(
        finished["identifier"],
        serde_json::Value::Null,
        "{finished}"
    );
    for object in &objects {
        assert!(!snapshot.holds(object), "{object}");
    }

    for nothing_to_finish in [data, PlaneId::from_bytes([7; 16])] {
        let refused = remove(nothing_to_finish).output().expect("the binary runs");
        assert_eq!(refused.status.code(), Some(64), "{}", stderr(&refused));
        assert!(
            stderr(&refused).contains("holds no space"),
            "{}",
            stderr(&refused)
        );
    }
    assert!(snapshot.holds(&never_removed), "left as it is");
}

/// SEC-044, D-048: an Authority Plane's space is removed in the turn of a change among the tokens.
/// The Host's lease is no instance's once it has started, so a token may be given still: the
/// removal waits for it, its space registered meanwhile, and is done once it has ended.
#[test]
fn sec_044_an_authority_planes_space_is_removed_after_the_tokens_under_way_on_postgresql_and_s3() {
    let test = "sec_044_an_authority_planes_space_is_removed_after_the_tokens_under_way_on_postgresql_and_s3";
    let Some(snapshot) = Snapshot::new(test) else {
        return;
    };
    let spaces = snapshot.start(&[AUTHORITY, CONTROL]);
    let authority = plane(&spaces, AUTHORITY);
    let database = &snapshot.schema.database;
    let waiting = || -> i64 {
        database
            .write(|unit| {
                Ok(unit
                    .query_one(
                        "SELECT count(*) FROM pg_locks
                         WHERE relation = to_regclass($1) AND NOT granted",
                        &[&permguard_authority_plane::issuing::TABLE],
                    )?
                    .get(0))
            })
            .expect("the locks read")
    };

    let token = database
        .begin_in_turn(permguard_authority_plane::issuing::ISSUE)
        .expect("a token's turn");
    let space = authority.to_string();
    let mut removal = snapshot
        .runner(&[
            "host",
            "spaces",
            "remove",
            "--space",
            &space,
            "--confirm",
            AUTHORITY,
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the binary runs");
    let started = std::time::Instant::now();
    while waiting() == 0 {
        let ended = removal.try_wait().expect("asked");
        assert!(ended.is_none(), "removed beside a token: {ended:?}");
        assert!(started.elapsed() < Duration::from_secs(60), "none waits");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(
        snapshot.registry().get(authority).is_some(),
        "nothing is removed before its turn"
    );
    token.commit().expect("the token is given");
    drop(token);

    let removed = json(&removal.wait_with_output().expect("ended"));
    assert_eq!(removed["identifier"], AUTHORITY, "{removed}");
    let registry = snapshot.registry();
    assert!(registry.get(authority).is_none(), "out of the registry");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether a child ended at its crash point: the abort the crash points call.
#[cfg(unix)]
fn aborted(status: std::process::ExitStatus) -> bool {
    use std::os::unix::process::ExitStatusExt as _;
    status.signal() == Some(6)
}

#[cfg(not(unix))]
fn aborted(status: std::process::ExitStatus) -> bool {
    // `abort` ends a Windows process with `STATUS_STACK_BUFFER_OVERRUN` (the `__fastfail` it
    // uses), or with exit code 3 where the C runtime's own `abort` runs.
    matches!(status.code(), Some(3) | Some(-1_073_740_791))
}
