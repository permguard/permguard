// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The backend opened at a start: for a Host whose Planes keep nothing on it, as a binary with no
//! Plane of Permguard's registers it, and for a binary that links more Planes than it serves.
//!
//! The tests need both servers, as `permguard_host_postgres::testing` and `permguard_s3::testing`
//! say, and are skipped without them.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use permguard_core::SecretError;
use permguard_core::config::{self, BuildSettings, Config, Layers};
use permguard_core::domains::{digest, protected};
use permguard_core::secrets::{Secret, SecretRef, SecretStore};
use permguard_database::{Migration, Schema};
use permguard_host::composition::{Backend, Opening, StreamOpening};
use permguard_host::identity::{Identity, Suite, directories};
use permguard_host::keys::FileKeyProvider;
use permguard_host::keys::ring::{Policy, Ring};
use permguard_host_postgres::testing::server;
use permguard_host_postgres_s3::{Handle, Owner, OwnerOf, Unpaused, never_dormant};
use permguard_postgres::testing::Scratch;
use permguard_stream::engine::consumer::store::ConsumerRuns;
use permguard_stream::engine::open::PlaneStreams;
use permguard_stream::engine::{Descriptor, RecordCodec, ResourceShape, Retention};

/// The database's password and the bucket's key, by name.
struct Named(Vec<(&'static str, Vec<u8>)>);

impl SecretStore for Named {
    fn name(&self) -> &'static str {
        "named"
    }

    fn resolve(&self, reference: &SecretRef) -> Result<Secret, SecretError> {
        self.0
            .iter()
            .find(|(name, _)| *name == reference.name())
            .map(|(_, value)| Secret::new(value.clone()))
            .ok_or_else(|| SecretError::NotFound {
                reference: reference.name().to_owned(),
            })
    }
}

/// A Host's configuration over a schema and a prefix of its own on the two servers, and the secrets
/// it names.
struct Deployment {
    scratch: Scratch,
    config: Config,
    secrets: Named,
}

impl Deployment {
    /// The owners whose tables the database records, in their order by name.
    fn recorded(&self) -> Vec<String> {
        self.scratch
            .database
            .write(|unit| {
                Ok(unit
                    .query(
                        "SELECT DISTINCT scope FROM schema_migrations ORDER BY scope",
                        &[],
                    )?
                    .iter()
                    .map(|row| row.get(0))
                    .collect())
            })
            .expect("read")
    }

    /// Whether the deployment's schema holds `table`.
    fn holds(&self, table: &str) -> bool {
        self.scratch
            .database
            .write(|unit| {
                Ok(unit
                    .query("SELECT to_regclass($1)::text", &[&table])?
                    .iter()
                    .any(|row| row.get::<_, Option<String>>(0).is_some()))
            })
            .expect("read")
    }
}

/// The deployment of `test`, serving the Planes `planes` names; `None` without the servers.
fn deployment(test: &str, planes: Option<&str>) -> Option<Deployment> {
    let (Some(server), Some(bucket)) = (
        server(test),
        permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled),
    ) else {
        return None;
    };
    let scratch = permguard_postgres::testing::scratch_with(&server, 2);
    let database =
        permguard_host_postgres::testing::config(&server, Some(scratch.schema.clone()), 2);
    let ca = std::env::var("PERMGUARD_TEST_S3_CA").ok();
    let scheme = if ca.is_some() { "https" } else { "http" };
    let mut settings = vec![
        (config::SETTING_DEVELOPMENT_MODE, "true".to_owned()),
        (config::SETTING_ASSURANCE_PROFILE, "development".to_owned()),
        (config::SETTING_STORAGE_BACKEND, "postgresql-s3".to_owned()),
        (
            config::SETTING_STORAGE_POSTGRESQL_HOST,
            database.host.clone(),
        ),
        (
            config::SETTING_STORAGE_POSTGRESQL_PORT,
            database.port.to_string(),
        ),
        (
            config::SETTING_STORAGE_POSTGRESQL_DATABASE,
            database.database.clone(),
        ),
        (
            config::SETTING_STORAGE_POSTGRESQL_USER,
            database.user.clone(),
        ),
        (
            config::SETTING_STORAGE_POSTGRESQL_PASSWORD_REF,
            "postgres-password".to_owned(),
        ),
        (
            config::SETTING_STORAGE_POSTGRESQL_SCHEMA,
            scratch.schema.clone(),
        ),
        (
            config::SETTING_STORAGE_POSTGRESQL_TLS,
            "disabled".to_owned(),
        ),
        (
            config::SETTING_STORAGE_S3_ENDPOINT,
            format!("{scheme}://{}:{}", bucket.host, bucket.port),
        ),
        (config::SETTING_STORAGE_S3_REGION, bucket.region.clone()),
        (config::SETTING_STORAGE_S3_BUCKET, bucket.bucket.clone()),
        (
            config::SETTING_STORAGE_S3_PREFIX,
            format!("open-{}-{}/", std::process::id(), scratch.schema),
        ),
        (
            config::SETTING_STORAGE_S3_ACCESS_KEY,
            bucket.access_key.clone(),
        ),
        (
            config::SETTING_STORAGE_S3_SECRET_REF,
            "s3-secret".to_owned(),
        ),
        (config::SETTING_STORAGE_S3_ENCRYPTION, "none".to_owned()),
    ];
    settings.extend(ca.map(|ca| (config::SETTING_STORAGE_S3_CA, ca)));
    settings.extend(planes.map(|planes| (config::SETTING_RUNTIME_PLANES, planes.to_owned())));
    let config = Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test"),
        [config::SETTING_RUNTIME_PLANES],
        Layers::new().with_file(
            settings
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect::<Vec<_>>(),
        ),
    )
    .expect("the settings read");
    let secrets = Named(vec![
        (
            "postgres-password",
            database.password.unwrap_or_default().into_bytes(),
        ),
        ("s3-secret", bucket.secret.as_bytes().to_vec()),
    ]);

    Some(Deployment {
        scratch,
        config,
        secrets,
    })
}

/// A Host alone opens the backend with its own tables and no other's: a start creates them, a
/// second one finds them, and the process is ready.
#[test]
fn a_host_alone_opens_the_backend_on_its_own_tables_on_postgresql_and_s3() {
    let Some(deployment) = deployment(
        "a_host_alone_opens_the_backend_on_its_own_tables_on_postgresql_and_s3",
        None,
    ) else {
        return;
    };
    let open = || permguard_host_postgres_s3::open(&deployment.config, Some(&deployment.secrets));

    let first = open().expect("opened");
    let again = open().expect("opened again");
    assert_eq!(first.home, again.home, "one deployment");
    (again.ready)().expect("the database and the bucket answer");

    assert_eq!(
        deployment.recorded(),
        [permguard_host_postgres::SCHEMA.scope]
    );
}

/// The store an owner of these tests brings, by the owner's name.
struct Brought(&'static str);

/// The owner named `$scope`: one table, `<scope>_kept`, and one store.
macro_rules! owner {
    ($scope:literal, $of:expr) => {
        Owner {
            of: $of,
            schema: Schema {
                scope: $scope,
                name: "",
                migrations: &[Migration {
                    version: 1,
                    name: "the first",
                    statements: concat!("CREATE TABLE ", $scope, "_kept (id bigint PRIMARY KEY);"),
                }],
            },
            stores: |_, _| vec![Arc::new(Brought($scope)) as Handle],
            import: None,
            unpaused: Unpaused::NONE,
        }
    };
}

/// A binary's owners: a Plane that needs a capability, one that is dormant, one that needs another
/// capability, and the two capabilities.
static LINKED: [Owner; 5] = [
    owner!("shared", OwnerOf::Capability),
    owner!("unshared", OwnerOf::Capability),
    owner!(
        "awake",
        OwnerOf::Plane {
            kind: None,
            dormant: never_dormant,
            needs: &["shared"],
        }
    ),
    owner!(
        "asleep",
        OwnerOf::Plane {
            kind: None,
            dormant: |_| true,
            needs: &["unshared"],
        }
    ),
    owner!(
        "elsewhere",
        OwnerOf::Plane {
            kind: None,
            dormant: never_dormant,
            needs: &["unshared"],
        }
    ),
];

/// A start makes, records and opens the tables of the Host, of the Planes it serves and of the
/// capabilities they need: none of a Plane the binary links and the configuration does not select,
/// and none of one selected and dormant.
#[test]
fn a_start_keeps_the_tables_of_what_it_serves_alone_on_postgresql_and_s3() {
    let Some(deployment) = deployment(
        "a_start_keeps_the_tables_of_what_it_serves_alone_on_postgresql_and_s3",
        Some("awake, asleep"),
    ) else {
        return;
    };
    let shared = permguard_host_postgres_s3::open_with(&LINKED)(
        &deployment.config,
        Some(&deployment.secrets),
    )
    .expect("opened");

    let mut expected = ["awake", permguard_host_postgres::SCHEMA.scope, "shared"];
    expected.sort_unstable();
    assert_eq!(deployment.recorded(), expected);
    for (table, held) in [
        ("shared_kept", true),
        ("awake_kept", true),
        ("unshared_kept", false),
        ("asleep_kept", false),
        ("elsewhere_kept", false),
    ] {
        assert_eq!(deployment.holds(table), held, "{table}");
    }
    let brought: Vec<&str> = shared
        .handles
        .iter()
        .filter_map(|handle| handle.downcast_ref::<Brought>())
        .map(|brought| brought.0)
        .collect();
    assert_eq!(brought, ["shared", "awake"]);
}

/// The records of the stream below: text.
struct Text;

impl RecordCodec for Text {
    type Record = String;

    fn encode(&self, record: &String) -> Result<Vec<u8>, String> {
        Ok(record.as_bytes().to_vec())
    }

    fn decode(&self, bytes: &[u8]) -> Result<String, String> {
        String::from_utf8(bytes.to_vec()).map_err(|error| error.to_string())
    }
}

/// Memberships that say nothing of any stream.
struct Silent;

impl permguard_host::streams::Retention for Silent {
    fn seconds(
        &self,
        _: permguard_host_core::manifest::TaskType,
        _: &str,
        _: &permguard_core::identifier::HostId,
    ) -> Option<u64> {
        None
    }

    fn receives(&self, _: permguard_host_core::manifest::TaskType, _: &str) -> bool {
        false
    }
}

/// A Plane asks the backend for the runs of the streams it receives when it opens one, not before:
/// on a backend that keeps none, a Plane that receives nothing opens, and its producers are none,
/// as on any shared backend; one that opens a consumer is refused, saying what is missing.
#[test]
fn a_plane_asks_for_the_runs_of_a_stream_when_it_receives_it_on_postgresql_and_s3() {
    let Some(deployment) = deployment(
        "a_plane_asks_for_the_runs_of_a_stream_when_it_receives_it_on_postgresql_and_s3",
        None,
    ) else {
        return;
    };
    let opened = || {
        permguard_host_postgres_s3::open(&deployment.config, Some(&deployment.secrets))
            .expect("opened")
    };
    let (keeps, mut keeps_none) = (opened(), opened());
    keeps_none
        .handles
        .retain(|handle| !handle.is::<ConsumerRuns>());

    let root = std::env::temp_dir().join(format!("permguard-open-runs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let volume = permguard_host_core::storage::volume::Volume::claim(
        &root,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("the keys' directory");
    let now = permguard_core::time::unix_now();
    let identity = Arc::new(
        Identity::provision(
            &volume,
            Arc::new(FileKeyProvider::new(
                directories(&volume).expect("the identity directory").1,
            )),
            Suite::Ed25519Sha256V1,
            now,
            now * 1000,
        )
        .expect("provisioned"),
    );
    let time = Arc::new(permguard_host::time::TimeGuard::system(
        Duration::from_secs(30),
    ));
    let operations = Arc::new(
        Ring::open(
            &volume,
            permguard_host_core::rings::HOST_OPERATIONS,
            Suite::Ed25519Sha256V1,
            Policy {
                publish_ahead: Duration::from_secs(600),
                rotate_every: Duration::from_secs(3600),
                retain: Duration::from_secs(7200),
            },
            Arc::clone(&time),
        )
        .expect("the ring opens")
        .with_binder(identity.clone()),
    );
    let retention: Arc<dyn permguard_host::streams::Retention> = Arc::new(Silent);
    let descriptor = || Descriptor {
        plane: "data".to_owned(),
        stream_type: "decisions".to_owned(),
        version: 1,
        batch_typ: protected::DECISION_BATCH,
        record_domain: digest::DECISION_RECORD,
        codec_version: 1,
        event_types: Vec::new(),
        resource_shape: ResourceShape::Ledger,
        max_record_bytes: 4096,
        max_batch_records: 100,
        retention: Retention::Evidence,
        subscription_required: true,
        ring: permguard_host_core::rings::DATA_ATTEST,
        task: None,
    };
    let opening = |shared| Opening {
        plane: "control",
        config: &deployment.config,
        space: None,
        backend: Backend::Shared(shared),
        streams: Some(StreamOpening {
            identity: &identity,
            operations: &operations,
            time: &time,
            retention: &retention,
            rings: &[],
            planes: &["control"],
        }),
    };

    let keeps = opening(&keeps);
    PlaneStreams::open(&keeps)
        .expect("opened")
        .expect("a Host with its operations ring")
        .consumer(descriptor(), Text)
        .expect("the backend keeps its runs");

    let keeps_none = opening(&keeps_none);
    let streams = PlaneStreams::open(&keeps_none)
        .expect("a Plane that receives nothing opens")
        .expect("a Host with its operations ring");
    assert!(
        streams
            .producer(descriptor(), Text)
            .expect("asked for nothing")
            .is_none()
    );
    let refused = streams
        .consumer(descriptor(), Text)
        .expect_err("no store for what it receives");
    assert!(
        format!("{refused:#}").contains("the shared backend keeps no stream consumer's runs"),
        "{refused:#}"
    );
    let _ = std::fs::remove_dir_all(&root);
}
