// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The backend opened for a Host whose Planes keep nothing on it, as a binary with no Plane of
//! Permguard's registers it.
//!
//! The tests need both servers, as `permguard_host_postgres::testing` and `permguard_s3::testing`
//! say, and are skipped without them.

#![allow(clippy::expect_used)]

use permguard_core::SecretError;
use permguard_core::config::{self, BuildSettings, Config, Layers};
use permguard_core::secrets::{Secret, SecretRef, SecretStore};
use permguard_host_core::ids::PlaneId;
use permguard_host_postgres::testing::server;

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

/// A Host alone opens the backend with its own tables and no other's: a start creates them, a
/// second one finds them, the process is ready, and what only a Control Plane composed into the
/// backend brings, its catalog, is refused and not answered empty.
#[test]
fn a_host_alone_opens_the_backend_on_its_own_tables_on_postgresql_and_s3() {
    let test = "a_host_alone_opens_the_backend_on_its_own_tables_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (
        server(test),
        permguard_s3::testing::config(test, "", permguard_s3::Tls::Disabled),
    ) else {
        return;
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
    let config = Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test"),
        Vec::<String>::new(),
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

    let first = permguard_host_postgres_s3::open(&config, Some(&secrets)).expect("opened");
    let again = permguard_host_postgres_s3::open(&config, Some(&secrets)).expect("opened again");
    assert_eq!(first.home, again.home, "one deployment");
    (again.ready)().expect("the database and the bucket answer");

    let owners: Vec<String> = scratch
        .database
        .write(|unit| {
            Ok(unit
                .query("SELECT DISTINCT scope FROM schema_migrations", &[])?
                .iter()
                .map(|row| row.get(0))
                .collect())
        })
        .expect("read");
    assert_eq!(owners, [permguard_host_postgres::SCHEMA.scope]);

    let refused = again
        .catalog(PlaneId::from_bytes([7; 16]))
        .err()
        .expect("no Control Plane is composed");
    assert!(refused.contains("no Control Plane's stores"), "{refused}");
}
