// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Plane's table on the `postgresql-s3` backend (ISO-007): a server assembled outside the
//! workspace keeps a table of its own beside the Host's, and nothing of the Host changed for it.
//!
//! The tests need both servers, as `permguard_postgres::testing` and `permguard_s3::testing` say,
//! and are skipped without them; `scripts/test-s3.sh --then scripts/test-postgres.sh --then
//! scripts/check-external-plane-fixture.sh` starts them.

#![cfg(unix)]

mod support;

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use permguard_external_plane_fixture::shared_edition;
use permguard_postgres::testing::{Scratch, config as database_config, scratch_with, server};
use support::{call, free_address};

/// The configuration of a server on the test's schema and its bucket's prefix, and the secrets it
/// names in the working directory, owner-only: the database's password, the bucket's secret and
/// the key that seals the Host's keys in the database.
fn workspace(
    dir: &Path,
    [address, grpc]: [&str; 2],
    database: &permguard_postgres::Config,
    bucket: &permguard_s3::Config,
    authority: Option<&str>,
) -> PathBuf {
    let secrets = dir.join("state/operations/secrets");
    std::fs::create_dir_all(&secrets).expect("the secret directory");
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).expect("owner-only");
    for (name, value) in [
        (
            "postgres-password",
            database.password.clone().unwrap_or_default().into_bytes(),
        ),
        ("s3-secret", bucket.secret.as_bytes().to_vec()),
        ("kek", vec![0x5a; 32]),
    ] {
        let path = secrets.join(name);
        std::fs::write(&path, value).expect("a secret");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only");
    }
    let (scheme, ca) = match authority {
        Some(ca) => ("https", format!("    ca: {ca}\n")),
        None => ("http", String::new()),
    };
    let file = dir.join("config.yml");
    std::fs::write(
        &file,
        format!(
            "assurance:\n  profile: development\ndevelopment_mode: true\nautogenerate: true\n\
             runtime:\n  planes: fixture\n\
             working_dir: {state}\nplatform:\n  url: https://localhost:1\n  \
             identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  \
             anchor: tls/ca.pem\n\
             storage:\n  backend: postgresql-s3\n  postgresql:\n    host: {host}\n    port: {port}\n    \
             database: {name}\n    user: {user}\n    password_ref: postgres-password\n    \
             schema: {schema}\n    tls: disabled\n  s3:\n    \
             endpoint: {scheme}://{s3host}:{s3port}\n    region: {region}\n    \
             bucket: {bucket_name}\n    prefix: {prefix}\n    access_key: {access}\n    \
             secret_ref: s3-secret\n    encryption: none\n{ca}\
             operations:\n  secrets: {{ provider: directory }}\n  \
             keys: {{ enabled: true, custody: file, kek_ref: kek, publish_ahead: 5m, rotate_every: 1h, retain: 2h }}\n\
             host:\n  addr: \"off\"\n  authz:\n    public:\n      \
             - operations: [fixture.receipt.issue]\n        selector: plane/fixture\n\
             fixturePlane:\n  public:\n    http:\n      addr: {address}\n    grpc: {grpc}\n",
            state = dir.join("state").display(),
            host = database.host,
            port = database.port,
            name = database.database,
            user = database.user,
            schema = database.schema.as_deref().expect("a schema of the test's own"),
            s3host = bucket.host,
            s3port = bucket.port,
            region = bucket.region,
            bucket_name = bucket.bucket,
            prefix = bucket.prefix,
            access = bucket.access_key,
        ),
    )
    .expect("the configuration file");
    file
}

/// The first column of `statement`'s rows, as text.
fn listed(scratch: &Scratch, statement: &str) -> Vec<String> {
    scratch
        .database
        .write(|unit| {
            Ok(unit
                .query(statement, &[])?
                .iter()
                .map(|row| row.get(0))
                .collect())
        })
        .expect("read")
}

/// Serves the edition until `asked` ends.
async fn served(file: &Path, asked: impl Future<Output = ()>) {
    let app = shared_edition(Arc::new(AtomicBool::new(false)));
    let config = app
        .config_from(Some(file), std::iter::empty::<(String, String)>())
        .expect("the server's configuration");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let serving = app.serve_until(&config, file, async {
        let _ = stopped.await;
    });
    tokio::pin!(serving);
    // A start that fails says why, before anything asked of it goes unanswered.
    tokio::select! {
        ended = &mut serving => panic!("the server ended before it was asked to: {ended:?}"),
        () = asked => {}
    }
    stop.send(()).expect("the server is still running");
    serving.await.expect("the server drained and stopped");
}

/// Takes the names of the test servers out of the environment, once the test read them: the server
/// it composes refuses a `PERMGUARD_*` variable that is no setting of its own.
fn forget_the_test_servers() {
    let named = std::env::vars().map(|(name, _)| name);
    for name in named.filter(|name| name.starts_with("PERMGUARD_TEST_")) {
        // SAFETY: this is the only test of its binary, called before it starts a runtime or a
        // connection, so no other thread reads or writes the environment.
        unsafe { std::env::remove_var(name) };
    }
}

/// The start makes the Plane's table beside the Host's, under the Plane's own scope, with those of
/// the memberships its task is granted in and no other owner's; its receipts are counted there and the next start goes on from it. The bucket
/// and the rest of the database are the Host's, which learned nothing of the Plane.
#[test]
fn iso_007_a_plane_of_another_repository_keeps_its_own_table_on_postgresql_and_s3() {
    let test = "iso_007_a_plane_of_another_repository_keeps_its_own_table_on_postgresql_and_s3";
    let tls = permguard_s3::testing::roots()
        .map_or(permguard_s3::Tls::Disabled, permguard_s3::Tls::Verified);
    let prefix = format!("external-plane-{}/", std::process::id());
    let (Some(postgres), Some(bucket)) = (
        server(test),
        permguard_s3::testing::config(test, &prefix, tls),
    ) else {
        return;
    };
    let dir = std::env::temp_dir().join(format!(
        "permguard-external-plane-table-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the fixture directory");
    let authority = std::env::var("PERMGUARD_TEST_S3_CA").ok();
    forget_the_test_servers();

    let scratch = scratch_with(&postgres, 4);
    let database = database_config(&postgres, Some(scratch.schema.clone()), 4);
    let (address, grpc) = (free_address(), free_address());
    let file = workspace(
        &dir,
        [address, grpc],
        &database,
        &bucket,
        authority.as_deref(),
    );
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a runtime");

    let issue = async || {
        let (status, receipt) = call(address, "POST", "/fixture/v1/receipts").await;
        assert!(status.contains("200"), "{status}: {receipt}");
        assert_eq!(receipt.split('.').count(), 3, "a compact JWS: {receipt}");
    };
    let count = async || {
        let (status, body) = call(address, "GET", "/fixture/v1/receipts").await;
        assert!(status.contains("200"), "{status}: {body}");
        body
    };
    runtime.block_on(served(&file, async {
        assert_eq!(count().await, r#"{"issued":0}"#);
        issue().await;
        assert_eq!(count().await, r#"{"issued":1}"#);
    }));

    let scopes = listed(
        &scratch,
        "SELECT DISTINCT scope FROM schema_migrations ORDER BY 1",
    );
    assert_eq!(
        scopes,
        ["fixture", "host", "memberships"],
        "the Plane, and what it needs, beside the Host"
    );
    let own = listed(
        &scratch,
        "SELECT table_name::text FROM information_schema.tables
         WHERE table_schema = current_schema() AND table_name LIKE 'fixture%'",
    );
    assert_eq!(own, ["fixture_issued"]);

    // The next start finds the table at its version, and counts on from what the first one kept.
    runtime.block_on(served(&file, async {
        assert_eq!(count().await, r#"{"issued":1}"#);
        issue().await;
        assert_eq!(count().await, r#"{"issued":2}"#);
    }));

    std::fs::remove_dir_all(dir).expect("removed");
}
