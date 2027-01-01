// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The one database and the one bucket of a process, opened from the configuration and checked
//! before anything is served from them.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use permguard_core::Config;
use permguard_core::secrets::{SecretRef, SecretStore};
use permguard_database::schema::Mode;
use permguard_postgres::Database;
use permguard_s3::{Bucket, Encryption, Put};

use crate::prefix::PROBES;
use crate::{Owner, drawn, schemas};

/// Who brings the tables to this build's versions under `config`: the one it names at
/// `storage.postgresql.migrations`, or the assurance profile's, `auto` in development alone.
pub fn mode(config: &Config) -> Result<Mode> {
    const KEY: &str = "storage.postgresql.migrations";
    let said = config
        .storage_connection()
        .postgresql_migrations
        .as_deref()
        .map(|text| Mode::parse(text, KEY))
        .transpose()?;
    Mode::resolve(
        said,
        config.assurance().profile(),
        KEY,
        permguard_host_postgres::database::COMMAND,
    )
}

/// How long a connection to the database is waited for.
const DATABASE_WAIT: Duration = Duration::from_secs(10);
/// How long one request to the bucket may take.
const BUCKET_TIMEOUT: Duration = Duration::from_secs(30);

/// The one database and the one bucket of a process.
#[derive(Debug, Clone)]
pub struct Connected {
    pub database: Database,
    pub bucket: Bucket,
}

/// The roots a server is verified against: the CA bundle at `ca`, or the system's.
fn roots(ca: Option<&std::path::Path>, what: &str) -> Result<Arc<rustls::RootCertStore>> {
    use rustls::pki_types::pem::PemObject as _;

    let mut roots = rustls::RootCertStore::empty();
    match ca {
        Some(path) => {
            let pem = std::fs::read(path)
                .with_context(|| format!("reading the {what} CA at {}", path.display()))?;
            for certificate in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
                let certificate = certificate
                    .map_err(|error| anyhow::anyhow!("reading the {what} CA: {error:?}"))?;
                roots
                    .add(certificate)
                    .with_context(|| format!("adding the {what} CA"))?;
            }
        }
        None => {
            for certificate in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(certificate);
            }
        }
    }
    if roots.is_empty() {
        bail!("no root verifies the {what}: name its CA");
    }
    Ok(Arc::new(roots))
}

/// The text a secret reference resolves to.
fn resolved(
    secrets: Option<&dyn SecretStore>,
    reference: &SecretRef,
    what: &str,
) -> Result<Zeroizing<String>> {
    let secrets = secrets.with_context(|| {
        format!(
            "the {what} is resolved from the secret store, and this build resolved none: set \
             `operations.secrets.provider`"
        )
    })?;
    let secret = secrets
        .resolve(reference)
        .with_context(|| format!("resolving the {what} `{}`", reference.name()))?;
    Ok(Zeroizing::new(
        std::str::from_utf8(secret.expose())
            .with_context(|| format!("the {what} is text"))?
            .trim()
            .to_owned(),
    ))
}

/// The database `config` names, connected and not yet checked: what [`connect`] checks at start,
/// and what `permguard database` reports on and brings to this build's.
pub fn database(config: &Config, secrets: Option<&dyn SecretStore>) -> Result<Database> {
    let connection = config.storage_connection();
    let named = |value: &Option<String>, what: &str| {
        value
            .clone()
            .with_context(|| format!("the `postgresql-s3` backend names no {what}"))
    };
    Database::connect(permguard_postgres::Config {
        host: named(&connection.postgresql_host, "database host")?,
        port: connection.postgresql_port(),
        database: named(&connection.postgresql_database, "database")?,
        user: named(&connection.postgresql_user, "database user")?,
        password: connection
            .postgresql_password_ref
            .as_ref()
            .map(|reference| resolved(secrets, reference, "database password"))
            .transpose()?
            .map(|password| password.as_str().to_owned()),
        schema: connection.postgresql_schema.clone(),
        tls: if connection.postgresql_tls {
            permguard_postgres::Tls::Verified(roots(
                config.storage_postgresql_ca().as_deref(),
                "database",
            )?)
        } else {
            permguard_postgres::Tls::Disabled
        },
        pool: connection.postgresql_pool(),
        wait: DATABASE_WAIT,
        scope_wait: permguard_postgres::database::DEFAULT_SCOPE_WAIT,
    })
    .context("connecting to the database")
}

/// Opens the database and the bucket `config` names, the tables of the Host and of each of
/// `owners` checked against this build's ([`mode`]) and the bucket proven to refuse a replacement.
/// Refused, before anything is written, when either is unreachable, misconfigured, or a store that
/// would overwrite in silence.
///
/// `owners` are those the configuration serves ([`crate::served`]): the tables of any other are not
/// read, so they are not checked, and under `auto` they are not made.
pub fn connect(
    config: &Config,
    secrets: Option<&dyn SecretStore>,
    owners: &[Owner],
) -> Result<Connected> {
    let connection = config.storage_connection();
    let database = database(config, secrets)?;
    let mode = mode(config)?;
    let applied = permguard_host_postgres::database::check_all(&database, &schemas(owners), mode)
        .context("checking the database's tables against this build's")?;
    for (scope, versions) in applied.iter().filter(|(_, versions)| !versions.is_empty()) {
        tracing::info!(
            event.name = "storage.database_migrated",
            component = "host",
            owner = scope,
            versions = ?versions,
            "the start brought an owner's tables to this build's"
        );
    }
    tracing::info!(
        event.name = "storage.database_ready",
        component = "host",
        migrations = mode.as_str(),
        "the database's tables are at this build's"
    );

    let named = |value: &Option<String>, what: &str| {
        value
            .clone()
            .with_context(|| format!("the `postgresql-s3` backend names no {what}"))
    };
    let endpoint = named(&connection.s3_endpoint, "bucket endpoint")?;
    let (scheme, address) = endpoint
        .split_once("://")
        .with_context(|| format!("`{endpoint}` is no endpoint: `https://host:port`"))?;
    let address = address.trim_end_matches('/');
    let (host, port) = match address.rsplit_once(':') {
        Some((host, port)) => (
            host.to_owned(),
            port.parse::<u16>()
                .with_context(|| format!("`{endpoint}` names no port"))?,
        ),
        None => (address.to_owned(), if scheme == "https" { 443 } else { 80 }),
    };
    let tls = match scheme {
        "https" => permguard_s3::Tls::Verified(roots(config.storage_s3_ca().as_deref(), "bucket")?),
        "http" => permguard_s3::Tls::Disabled,
        other => bail!("`{other}` is no scheme of an object store: `https://host:port`"),
    };
    let encryption = match connection.s3_encryption.as_str() {
        "managed" => Some(Encryption::Managed),
        "none" => None,
        other => Some(Encryption::Kms(
            other
                .strip_prefix("kms:")
                .with_context(|| format!("`{other}` is no encryption of a bucket"))?
                .to_owned(),
        )),
    };
    let bucket = Bucket::connect(permguard_s3::Config {
        host,
        port,
        tls,
        region: named(&connection.s3_region, "bucket region")?,
        bucket: named(&connection.s3_bucket, "bucket")?,
        prefix: connection.s3_prefix.clone().unwrap_or_default(),
        access_key: named(&connection.s3_access_key, "bucket access key")?,
        secret: resolved(
            secrets,
            connection
                .s3_secret_ref
                .as_ref()
                .context("the `postgresql-s3` backend names no bucket secret")?,
            "bucket secret",
        )?,
        session_token: connection
            .s3_session_token_ref
            .as_ref()
            .map(|reference| resolved(secrets, reference, "bucket session token"))
            .transpose()?,
        encryption,
        timeout: BUCKET_TIMEOUT,
    })
    .context("reaching the bucket")?;
    refuses_a_replacement(&bucket)?;
    Ok(Connected { database, bucket })
}

/// Whether the bucket refuses to replace what a key holds (decision X112): a ledger's objects,
/// an archive and a batch are published once, and a store that ignores `If-None-Match` would
/// overwrite them in silence. A probe key is published twice, and the second must be refused.
fn refuses_a_replacement(bucket: &Bucket) -> Result<()> {
    let key = format!("{PROBES}{}", drawn()?);
    bucket
        .put_new(&key, b"probe")
        .context("publishing a probe to the bucket")?;
    let second = bucket
        .put_new(&key, b"replacement")
        .context("publishing a probe to the bucket again");
    let removed = bucket.delete(&key);
    if second? != Put::Exists {
        bail!(
            "the bucket replaced what a key held: a store that ignores `If-None-Match` would \
             overwrite a ledger's objects in silence, and is not used"
        );
    }
    removed.context("removing the probe from the bucket")?;
    Ok(())
}
