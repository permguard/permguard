// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Plane's database settings: the `<plane>Database:` section, the same keys in the environment,
//! and the connection they resolve to (knowledge: permguard-enterprise-platform/03-database § 6).
//!
//! The password is never a setting: settings travel through the kit's layers, which can show what
//! is in force, and a password must never be shown. It is read from `password_file`, a mounted
//! secret, or else from the environment under the kit's secret prefix,
//! `PERMGUARD_SECRET_<PLANE>_DATABASE_PASSWORD`, where the kit's own `environment` secrets live.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, bail};
use permguard_core::Value;
use permguard_core::assurance::AssuranceProfile;
use serde::Deserialize;

/// The keys of one Plane's database settings: its section's name, and each setting's key in the
/// environment, `PERMGUARD_IAM_DATABASE_HOST` say.
#[derive(Debug, Clone, Copy)]
pub struct DatabaseKeys {
    /// The configuration file's section: `iamDatabase`.
    pub section: &'static str,
    pub host: &'static str,
    pub port: &'static str,
    pub name: &'static str,
    pub user: &'static str,
    pub password_file: &'static str,
    pub tls: &'static str,
    pub ca: &'static str,
    pub migrations: &'static str,
    pub pool: &'static str,
    /// The password's name under the secret prefix, `PERMGUARD_IAM_DATABASE_PASSWORD` read as
    /// `PERMGUARD_SECRET_IAM_DATABASE_PASSWORD`; never a setting.
    pub password: &'static str,
}

impl DatabaseKeys {
    /// The environment variable the password is read from, under the kit's secret prefix,
    /// `PERMGUARD_SECRET` unless `PERMGUARD_SECRETS_ENV_PREFIX` says otherwise.
    pub fn password_variable(&self, secret_prefix: &str) -> String {
        format!(
            "{secret_prefix}_{}",
            self.password.trim_start_matches("PERMGUARD_")
        )
    }

    /// Every key the kit carries through its layers: the password is not one.
    pub fn settings(&self) -> [&'static str; 9] {
        [
            self.host,
            self.port,
            self.name,
            self.user,
            self.password_file,
            self.tls,
            self.ca,
            self.migrations,
            self.pool,
        ]
    }
}

/// The keys of a Plane's database: `database_keys!("iamDatabase", "PERMGUARD_IAM")`.
#[macro_export]
macro_rules! database_keys {
    ($section:literal, $prefix:literal) => {
        $crate::DatabaseKeys {
            section: $section,
            host: concat!($prefix, "_DATABASE_HOST"),
            port: concat!($prefix, "_DATABASE_PORT"),
            name: concat!($prefix, "_DATABASE_NAME"),
            user: concat!($prefix, "_DATABASE_USER"),
            password_file: concat!($prefix, "_DATABASE_PASSWORD_FILE"),
            tls: concat!($prefix, "_DATABASE_TLS"),
            ca: concat!($prefix, "_DATABASE_CA"),
            migrations: concat!($prefix, "_DATABASE_MIGRATIONS"),
            pool: concat!($prefix, "_DATABASE_POOL"),
            password: concat!($prefix, "_DATABASE_PASSWORD"),
        }
    };
}

/// The section as the file writes it. A password has no key here: it is never written in a
/// configuration file.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Section {
    host: Option<String>,
    port: Option<u16>,
    name: Option<String>,
    user: Option<String>,
    password_file: Option<String>,
    tls: Option<String>,
    ca: Option<String>,
    migrations: Option<String>,
    pool: Option<usize>,
}

/// The section turned into setting pairs, for the kit's layers.
pub fn section_settings(value: &Value, keys: &DatabaseKeys) -> Result<Vec<(String, String)>> {
    if value.get("password").is_some() {
        bail!(
            "`{}.password`: a password is never written in a configuration file; name a file that \
             holds it with `password_file`, a mounted secret",
            keys.section
        );
    }
    let section: Section = serde_norway::from_value(value.clone())
        .with_context(|| format!("reading the `{}` section", keys.section))?;
    let mut settings = Vec::new();
    let mut push = |key: &str, value: Option<String>| {
        if let Some(value) = value {
            settings.push((key.to_owned(), value));
        }
    };
    push(keys.host, section.host);
    push(keys.port, section.port.map(|port| port.to_string()));
    push(keys.name, section.name);
    push(keys.user, section.user);
    push(keys.password_file, section.password_file);
    push(keys.tls, section.tls);
    push(keys.ca, section.ca);
    push(keys.migrations, section.migrations);
    push(keys.pool, section.pool.map(|pool| pool.to_string()));
    Ok(settings)
}

pub use crate::schema::Mode;

/// How the connection is protected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tls {
    /// No TLS: a loopback host alone.
    Disabled,
    /// TLS, the server verified against `ca`, or the system's authorities when none is named.
    Verified { ca: Option<PathBuf> },
}

/// Where a Plane's database is and how it is reached. Never printed whole: it may hold the
/// password.
#[derive(Clone)]
pub struct DatabaseSettings {
    pub host: String,
    pub port: u16,
    pub name: String,
    pub user: String,
    password: Option<String>,
    pub tls: Tls,
    pub migrations: Option<Mode>,
    pub pool: usize,
}

impl std::fmt::Debug for DatabaseSettings {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DatabaseSettings")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("name", &self.name)
            .field("user", &self.user)
            .field("tls", &self.tls)
            .field("migrations", &self.migrations)
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

/// The connections a Plane keeps open at most, unless its section says otherwise.
const DEFAULT_POOL: usize = 4;

/// Whether `host` is this machine's loopback interface, where a connection in the clear crosses
/// no network.
fn loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "::1" | "localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

impl DatabaseSettings {
    /// The settings `lookup` answers for `keys`, a relative path resolved by `resolve`, and the
    /// password from `password_file` or, through `environment`, the variable under
    /// `secret_prefix`. `None` when no host is named: the Plane has no database.
    pub fn read(
        keys: &DatabaseKeys,
        lookup: impl Fn(&str) -> Option<String>,
        resolve: impl Fn(&str) -> PathBuf,
        secret_prefix: &str,
        environment: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<Self>> {
        let value = |key: &str| lookup(key).filter(|value| !value.trim().is_empty());
        let Some(host) = value(keys.host) else {
            return Ok(None);
        };
        let named = |key: &str, what: &str| {
            value(key).with_context(|| {
                format!(
                    "the `{}` section names a host but no {what}: `{key}`",
                    keys.section
                )
            })
        };
        let port = match value(keys.port) {
            Some(port) => port
                .trim()
                .parse::<u16>()
                .with_context(|| format!("`{}` is `{port}`: a port number", keys.port))?,
            None => 5432,
        };
        let name = named(keys.name, "database name")?;
        let user = named(keys.user, "role")?;
        let tls = match value(keys.tls).as_deref().map(str::trim) {
            None | Some("verified") => Tls::Verified {
                ca: value(keys.ca).map(|ca| resolve(&ca)),
            },
            Some("disabled") => {
                if !loopback(&host) {
                    bail!(
                        "`{}` is `disabled` for {host}: a connection in the clear is accepted on \
                         the loopback interface alone; name the server's authority in `{}`",
                        keys.tls,
                        keys.ca
                    );
                }
                Tls::Disabled
            }
            Some(other) => bail!(
                "`{}` is `{other}`: it is `verified` or `disabled`",
                keys.tls
            ),
        };
        let migrations = value(keys.migrations)
            .map(|text| Mode::parse(&text, keys.migrations))
            .transpose()?;
        let pool = match value(keys.pool) {
            Some(pool) => pool
                .trim()
                .parse::<usize>()
                .ok()
                .filter(|pool| *pool > 0)
                .with_context(|| format!("`{}` is `{pool}`: a number above 0", keys.pool))?,
            None => DEFAULT_POOL,
        };
        let password = match value(keys.password_file) {
            Some(file) => Some(read_password(&resolve(&file), keys.password_file)?),
            None => environment(&keys.password_variable(secret_prefix))
                .filter(|password| !password.is_empty()),
        };
        Ok(Some(Self {
            host,
            port,
            name,
            user,
            password,
            tls,
            migrations,
            pool,
        }))
    }

    /// The mode in force under `profile`: `auto` in development unless the section says
    /// otherwise, `manual` above it, where `auto` is refused.
    pub fn mode(&self, keys: &DatabaseKeys, profile: AssuranceProfile) -> Result<Mode> {
        Mode::resolve(
            self.migrations,
            profile,
            keys.migrations,
            crate::command::COMMAND,
        )
    }

    /// Where the connection goes, as a sentence names it: no password.
    pub fn target(&self) -> String {
        format!(
            "database `{}` on {}:{} as `{}`",
            self.name, self.host, self.port, self.user
        )
    }

    /// The connection to `schema`, as `permguard-postgres` opens it.
    pub fn connection(&self, schema: &str) -> Result<permguard_postgres::Config> {
        let tls = match &self.tls {
            Tls::Disabled => permguard_postgres::Tls::Disabled,
            Tls::Verified { ca } => permguard_postgres::Tls::Verified(roots(ca.as_deref())?),
        };
        Ok(permguard_postgres::Config {
            host: self.host.clone(),
            port: self.port,
            database: self.name.clone(),
            user: self.user.clone(),
            password: self.password.clone(),
            schema: Some(schema.to_owned()),
            tls,
            pool: self.pool,
            wait: permguard_postgres::database::DEFAULT_WAIT,
            scope_wait: permguard_postgres::database::DEFAULT_SCOPE_WAIT,
        })
    }
}

/// The settings `config` holds for `plane`, a relative path resolved against its working
/// directory; none when the section names no host.
pub fn settings(
    config: &permguard_core::Config,
    plane: &crate::PlaneDatabase,
) -> Result<Option<DatabaseSettings>> {
    DatabaseSettings::read(
        &plane.keys,
        |key| config.setting(key).map(str::to_owned),
        |path| config.resolve(path),
        config.secrets_env_prefix(),
        |variable| std::env::var(variable).ok(),
    )
}

/// The password a file holds: its first line, a leading byte-order mark and the line's end left
/// out. The file is named in an error; what it holds never is.
fn read_password(path: &Path, key: &str) -> Result<String> {
    let bytes = std::fs::read(path)
        .with_context(|| format!("reading the password file `{}` (`{key}`)", path.display()))?;
    let text = String::from_utf8(bytes).map_err(|_| {
        anyhow::anyhow!(
            "the password file `{}` (`{key}`) is not UTF-8 text: save it as UTF-8",
            path.display()
        )
    })?;
    let password = text
        .trim_start_matches('\u{feff}')
        .lines()
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_owned();
    if password.is_empty() {
        bail!(
            "the password file `{}` (`{key}`) holds no password",
            path.display()
        );
    }
    Ok(password)
}

/// The authorities the server's certificate is verified against: `ca`'s, or the system's.
fn roots(ca: Option<&Path>) -> Result<Arc<rustls::RootCertStore>> {
    use rustls::pki_types::pem::PemObject as _;

    let mut roots = rustls::RootCertStore::empty();
    match ca {
        Some(path) => {
            let pem = std::fs::read(path).with_context(|| {
                format!("reading the database's authority at {}", path.display())
            })?;
            for certificate in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
                let certificate = certificate.map_err(|error| {
                    anyhow::anyhow!(
                        "reading the database's authority at {}: {error:?}",
                        path.display()
                    )
                })?;
                roots.add(certificate).with_context(|| {
                    format!("adding the database's authority at {}", path.display())
                })?;
            }
        }
        None => {
            for certificate in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(certificate);
            }
        }
    }
    if roots.is_empty() {
        bail!("no authority verifies the database: name its certificate authority in `ca`");
    }
    Ok(Arc::new(roots))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::collections::BTreeMap;

    const KEYS: DatabaseKeys = crate::database_keys!("iamDatabase", "PERMGUARD_IAM");

    fn read(pairs: &[(&str, &str)]) -> Result<Option<DatabaseSettings>> {
        let map: BTreeMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        DatabaseSettings::read(
            &KEYS,
            |key| map.get(key).cloned(),
            |path: &str| PathBuf::from(path),
            "PERMGUARD_SECRET",
            |name| (name == "PERMGUARD_SECRET_IAM_DATABASE_PASSWORD").then(|| "secret".to_owned()),
        )
    }

    #[test]
    fn the_keys_carry_the_planes_prefix() {
        assert_eq!(KEYS.host, "PERMGUARD_IAM_DATABASE_HOST");
        assert_eq!(
            KEYS.password_variable("PERMGUARD_SECRET"),
            "PERMGUARD_SECRET_IAM_DATABASE_PASSWORD"
        );
        assert!(!KEYS.settings().contains(&KEYS.password));
    }

    #[test]
    fn no_host_is_no_database() {
        assert!(read(&[]).unwrap().is_none());
    }

    #[test]
    fn a_section_turns_into_settings_and_refuses_a_password() {
        let value: Value =
            serde_norway::from_str("host: 127.0.0.1\nport: 55432\nname: permguard_ee\n").unwrap();
        let settings = section_settings(&value, &KEYS).unwrap();
        assert!(settings.contains(&("PERMGUARD_IAM_DATABASE_PORT".to_owned(), "55432".to_owned())));
        let value: Value = serde_norway::from_str("host: db\npassword: hunter2\n").unwrap();
        let refused = section_settings(&value, &KEYS).unwrap_err().to_string();
        assert!(refused.contains("never written"), "{refused}");
        assert!(!refused.contains("hunter2"), "{refused}");
    }

    #[test]
    fn tls_in_the_clear_is_the_loopbacks_alone() {
        let local = read(&[
            (KEYS.host, "127.0.0.1"),
            (KEYS.name, "permguard_ee"),
            (KEYS.user, "permguard_ee_iam"),
            (KEYS.tls, "disabled"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(local.tls, Tls::Disabled);
        let remote = read(&[
            (KEYS.host, "db.internal"),
            (KEYS.name, "permguard_ee"),
            (KEYS.user, "permguard_ee_iam"),
            (KEYS.tls, "disabled"),
        ]);
        assert!(remote.unwrap_err().to_string().contains("loopback"));
    }

    #[test]
    fn auto_is_developments_alone() {
        let settings = |mode: &str| {
            read(&[
                (KEYS.host, "127.0.0.1"),
                (KEYS.name, "permguard_ee"),
                (KEYS.user, "permguard_ee_iam"),
                (KEYS.migrations, mode),
            ])
            .unwrap()
            .unwrap()
        };
        let unset = read(&[
            (KEYS.host, "127.0.0.1"),
            (KEYS.name, "permguard_ee"),
            (KEYS.user, "permguard_ee_iam"),
        ])
        .unwrap()
        .unwrap();
        assert_eq!(
            unset.mode(&KEYS, AssuranceProfile::Development).unwrap(),
            Mode::Auto
        );
        assert_eq!(
            unset.mode(&KEYS, AssuranceProfile::Production).unwrap(),
            Mode::Manual
        );
        assert!(
            settings("auto")
                .mode(&KEYS, AssuranceProfile::Production)
                .is_err()
        );
        assert_eq!(
            settings("manual")
                .mode(&KEYS, AssuranceProfile::Development)
                .unwrap(),
            Mode::Manual
        );
    }

    #[test]
    fn a_password_file_gives_its_first_line_and_is_named_not_shown() {
        let dir =
            std::env::temp_dir().join(format!("permguard-ee-password-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("password");
        std::fs::write(&file, "\u{feff}s3cret\r\n").unwrap();
        assert_eq!(read_password(&file, "KEY").unwrap(), "s3cret");
        std::fs::write(&file, "\n").unwrap();
        let empty = read_password(&file, "KEY").unwrap_err().to_string();
        assert!(empty.contains("holds no password"), "{empty}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_target_names_no_password() {
        let settings = read(&[
            (KEYS.host, "127.0.0.1"),
            (KEYS.name, "permguard_ee"),
            (KEYS.user, "permguard_ee_iam"),
        ])
        .unwrap()
        .unwrap();
        assert!(!settings.target().contains("secret"));
        assert!(!format!("{settings:?}").contains("secret"));
    }
}
