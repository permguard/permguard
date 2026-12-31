// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Reading and writing the CLI's own configuration.
//!
//! Four commands, and every one of them iterates [`SETTINGS`](crate::settings::SETTINGS) rather than
//! naming settings itself:
//!
//! * `show` reports every setting, its value, and which layer that value came from;
//! * `get` prints one value and nothing else, so a script can read it;
//! * `set` writes one value into the file, after checking it is one;
//! * `reset` takes a value back out, so it falls through to the environment or the default.

use std::io::{self, Write};

use serde::Serialize;

use crate::output::Report;
use crate::settings::{self, ConfigFile, Origin, Setting, Store};
use permguard_client::Endpoint;

/// What went wrong doing something to the configuration.
#[derive(Debug)]
pub enum Error {
    /// The store could not be read or written.
    Store(settings::Error),
    /// A key that is not a setting.
    UnknownKey { key: String },
    /// A value that is not valid for its setting.
    InvalidValue { key: String, detail: String },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Store(error) => write!(f, "{error}"),
            Self::UnknownKey { key } => {
                write!(
                    f,
                    "`{key}` is not a setting. The settings are: {}",
                    settings::keys()
                )
            }
            Self::InvalidValue { key, detail } => write!(f, "{key}: {detail}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<settings::Error> for Error {
    fn from(error: settings::Error) -> Self {
        Self::Store(error)
    }
}

/// Reports every setting, its value, and where that value came from.
///
/// The origin is the point. A `show` that prints values alone answers "what is configured" and
/// leaves the question an operator actually has — *why is it that, and where do I change it* — to be
/// answered by reading three places by hand. `flag` is the value a flag of this invocation gives a
/// key, so the report is what a command run with the same flags would use (BUG-0372).
pub fn show(store: &Store, flag: &dyn Fn(&str) -> Option<String>) -> ShowReport {
    let settings = settings::SETTINGS
        .iter()
        .map(|setting| {
            let given = flag(setting.key);
            let resolved = settings::resolve(
                setting,
                store.file(),
                given.as_deref(),
                &settings::environment,
            );

            SettingReport {
                key: setting.key,
                value: resolved.value,
                origin: resolved.origin,
                description: setting.description,
                env: setting.env,
                default: setting.default,
            }
        })
        .collect();

    ShowReport {
        config_file: store.path().display().to_string(),
        config_file_exists: store.exists(),
        settings,
        resolve: resolve_list(store).entries,
    }
}

/// The resolution entries, longest key first (`req1-iam-community.md` Resolution).
pub fn resolve_list(store: &Store) -> ResolveReport {
    let mut entries: Vec<ResolveEntry> = store
        .file()
        .resolve_entries()
        .iter()
        .map(|(key, url)| ResolveEntry {
            key: key.clone(),
            url: url.clone(),
        })
        .collect();
    // An identifier is longer than every prefix that covers it.
    let length = |key: &str| {
        key.split('/').filter(|segment| !segment.is_empty()).count() * 2
            + usize::from(!key.ends_with('/'))
    };
    entries.sort_by(|left, right| {
        length(&right.key)
            .cmp(&length(&left.key))
            .then_with(|| left.key.cmp(&right.key))
    });
    ResolveReport { entries }
}

/// Adds a resolution entry, replacing one with the same key: the key an identifier or a prefix
/// ending with `/`, canonical, no `*`; the address one this CLI reaches.
pub fn resolve_add(store: &mut Store, key: &str, url: &str) -> Result<ChangeReport, Error> {
    let invalid = |detail: String| Error::InvalidValue {
        key: format!("resolve {key}"),
        detail,
    };
    crate::resolve::check_key(key).map_err(invalid)?;
    crate::resolve::check_address(url).map_err(invalid)?;
    let previous = store
        .file_mut()
        .resolve_entries_mut()
        .insert(key.to_owned(), url.to_owned());
    store.save()?;
    Ok(ChangeReport {
        action: "set",
        config_file: store.path().display().to_string(),
        changes: vec![Change {
            key: "resolve",
            previous: previous.map(|previous| format!("{key} {previous}")),
            value: Some(format!("{key} {url}")),
            effective: Effective {
                value: url.to_owned(),
                origin: Origin::File,
            },
        }],
    })
}

/// Removes a resolution entry.
pub fn resolve_remove(store: &mut Store, key: &str) -> Result<ChangeReport, Error> {
    let Some(previous) = store.file_mut().resolve_entries_mut().remove(key) else {
        return Err(Error::InvalidValue {
            key: format!("resolve {key}"),
            detail: "no resolution entry has this key: `permguard config resolve list`".to_owned(),
        });
    };
    store.save()?;
    Ok(ChangeReport {
        action: "reset",
        config_file: store.path().display().to_string(),
        changes: vec![Change {
            key: "resolve",
            previous: Some(format!("{key} {previous}")),
            value: None,
            effective: Effective {
                value: String::new(),
                origin: Origin::Default,
            },
        }],
    })
}

/// One resolution entry.
#[derive(Debug, Serialize)]
pub struct ResolveEntry {
    pub key: String,
    pub url: String,
}

/// The resolution entries, longest key first.
#[derive(Debug, Serialize)]
pub struct ResolveReport {
    pub entries: Vec<ResolveEntry>,
}

impl Report for ResolveReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        let width = self
            .entries
            .iter()
            .map(|entry| entry.key.len())
            .max()
            .unwrap_or_default();
        for entry in &self.entries {
            writeln!(out, "{:width$}  {}", entry.key, entry.url)?;
        }
        Ok(())
    }
}

/// Reports one value, and nothing else: a flag's, as [`show`] does.
pub fn get(
    store: &Store,
    key: &str,
    flag: &dyn Fn(&str) -> Option<String>,
) -> Result<GetReport, Error> {
    let setting = require(key)?;
    let given = flag(setting.key);
    let resolved = settings::resolve(
        setting,
        store.file(),
        given.as_deref(),
        &settings::environment,
    );

    Ok(GetReport {
        key: setting.key,
        value: resolved.value,
        origin: resolved.origin,
    })
}

/// Writes one value into the file.
pub fn set(store: &mut Store, key: &str, value: &str) -> Result<ChangeReport, Error> {
    let setting = require(key)?;

    validate(setting, value)?;

    let previous = store.file().get(setting).map(ToOwned::to_owned);

    store.file_mut().set(setting, Some(value.to_owned()));
    store.save()?;

    Ok(ChangeReport {
        action: "set",
        config_file: store.path().display().to_string(),
        changes: vec![Change {
            key: setting.key,
            previous,
            value: Some(value.to_owned()),
            effective: effective(setting, store.file()),
        }],
    })
}

/// Takes settings back out of the file: one of them, or all of them.
///
/// What it resets is the *file*, and only the file. An endpoint that comes from the environment goes
/// on coming from the environment, and the report says so — a reset that claimed to restore defaults
/// while a variable still overrode them would be the most misleading thing here.
pub fn reset(store: &mut Store, key: Option<&str>) -> Result<ChangeReport, Error> {
    let targets: Vec<&Setting> = match key {
        Some(key) => vec![require(key)?],
        None => settings::SETTINGS.iter().collect(),
    };
    let mut changes = Vec::new();

    for setting in targets {
        let previous = store.file().get(setting).map(ToOwned::to_owned);

        store.file_mut().set(setting, None);
        changes.push(Change {
            key: setting.key,
            previous,
            value: None,
            effective: effective(setting, store.file()),
        });
    }

    store.save()?;

    Ok(ChangeReport {
        action: "reset",
        config_file: store.path().display().to_string(),
        changes,
    })
}

/// Creates the file if it is not there, so that a first `config` command leaves something to edit.
pub fn ensure(store: &Store) -> Result<bool, Error> {
    if store.exists() {
        return Ok(false);
    }

    store.save()?;

    Ok(true)
}

/// What a setting resolves to now, after a change to the file.
fn effective(setting: &Setting, file: &ConfigFile) -> Effective {
    let resolved = settings::resolve(setting, file, None, &settings::environment);

    Effective {
        value: resolved.value,
        origin: resolved.origin,
    }
}

fn require(key: &str) -> Result<&'static Setting, Error> {
    settings::setting(key).ok_or_else(|| Error::UnknownKey {
        key: key.to_owned(),
    })
}

/// Checks a value before it is written, rather than when something tries to use it.
///
/// A configuration file that accepts anything moves the mistake from the command that made it to
/// whatever command runs next, which is where it is hardest to understand.
fn validate(setting: &Setting, value: &str) -> Result<(), Error> {
    // The Platform Plane's endpoint is an endpoint like the planes', read by the same parser
    // (BUG-0371).
    if setting.key.ends_with(".endpoint") || setting.key == "auth.client.platform_endpoint" {
        Endpoint::parse(value).map_err(|error| Error::InvalidValue {
            key: setting.key.to_owned(),
            detail: error.to_string(),
        })?;
    }
    // A Plane's identifier, of the kind the setting names, in canonical form.
    if let Some(kind) = match setting.key {
        "control-plane.identifier" => Some(permguard_core::identifier::Kind::ControlPlane),
        "data-plane.identifier" => Some(permguard_core::identifier::Kind::DataPlane),
        "auth.client.platform" => Some(permguard_core::identifier::Kind::PlatformPlane),
        _ => None,
    } {
        let identifier =
            permguard_core::identifier::PermguardId::parse(value).map_err(|error| {
                Error::InvalidValue {
                    key: setting.key.to_owned(),
                    detail: error.to_string(),
                }
            })?;
        if identifier.kind() != kind {
            return Err(Error::InvalidValue {
                key: setting.key.to_owned(),
                detail: format!("`{value}` is not a `{kind}` identifier"),
            });
        }
    }
    // The Workload API and the SVID, as the SPIFFE standards write them.
    if setting.key == "credential.spiffe.socket" {
        permguard_core::credential::check_workload_socket(value).map_err(|detail| {
            Error::InvalidValue {
                key: setting.key.to_owned(),
                detail,
            }
        })?;
    }
    if setting.key == "credential.spiffe.id" {
        permguard_core::credential::check_spiffe_id(value).map_err(|detail| {
            Error::InvalidValue {
                key: setting.key.to_owned(),
                detail,
            }
        })?;
    }
    // A key reference is one of two shapes; anything else is refused when it is written (TC-1).
    if setting.key == "credential.key_ref"
        && !matches!(
            value.split_once(':'),
            Some(("env" | "file", rest)) if !rest.is_empty()
        )
    {
        return Err(Error::InvalidValue {
            key: setting.key.to_owned(),
            detail: "a key reference is env:NAME or file:PATH".to_owned(),
        });
    }

    // A name a certificate can be checked against, or nothing would ever verify (BUG-0293): an
    // empty or malformed name is refused when it is written, not by every TLS command after.
    if matches!(
        setting.key,
        "tls.server_name" | "auth.client.tls_server_name"
    ) {
        permguard_peer_client::tls::server_name(value).map_err(|_| Error::InvalidValue {
            key: setting.key.to_owned(),
            detail: format!(
                "`{value}` is not a name a certificate can be checked against: write a host \
                 name, such as localhost, or an IP address"
            ),
        })?;
    }

    // A switch is `true` or `false`: anything else would read as off and hide the mistake.
    if setting.key == "workspace.one_policy_per_file" && !matches!(value, "true" | "false") {
        return Err(Error::InvalidValue {
            key: setting.key.to_owned(),
            detail: "the value is true or false".to_owned(),
        });
    }

    Ok(())
}

/// One setting, as `show` reports it.
#[derive(Debug, Serialize)]
pub struct SettingReport {
    pub key: &'static str,
    pub value: String,
    pub origin: Origin,
    pub description: &'static str,
    pub env: &'static str,
    pub default: &'static str,
}

/// Every setting, and the file they are kept in.
#[derive(Debug, Serialize)]
pub struct ShowReport {
    pub config_file: String,
    pub config_file_exists: bool,
    pub settings: Vec<SettingReport>,
    /// The resolution entries, longest key first.
    pub resolve: Vec<ResolveEntry>,
}

impl Report for ShowReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        writeln!(out, "Permguard CLI configuration")?;
        writeln!(
            out,
            "  file: {}{}",
            self.config_file,
            if self.config_file_exists {
                ""
            } else {
                " (not created yet)"
            }
        )?;
        writeln!(out)?;

        let width = self
            .settings
            .iter()
            .map(|setting| setting.key.len())
            .max()
            .unwrap_or_default();

        for setting in &self.settings {
            writeln!(
                out,
                "  {:width$}  {}  [{}]",
                setting.key,
                setting.value,
                setting.origin.as_str()
            )?;
        }
        if !self.resolve.is_empty() {
            writeln!(out)?;
            writeln!(out, "  resolve")?;
            let width = self
                .resolve
                .iter()
                .map(|entry| entry.key.len())
                .max()
                .unwrap_or_default();
            for entry in &self.resolve {
                writeln!(out, "  {:width$}  {}", entry.key, entry.url)?;
            }
        }

        Ok(())
    }
}

/// One value, as `get` reports it.
#[derive(Debug, Serialize)]
pub struct GetReport {
    pub key: &'static str,
    pub value: String,
    pub origin: Origin,
}

impl Report for GetReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        // The value alone, on a line of its own: `get` exists to be read by something else.
        writeln!(out, "{}", self.value)
    }
}

/// What a setting resolves to after a change.
#[derive(Debug, Serialize)]
pub struct Effective {
    pub value: String,
    pub origin: Origin,
}

/// One setting that changed.
#[derive(Debug, Serialize)]
pub struct Change {
    pub key: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub effective: Effective,
}

/// What `set` and `reset` did.
#[derive(Debug, Serialize)]
pub struct ChangeReport {
    pub action: &'static str,
    pub config_file: String,
    pub changes: Vec<Change>,
}

impl Report for ChangeReport {
    fn render_terminal(&self, out: &mut dyn Write) -> io::Result<()> {
        for change in &self.changes {
            match &change.value {
                Some(value) => writeln!(out, "{} set to {value}", change.key)?,
                None => writeln!(out, "{} reset", change.key)?,
            }

            // Saying what the setting is *now* is the part that stops a support call: a file that
            // was written while an environment variable overrides it looks like a command that did
            // nothing.
            if change.effective.origin != Origin::File {
                writeln!(
                    out,
                    "  in effect: {} [{}]",
                    change.effective.value, change.effective.origin
                )?;
            }
        }

        writeln!(out, "written to {}", self.config_file)
    }
}
