// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the CLI is configured with, where each value came from, and the file it is kept in.
//!
//! # Four layers, in one order
//!
//! A value is read from the first layer that states it:
//!
//! 1. a **flag**, which is what the operator just typed and therefore always wins;
//! 2. the **environment**, which is how a deployment or a CI job states a context;
//! 3. the **configuration file**, which is how a person states their own context once;
//! 4. the **default** compiled in, which is a local development runtime.
//!
//! The order is the same one the planes resolve their own configuration in, and it is the only order
//! that makes both automation and interactive use work: an environment that could override a flag
//! would make a typed argument unpredictable, and a file that could override the environment would
//! make one developer's machine unable to run against staging.
//!
//! # Why the settings are a table
//!
//! Every setting is a row in [`SETTINGS`], carrying its key, its environment variable, its default,
//! and how it is read from and written to the file. `show`, `get`, `set` and `reset` all iterate that
//! table rather than naming settings themselves, so a new setting is one row and cannot be added to
//! three of the four commands.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Where the configuration file lives, under the user's home: the command line's own folder,
/// `~/.permguard/cli`, beside Permguard Admin's `admin/` and Desktop's `desktop/`.
const CONFIG_DIRECTORY: &str = ".permguard";
const CONFIG_FOLDER: &str = "cli";
const CONFIG_FILE: &str = "config.yml";

/// What is written at the top of a file this CLI creates.
const FILE_HEADER: &str = "\
# The Permguard command-line configuration.
#
# Values here are overridden by the matching environment variable, and by a flag on the command
# line. `permguard config show` reports which layer each value came from.
#
# Edit with `permguard config set <key> <value>`.
";

/// The layer a value came from.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// Compiled in.
    Default,
    /// Read from the configuration file.
    File,
    /// Read from the environment.
    Environment,
    /// Typed on the command line.
    Flag,
}

impl Origin {
    /// The origin as it is written in a report.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::File => "file",
            Self::Environment => "environment",
            Self::Flag => "flag",
        }
    }
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One thing that can be configured.
pub struct Setting {
    /// How it is named on the command line and in the file.
    pub key: &'static str,
    /// What it is, in a sentence.
    pub description: &'static str,
    /// The environment variable that states it.
    pub env: &'static str,
    /// The value compiled in.
    pub default: &'static str,
    /// Reads it out of a configuration file.
    read: fn(&ConfigFile) -> Option<&str>,
    /// Writes it into a configuration file, or removes it.
    write: fn(&mut ConfigFile, Option<String>),
}

/// Every setting there is.
pub const SETTINGS: &[Setting] = &[
    Setting {
        key: "control-plane.identifier",
        description: "The Control Plane a command talks to, by identifier: its token's resource, proved by the Plane",
        env: "PERMGUARD_CONTROL_PLANE",
        default: "",
        read: |file| file.control_plane.identifier.as_deref(),
        write: |file, value| file.control_plane.identifier = value,
    },
    Setting {
        key: "control-plane.endpoint",
        description: "Where the Control Plane is reached, overriding the address its identifier resolves to",
        env: "PERMGUARD_CONTROL_PLANE_ENDPOINT",
        default: "",
        read: |file| file.control_plane.endpoint.as_deref(),
        write: |file, value| file.control_plane.endpoint = value,
    },
    Setting {
        key: "data-plane.identifier",
        description: "The Data Plane a command talks to, by identifier: its token's resource, proved by the Plane",
        env: "PERMGUARD_DATA_PLANE",
        default: "",
        read: |file| file.data_plane.identifier.as_deref(),
        write: |file, value| file.data_plane.identifier = value,
    },
    Setting {
        key: "data-plane.endpoint",
        description: "Where the Data Plane is reached, overriding the address its identifier resolves to",
        env: "PERMGUARD_DATA_PLANE_ENDPOINT",
        default: "",
        read: |file| file.data_plane.endpoint.as_deref(),
        write: |file, value| file.data_plane.endpoint = value,
    },
    // TC-1: the Operations API, and the operator's material. None of these has a compiled
    // default: an unset one is absent, never a guess.
    Setting {
        key: "host.endpoint",
        description: "Where the Host's Operations API is reached",
        env: "PERMGUARD_HOST_ENDPOINT",
        default: "",
        read: |file| file.host.endpoint.as_deref(),
        write: |file, value| file.host.endpoint = value,
    },
    Setting {
        key: "tls.ca_file",
        description: "The authority an endpoint's certificate is checked against (PEM)",
        env: "PERMGUARD_TLS_CA_FILE",
        default: "",
        read: |file| file.tls.ca_file.as_deref(),
        write: |file, value| file.tls.ca_file = value,
    },
    Setting {
        key: "credential.cert",
        description: "The credential's certificate: the credential at the token endpoint, and the certificate on mutual-TLS listeners (PEM)",
        env: "PERMGUARD_CREDENTIAL_CERT",
        default: "",
        read: |file| file.credential.cert.as_deref(),
        write: |file, value| file.credential.cert = value,
    },
    Setting {
        key: "credential.key",
        description: "The credential's private key (PEM)",
        env: "PERMGUARD_CREDENTIAL_KEY",
        default: "",
        read: |file| file.credential.key.as_deref(),
        write: |file, value| file.credential.key = value,
    },
    Setting {
        key: "credential.chain",
        description: "The intermediate certificates sent after the credential's certificate (PEM)",
        env: "PERMGUARD_CREDENTIAL_CHAIN",
        default: "",
        read: |file| file.credential.chain.as_deref(),
        write: |file, value| file.credential.chain = value,
    },
    Setting {
        key: "credential.key_ref",
        description: "The private key by reference instead of a file: env:NAME or file:PATH",
        env: "PERMGUARD_CREDENTIAL_KEY_REF",
        default: "",
        read: |file| file.credential.key_ref.as_deref(),
        write: |file, value| file.credential.key_ref = value,
    },
    Setting {
        key: "credential.spiffe.socket",
        description: "The SPIFFE Workload API whose X.509-SVID is the credential: unix:///path or tcp://ip:port",
        env: "PERMGUARD_CREDENTIAL_SPIFFE_SOCKET",
        default: "",
        read: |file| file.credential.spiffe.socket.as_deref(),
        write: |file, value| file.credential.spiffe.socket = value,
    },
    Setting {
        key: "credential.spiffe.id",
        description: "The SPIFFE ID of the SVID taken, required when the socket gives more than one",
        env: "PERMGUARD_CREDENTIAL_SPIFFE_ID",
        default: "",
        read: |file| file.credential.spiffe.id.as_deref(),
        write: |file, value| file.credential.spiffe.id = value,
    },
    Setting {
        key: "credential.jwt.file",
        description: "A file holding one JWT of an oidc Identity Source, the credential: read again for every token, TLS listeners only",
        env: "PERMGUARD_CREDENTIAL_JWT_FILE",
        default: "",
        read: |file| file.credential.jwt.file.as_deref(),
        write: |file, value| file.credential.jwt.file = value,
    },
    Setting {
        key: "tls.server_name",
        description: "The name an endpoint's certificate is checked against, when not its host",
        env: "PERMGUARD_TLS_SERVER_NAME",
        default: "",
        read: |file| file.tls.server_name.as_deref(),
        write: |file, value| file.tls.server_name = value,
    },
    Setting {
        key: "workspace.one_policy_per_file",
        description: "Whether validate refuses a policy file that holds more than one policy (true or false)",
        env: "PERMGUARD_WORKSPACE_ONE_POLICY_PER_FILE",
        default: "false",
        read: |file| file.workspace.one_policy_per_file.as_deref(),
        write: |file, value| file.workspace.one_policy_per_file = value,
    },
    Setting {
        key: "auth.token_file",
        description: "A file holding a token given, never renewed, readable by its owner only, sent with the key it is bound to",
        env: "PERMGUARD_TOKEN_FILE",
        default: "",
        read: |file| file.auth.token_file.as_deref(),
        write: |file, value| file.auth.token_file = value,
    },
    Setting {
        key: "auth.token_key_file",
        description: "The private key of the token given's cnf.jkt, readable by its owner only",
        env: "PERMGUARD_TOKEN_KEY_FILE",
        default: "",
        read: |file| file.auth.token_key_file.as_deref(),
        write: |file, value| file.auth.token_key_file = value,
    },
    Setting {
        key: "auth.client.platform",
        description: "The Platform Plane's identifier: what proves itself at its address, which is resolved from it when no endpoint is given",
        env: "PERMGUARD_PLATFORM",
        default: "",
        read: |file| file.auth.client.platform.as_deref(),
        write: |file, value| file.auth.client.platform = value,
    },
    Setting {
        key: "auth.client.platform_endpoint",
        description: "Where the Platform Plane is reached (https://), which names the Authority Plane tokens are asked of",
        env: "PERMGUARD_PLATFORM_ENDPOINT",
        default: "",
        read: |file| file.auth.client.platform_endpoint.as_deref(),
        write: |file, value| file.auth.client.platform_endpoint = value,
    },
    Setting {
        key: "auth.client.platform_anchor",
        description: "The certificate of the CA that certifies the Platform Plane and the Authority Plane: both are proved under it, and a workspace remote's proof is checked from it (PEM)",
        env: "PERMGUARD_PLATFORM_ANCHOR",
        default: "",
        read: |file| file.auth.client.platform_anchor.as_deref(),
        write: |file, value| file.auth.client.platform_anchor = value,
    },
    Setting {
        key: "auth.client.tls_ca_file",
        description: "The authority the Authority Plane's certificate is checked against, when not the planes'",
        env: "PERMGUARD_AUTHORITY_TLS_CA_FILE",
        default: "",
        read: |file| file.auth.client.tls_ca_file.as_deref(),
        write: |file, value| file.auth.client.tls_ca_file = value,
    },
    Setting {
        key: "auth.client.tls_server_name",
        description: "The name the Authority Plane's certificate is checked against, when not its host",
        env: "PERMGUARD_AUTHORITY_TLS_SERVER_NAME",
        default: "",
        read: |file| file.auth.client.tls_server_name.as_deref(),
        write: |file, value| file.auth.client.tls_server_name = value,
    },
    Setting {
        key: "auth.client.scope",
        description: "The operations a command's token asks, narrowing what the identity's permissions give; all of them when unset",
        env: "PERMGUARD_CLIENT_SCOPE",
        default: "",
        read: |file| file.auth.client.scope.as_deref(),
        write: |file, value| file.auth.client.scope = value,
    },
];

/// Returns the setting a key names.
pub fn setting(key: &str) -> Option<&'static Setting> {
    SETTINGS.iter().find(|setting| setting.key == key)
}

/// Every key there is, for an error message that has to list them.
pub fn keys() -> String {
    SETTINGS
        .iter()
        .map(|setting| setting.key)
        .collect::<Vec<_>>()
        .join(", ")
}

/// A value, and the layer it came from.
#[derive(Debug)]
pub struct Resolved {
    pub value: String,
    pub origin: Origin,
}

/// Reads one setting through every layer, in order.
///
/// The environment is read through a function rather than directly, which is what makes the order
/// testable without a process to set variables in.
pub fn resolve(
    setting: &Setting,
    file: &ConfigFile,
    flag: Option<&str>,
    environment: &dyn Fn(&str) -> Option<String>,
) -> Resolved {
    if let Some(value) = flag {
        return Resolved {
            value: value.to_owned(),
            origin: Origin::Flag,
        };
    }

    if let Some(value) = environment(setting.env).filter(|value| !value.is_empty()) {
        return Resolved {
            value,
            origin: Origin::Environment,
        };
    }

    if let Some(value) = (setting.read)(file) {
        return Resolved {
            value: value.to_owned(),
            origin: Origin::File,
        };
    }

    Resolved {
        value: setting.default.to_owned(),
        origin: Origin::Default,
    }
}

/// Reads a variable out of the real environment.
pub fn environment(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

/// The configuration file's contents.
///
/// A setting nothing has set is absent rather than written as its default, so that a default which
/// changes in a later release reaches a file written by an earlier one. A file full of pinned
/// defaults is a file that silently stops tracking the product.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct ConfigFile {
    #[serde(skip_serializing_if = "Section::is_empty")]
    control_plane: Section,
    #[serde(skip_serializing_if = "Section::is_empty")]
    data_plane: Section,
    #[serde(skip_serializing_if = "Section::is_empty")]
    host: Section,
    #[serde(skip_serializing_if = "TlsSection::is_empty")]
    tls: TlsSection,
    #[serde(skip_serializing_if = "CredentialSection::is_empty")]
    credential: CredentialSection,
    #[serde(skip_serializing_if = "AuthSection::is_empty")]
    auth: AuthSection,
    #[serde(skip_serializing_if = "WorkspaceSection::is_empty")]
    workspace: WorkspaceSection,
    /// The resolution entries (`permguard config resolve`): an identifier, or a prefix ending
    /// with `/`, and the address the Planes it covers are reached at.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    resolve: std::collections::BTreeMap<String, String>,
}

/// How the workspaces this CLI builds are kept: a team's own rules over what the format allows.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct WorkspaceSection {
    #[serde(skip_serializing_if = "Option::is_none")]
    one_policy_per_file: Option<String>,
}

impl WorkspaceSection {
    fn is_empty(&self) -> bool {
        self.one_policy_per_file.is_none()
    }
}

/// How the endpoints' certificates are checked (TC-1).
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct TlsSection {
    #[serde(skip_serializing_if = "Option::is_none")]
    ca_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    server_name: Option<String>,
}

impl TlsSection {
    fn is_empty(&self) -> bool {
        self.ca_file.is_none() && self.server_name.is_none()
    }
}

/// What the command line proves itself with (TC-1): a certificate and its key, by path or, for
/// the key, by reference, the X.509-SVID a Workload API gives, used only when its socket is
/// named, or a JWT of an `oidc` source in a file.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct CredentialSection {
    #[serde(skip_serializing_if = "Option::is_none")]
    cert: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    chain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_ref: Option<String>,
    #[serde(skip_serializing_if = "SpiffeSection::is_empty")]
    spiffe: SpiffeSection,
    #[serde(skip_serializing_if = "JwtSection::is_empty")]
    jwt: JwtSection,
}

/// A JWT of an `oidc` source, in a file its issuer's agent keeps fresh.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct JwtSection {
    #[serde(skip_serializing_if = "Option::is_none")]
    file: Option<String>,
}

impl JwtSection {
    fn is_empty(&self) -> bool {
        self.file.is_none()
    }
}

impl CredentialSection {
    fn is_empty(&self) -> bool {
        self.cert.is_none()
            && self.key.is_none()
            && self.chain.is_none()
            && self.key_ref.is_none()
            && self.spiffe.is_empty()
            && self.jwt.is_empty()
    }
}

/// How the operator authenticates beyond TLS (TC-1): a token given, by file, never inline, with
/// the key it is bound to.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct AuthSection {
    #[serde(skip_serializing_if = "Option::is_none")]
    token_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    token_key_file: Option<String>,
    #[serde(skip_serializing_if = "ClientSection::is_empty")]
    client: ClientSection,
}

impl AuthSection {
    fn is_empty(&self) -> bool {
        self.token_file.is_none() && self.token_key_file.is_none() && self.client.is_empty()
    }
}

/// Where the command line finds the Platform Plane and its Authority Plane, and the scope its tokens
/// ask; its credential is the `credential` section's.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct ClientSection {
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_ca_file: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_server_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform_anchor: Option<String>,
}

/// The Workload API the credential's X.509-SVID is taken from.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct SpiffeSection {
    #[serde(skip_serializing_if = "Option::is_none")]
    socket: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
}

impl SpiffeSection {
    fn is_empty(&self) -> bool {
        self.socket.is_none() && self.id.is_none()
    }
}

impl ClientSection {
    fn is_empty(&self) -> bool {
        self.platform_anchor.is_none()
            && self.platform.is_none()
            && self.platform_endpoint.is_none()
            && self.tls_ca_file.is_none()
            && self.tls_server_name.is_none()
            && self.scope.is_none()
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct Section {
    #[serde(skip_serializing_if = "Option::is_none")]
    identifier: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint: Option<String>,
}

impl Section {
    fn is_empty(&self) -> bool {
        self.identifier.is_none() && self.endpoint.is_none()
    }
}

impl ConfigFile {
    /// Whether the file states anything at all.
    pub fn is_empty(&self) -> bool {
        self.resolve.is_empty()
            && SETTINGS
                .iter()
                .all(|setting| (setting.read)(self).is_none())
    }

    /// The resolution entries, by identifier or prefix.
    pub fn resolve_entries(&self) -> &std::collections::BTreeMap<String, String> {
        &self.resolve
    }

    /// The resolution entries, to be changed.
    pub fn resolve_entries_mut(&mut self) -> &mut std::collections::BTreeMap<String, String> {
        &mut self.resolve
    }

    /// States a setting, or removes it when given nothing.
    pub fn set(&mut self, setting: &Setting, value: Option<String>) {
        (setting.write)(self, value);
    }

    /// Reads a setting, as the file states it.
    pub fn get(&self, setting: &Setting) -> Option<&str> {
        (setting.read)(self)
    }
}

/// The configuration file, and where it is.
#[derive(Debug)]
pub struct Store {
    path: PathBuf,
    file: ConfigFile,
}

impl Store {
    /// Reads the file, if there is one.
    ///
    /// A file that is not there is not an error: it means every setting is at its default, which is
    /// a perfectly good state for a machine nobody has configured yet. A file that is there and
    /// unreadable *is* an error — silently continuing with defaults would run a command against a
    /// different server than the one the operator configured.
    pub fn open(path: PathBuf) -> Result<Self, Error> {
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Ok(Self {
                    path,
                    file: ConfigFile::default(),
                });
            }
            Err(source) => return Err(Error::Read { path, source }),
        };
        // Every key the file names that no setting reads, all of them, before the typed read
        // stops at the first (BUG-0235, DEC-0006): a misspelled key is never read as a default.
        if let Ok(tree) = serde_norway::from_str::<serde_norway::Value>(&text) {
            let unknown = unknown_keys(&tree);
            if !unknown.is_empty() {
                return Err(Error::Parse {
                    path: path.clone(),
                    detail: format!(
                        "no setting is named {}: the settings are {}",
                        unknown
                            .iter()
                            .map(|key| format!("`{key}`"))
                            .collect::<Vec<_>>()
                            .join(", "),
                        file_keys().into_iter().collect::<Vec<_>>().join(", ")
                    ),
                });
            }
        }
        let file = serde_norway::from_str(&text).map_err(|error| Error::Parse {
            path: path.clone(),
            detail: error.to_string(),
        })?;

        Ok(Self { path, file })
    }

    /// Where the file is, whether or not it exists.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Whether the file exists on disk.
    pub fn exists(&self) -> bool {
        self.path.is_file()
    }

    /// What the file states.
    pub fn file(&self) -> &ConfigFile {
        &self.file
    }

    /// What the file states, to be changed.
    pub fn file_mut(&mut self) -> &mut ConfigFile {
        &mut self.file
    }

    /// Writes the file, creating the directory it lives in.
    ///
    /// The directory is created private to the user. It is where credentials and endpoints of
    /// production systems end up, and a home directory shared with other users is not unusual on
    /// the machines this runs on.
    pub fn save(&self) -> Result<(), Error> {
        if let Some(directory) = self.path.parent() {
            create_private_directory(directory).map_err(|source| Error::Write {
                path: directory.to_path_buf(),
                source,
            })?;
        }

        let body = serde_norway::to_string(&self.file).map_err(|error| Error::Encode {
            detail: error.to_string(),
        })?;
        // An empty document serialises as `{}`, which is technically a map and reads like a mistake.
        let body = if self.file.is_empty() {
            String::new()
        } else {
            body
        };

        // Through the storage library (WP-1.11): whole and flushed, so a settings file is never
        // left half-written.
        let (directory, name) = self
            .path
            .parent()
            .zip(self.path.file_name().and_then(|name| name.to_str()))
            .ok_or_else(|| Error::Write {
                path: self.path.clone(),
                source: std::io::Error::other("the settings path names no file"),
            })?;
        permguard_host_core::storage::Dir::open(directory)
            .and_then(|dir| {
                permguard_host_core::storage::write::replace_bytes(
                    &dir,
                    name,
                    format!("{FILE_HEADER}{body}").as_bytes(),
                )
            })
            .map_err(|source| Error::Write {
                path: self.path.clone(),
                source: std::io::Error::other(source),
            })
    }
}

/// Creates a directory only the user can read.
#[cfg(unix)]
fn create_private_directory(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    if path.is_dir() {
        return Ok(());
    }

    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
}

#[cfg(not(unix))]
fn create_private_directory(path: &Path) -> io::Result<()> {
    if path.is_dir() {
        return Ok(());
    }
    fs::create_dir_all(path)?;
    // Its owner's alone, as `0700` makes it on Unix (BUG-0325).
    crate::owner_only::restrict(path).map_err(io::Error::other)
}

/// Where the configuration file is, given what the operator asked for.
///
/// An explicit path wins, because a CI job that has to be reproducible cannot depend on whose home
/// directory it happens to run in.
pub fn config_path(explicit: Option<&str>) -> Result<PathBuf, Error> {
    if let Some(path) = explicit {
        return Ok(PathBuf::from(path));
    }

    Ok(home_directory()?
        .join(CONFIG_DIRECTORY)
        .join(CONFIG_FOLDER)
        .join(CONFIG_FILE))
}

/// The user's home directory, from the environment.
pub(crate) fn home_directory() -> Result<PathBuf, Error> {
    for name in ["HOME", "USERPROFILE"] {
        if let Some(home) = environment(name).filter(|home| !home.is_empty()) {
            return Ok(PathBuf::from(home));
        }
    }

    Err(Error::NoHome)
}

/// Every way the configuration file can fail us.
/// The dotted path of every key the file may hold, as the file spells it (`controlPlane.endpoint`,
/// `tls.caFile`): read off the settings themselves, each written into an empty file, so a new
/// setting is known here the moment it exists.
fn file_keys() -> std::collections::BTreeSet<String> {
    let mut keys = std::collections::BTreeSet::new();
    for setting in SETTINGS {
        let mut file = ConfigFile::default();
        file.set(setting, Some("x".to_owned()));
        if let Ok(tree) = serde_norway::to_value(&file) {
            leaves(&tree, "", &mut keys);
        }
    }
    keys
}

fn leaves(tree: &serde_norway::Value, prefix: &str, keys: &mut std::collections::BTreeSet<String>) {
    match tree.as_mapping() {
        Some(mapping) => {
            for (key, value) in mapping {
                let name = key.as_str().unwrap_or_default();
                let path = if prefix.is_empty() {
                    name.to_owned()
                } else {
                    format!("{prefix}.{name}")
                };
                leaves(value, &path, keys);
            }
        }
        None => {
            keys.insert(prefix.to_owned());
        }
    }
}

/// Every key of `tree` no setting reads, by its dotted path.
fn unknown_keys(tree: &serde_norway::Value) -> Vec<String> {
    let known = file_keys();
    let mut unknown = Vec::new();
    walk(tree, "", &known, &mut unknown);
    return unknown;

    fn walk(
        tree: &serde_norway::Value,
        prefix: &str,
        known: &std::collections::BTreeSet<String>,
        unknown: &mut Vec<String>,
    ) {
        let Some(mapping) = tree.as_mapping() else {
            return;
        };
        for (key, value) in mapping {
            let name = match key.as_str() {
                Some(name) => name.to_owned(),
                None => format!("{key:?}"),
            };
            let path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}.{name}")
            };
            let section = format!("{path}.");
            // The resolution entries are keyed by identifier: a map of their own, read typed.
            if known.contains(&path) || path == "resolve" {
                continue;
            }
            if known.iter().any(|held| held.starts_with(&section)) {
                walk(value, &path, known, unknown);
            } else {
                unknown.push(path);
            }
        }
    }
}

#[derive(Debug)]
pub enum Error {
    NoHome,
    Read { path: PathBuf, source: io::Error },
    Write { path: PathBuf, source: io::Error },
    Parse { path: PathBuf, detail: String },
    Encode { detail: String },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoHome => write!(
                f,
                "no home directory: neither HOME nor USERPROFILE is set, so pass --config with a path"
            ),
            Self::Read { path, source } => write!(f, "reading {}: {source}", path.display()),
            Self::Write { path, source } => write!(f, "writing {}: {source}", path.display()),
            Self::Parse { path, detail } => {
                write!(f, "{} is not valid configuration: {detail}", path.display())
            }
            Self::Encode { detail } => write!(f, "encoding the configuration: {detail}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// BUG-0069: every variable this CLI reads is one the server passes over, so one environment
    /// can serve a server and the CLI that talks to it.
    #[test]
    fn every_client_variable_is_known_to_the_server() {
        let mut read: Vec<&str> = SETTINGS.iter().map(|setting| setting.env).collect();
        read.extend([
            "PERMGUARD_AUTHOR",
            "PERMGUARD_CONFIG",
            "PERMGUARD_TLS_SKIP_VERIFY",
        ]);
        for name in read {
            assert!(
                permguard_core::config::CLIENT_VARIABLES.contains(&name),
                "`{name}` is read by the CLI and unknown to the server's CLIENT_VARIABLES"
            );
        }
    }

    fn control() -> &'static Setting {
        setting("control-plane.endpoint").expect("the control plane endpoint is a setting")
    }

    fn nothing(_: &str) -> Option<String> {
        None
    }

    /// `req1-iam-community.md` CL CLI: an endpoint is an address that overrides resolution,
    /// with no default, and so is the Plane's identifier, which a command requires.
    #[test]
    fn test_a_setting_nothing_states_is_its_default() {
        let resolved = resolve(control(), &ConfigFile::default(), None, &nothing);

        assert_eq!(resolved.value, "");
        assert_eq!(resolved.origin, Origin::Default);
        for key in [
            "control-plane.identifier",
            "data-plane.identifier",
            "control-plane.endpoint",
            "data-plane.endpoint",
        ] {
            let setting = setting(key).expect("a setting");
            assert_eq!(setting.default, "", "{key} has no default");
        }
    }

    #[test]
    fn test_each_layer_overrides_the_one_below_it() {
        let mut file = ConfigFile::default();
        file.set(control(), Some("http://from-file:6443".to_owned()));

        let from_file = resolve(control(), &file, None, &nothing);

        assert_eq!(from_file.value, "http://from-file:6443");
        assert_eq!(from_file.origin, Origin::File);

        let environment =
            |name: &str| (name == control().env).then(|| "http://from-environment:6443".to_owned());
        let from_environment = resolve(control(), &file, None, &environment);

        assert_eq!(from_environment.value, "http://from-environment:6443");
        assert_eq!(from_environment.origin, Origin::Environment);

        let from_flag = resolve(
            control(),
            &file,
            Some("http://from-flag:6443"),
            &environment,
        );

        assert_eq!(from_flag.value, "http://from-flag:6443");
        assert_eq!(from_flag.origin, Origin::Flag);
    }

    /// An exported-but-empty variable is how a shell unsets one in practice, and it should mean
    /// "nothing stated here" rather than "the endpoint is the empty string".
    #[test]
    fn test_an_empty_environment_variable_states_nothing() {
        let environment = |_: &str| Some(String::new());
        let resolved = resolve(control(), &ConfigFile::default(), None, &environment);

        assert_eq!(resolved.origin, Origin::Default);
    }

    #[test]
    fn test_a_file_only_carries_what_was_set() {
        let mut file = ConfigFile::default();

        assert!(file.is_empty());

        file.set(control(), Some("http://one:6443".to_owned()));

        let written = serde_norway::to_string(&file).expect("a file serialises");

        assert!(written.contains("controlPlane"), "{written}");
        assert!(written.contains("http://one:6443"), "{written}");
        // The setting nobody stated is absent, not pinned to today's default.
        assert!(!written.contains("dataPlane"), "{written}");

        file.set(control(), None);

        assert!(file.is_empty());
    }
}
