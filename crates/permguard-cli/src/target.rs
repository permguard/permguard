// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Which server a command talks to, and which policy store it acts on.
//!
//! One function, used by every command that needs the answer, because an
//! operator should not have to learn a different precedence per command — and
//! because a rule written twice is a rule that will disagree with itself.
//!
//! # The precedence, once
//!
//! ```text
//! endpoint:    flag  >  environment  >  configuration file  >  compiled default
//! zone/ledger: flag  >  workspace  >  whatever the request states
//! tenant:      --tenant beside the flags, `platform` when left out  >  the workspace's
//! ```
//!
//! The endpoint follows the layered pipeline every setting in this CLI
//! follows. The store follows the workspace, because a person standing in a
//! checked-out ledger means *this* ledger: `permguard check` there asks about
//! what they are looking at, whatever a hand-written payload happens to say.
//!
//! # Escaping the workspace
//!
//! `--ignore-workspace` sends the document exactly as written — the escape
//! hatch for trying another ledger's payload from inside a checkout, and for a
//! script that keeps its requests in files. It never affects the endpoint:
//! where to send a request and what to ask about are two different questions,
//! and the flags that answer them are separate.

use permguard_client::TlsOptions;

use crate::args::Globals;
use crate::engine::{FsStore, Workspace};
use crate::failure::Failure;
use crate::settings::Store;
use crate::trace::Trace;

/// What a command was told, before the workspace and the settings are read.
#[derive(Debug, Default, Clone)]
pub struct Asked {
    /// `--tenant`, when the caller named one: the tenant of `--zone`, or of a producer stream.
    pub tenant: Option<String>,
    /// `--zone`, when the caller named one.
    pub zone: Option<String>,
    /// `--ledger`, when the caller named one.
    pub ledger: Option<String>,
    /// `--ignore-workspace`: leave the document's own store alone.
    pub ignore_workspace: bool,
}

/// Where a command sends its request, and what it acts on.
#[derive(Debug, Clone)]
pub struct Target {
    /// The endpoint, resolved through the layers.
    pub endpoint: String,
    /// The Plane's identifier: what its token is asked for.
    pub identifier: permguard_core::identifier::PermguardId,
    /// The tenant of the zone to act on: `--tenant`, `platform` when left out, or the tenant
    /// the workspace tracks (`req1-iam-community.md` CL CLI: "`--tenant` beside `--zone`").
    pub tenant: permguard_core::identifier::Tenant,
    /// The zone to act on, when anything named one.
    pub zone: Option<String>,
    /// The ledger to act on, when anything named one.
    pub ledger: Option<String>,
    /// The ids of the zone and ledger a workspace tracks, when the store came from it: the
    /// ledger's identity, which a rename does not change and a new ledger under the old name does
    /// not take (BUG-0007, DEC-0005).
    pub ids: Option<(String, String)>,
    /// Where the store came from, for `-v` and for a report that has to
    /// explain itself: `flag`, `workspace`, or `payload`.
    pub origin: &'static str,
}

impl Target {
    /// Whether this target names a store to override a document with.
    pub fn names_store(&self) -> bool {
        self.zone.is_some() && self.ledger.is_some()
    }
}

/// The tenant `--tenant` names wherever a zone is named: `platform` when left out
/// (`req1-iam-community.md` CLI), `platform` or an Account ID, 16 decimal digits.
pub fn tenant(named: Option<&str>) -> Result<permguard_core::identifier::Tenant, Failure> {
    match named {
        None => Ok(permguard_core::identifier::Tenant::Platform),
        Some(named) => permguard_core::identifier::Tenant::parse(named).ok_or_else(|| {
            Failure::usage(format!(
                "--tenant `{named}` is not a tenant: `platform` or an Account ID, exactly 16 \
                 decimal digits, the first not `0`"
            ))
        }),
    }
}

/// A Plane a command talks to (`req1-iam-community.md` CLI, Workspace remotes, Resolution).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plane {
    Control,
    Data,
}

impl Plane {
    fn identifier_key(self) -> &'static str {
        match self {
            Self::Control => "control-plane.identifier",
            Self::Data => "data-plane.identifier",
        }
    }

    fn endpoint_key(self) -> &'static str {
        match self {
            Self::Control => "control-plane.endpoint",
            Self::Data => "data-plane.endpoint",
        }
    }

    fn flags(self) -> (&'static str, &'static str) {
        match self {
            Self::Control => ("--control-plane", "--control-endpoint"),
            Self::Data => ("--data-plane", "--data-endpoint"),
        }
    }

    fn kind(self) -> permguard_core::identifier::Kind {
        match self {
            Self::Control => permguard_core::identifier::Kind::ControlPlane,
            Self::Data => permguard_core::identifier::Kind::DataPlane,
        }
    }
}

/// A Plane, by the identifier its token is asked for, and the address it is reached at.
#[derive(Debug, Clone)]
pub struct Reached {
    pub identifier: permguard_core::identifier::PermguardId,
    pub endpoint: String,
}

/// The Plane `plane` a command talks to: its identifier, `--control-plane` or `--data-plane`,
/// their variable or setting, required, with no default; and its address, `--control-endpoint`
/// or `--data-endpoint`, their variable or setting, which override resolution, else resolved
/// from the identifier (`req1-iam-community.md` CL CLI, Resolution).
pub fn plane(
    plane: Plane,
    globals: &Globals,
    store: &Store,
    trace: &Trace,
) -> Result<Reached, Failure> {
    use permguard_core::identifier::PermguardId;
    let (identifier_flag, endpoint_flag) = plane.flags();
    let flagged = match plane {
        Plane::Control => globals.control_plane.as_deref(),
        Plane::Data => globals.data_plane.as_deref(),
    };
    let key = plane.identifier_key();
    let setting = crate::settings::setting(key)
        .ok_or_else(|| Failure::internal(format!("`{key}` is not a setting")))?;
    let named = crate::settings::resolve(
        setting,
        store.file(),
        flagged,
        &crate::settings::environment,
    );
    if named.value.trim().is_empty() {
        return Err(Failure::usage(format!(
            "no {key} is configured: the Plane a command talks to is named by its identifier, \
             with no default; pass {identifier_flag}, set {}, or run `permguard config set {key} \
             <identifier>`",
            setting.env
        )));
    }
    let identifier = PermguardId::parse(named.value.trim())
        .ok()
        .filter(|identifier| identifier.kind() == plane.kind())
        .ok_or_else(|| {
            Failure::usage(format!(
                "{key} is `{}` (from the {}), which is not a `{}` identifier: \
                 permguard://<org>/<partition>/<region>/<tenant>/{}{}",
                named.value,
                named.origin,
                plane.kind(),
                plane.kind(),
                match plane {
                    Plane::Control => "[/<name>]",
                    Plane::Data => "/<name>",
                }
            ))
        })?;
    trace.say(format!("{key} = {identifier} [{}]", named.origin));
    let endpoint_flag_value = match plane {
        Plane::Control => globals.control_endpoint.as_deref(),
        Plane::Data => globals.data_endpoint.as_deref(),
    };
    let given = match endpoint_flag_value {
        Some(value) => Some(value.to_owned()),
        None => setting_value(plane.endpoint_key(), store).map(|(value, _)| value),
    };
    let resolved = crate::resolve::address(
        &identifier,
        given.as_deref(),
        store.file().resolve_entries(),
    )
    .map_err(|error| {
        Failure::usage(match &given {
            Some(_) => format!("{endpoint_flag} or {}: {error}", plane.endpoint_key()),
            None => error,
        })
    })?;
    let endpoint = permguard_client::Endpoint::parse(&resolved.address)
        .map(|endpoint| endpoint.to_string())
        .map_err(|error| Failure::usage(error.to_string()))?;
    trace.say(format!(
        "{identifier} is reached at {endpoint} [{}]",
        resolved.by
    ));
    proved_transport(globals, store, &identifier, &endpoint)?;
    Ok(Reached {
        identifier,
        endpoint,
    })
}

/// Refuses the Plane `identifier` at `address` in the clear once `auth.client.platform_anchor` is
/// set (D-1069, D-883): the anchor says every Plane proves its identifier before anything is
/// sent, and an `http://` or `grpc://` address has no certificate to prove it with, so nothing is
/// sent there. Without an anchor a development workspace reaches it with no credential and no
/// proof (D-1036).
pub fn proved_transport(
    globals: &Globals,
    store: &Store,
    identifier: &impl std::fmt::Display,
    address: &str,
) -> Result<(), Failure> {
    let scheme = address
        .split_once("://")
        .map(|(scheme, _)| scheme.to_ascii_lowercase());
    if !matches!(scheme.as_deref(), Some("http" | "grpc")) {
        return Ok(());
    }
    let Some(anchor) = crate::platform::anchor(globals, store)? else {
        return Ok(());
    };
    let secure = if scheme.as_deref() == Some("http") {
        "https://"
    } else {
        "grpcs://"
    };
    Err(Failure::usage(format!(
        "{identifier} is reached at `{address}`, in the clear: auth.client.platform_anchor \
         (`{}`) asks every Plane to prove its identifier before anything is sent, which only \
         TLS can: reach it as {secure} instead",
        anchor.file
    ))
    .named("validation", permguard_core::codes::client::TLS_EXPECTED))
}

/// Resolves the Plane a command sends to, and the store it is about.
pub fn resolve(
    plane_of: Plane,
    asked: &Asked,
    globals: &Globals,
    store: &Store,
    trace: &Trace,
) -> Result<Target, Failure> {
    // Read before anything is reached: a tenant that is none is the caller's to fix.
    let tenant_asked = tenant(asked.tenant.as_deref())?;
    let reached = plane(plane_of, globals, store, trace)?;
    let endpoint = reached.endpoint.clone();
    let identifier = reached.identifier;
    let target = |tenant, zone, ledger, ids, origin| Target {
        endpoint: endpoint.clone(),
        identifier: identifier.clone(),
        tenant,
        zone,
        ledger,
        ids,
        origin,
    };

    // The flags win, always: they are the most specific thing anybody said.
    if let (Some(zone), Some(ledger)) = (&asked.zone, &asked.ledger) {
        trace.say(format!("store = {tenant_asked}/{zone}/{ledger} [flags]"));

        return Ok(target(
            tenant_asked,
            Some(zone.clone()),
            Some(ledger.clone()),
            None,
            "flag",
        ));
    }
    if asked.zone.is_some() != asked.ledger.is_some() {
        return Err(Failure::usage(
            "--zone and --ledger name one store together: state both, or neither",
        ));
    }

    if asked.ignore_workspace {
        trace.say("store = whatever the request states [--ignore-workspace]");

        return Ok(target(tenant_asked, None, None, None, "payload"));
    }

    // A person standing in a checked-out ledger means this ledger.
    let workspace_store = FsStore::new(&globals.workdir);
    let workspace = Workspace::open(&workspace_store);
    if let Ok(config) = workspace.config()
        && let Some(tracked) = config.ledger
    {
        // The workspace names its ledger's tenant with its zone: a `--tenant` alone would name
        // the tenant of a zone nobody named.
        if asked.tenant.is_some() {
            return Err(Failure::usage(
                "--tenant names the tenant of --zone: state --zone and --ledger with it, or leave \
                 it out to act on the ledger this workspace tracks, in its own tenant",
            ));
        }
        let tracked_tenant = permguard_core::identifier::Tenant::parse(&tracked.tenant)
            .ok_or_else(|| {
                Failure::usage(format!(
                    "the workspace tracks a ledger of the tenant `{}`, which is not a tenant: \
                     check it out again",
                    tracked.tenant
                ))
            })?;
        trace.say(format!(
            "store = {}/{}/{} [workspace]",
            tracked_tenant, tracked.zone, tracked.ledger
        ));

        let ids = (!tracked.zone_id.is_empty() && !tracked.ledger_id.is_empty())
            .then(|| (tracked.zone_id.clone(), tracked.ledger_id.clone()));
        return Ok(target(
            tracked_tenant,
            Some(tracked.zone),
            Some(tracked.ledger),
            ids,
            "workspace",
        ));
    }

    trace.say("store = whatever the request states [no workspace]");

    Ok(target(tenant_asked, None, None, None, "payload"))
}

/// What a connection toward `resource`, a Plane's or a Host's identifier, the Authority Plane when
/// `None`, shows and sends (`req1-iam-community.md` CLI, After the token): the configured
/// credential, one at most, its token asked for that destination and of the listener's profile;
/// or the token a file gives, with the key it is bound to. A relative path from a flag or the environment is resolved
/// against the working directory, one from the configuration file against that file's directory
/// (owner decision of 2026-10-10). Nothing secret is ever traced.
pub fn tls(
    globals: &Globals,
    store: &Store,
    trace: &Trace,
    resource: Option<&permguard_core::identifier::PermguardId>,
) -> Result<TlsOptions, Failure> {
    let mut options = base_tls(globals, store, trace)?;
    match crate::client_token::configured(globals, store, trace)? {
        Some(crate::client_token::Configured::TokenFile(given)) => {
            given.sent_on(&mut options, trace)?;
        }
        Some(_) => {
            if let Some(client) = crate::client_token::client(globals, store, trace)? {
                let resource = resource.map(ToString::to_string);
                trace.say(format!(
                    "its token is asked for {}",
                    resource.as_deref().unwrap_or("the Authority Plane")
                ));
                options.authorizer = Some(std::sync::Arc::new(client).toward(resource.as_deref()));
            }
        }
        None => {}
    }
    Ok(options)
}

/// What a connection to the Plane `identifier` shows and sends, as [`tls`] says, and what its
/// server proves before anything is sent: its certificate's one URI SAN is `identifier`, checked
/// after its DNS name, whatever `--tls-skip-verify` says (`req1-iam-community.md` Who the server is,
/// CL CLI; SEC-021).
pub fn plane_tls(
    globals: &Globals,
    store: &Store,
    trace: &Trace,
    identifier: &permguard_core::identifier::PermguardId,
) -> Result<TlsOptions, Failure> {
    let mut options = tls(globals, store, trace, Some(identifier))?;
    trace.say(format!("its server must prove {identifier}"));
    options.expect_identifier = Some(identifier.to_string());
    Ok(options)
}

/// What a connection to the Operations API shows and sends (`req1-iam-community.md` APIs: a call
/// carries a token for what it is about). Toward `resource`, the Host or a space a call is about,
/// the configured credential's token for it, as [`tls`] gives it, once a Platform Plane names the
/// Authority Plane to ask it of. Otherwise the Host's own material alone, the one credential
/// configured checked first: the certificate on the connection, which the Host's recovery
/// principal is recognised by, or the token a file gives. A credential that obtains its tokens, an
/// SVID, is refused before anything is sent: its token is asked for a destination,
/// and a call naming none has none to ask for, so no token of another destination, the Authority
/// Plane's included, ever reaches whatever answers at `--host-endpoint` (After the token: one
/// `aud` per destination).
pub fn host_tls(
    globals: &Globals,
    store: &Store,
    trace: &Trace,
    resource: Option<&permguard_core::identifier::PermguardId>,
) -> Result<TlsOptions, Failure> {
    if resource.is_some() && crate::platform::is_named(globals, store)? {
        return tls(globals, store, trace, resource);
    }
    let mut options = base_tls(globals, store, trace)?;
    match crate::client_token::configured(globals, store, trace)? {
        None => {}
        Some(crate::client_token::Configured::TokenFile(given)) => {
            given.sent_on(&mut options, trace)?;
        }
        Some(crate::client_token::Configured::Certificate(files)) => {
            files.shown_on(&mut options);
        }
        Some(asking) => {
            return Err(Failure::usage(match resource {
                None => format!(
                    "{} asks its token for what a call is about, and this call names nothing: \
                     name the Host with --host <identifier>, or a space with --space \
                     <identifier>",
                    asking.named()
                ),
                Some(resource) => format!(
                    "{} asks its token for {resource} of the Authority Plane the Platform Plane \
                     names: reach the Platform Plane at --platform-endpoint or \
                     auth.client.platform_endpoint, or name it with --platform or \
                     auth.client.platform",
                    asking.named()
                ),
            }));
        }
    }
    Ok(options)
}

/// Whether TLS verification is off: `--tls-skip-verify`, or `PERMGUARD_TLS_SKIP_VERIFY` set to
/// `true` or `1` (`false` or `0` leave it on). Read here, where TLS is, so a malformed value fails
/// only the commands that use TLS and names the variable (BUG-0240); a variable present and empty
/// is refused too, never read as either (DEC-0019).
pub fn skip_verify(globals: &Globals) -> Result<bool, Failure> {
    if globals.tls_skip_verify {
        return Ok(true);
    }
    let Some(value) = std::env::var_os(SKIP_VERIFY_ENV) else {
        return Ok(false);
    };
    match value.to_string_lossy().trim().to_ascii_lowercase().as_str() {
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => Err(Failure::usage(format!(
            "{SKIP_VERIFY_ENV} is `{}`: write true or false (or 1 or 0), or unset it",
            value.to_string_lossy()
        ))),
    }
}

/// The variable `--tls-skip-verify` is also read from.
const SKIP_VERIFY_ENV: &str = "PERMGUARD_TLS_SKIP_VERIFY";

/// The name an endpoint's certificate is checked against, when one is given, checked to be one a
/// certificate can carry, and refused naming where it was given: the flag, the variable or the
/// configuration file (BUG-0293). A refusal here is the operator's to fix, never a retry.
fn server_name(globals: &Globals, store: &Store) -> Result<Option<String>, Failure> {
    server_name_of(
        ("--tls-server-name", globals.tls_server_name.as_ref()),
        "tls.server_name",
        store,
    )
}

/// The server name `flag` or the setting `key` gives, checked as [`server_name`] checks the
/// planes': the Authority Plane's has its own (BUG-0494).
pub(crate) fn server_name_of(
    (flag, given): (&str, Option<&String>),
    key: &str,
    store: &Store,
) -> Result<Option<String>, Failure> {
    let (value, said) = match given {
        Some(value) => (value.clone(), flag.to_owned()),
        None => match setting_value(key, store) {
            Some((value, crate::settings::Origin::Environment)) => (
                value,
                crate::settings::setting(key)
                    .map_or(key, |setting| setting.env)
                    .to_owned(),
            ),
            Some((value, _)) => (value, format!("`{key}` in {}", store.path().display())),
            None => return Ok(None),
        },
    };
    permguard_client::tls::server_name(&value).map_err(|_| {
        Failure::usage(format!(
            "{said} is `{value}`, which is not a name a certificate can be checked against: \
             write a host name, such as localhost, or an IP address"
        ))
    })?;
    Ok(Some(value))
}

/// How the server's certificate is checked, and nothing of the client: its authority, its name,
/// and whether verification is off.
pub fn base_tls(globals: &Globals, store: &Store, _trace: &Trace) -> Result<TlsOptions, Failure> {
    Ok(TlsOptions {
        ca_file: match &globals.tls_ca_file {
            Some(flag) => Some(rooted_at(&globals.workdir, flag)),
            None => configured("tls.ca_file", store, globals),
        },
        cert_file: None,
        chain_file: None,
        key_file: None,
        server_name: server_name(globals, store)?,
        skip_verify: skip_verify(globals)?,
        key_pem: None,
        token: None,
        authorizer: None,
        server_trust: None,
        expect_identifier: None,
    })
}

/// The credential the flags or the configuration name, a certificate, its intermediates and its
/// key, when they name one: the key a flag (or its variable) names, then a reference,
/// `credential.key_ref`, then the configuration file, where naming it twice is a mistake rather
/// than a precedence. Half a credential, a certificate without its key, a key or a chain without
/// its certificate, is refused.
pub fn credential_files(
    globals: &Globals,
    store: &Store,
    trace: &Trace,
) -> Result<Option<permguard_client::credentials::CertificateFiles>, Failure> {
    use permguard_client::credentials::KeyAt;
    let certificate = match &globals.credential_cert {
        Some(flag) => Some(rooted_at(&globals.workdir, flag)),
        None => configured("credential.cert", store, globals),
    };
    let chain = match &globals.credential_chain {
        Some(flag) => Some(rooted_at(&globals.workdir, flag)),
        None => configured("credential.chain", store, globals),
    };
    let key_file = setting_value("credential.key", store);
    let key_ref = setting_value("credential.key_ref", store);
    let key = if let Some(flag) = &globals.credential_key {
        Some(KeyAt::File(rooted_at(&globals.workdir, flag)))
    } else {
        match (key_ref, key_file) {
            (
                Some((_, crate::settings::Origin::File)),
                Some((_, crate::settings::Origin::File)),
            ) => {
                return Err(Failure::usage(
                    "the client key is named twice in the configuration, by `credential.key` and \
                     by `credential.key_ref`: keep one",
                ));
            }
            (Some((reference, origin)), _) => {
                Some(key_by_reference(&reference, origin, store, globals, trace)?)
            }
            (None, Some(_)) => configured("credential.key", store, globals).map(KeyAt::File),
            (None, None) => None,
        }
    };
    match (certificate, key) {
        (Some(certificate), Some(key)) => {
            Ok(Some(permguard_client::credentials::CertificateFiles {
                certificate,
                chain,
                key,
            }))
        }
        (None, None) if chain.is_some() => Err(Failure::usage(
            "the credential's chain is configured without its certificate: credential.cert \
             (--credential-cert)",
        )),
        (None, None) => Ok(None),
        (Some(_), None) => Err(Failure::usage(
            "the credential's certificate is configured without its key: credential.key \
             (--credential-key) or credential.key_ref",
        )),
        (None, Some(_)) => Err(Failure::usage(
            "the credential's key is configured without its certificate: credential.cert \
             (--credential-cert)",
        )),
    }
}

/// The key a `credential.key_ref` names: a variable's PEM, or a file resolved as its origin resolves.
fn key_by_reference(
    reference: &str,
    origin: crate::settings::Origin,
    store: &Store,
    globals: &Globals,
    trace: &Trace,
) -> Result<permguard_client::credentials::KeyAt, Failure> {
    use permguard_client::credentials::KeyAt;
    match reference.split_once(':') {
        Some(("env", name)) if !name.is_empty() => {
            trace.say(format!(
                "client key: the variable {name} [credential.key_ref]"
            ));
            let pem = std::env::var_os(name).ok_or_else(|| {
                Failure::usage(format!(
                    "`credential.key_ref` names the variable {name}, which is not set"
                ))
            })?;
            let pem = pem.into_string().map_err(|_| {
                Failure::usage(format!(
                    "`credential.key_ref` names the variable {name}, which does not hold text"
                ))
            })?;
            if pem.trim().is_empty() {
                return Err(Failure::usage(format!(
                    "`credential.key_ref` names the variable {name}, which is empty"
                )));
            }
            Ok(KeyAt::Pem(zeroize::Zeroizing::new(pem.into_bytes())))
        }
        Some(("file", named)) if !named.is_empty() => {
            trace.say(format!("client key: {named} [credential.key_ref]"));
            let named = std::path::Path::new(named);
            Ok(KeyAt::File(match origin {
                crate::settings::Origin::File => rooted_at(&config_dir(store), named),
                _ => rooted_at(&globals.workdir, named),
            }))
        }
        _ => Err(Failure::usage(
            "`credential.key_ref` is a reference: env:NAME or file:PATH",
        )),
    }
}

/// A setting the environment or the file states, with where it came from; never a compiled
/// default, none of these having one.
pub(crate) fn setting_value(key: &str, store: &Store) -> Option<(String, crate::settings::Origin)> {
    let setting = crate::settings::setting(key)?;
    let resolved =
        crate::settings::resolve(setting, store.file(), None, &crate::settings::environment);
    (!resolved.value.trim().is_empty()).then_some((resolved.value, resolved.origin))
}

/// A path setting, resolved as its origin says: the configuration file's directory for the file,
/// the working directory for the environment.
pub(crate) fn configured(
    key: &str,
    store: &Store,
    globals: &Globals,
) -> Option<std::path::PathBuf> {
    let (value, origin) = setting_value(key, store)?;
    let named = std::path::Path::new(&value);
    Some(match origin {
        crate::settings::Origin::File => rooted_at(&config_dir(store), named),
        _ => rooted_at(&globals.workdir, named),
    })
}

/// The directory of the configuration file.
fn config_dir(store: &Store) -> std::path::PathBuf {
    store
        .path()
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_default()
}

/// `path` as is when absolute, below `base` otherwise.
pub(crate) fn rooted_at(base: &std::path::Path, path: &std::path::Path) -> std::path::PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

/// Reads the bearer token from `path`, by the library's rule (TC-1): a refusal is a usage error.
pub fn read_token(path: &std::path::Path) -> Result<permguard_client::tls::Secret, Failure> {
    crate::token::read(path).map_err(Failure::usage)
}

/// The one target class a command reaches (TC-1): a command names exactly one, and a flag naming
/// another is a usage error, never a fallback from one plane or Host to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// The workspace and nothing else.
    Local,
    /// The Control Plane public API.
    Control,
    /// The Data Plane public API.
    Data,
    /// The Operations API.
    Host,
    /// A Server Host's volume, offline.
    Volume,
    /// Both plane endpoints: a multi-target probe such as `inspect`.
    Planes,
}

impl Class {
    fn reaches(self) -> &'static str {
        match self {
            Self::Local => "the workspace alone",
            Self::Control => "the control plane",
            Self::Data => "the data plane",
            Self::Host => "the Operations API (`admin`)",
            Self::Volume => "a Server Host's volume",
            Self::Planes => "both planes",
        }
    }
}

/// Refuses a flag that names a target `class` does not reach.
pub fn check_class(command: &str, class: Class, globals: &Globals) -> Result<(), Failure> {
    let named = [
        (
            "--control-endpoint",
            globals.control_endpoint.is_some(),
            matches!(class, Class::Control | Class::Planes),
        ),
        (
            "--data-endpoint",
            globals.data_endpoint.is_some(),
            matches!(class, Class::Data | Class::Planes),
        ),
        (
            "--control-plane",
            globals.control_plane.is_some(),
            matches!(class, Class::Control | Class::Planes),
        ),
        (
            "--data-plane",
            globals.data_plane.is_some(),
            matches!(class, Class::Data | Class::Planes),
        ),
        (
            "--host-endpoint",
            globals.host_endpoint.is_some(),
            class == Class::Host,
        ),
        ("--volume", globals.volume.is_some(), class == Class::Volume),
    ];
    match named.iter().find(|(_, given, allowed)| *given && !allowed) {
        Some((flag, _, _)) => Err(Failure::usage(format!(
            "`{command}` reaches {}; {flag} names another target, and a command never falls \
             back from one to another",
            class.reaches()
        ))),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::identifier::Tenant;

    const THEIRS: &str = "2000000000000077";

    /// A workspace in a fresh directory, tracking `acme/main` of the tenant `THEIRS`.
    fn tracking(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "permguard-target-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("created");
        let store = FsStore::new(&dir);
        let workspace = Workspace::open(&store);
        let mut config = crate::engine::workspace::config::WorkspaceConfig::new();
        config.ledger = Some(crate::engine::workspace::config::LedgerConfig {
            remote: "origin".to_owned(),
            tenant: THEIRS.to_owned(),
            zone: "acme".to_owned(),
            ledger: "main".to_owned(),
            zone_id: String::new(),
            ledger_id: String::new(),
        });
        workspace.save_config(&config).expect("saved");
        dir
    }

    fn globals(workdir: std::path::PathBuf) -> Globals {
        Globals {
            output: crate::output::OutputFormat::Terminal,
            verbose: false,
            workdir,
            config: None,
            control_plane: None,
            control_endpoint: None,
            data_plane: Some(
                "permguard://cluster.local/global/local-region/platform/data-plane/default"
                    .to_owned(),
            ),
            data_endpoint: Some("http://127.0.0.1:1".to_owned()),
            credential_spiffe_socket: None,
            credential_spiffe_id: None,
            credential_jwt_file: None,
            platform_anchor: None,
            host_endpoint: None,
            volume: None,
            token_file: None,
            token_key_file: None,
            platform: None,
            platform_endpoint: None,
            accept_identity: None,
            authority_tls_ca_file: None,
            authority_tls_server_name: None,
            tls_ca_file: None,
            credential_cert: None,
            credential_chain: None,
            credential_key: None,
            tls_server_name: None,
            tls_skip_verify: false,
        }
    }

    fn asked(tenant: Option<&str>, zone: Option<&str>) -> Asked {
        Asked {
            tenant: tenant.map(str::to_owned),
            zone: zone.map(str::to_owned),
            ledger: zone.map(|_| "main".to_owned()),
            ignore_workspace: false,
        }
    }

    /// `req1-iam-community.md` CL CLI ("`--tenant` is taken wherever a zone is named, and is
    /// `platform` when left out"): the tenant goes with the zone that names it, the flags' or
    /// the workspace's, and a `--tenant` alone never re-tenants the workspace's zone.
    #[test]
    fn the_tenant_goes_with_the_zone_that_names_it() {
        let dir = tracking("tenant");
        let globals = globals(dir.clone());
        let store = Store::open(dir.join("absent-config.yml")).expect("an empty configuration");
        let trace = Trace::new(false);
        let resolve = |asked: &Asked| {
            resolve(Plane::Data, asked, &globals, &store, &trace).map_err(|failure| failure.message)
        };

        let workspace = resolve(&asked(None, None)).expect("the workspace's ledger");
        assert_eq!(
            (workspace.tenant.to_string(), workspace.origin),
            (THEIRS.to_owned(), "workspace")
        );
        let flags = resolve(&asked(None, Some("acme"))).expect("the flags' ledger");
        assert_eq!(
            (flags.tenant, flags.origin),
            (Tenant::Platform, "flag"),
            "left out beside --zone: platform"
        );
        let named = resolve(&asked(Some(THEIRS), Some("acme"))).expect("named beside --zone");
        assert_eq!(named.tenant.to_string(), THEIRS);
        let alone = resolve(&asked(Some("platform"), None))
            .map(|target| target.origin)
            .expect_err("a tenant alone in a workspace");
        assert!(alone.contains("--zone"), "{alone}");
        let malformed = resolve(&asked(Some("Application"), Some("acme")))
            .map(|target| target.origin)
            .expect_err("no tenant");
        assert!(malformed.contains("is not a tenant"), "{malformed}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
