// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Who the Host and each Plane it runs are: the one URI SAN of the certificate of their own
//! credential, or, for an SVID or a certificate an external PKI names by its own names, what the
//! published Identity Sources map it to (`req1-iam-community.md` Run a Plane with its credential,
//! An external PKI). It is what a token's `aud` must name for a listener to admit it, and, for the
//! Authority Plane, everything it governs.
//!
//! | Space           | Credential                  | In development, with none configured                       |
//! | --------------- | --------------------------- | ---------------------------------------------------------- |
//! | Host            | `credential`                | `tls/host.pem`, `…/local-region/platform/host/<host_id>`   |
//! | Authority Plane | `authorityPlane.credential` | `tls/authority-plane.pem`, `…/platform/authority-plane`    |
//! | Control Plane   | `controlPlane.credential`   | `tls/control-plane.pem`, `…/platform/control-plane/<name>` |
//! | Data Plane      | `dataPlane.credential`      | `tls/data-plane.pem`, `…/platform/data-plane/<name>`       |
//! | Audit Plane     | `auditPlane.credential`     | `tls/audit-plane.pem`, `…/platform/audit-plane/<name>`     |
//! | Inventory Plane | `inventoryPlane.credential` | `tls/inventory-plane.pem`, `…/platform/inventory-plane/<name>` |
//! | Platform Plane  | `platformPlane.credential`  | `tls/platform-plane.pem`, `…/platform/platform-plane`      |
//!
//! `…` is [`DEVELOPMENT_PREFIX`], `permguard://cluster.local/global/local-region`: every space is
//! under the tenant `platform`, which runs the infrastructure.
//!
//! The development credential is written by provisioning (`permguard-std` `provision.rs`), signed
//! by the volume's local authority, only under `autogenerate` and only when none is configured.
//! The Authority and Platform Plane are one per partition and never named. Every other Plane is an
//! instance, always named (`req1-iam-community.md` Names, D-019 and D-020): `<name>` is its
//! `<plane>.name` when the configuration states one, the shipped configurations `default`, else a
//! UUID v7 the Host generates at the Plane's first start. Either is written once on the volume, in
//! [`NAMES`], and read back at every start, so no restart changes it ([`name_in_development`]).
//!
//! Beside the development Authority Plane, the same authority issues the credentials of two
//! people (`req1-iam-community.md` What goes away), [`DEVELOPMENT_PEOPLE`]: identities, never
//! spaces, so their certificates authenticate a client only.
//!
//! | Person        | In development                                                                   | Type             |
//! | ------------- | -------------------------------------------------------------------------------- | ---------------- |
//! | Administrator | `tls/administrator.pem`, `…/platform/identity-pool/default/identity/administrator` | `administration` |
//! | Developer     | `tls/developer.pem`, `…/platform/identity-pool/default/identity/developer`         | `application`    |

use std::path::{Path, PathBuf};

use permguard_core::Config;
use permguard_core::credential::{Credential, CredentialKeys};
use permguard_core::identifier::{
    HostId, Kind, Name, Org, Partition, PermguardId, Scope, Segment, Tenant, TenantType,
};
use permguard_core::planes::settings::{
    AUTHORITY_CREDENTIAL, CONTROL_CREDENTIAL, DATA_CREDENTIAL, SETTING_AUDIT_PLANE_NAME,
    SETTING_CONTROL_NAME, SETTING_DATA_NAME, SETTING_INVENTORY_PLANE_NAME,
};
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};

/// A space's credential warned of before it expires, a third of its validity left: recorded in
/// the Host's trail (`req1-iam-community.md` Run a Plane with its credential, near expiry).
pub const AUDIT_CREDENTIAL_EXPIRING: &str = "host.credential_expiring";
/// A space's credential past its `notAfter`: no new token is asked with it, and the space stops
/// once its last token has expired.
pub const AUDIT_CREDENTIAL_EXPIRED: &str = "host.credential_expired";

/// The trust domain, partition and region of every identifier provisioning gives in development.
pub const DEVELOPMENT_PREFIX: &str = "permguard://cluster.local/global/local-region";

/// Where the Host keeps the names of the Planes it names itself, below the working directory: one
/// file a kind, `operations/state/names/<kind>`, holding the name and a newline. Written once, never
/// replaced, and backed up with the rest of `operations/`.
pub const NAMES: &str = "operations/state/names";

/// One space whose identifier its credential gives: the Host's, or a Plane's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Space {
    /// What it is, as a message names it.
    pub what: &'static str,
    /// The section of the configuration its credential is stated in.
    pub section: &'static str,
    /// The settings of that credential.
    pub keys: CredentialKeys,
    /// The kind its identifier is of.
    pub kind: Kind,
    /// Where provisioning writes its credential in development, below the working directory: the
    /// certificate and the key.
    pub development: (&'static str, &'static str),
    /// Its identifier in development, a Plane's that is one per partition and never named; `None`
    /// for the Host, whose name is its `host_id`, and for a Plane that is an instance, whose name
    /// the Host gives it ([`name_in_development`]).
    pub development_identifier: Option<&'static str>,
    /// The setting that names it, a Plane's that is an instance, `<plane>.name`: `None` for the
    /// Host and for a Plane never named.
    pub name: Option<&'static str>,
}

/// The Host's own space.
pub const HOST: Space = Space {
    what: "the Host",
    section: "credential",
    keys: permguard_core::config::HOST_CREDENTIAL,
    kind: Kind::Host,
    development: ("tls/host.pem", "tls/host.key"),
    development_identifier: None,
    name: None,
};

/// The Authority Plane's space.
pub const AUTHORITY_PLANE: Space = Space {
    what: "the Authority Plane",
    section: "authorityPlane.credential",
    keys: AUTHORITY_CREDENTIAL,
    kind: Kind::AuthorityPlane,
    development: ("tls/authority-plane.pem", "tls/authority-plane.key"),
    development_identifier: Some(
        "permguard://cluster.local/global/local-region/platform/authority-plane",
    ),
    name: None,
};

/// The Control Plane's space.
pub const CONTROL_PLANE: Space = Space {
    what: "the Control Plane",
    section: "controlPlane.credential",
    keys: CONTROL_CREDENTIAL,
    kind: Kind::ControlPlane,
    development: ("tls/control-plane.pem", "tls/control-plane.key"),
    development_identifier: None,
    name: Some(SETTING_CONTROL_NAME),
};

/// The Data Plane's space.
pub const DATA_PLANE: Space = Space {
    what: "the Data Plane",
    section: "dataPlane.credential",
    keys: DATA_CREDENTIAL,
    kind: Kind::DataPlane,
    development: ("tls/data-plane.pem", "tls/data-plane.key"),
    development_identifier: None,
    name: Some(SETTING_DATA_NAME),
};

/// The Platform Plane's space: its credential is also the certificate its one listener serves,
/// which every Host proves under `platform.anchor`.
pub const PLATFORM_PLANE: Space = Space {
    what: "the Platform Plane",
    section: "platformPlane.credential",
    keys: permguard_core::planes::settings::PlaneSettingKeys::PLATFORM.credential(),
    kind: Kind::PlatformPlane,
    development: ("tls/platform-plane.pem", "tls/platform-plane.key"),
    development_identifier: Some(
        "permguard://cluster.local/global/local-region/platform/platform-plane",
    ),
    name: None,
};

/// The Audit Plane's space: its credential is the certificate its public listener serves, and
/// the identifier every Host's batches and registrations name.
pub const AUDIT_PLANE: Space = Space {
    what: "the Audit Plane",
    section: "auditPlane.credential",
    keys: permguard_core::planes::settings::PlaneSettingKeys::AUDIT.credential(),
    kind: Kind::AuditPlane,
    development: ("tls/audit-plane.pem", "tls/audit-plane.key"),
    development_identifier: None,
    name: Some(SETTING_AUDIT_PLANE_NAME),
};

/// The Inventory Plane's space: the partition's Inventory Plane, where every Host reports what it
/// runs.
pub const INVENTORY_PLANE: Space = Space {
    what: "the Inventory Plane",
    section: "inventoryPlane.credential",
    keys: permguard_core::planes::settings::PlaneSettingKeys::INVENTORY.credential(),
    kind: Kind::InventoryPlane,
    development: ("tls/inventory-plane.pem", "tls/inventory-plane.key"),
    development_identifier: None,
    name: Some(SETTING_INVENTORY_PLANE_NAME),
};

/// A person the local authority issues a credential to beside the development Authority Plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Person {
    /// Where provisioning writes its credential, below the working directory: the certificate and
    /// the key.
    pub development: (&'static str, &'static str),
    /// Its identifier: an identity of the identity pool `default` of `platform`.
    pub identifier: &'static str,
    /// The type its identity record gives it.
    pub r#type: TenantType,
}

/// The two people of development, both of `platform`: the administrator, of type
/// `administration`, given at the Authority Plane's first start what `authority bootstrap` gives
/// one, then the developer, of type `application`, given every zone permission of its tenant.
pub const DEVELOPMENT_PEOPLE: [Person; 2] = [
    Person {
        development: ("tls/administrator.pem", "tls/administrator.key"),
        identifier: "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/administrator",
        r#type: TenantType::Administration,
    },
    Person {
        development: ("tls/developer.pem", "tls/developer.key"),
        identifier: "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/developer",
        r#type: TenantType::Application,
    },
];

impl Space {
    /// The space of the Plane `plane` (`platform`, `authority`, `audit`, `control`, `data`,
    /// `inventory`); `None` for another, which this release gives no identifier.
    pub fn of_plane(plane: &str) -> Option<Self> {
        match plane {
            "platform" => Some(PLATFORM_PLANE),
            "authority" => Some(AUTHORITY_PLANE),
            "audit" => Some(AUDIT_PLANE),
            "control" => Some(CONTROL_PLANE),
            "data" => Some(DATA_PLANE),
            "inventory" => Some(INVENTORY_PLANE),
            _ => None,
        }
    }
}

/// The scope of every identifier provisioning gives in development, [`DEVELOPMENT_PREFIX`]'s:
/// `cluster.local`, `global`, `local-region`.
pub fn development_scope() -> Result<Scope, String> {
    let org = Org::parse("cluster.local").ok_or("the development org does not read")?;
    let region = Segment::parse("local-region").ok_or("the development region does not read")?;
    Ok(Scope::new(org, Partition::Global, region))
}

/// The name the configuration states for `space`, `<plane>.name`, checked; `None` when it states
/// none or the space takes no name.
fn stated_name(config: &Config, space: &Space) -> Result<Option<Name>, String> {
    let Some(key) = space.name else {
        return Ok(None);
    };
    config
        .setting(key)
        .map(|text| Name::parse(text.trim()).map_err(|error| format!("reading {key}: {error}")))
        .transpose()
}

/// The file below `working_dir` that keeps the name of a Plane of `kind`.
fn kept_file(working_dir: &Path, kind: Kind) -> PathBuf {
    working_dir.join(NAMES).join(kind.as_str())
}

/// The name kept on the volume for `space`, written at its first start; `None` before it.
fn kept_name(working_dir: &Path, space: &Space) -> Result<Option<Name>, String> {
    let path = kept_file(working_dir, space.kind);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("reading {}: {error}", path.display())),
    };
    Name::parse(text.trim_end_matches('\n'))
        .map(Some)
        .map_err(|error| format!("{}: the name kept there {error}", path.display()))
}

/// The identifier `space` has in development, when it is known before provisioning writes its
/// credential: a Plane's that is never named, or an instance's whose name the configuration states
/// or the volume keeps. `None` for the Host, whose name is its `host_id`, and for an instance not
/// named yet, which [`name_in_development`] names at its first start.
pub fn development_identifier(
    config: &Config,
    space: &Space,
) -> Result<Option<PermguardId>, String> {
    if let Some(text) = space.development_identifier {
        return PermguardId::parse(text)
            .map(Some)
            .map_err(|error| format!("{}'s development identifier {error}", space.what));
    }
    if space.name.is_none() {
        return Ok(None);
    }
    let name = match stated_name(config, space)? {
        Some(name) => Some(name),
        None => kept_name(config.working_dir(), space)?,
    };
    name.map(|name| instance(space, &name)).transpose()
}

/// What this process knows, at start, of the identifier of `space`, a Plane that is an instance,
/// under `autogenerate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InDevelopment {
    /// Its configuration states its credential, which names it: not provisioning's to name.
    Stated,
    /// The name its configuration states or its volume keeps, the one provisioning writes into its
    /// development credential.
    Named(PermguardId),
    /// Run here with no credential and no name: provisioning generates its name, a UUID v7, at
    /// this start, so nothing can name it before.
    Generated,
    /// Not run in this process, nor named in its configuration: another process names it.
    Elsewhere,
}

/// [`InDevelopment`] of `space` under `config`: what the development Authority Plane seeds its
/// identities from, and what a development Platform Plane's record must name (WP-11): the one
/// source of a development Plane's name is the Host's, [`name_in_development`]. `hosted` says
/// whether this process runs the Plane, as `runtime.planes` selects it.
pub fn in_development(
    config: &Config,
    space: &Space,
    hosted: bool,
) -> Result<InDevelopment, String> {
    if stated(config, space)?.is_some() {
        return Ok(InDevelopment::Stated);
    }
    Ok(match development_identifier(config, space)? {
        Some(identifier) => InDevelopment::Named(identifier),
        None if hosted => InDevelopment::Generated,
        None => InDevelopment::Elsewhere,
    })
}

/// Whether this process runs the Plane `plane`, its settings `keys`: selected by `runtime.planes`
/// and given a listener, so not dormant: the hosting [`in_development`] takes.
pub fn runs_here(
    config: &Config,
    plane: &str,
    keys: permguard_core::planes::settings::PlaneSettingKeys,
) -> bool {
    permguard_core::planes::discovery::plane_enabled(config, plane)
        && [keys.http().addr, keys.grpc().addr].into_iter().any(|key| {
            config
                .setting(key)
                .is_some_and(|address| !address.trim().is_empty())
        })
}

/// The Host's identifier in development, `…/platform/host/<host_id>`, its name its `host_id`.
pub fn host_development_identifier(host_id: HostId) -> Result<PermguardId, String> {
    let name = Name::parse(&host_id.hyphenated())
        .map_err(|error| format!("the Host's `host_id` {error}"))?;
    instance(&HOST, &name)
}

/// The identifier of the instance `space` named `name`, in the development scope.
fn instance(space: &Space, name: &Name) -> Result<PermguardId, String> {
    PermguardId::instance(&development_scope()?, Tenant::Platform, space.kind, name)
        .map_err(|error| format!("{}'s development identifier {error}", space.what))
}

/// The identifier provisioning writes into `space`'s development credential, its name written
/// once on the volume, in [`NAMES`], and read back at every later start (`req1-iam-community.md`
/// Names, Generated once): the name `<plane>.name` states, or the one kept, or a UUID v7 of
/// `unix_millis` and `random` generated now. A Plane never named takes its one identifier, the
/// Host none here: its name is its `host_id`.
///
/// Refused, naming the setting: a stated name other than the one kept, since a name is never
/// changed and another name is another Plane; and on `postgresql-s3` a Plane the configuration
/// does not name, since its replicas share no volume and each would generate a name of its own.
pub fn name_in_development(
    config: &Config,
    space: &Space,
    unix_millis: u64,
    random: [u8; 10],
) -> Result<PermguardId, String> {
    if let Some(text) = space.development_identifier {
        return PermguardId::parse(text)
            .map_err(|error| format!("{}'s development identifier {error}", space.what));
    }
    let Some(key) = space.name else {
        return Err(format!(
            "{} is named by its `host_id`, never in development",
            space.what
        ));
    };
    let stated = stated_name(config, space)?;
    let kept = kept_name(config.working_dir(), space)?;
    let name = match (stated, kept) {
        (Some(stated), Some(kept)) if stated != kept => {
            return Err(format!(
                "{key} names {} `{stated}`, but this volume keeps it as `{kept}` ({}): a name is \
                 never changed, another name is another Plane, on a volume of its own",
                space.what,
                kept_file(config.working_dir(), space.kind).display()
            ));
        }
        (_, Some(kept)) => return instance(space, &kept),
        (Some(stated), None) => stated,
        (None, None) => {
            if config.storage_backend() != permguard_core::volume::Backend::Files {
                return Err(format!(
                    "{key} is required on `{}`: the replicas of {} share no volume to keep a \
                     generated name on, so its configuration names it",
                    config.storage_backend().as_str(),
                    space.what
                ));
            }
            Name::generate_v7(unix_millis, random)
        }
    };
    keep_name(config.working_dir(), space, &name)?;
    // Another start may have kept a name first: the one kept is the Plane's.
    let kept = kept_name(config.working_dir(), space)?
        .ok_or_else(|| format!("{}'s name was not kept", space.what))?;
    instance(space, &kept)
}

/// Writes `name` as the one kept for `space`, unless a name is kept already: never replaced, so
/// two starts that race keep the first, and each reads that one back.
fn keep_name(working_dir: &Path, space: &Space, name: &Name) -> Result<(), String> {
    let path = kept_file(working_dir, space.kind);
    let directory = path
        .parent()
        .ok_or_else(|| format!("{} has no directory", path.display()))?;
    let dir = permguard_host_core::storage::Dir::create_root(directory)
        .map_err(|error| format!("opening {}: {error}", directory.display()))?;
    permguard_host_core::storage::write::publish_immutable(
        &dir,
        space.kind.as_str(),
        format!("{name}\n").as_bytes(),
        &|_| true,
        &|_| true,
    )
    .map(|_| ())
    .map_err(|error| {
        format!(
            "keeping {}'s name in {}: {error}",
            space.what,
            path.display()
        )
    })?;
    permguard_owner_only::restrict_to_owner(&path)
        .map_err(|error| format!("restricting {} to its owner: {error}", path.display()))
}

/// The credential `space` states: the Host's own is one of the configuration's typed settings, a
/// Plane's is read from its section.
fn stated(config: &Config, space: &Space) -> Result<Option<Credential>, String> {
    if space.kind == Kind::Host {
        return Ok(config.credential().cloned());
    }
    Credential::stated(space.keys, |key| config.setting(key)).map_err(|error| format!("{error:#}"))
}

/// The identifier of `space`: the one URI SAN of its credential's certificate, of its kind and
/// under the tenant `platform`. Without a credential, under `autogenerate`, the one provisioning wrote; else
/// refused, naming the setting. An SVID, and a certificate that names no Permguard ID, are refused
/// too: their identifier is what the published Identity Sources map them to, which a starting Host
/// reads from the Authority Plane ([`svid_of`], [`unnamed_chain`]), never a file.
pub fn own_identifier(config: &Config, space: &Space) -> Result<PermguardId, String> {
    let certificate = match stated(config, space)? {
        Some(Credential::Files { cert, .. }) => config.resolve(&cert),
        Some(Credential::Spiffe { .. }) => {
            return Err(format!(
                "{}'s credential is an SVID: its identifier is what the published Identity \
                 Sources map it to, which only a starting Host reads, from the Authority Plane; \
                 give it a certificate ({}.cert and .key)",
                space.what, space.section
            ));
        }
        None if config.autogenerate() => config.working_dir().join(space.development.0),
        None => {
            return Err(format!(
                "{} has no credential: give it a certificate whose one URI SAN is its \
                 identifier, of the kind `{}` ({}.cert and .key)",
                space.what,
                space.kind.as_str(),
                space.section
            ));
        }
    };
    if !names_identifier(&certificate_der(&certificate)?, &certificate)? {
        return Err(format!(
            "{}'s certificate names no Permguard ID: its identifier is what the published Identity \
             Sources map its names to, which only a starting Host reads, from the Authority Plane; \
             give it a certificate whose URI SAN is its identifier ({}.cert and .key)",
            space.what, space.section
        ));
    }
    let identifier = identifier_of(&certificate)?;
    if identifier.kind() != space.kind || identifier.tenant() != Tenant::Platform {
        return Err(format!(
            "{}: its URI SAN `{identifier}` is not the identifier of {}",
            certificate.display(),
            space.what
        ));
    }
    Ok(identifier)
}

/// [`own_identifier`] of a space that has a credential, configured or, under `autogenerate`,
/// written by provisioning; `None` for one that has none, which answers as no identifier.
pub fn own_identifier_if_any(
    config: &Config,
    space: &Space,
) -> Result<Option<PermguardId>, String> {
    let configured = stated(config, space)?.is_some();
    let provisioned = config.autogenerate()
        && development_files(config.working_dir(), space.development)
            .0
            .exists();
    if configured || provisioned {
        own_identifier(config, space).map(Some)
    } else {
        Ok(None)
    }
}

/// Whether `space`'s credential can prove it, checked before the process starts. An SVID, and a
/// certificate an external PKI names by its own names, are admitted: its Host maps them to the
/// space's identifier at start, from the published Identity Sources. A certificate naming a
/// Permguard ID must name one of the space's kind, under `platform` ([`own_identifier`]). Nothing
/// is checked under `autogenerate`, which writes the development credential.
pub fn check_at_start(config: &Config, space: &Space) -> Result<(), String> {
    if config.autogenerate()
        || svid_of(config, space)?.is_some()
        || unnamed_chain(config, space)?.is_some()
    {
        return Ok(());
    }
    own_identifier(config, space).map(|_| ())
}

/// The Workload API socket and the SPIFFE ID `space`'s credential names, when it is an X.509-SVID:
/// the one SVID the space takes (`req1-iam-community.md` Authority Plane and SPIFFE, One SVID per
/// space).
pub fn svid_of(config: &Config, space: &Space) -> Result<Option<(String, String)>, String> {
    Ok(match stated(config, space)? {
        Some(Credential::Spiffe { socket, id }) => Some((socket, id)),
        _ => None,
    })
}

/// Where `space`'s credential certificate is: the configured one, or, under `autogenerate`, the
/// one provisioning wrote; `None` for a space without one, or whose credential is an SVID, which
/// its Host reads from the Workload API.
pub fn certificate_of(config: &Config, space: &Space) -> Result<Option<PathBuf>, String> {
    match stated(config, space)? {
        Some(Credential::Files { cert, .. }) => Ok(Some(config.resolve(&cert))),
        Some(Credential::Spiffe { .. }) => Ok(None),
        None => {
            let provisioned = development_files(config.working_dir(), space.development).0;
            Ok((config.autogenerate() && provisioned.exists()).then_some(provisioned))
        }
    }
}

/// Where `space`'s credential key file is: the configured file, or, under `autogenerate`, the one
/// provisioning wrote; `None` for a space whose credential is an SVID, whose key the Workload API
/// holds, whose key the Host's custody holds, or that has none.
pub fn key_of(config: &Config, space: &Space) -> Result<Option<PathBuf>, String> {
    match stated(config, space)? {
        Some(Credential::Files { key, .. }) => Ok(key.file().map(|file| config.resolve(file))),
        Some(Credential::Spiffe { .. }) => Ok(None),
        None => {
            let provisioned = development_files(config.working_dir(), space.development).1;
            Ok((config.autogenerate() && provisioned.exists()).then_some(provisioned))
        }
    }
}

/// Where the intermediates of `space`'s credential certificate are, when its `chain` names a
/// file; `None` for a credential without one, an SVID, or none.
pub fn chain_of(config: &Config, space: &Space) -> Result<Option<PathBuf>, String> {
    Ok(match stated(config, space)? {
        Some(Credential::Files {
            chain: Some(chain), ..
        }) => Some(config.resolve(&chain)),
        _ => None,
    })
}

/// The chain of `space`'s credential certificate, DER, the certificate first and then the
/// intermediates its `chain` names, when the certificate names no Permguard ID: an external PKI's
/// own names alone, a SAN URI or a DNS name, which the published Identity Sources' rules map to the
/// space's identifier (`req1-iam-community.md` An external PKI; The infrastructure's sources,
/// Mapping). `None` for a certificate with a `permguard://` URI SAN, an SVID, or no credential.
pub fn unnamed_chain(config: &Config, space: &Space) -> Result<Option<Vec<Vec<u8>>>, String> {
    let Some(certificate) = certificate_of(config, space)? else {
        return Ok(None);
    };
    let der = certificate_der(&certificate)?;
    if names_identifier(&der, &certificate)? {
        return Ok(None);
    }
    let mut chain = vec![der];
    if let Some(intermediates) = chain_of(config, space)? {
        let pem = std::fs::read_to_string(&intermediates)
            .map_err(|error| format!("reading {}: {error}", intermediates.display()))?;
        chain.extend(
            crate::x509::pem_certificates(&pem)
                .map_err(|error| format!("{}: {error}", intermediates.display()))?,
        );
    }
    Ok(Some(chain))
}

/// Whether the certificate `der`, read from `path`, names a Permguard ID: a `permguard://` URI
/// SAN.
fn names_identifier(der: &[u8], path: &Path) -> Result<bool, String> {
    let (_, certificate) = X509Certificate::from_der(der)
        .map_err(|error| format!("{}: the certificate does not read: {error}", path.display()))?;
    Ok(certificate
        .subject_alternative_name()
        .map_err(|error| {
            format!(
                "{}: the subject alternative names do not read: {error}",
                path.display()
            )
        })?
        .is_some_and(|extension| {
            extension.value.general_names.iter().any(|name| {
                matches!(name, GeneralName::URI(uri)
                    if uri.starts_with(permguard_core::identifier::SCHEME))
            })
        }))
}

/// The key `space`'s credential names in the Host's custody, `pkcs11` or `kms`: `None` for a key
/// file, an SVID or no credential.
pub fn held_key_of(
    config: &Config,
    space: &Space,
) -> Result<Option<(permguard_core::credential::KeyCustodian, String)>, String> {
    use permguard_core::credential::CredentialKey;
    Ok(match stated(config, space)? {
        Some(Credential::Files {
            key: CredentialKey::Held { custody, reference },
            ..
        }) => Some((custody, reference)),
        _ => None,
    })
}

/// The custody "ring" a credential's held key is named under: the token's label
/// `credential:<thumbprint>`, the KMS key's name `pg-credential-<random>`, the reference a ring's
/// key is kept under in the same custody.
pub const HELD: &str = "credential";

/// A credential's private key held by the Host's key custody, `pkcs11` or `kms`, so it is never
/// a file (`req1-iam-community.md` The key is the identity): every TLS handshake and DPoP proof of
/// the space signs through it, and its bytes never reach this process.
pub struct HeldKey {
    custody: permguard_core::credential::KeyCustodian,
    provider: std::sync::Arc<dyn crate::keys::KeyProvider>,
    slot: String,
    suite: crate::identity::Suite,
    public: Vec<u8>,
    reference: String,
}

impl std::fmt::Debug for HeldKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeldKey")
            .field("custody", &self.custody.as_str())
            .field("reference", &self.reference)
            .finish_non_exhaustive()
    }
}

impl HeldKey {
    /// The key of the certificate at `certificate`, held by `custody` under `reference`: `provider`
    /// opens the custody over the slot it is given, the key's thumbprint. Refused when the custody
    /// holds no such key, or holds another one under it, so a held key is always its certificate's.
    pub fn of_certificate(
        custody: permguard_core::credential::KeyCustodian,
        reference: &str,
        certificate: &Path,
        provider: impl FnOnce(
            &str,
        ) -> Result<
            std::sync::Arc<dyn crate::keys::KeyProvider>,
            crate::keys::KeyError,
        >,
    ) -> Result<Self, String> {
        let (suite, public) = public_key_of(certificate)?;
        // A slot is the key's thumbprint, so a reference names the certificate's key or nothing.
        let slot = permguard_objects::crypto::thumbprint::jwk_thumbprint(suite, &public)
            .map_err(|error| format!("{}: {error}", certificate.display()))?;
        let refused = |error: crate::keys::KeyError| {
            format!(
                "the credential key `{}:{reference}`: {error}",
                custody.as_str()
            )
        };
        let provider = provider(&slot).map_err(refused)?;
        let found = provider.public(&slot, suite).map_err(refused)?;
        if found.bytes != public {
            return Err(format!(
                "the credential key `{}:{reference}` is not the key of {}",
                custody.as_str(),
                certificate.display()
            ));
        }
        Ok(Self {
            custody,
            provider,
            slot,
            suite,
            public,
            reference: reference.to_owned(),
        })
    }

    /// The custody that holds it: `pkcs11` or `kms`.
    pub fn custody(&self) -> &'static str {
        self.custody.as_str()
    }

    /// Its suite: Ed25519, or ECDSA P-256.
    pub fn suite(&self) -> crate::identity::Suite {
        self.suite
    }

    /// Its public half: Ed25519's 32 bytes, P-256's uncompressed point.
    pub fn public(&self) -> &[u8] {
        &self.public
    }

    /// Signs `message` in the custody: `R ‖ S` for Ed25519, `r ‖ s` for P-256.
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, String> {
        self.provider
            .sign(&self.slot, self.suite, message)
            .map_err(|error| error.to_string())
    }
}

/// The key the Host's `custodian` holds in `custody` under `reference`, the key of the certificate
/// at `certificate`: refused when the custody holds no such key, or holds another key under it.
pub fn held_in_custody(
    custodian: &crate::keys::custody::Custodian,
    custody: permguard_core::credential::KeyCustodian,
    reference: &str,
    certificate: &Path,
) -> Result<HeldKey, String> {
    use permguard_core::config::KeyCustody;
    use permguard_core::credential::KeyCustodian;

    let held = match custody {
        KeyCustodian::Pkcs11 => KeyCustody::Pkcs11,
        KeyCustodian::Kms => KeyCustody::Kms,
    };
    HeldKey::of_certificate(custody, reference, certificate, |slot| {
        let slots = std::sync::Arc::new(OneReference {
            slot: slot.to_owned(),
            reference: reference.to_owned(),
        });
        custodian.held(held, HELD, slots)
    })
}

/// The one reference of a credential's held key, in the slot its thumbprint names: the custody
/// reads it, and the Host never writes it, since the workload made the key.
struct OneReference {
    slot: String,
    reference: String,
}

impl crate::keys::slots::SlotStore for OneReference {
    fn read(
        &self,
        kind: crate::keys::slots::Kind,
        slot: &str,
    ) -> Result<Option<Vec<u8>>, crate::keys::KeyError> {
        Ok(
            (kind == crate::keys::slots::Kind::Reference && slot == self.slot)
                .then(|| self.reference.as_bytes().to_vec()),
        )
    }

    fn fill(
        &self,
        _: crate::keys::slots::Kind,
        slot: &str,
        _: &[u8],
    ) -> Result<(), crate::keys::KeyError> {
        Err(not_written(slot))
    }

    fn replace(
        &self,
        _: crate::keys::slots::Kind,
        slot: &str,
        _: &[u8],
    ) -> Result<(), crate::keys::KeyError> {
        Err(not_written(slot))
    }

    fn slots(&self, kind: crate::keys::slots::Kind) -> Result<Vec<String>, crate::keys::KeyError> {
        Ok(if kind == crate::keys::slots::Kind::Reference {
            vec![self.slot.clone()]
        } else {
            Vec::new()
        })
    }

    fn empty(&self, _: crate::keys::slots::Kind, slot: &str) -> Result<(), crate::keys::KeyError> {
        Err(not_written(slot))
    }

    fn place(&self, _: crate::keys::slots::Kind, slot: &str) -> String {
        format!("the credential key `{slot}`")
    }
}

fn not_written(slot: &str) -> crate::keys::KeyError {
    crate::keys::KeyError::Malformed(format!(
        "the credential key `{slot}` is its workload's: the Host neither makes nor removes it"
    ))
}

/// The suite and public half of the key the certificate at `path` names: Ed25519's 32 bytes, or
/// P-256's uncompressed point. Any other key is refused: a held key signs in one of the suites the
/// Host's custodies hold.
pub fn public_key_of(path: &Path) -> Result<(crate::identity::Suite, Vec<u8>), String> {
    use x509_parser::oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY, OID_SIG_ED25519};

    let der = certificate_der(path)?;
    let (_, certificate) = X509Certificate::from_der(&der)
        .map_err(|error| format!("{}: the certificate does not read: {error}", path.display()))?;
    let spki = certificate.public_key();
    let public = spki.subject_public_key.data.to_vec();
    let algorithm = &spki.algorithm;
    if algorithm.algorithm == OID_SIG_ED25519 && public.len() == 32 {
        return Ok((crate::identity::Suite::Ed25519Sha256V1, public));
    }
    let curve = algorithm
        .parameters
        .as_ref()
        .and_then(|parameters| parameters.as_oid().ok());
    if algorithm.algorithm == OID_KEY_TYPE_EC_PUBLIC_KEY
        && curve.as_ref() == Some(&OID_EC_P256)
        && public.len() == 65
    {
        return Ok((crate::identity::Suite::P256Sha256V1, public));
    }
    Err(format!(
        "{}: a key held by the custody is Ed25519 or ECDSA P-256",
        path.display()
    ))
}

/// One space's credential as the Host read it at start: what the Peer API serves of it, and what
/// `permguard host credential show` lists (`req1-iam-community.md` Run a Plane with its
/// credential).
#[derive(Debug, Clone)]
pub struct SpaceCredential {
    /// The space: `None` for the Host's own, `host`, else the plane id of the Plane's.
    pub space: Option<permguard_host_core::ids::PlaneId>,
    /// The identifier it proves, for the life of the space: the one URI SAN of its certificate, or
    /// what the published Identity Sources map an SVID's SPIFFE ID, or the names of a certificate
    /// an external PKI issued, to.
    pub identifier: PermguardId,
    /// Where it comes from.
    pub source: Source,
}

/// Where a space's credential comes from.
#[derive(Debug, Clone)]
pub enum Source {
    /// A certificate file, the file of the intermediates between it and its source's CA when it
    /// names one, sent after it on every handshake and at `/token` (`req1-iam-community.md` An
    /// external PKI, The chain), and its key: a file, or held by the Host's custody.
    Files {
        certificate: PathBuf,
        chain: Option<PathBuf>,
        key: KeyAt,
    },
    /// The X.509-SVID whose SPIFFE ID the space names, from the Workload API at `socket`.
    Svid { socket: String, id: String },
}

/// Where a credential's key is.
#[derive(Debug, Clone)]
pub enum KeyAt {
    File(PathBuf),
    Held(std::sync::Arc<HeldKey>),
}

impl SpaceCredential {
    /// `space`'s credential, proving `identifier`, in the space `plane_id`: its certificate
    /// and key, configured or provisioned in development, a held key opened in `custodian` and
    /// matched to the certificate, so a key the custody does not hold stops the start.
    pub fn read(
        config: &Config,
        space: &Space,
        plane_id: Option<permguard_host_core::ids::PlaneId>,
        identifier: PermguardId,
        custodian: &crate::keys::custody::Custodian,
    ) -> Result<Self, String> {
        let source = match stated(config, space)? {
            Some(Credential::Spiffe { socket, id }) => Source::Svid { socket, id },
            _ => {
                let certificate = certificate_of(config, space)?
                    .ok_or_else(|| format!("{} has no credential certificate", space.what))?;
                let key = match held_key_of(config, space)? {
                    Some((custody, reference)) => KeyAt::Held(std::sync::Arc::new(
                        held_in_custody(custodian, custody, &reference, &certificate)?,
                    )),
                    None => KeyAt::File(
                        key_of(config, space)?
                            .ok_or_else(|| format!("{} has no credential key", space.what))?,
                    ),
                };
                Source::Files {
                    certificate,
                    chain: chain_of(config, space)?,
                    key,
                }
            }
        };
        Ok(Self {
            space: plane_id,
            identifier,
            source,
        })
    }

    /// What its certificate says now, read again so a replaced certificate is what is shown:
    /// `None` for an SVID, which the Workload API holds.
    pub fn certificate(&self) -> Result<Option<Certificate>, String> {
        let Source::Files { certificate, .. } = &self.source else {
            return Ok(None);
        };
        let der = certificate_der(certificate)?;
        let (_, parsed) = X509Certificate::from_der(&der).map_err(|error| {
            format!(
                "{}: the certificate does not read: {error}",
                certificate.display()
            )
        })?;
        let issuer = parsed
            .issuer()
            .iter_common_name()
            .next()
            .and_then(|name| name.as_str().ok().map(str::to_owned))
            .unwrap_or_else(|| parsed.issuer().to_string());
        let not_after = u64::try_from(parsed.validity().not_after.timestamp()).unwrap_or(0);
        let x5t = {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(ring::digest::digest(&ring::digest::SHA256, &der))
        };
        Ok(Some(Certificate {
            issuer,
            not_after,
            x5t,
        }))
    }
}

/// The spaces the Host's Peer API serves, each by its credential (`req1-iam-community.md` APIs):
/// the Control Planes, whose members reach them over it, and the Audit and Inventory Plane every
/// Host ships and reports to over it. A Data Plane's Host opens every connection itself and serves
/// no Peer API from outside, and the Authority Plane serves its own listener.
#[derive(Debug, Clone, Default)]
pub struct PeerApiSpaces(pub Vec<SpaceCredential>);

impl PeerApiSpaces {
    /// The spaces of `credentials` the Peer API serves: each Control Plane, which coordinates
    /// memberships and Key registration, and the Audit and the Inventory Plane, where every Host
    /// registers, ships and reports (`req1-iam-community.md` APIs).
    pub fn of(credentials: &[SpaceCredential]) -> Self {
        Self(
            credentials
                .iter()
                .filter(|held| {
                    held.space.is_some()
                        && matches!(
                            held.identifier.kind(),
                            Kind::ControlPlane | Kind::AuditPlane | Kind::InventoryPlane
                        )
                })
                .cloned()
                .collect(),
        )
    }
}

/// Every space's credential the Host read at start, the Host's first, its key file or the key its
/// custody opened: what a Plane proves who it is with, as the Control Plane's first-contact proof
/// does (`req1-iam-community.md` Workspace remotes).
#[derive(Debug, Clone, Default)]
pub struct SpaceCredentials(pub Vec<SpaceCredential>);

impl SpaceCredentials {
    /// The credential of the space that proves `identifier`.
    pub fn of(&self, identifier: &PermguardId) -> Option<&SpaceCredential> {
        self.0.iter().find(|held| &held.identifier == identifier)
    }
}

/// What a credential certificate says, as `host credential show` lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificate {
    /// The authority that issued it: its issuer's common name, else its issuer's name whole.
    pub issuer: String,
    /// When it stops being valid, in seconds since the epoch.
    pub not_after: u64,
    /// The SHA-256 of its DER, base64url: what a token bound to it names as `cnf.x5t#S256`.
    pub x5t: String,
}

/// Who besides its owner may read the key file at `path` (`req1-iam-community.md` The key is the
/// identity, SEC-015): on Unix the group or others in its mode, on Windows every principal its
/// access list grants anything to besides the current user, `SYSTEM` and the Administrators;
/// `None` when the file is its owner's alone.
pub fn readable_beyond_owner(path: &Path) -> Result<Option<String>, String> {
    let reading = |error: std::io::Error| format!("reading {}: {error}", path.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(path)
            .map_err(reading)?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Ok(Some(format!("its mode is {:04o}, not 0600", mode & 0o777)));
        }
    }
    let beyond = permguard_owner_only::access_beyond_owner(path).map_err(reading)?;
    Ok((!beyond.is_empty()).then(|| format!("its access list grants {}", beyond.join(", "))))
}

/// Judges `space`'s credential key at start, as the volume's files are judged (TS-5): a key file
/// others may read is `storage_mode`, refused from `production` upward and answered as a report in
/// `development`, so a development start shows what `production` would refuse.
pub fn check_key(
    config: &Config,
    space: &Space,
    profile: permguard_core::assurance::AssuranceProfile,
) -> Result<Option<String>, String> {
    let Some(key) = key_of(config, space)? else {
        return Ok(None);
    };
    let Some(beyond) = readable_beyond_owner(&key)? else {
        return Ok(None);
    };
    let detail = format!(
        "{}: {}'s credential key may be read by others than its owner: {beyond}; mount it 0600, \
         owner-only on Windows too ({}.key)",
        permguard_core::codes::storage::MODE,
        space.what,
        space.section
    );
    if profile.at_least(permguard_core::assurance::AssuranceProfile::Production) {
        return Err(detail);
    }
    Ok(Some(detail))
}

/// When the certificate at `path` starts and stops being valid, in seconds since the epoch.
pub fn validity_of(path: &Path) -> Result<(u64, u64), String> {
    validity_of_der(&certificate_der(path)?).map_err(|why| format!("{}: {why}", path.display()))
}

/// When the certificate `der` starts and stops being valid, in seconds since the epoch: an
/// X.509-SVID's, read from the Workload API.
pub fn validity_of_der(der: &[u8]) -> Result<(u64, u64), String> {
    let (_, certificate) = X509Certificate::from_der(der)
        .map_err(|error| format!("the certificate does not read: {error}"))?;
    let seconds = |time: &x509_parser::time::ASN1Time| u64::try_from(time.timestamp()).unwrap_or(0);
    Ok((
        seconds(&certificate.validity().not_before),
        seconds(&certificate.validity().not_after),
    ))
}

/// The first certificate of the PEM file at `path`, in DER.
fn certificate_der(path: &Path) -> Result<Vec<u8>, String> {
    let pem = std::fs::read_to_string(path)
        .map_err(|error| format!("reading {}: {error}", path.display()))?;
    let block = x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes())
        .next()
        .ok_or_else(|| format!("{}: the PEM holds no certificate", path.display()))?
        .map_err(|error| format!("{}: the PEM does not read: {error}", path.display()))?;
    if block.label != "CERTIFICATE" {
        return Err(format!(
            "{}: a `{}` block where a certificate is expected",
            path.display(),
            block.label
        ));
    }
    Ok(block.contents)
}

/// Where a development credential is, below `working_dir`: the certificate and the key a
/// space's or a person's `development` names.
pub fn development_files(
    working_dir: &Path,
    (certificate, key): (&str, &str),
) -> (PathBuf, PathBuf) {
    (working_dir.join(certificate), working_dir.join(key))
}

/// The identifier the certificate at `path` names: its one URI SAN, in canonical form.
pub fn identifier_of(path: &Path) -> Result<PermguardId, String> {
    let der = certificate_der(path)?;
    let (_, certificate) = X509Certificate::from_der(&der)
        .map_err(|error| format!("{}: the certificate does not read: {error}", path.display()))?;
    let uris: Vec<&str> = certificate
        .subject_alternative_name()
        .map_err(|error| {
            format!(
                "{}: the subject alternative names do not read: {error}",
                path.display()
            )
        })?
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::URI(uri) => Some(*uri),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let [uri] = uris.as_slice() else {
        return Err(format!(
            "{}: the certificate holds {} URI SANs: a credential holds exactly one, the \
             workload's identifier",
            path.display(),
            uris.len()
        ));
    };
    PermguardId::parse(uri).map_err(|error| format!("{}: its URI SAN {error}", path.display()))
}

/// The Host's own credential for a test of a whole start, made once its identity is open: a
/// self-signed certificate whose URI SAN is `…/host/<host_id>`, written where the configuration
/// names it, its key owner-only. What a deployment's CA issues in production, and provisioning's
/// local authority under `autogenerate`.
#[cfg(feature = "test-support")]
pub mod testing {
    use super::*;

    /// Writes the Host's credential at the configured `credential.cert` and `.key` when the
    /// certificate is not there yet: the step a test composition registers to run once the Host
    /// identity is open.
    pub fn provision_host(config: &Config, host_id: HostId) -> Result<(), String> {
        let Some(Credential::Files { cert, key, .. }) = stated(config, &HOST)? else {
            return Ok(());
        };
        let Some(key) = key.file() else {
            return Ok(());
        };
        let (cert, key) = (config.resolve(&cert), config.resolve(key));
        if cert.exists() {
            return Ok(());
        }
        write_credential(&cert, &key, host_development_identifier(host_id)?.as_str())
    }

    /// Writes a self-signed credential of `identifier` at `cert` and `key`, the key owner-only,
    /// for a test that brings its own spaces' credentials.
    pub fn write_credential(cert: &Path, key: &Path, identifier: &str) -> Result<(), String> {
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .map_err(|e| e.to_string())?;
        params.subject_alt_names.push(rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(identifier).map_err(|e| e.to_string())?,
        ));
        let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)
            .map_err(|e| e.to_string())?;
        let signed = params.self_signed(&pair).map_err(|e| e.to_string())?;
        if let Some(parent) = cert.parent() {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        std::fs::write(key, pair.serialize_pem()).map_err(|e| e.to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
        }
        permguard_owner_only::restrict_to_owner(key).map_err(|e| e.to_string())?;
        std::fs::write(cert, signed.pem()).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// A scratch directory of its own for `tag`.
    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pg-host-credential-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    fn certificate(dir: &Path, sans: &[&str]) -> PathBuf {
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("params");
        params.subject_alt_names = sans
            .iter()
            .map(|uri| {
                rcgen::SanType::URI(rcgen::string::Ia5String::try_from(*uri).expect("a URI"))
            })
            .collect();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let pem = params.self_signed(&key).expect("signed").pem();
        let path = dir.join(format!("{}.pem", sans.len()));
        std::fs::write(&path, pem).expect("written");
        path
    }

    fn config_with(keys: CredentialKeys, cert: &Path) -> Config {
        Config::from_layers(
            permguard_core::BuildSettings::new("0.0.0-test", "2026", "Test Holder"),
            keys.settings().to_vec(),
            permguard_core::config::Layers {
                file: vec![
                    (keys.cert.to_owned(), cert.display().to_string()),
                    (keys.key.to_owned(), cert.display().to_string()),
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            },
        )
        .expect("the test configuration builds")
    }

    /// Before the start, a certificate an external PKI names by its own names is admitted, its
    /// identifier mapped later by its Host; one naming a Permguard ID must name the space's kind.
    #[test]
    fn a_credential_proves_its_space_s_kind_or_is_mapped_at_start() {
        let unnamed = certificate(&scratch("start-unnamed"), &[]);
        check_at_start(
            &config_with(INVENTORY_PLANE.keys, &unnamed),
            &INVENTORY_PLANE,
        )
        .expect("an external PKI's certificate is mapped at start");

        let own = certificate(
            &scratch("start-own"),
            &["permguard://acme.com/global/eu-west-1/platform/inventory-plane/default"],
        );
        check_at_start(&config_with(INVENTORY_PLANE.keys, &own), &INVENTORY_PLANE)
            .expect("its own kind's");

        let other = certificate(
            &scratch("start-other"),
            &["permguard://acme.com/global/eu-west-1/platform/audit-plane/default"],
        );
        let refused = check_at_start(&config_with(INVENTORY_PLANE.keys, &other), &INVENTORY_PLANE)
            .expect_err("another kind's");
        assert_eq!(
            refused,
            format!(
                "{}: its URI SAN `permguard://acme.com/global/eu-west-1/platform/audit-plane/default` is not the \
                 identifier of the Inventory Plane",
                other.display()
            )
        );
    }

    /// A development configuration on `working_dir`, with `settings` beside it.
    fn development(working_dir: &Path, settings: &[(&str, &str)]) -> Config {
        let mut file: Vec<(String, String)> = vec![
            (
                permguard_core::config::SETTING_WORKING_DIR.to_owned(),
                working_dir.display().to_string(),
            ),
            (
                permguard_core::config::SETTING_AUTOGENERATE.to_owned(),
                "true".to_owned(),
            ),
        ];
        file.extend(
            settings
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
        );
        Config::from_layers(
            permguard_core::BuildSettings::new("0.0.0-test", "2026", "Test Holder"),
            vec![
                SETTING_DATA_NAME.to_owned(),
                SETTING_AUDIT_PLANE_NAME.to_owned(),
            ],
            permguard_core::config::Layers {
                file: file.into_iter().collect(),
                ..Default::default()
            },
        )
        .expect("the test configuration builds")
    }

    /// Names, Generated once (D-019, D-020): a Plane that is an instance is named in development
    /// by its configuration, or takes a UUID v7 generated at its first start; either is kept on the
    /// volume and read back at every later start, whatever the clock and the randomness then; a
    /// Plane never named keeps its one identifier.
    #[test]
    fn sec_068_a_plane_s_name_is_stated_or_generated_once_and_kept_on_the_volume() {
        let dir = scratch("names-generated");
        let config = development(&dir, &[]);
        assert_eq!(development_identifier(&config, &DATA_PLANE), Ok(None));
        let first =
            name_in_development(&config, &DATA_PLANE, 1_767_225_600_000, [7; 10]).expect("named");
        assert_eq!(first.kind(), Kind::DataPlane);
        assert_eq!(first.tenant(), Tenant::Platform);
        let name = first.name().expect("an instance is named");
        assert!(name.is_uuid(), "{first}");
        assert_eq!(
            name,
            &Name::generate_v7(1_767_225_600_000, [7; 10]),
            "the UUID v7 of the time and the randomness given"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join(NAMES).join("data-plane")).expect("kept"),
            format!("{name}\n")
        );
        let again =
            name_in_development(&config, &DATA_PLANE, 1_800_000_000_000, [9; 10]).expect("named");
        assert_eq!(again, first, "read back, never generated again");
        assert_eq!(
            development_identifier(&config, &DATA_PLANE),
            Ok(Some(first.clone()))
        );

        // A Plane never named keeps its one identifier, and nothing is kept for it.
        assert_eq!(
            name_in_development(&config, &AUTHORITY_PLANE, 1, [0; 10])
                .expect("named")
                .to_string(),
            "permguard://cluster.local/global/local-region/platform/authority-plane"
        );
        assert!(!dir.join(NAMES).join("authority-plane").exists());

        // Stated: the name the configuration gives, kept; another one later is refused, naming
        // the setting, since a name is never changed.
        let dir = scratch("names-stated");
        let stated = development(&dir, &[(SETTING_AUDIT_PLANE_NAME, "default")]);
        assert_eq!(
            development_identifier(&stated, &AUDIT_PLANE)
                .expect("read")
                .map(|identifier| identifier.to_string()),
            Some(
                "permguard://cluster.local/global/local-region/platform/audit-plane/default"
                    .to_owned()
            )
        );
        let named = name_in_development(&stated, &AUDIT_PLANE, 1, [1; 10]).expect("named");
        assert_eq!(
            named.to_string(),
            "permguard://cluster.local/global/local-region/platform/audit-plane/default"
        );
        let unstated = development(&dir, &[]);
        assert_eq!(
            name_in_development(&unstated, &AUDIT_PLANE, 2, [2; 10]),
            Ok(named),
            "the name kept, once nothing states it"
        );
        let renamed = development(&dir, &[(SETTING_AUDIT_PLANE_NAME, "2027")]);
        let refused = name_in_development(&renamed, &AUDIT_PLANE, 3, [3; 10]).expect_err("renamed");
        assert!(
            refused.starts_with("PERMGUARD_AUDIT_PLANE_NAME names the Audit Plane `2027`")
                && refused.contains("keeps it as `default`")
                && refused.contains("a name is never changed"),
            "{refused}"
        );

        // A name of neither form is refused as the setting's.
        let wrong = development(&scratch("names-wrong"), &[(SETTING_DATA_NAME, "Billing")]);
        let refused = name_in_development(&wrong, &DATA_PLANE, 1, [1; 10]).expect_err("no name");
        assert!(
            refused.starts_with("reading PERMGUARD_DATA_NAME"),
            "{refused}"
        );
    }

    /// Names, Generated once: replicas on `postgresql-s3` share no volume, so a Plane nothing
    /// names is refused at start, naming the setting, rather than each replica naming its own.
    #[test]
    fn sec_068_a_plane_without_a_volume_to_keep_its_name_is_refused_unless_named() {
        let dir = scratch("names-shared");
        let refused = name_in_development(
            &development(
                &dir,
                &[(
                    permguard_core::config::SETTING_STORAGE_BACKEND,
                    "postgresql-s3",
                )],
            ),
            &DATA_PLANE,
            1,
            [1; 10],
        )
        .expect_err("no volume");
        assert!(
            refused.starts_with("PERMGUARD_DATA_NAME is required on `postgresql-s3`"),
            "{refused}"
        );
        assert!(!dir.join(NAMES).exists(), "nothing generated");
        let named = name_in_development(
            &development(
                &dir,
                &[
                    (
                        permguard_core::config::SETTING_STORAGE_BACKEND,
                        "postgresql-s3",
                    ),
                    (SETTING_DATA_NAME, "billing-dp-01"),
                ],
            ),
            &DATA_PLANE,
            1,
            [1; 10],
        )
        .expect("named by its configuration");
        assert_eq!(
            named.to_string(),
            "permguard://cluster.local/global/local-region/platform/data-plane/billing-dp-01"
        );
    }

    #[test]
    fn sec_015_a_credential_key_others_may_read_is_refused_from_production() {
        use permguard_core::assurance::AssuranceProfile;

        let dir = scratch("key-mode");
        let key = dir.join("data-plane.key");
        std::fs::write(&key, b"a private key").expect("written");
        let config = config_with(DATA_PLANE.keys, &key);
        let open_to_others = || {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt as _;
                std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644))
                    .expect("opened to others");
            }
        };
        open_to_others();
        #[cfg(unix)]
        {
            let refused = check_key(&config, &DATA_PLANE, AssuranceProfile::Production)
                .expect_err("refused from production");
            assert!(
                refused.starts_with("storage_mode: the Data Plane's credential key may be read"),
                "{refused}"
            );
            assert!(refused.contains("0644"), "{refused}");
            let reported = check_key(&config, &DATA_PLANE, AssuranceProfile::Development)
                .expect("reported in development")
                .expect("a report");
            assert_eq!(
                reported, refused,
                "development sees what production refuses"
            );
        }

        // Owner-only: by its mode on Unix, by a protected access list on Windows.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))
                .expect("narrowed");
        }
        permguard_owner_only::restrict_to_owner(&key).expect("owner-only");
        for profile in [AssuranceProfile::Development, AssuranceProfile::Production] {
            assert_eq!(
                check_key(&config, &DATA_PLANE, profile).expect("its owner's alone"),
                None
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A stand-in for the token the `pkcs11` custody reaches: it holds one P-256 key, made by the
    /// workload, labelled as a ring's key is, `<ring>:<thumbprint>`, and answers a slot only
    /// through the reference the slot store keeps.
    struct Token {
        pkcs8: Vec<u8>,
    }

    struct TokenKeys {
        pkcs8: Vec<u8>,
        ring: &'static str,
        slots: std::sync::Arc<dyn crate::keys::slots::SlotStore>,
    }

    impl TokenKeys {
        fn label_of(&self, slot: &str) -> Result<(), crate::keys::KeyError> {
            let held = self
                .slots
                .read(crate::keys::slots::Kind::Reference, slot)?
                .ok_or_else(|| crate::keys::KeyError::Absent(slot.to_owned()))?;
            let key = crate::identity::Suite::P256Sha256V1;
            let pair = permguard_objects::crypto::suite::SigningKey::from_pkcs8(key, &self.pkcs8)
                .expect("the token's key");
            let label = format!(
                "{}:{}",
                self.ring,
                permguard_objects::crypto::thumbprint::jwk_thumbprint(key, pair.public_key())
                    .expect("its thumbprint")
            );
            // The token holds one object, under its label: another label finds nothing.
            if held != label.as_bytes() || !label.ends_with(slot) {
                return Err(crate::keys::KeyError::Absent(
                    String::from_utf8_lossy(&held).into_owned(),
                ));
            }
            Ok(())
        }
    }

    impl crate::keys::KeyProvider for TokenKeys {
        fn name(&self) -> &'static str {
            "pkcs11"
        }
        fn custody(&self) -> crate::keys::Custody {
            crate::keys::Custody::Hsm
        }
        fn generate(
            &self,
            _: &str,
            _: crate::identity::Suite,
        ) -> Result<permguard_host_core::keys::PublicKey, crate::keys::KeyError> {
            unreachable!("a credential's key is never generated by the Host")
        }
        fn generate_addressed(
            &self,
            _: crate::identity::Suite,
        ) -> Result<(String, permguard_host_core::keys::PublicKey), crate::keys::KeyError> {
            unreachable!("a credential's key is never generated by the Host")
        }
        fn slots(&self) -> Result<Vec<String>, crate::keys::KeyError> {
            self.slots.slots(crate::keys::slots::Kind::Reference)
        }
        fn public(
            &self,
            slot: &str,
            suite: crate::identity::Suite,
        ) -> Result<permguard_host_core::keys::PublicKey, crate::keys::KeyError> {
            self.label_of(slot)?;
            let pair = permguard_objects::crypto::suite::SigningKey::from_pkcs8(suite, &self.pkcs8)
                .map_err(|_| crate::keys::KeyError::Malformed("not of the suite".to_owned()))?;
            Ok(permguard_host_core::keys::PublicKey {
                suite,
                bytes: pair.public_key().to_vec(),
            })
        }
        fn sign(
            &self,
            slot: &str,
            suite: crate::identity::Suite,
            message: &[u8],
        ) -> Result<Vec<u8>, crate::keys::KeyError> {
            self.label_of(slot)?;
            let pair = permguard_objects::crypto::suite::SigningKey::from_pkcs8(suite, &self.pkcs8)
                .map_err(|_| crate::keys::KeyError::Malformed("not of the suite".to_owned()))?;
            Ok(pair.sign(message).expect("signs").to_vec())
        }
        fn destroy(&self, _: &str) -> Result<(), crate::keys::KeyError> {
            unreachable!("a credential's key is never removed by the Host")
        }
    }

    impl crate::keys::custody::Remote for Token {
        fn provider(
            &self,
            ring: &'static str,
            slots: std::sync::Arc<dyn crate::keys::slots::SlotStore>,
        ) -> Result<std::sync::Arc<dyn crate::keys::KeyProvider>, crate::keys::KeyError> {
            Ok(std::sync::Arc::new(TokenKeys {
                pkcs8: self.pkcs8.clone(),
                ring,
                slots,
            }))
        }
    }

    /// The certificate of `pkcs8`'s key, naming `identifier`, written below `dir`.
    fn certificate_of_key(dir: &Path, stem: &str, pkcs8: &[u8], identifier: &str) -> PathBuf {
        let key = rcgen::KeyPair::try_from(pkcs8).expect("the key reads");
        let mut params = rcgen::CertificateParams::new(vec!["cp.billing.acme.internal".to_owned()])
            .expect("params");
        params.subject_alt_names.push(rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(identifier).expect("a URI"),
        ));
        let path = dir.join(format!("{stem}.pem"));
        std::fs::write(&path, params.self_signed(&key).expect("signed").pem()).expect("written");
        path
    }

    /// The credential key held by the Host's custody (`req1-iam-community.md` The key is the
    /// identity): opened only as the certificate's key under its reference, and every signature
    /// made there verifies under the certificate's public key; no key file is read.
    #[test]
    fn sec_015_a_held_credential_key_signs_in_the_custody_never_as_a_file() {
        use permguard_core::credential::KeyCustodian;

        let dir = scratch("held");
        let suite = crate::identity::Suite::P256Sha256V1;
        let pkcs8 = permguard_objects::crypto::suite::SigningKey::generate_pkcs8(suite)
            .expect("the workload's key");
        let custodian =
            crate::keys::custody::Custodian::development().with_hsm(std::sync::Arc::new(Token {
                pkcs8: pkcs8.to_vec(),
            }));
        let certificate = certificate_of_key(
            &dir,
            "billing",
            &pkcs8,
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing",
        );
        let (_, public) = public_key_of(&certificate).expect("a P-256 certificate");
        let thumbprint =
            permguard_objects::crypto::thumbprint::jwk_thumbprint(suite, &public).expect("a jkt");
        let reference = format!("{HELD}:{thumbprint}");

        let key = held_in_custody(&custodian, KeyCustodian::Pkcs11, &reference, &certificate)
            .expect("the custody holds the certificate's key");
        assert_eq!(
            (key.suite(), key.public(), key.custody()),
            (suite, &public[..], "pkcs11")
        );
        let signature = key.sign(b"the handshake").expect("signed in the custody");
        suite
            .verify(&public, b"the handshake", &signature)
            .expect("verifies under the certificate's key");

        // A reference naming another key, a certificate of another key, a custody this process
        // has no provider for: each refused, so the start stops.
        let refused = held_in_custody(
            &custodian,
            KeyCustodian::Pkcs11,
            &format!("{HELD}:another"),
            &certificate,
        )
        .expect_err("another label");
        assert!(refused.contains("no key is held"), "{refused}");
        let other = permguard_objects::crypto::suite::SigningKey::generate_pkcs8(suite)
            .expect("another key");
        let stranger = certificate_of_key(
            &dir,
            "stranger",
            &other,
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing",
        );
        assert!(
            held_in_custody(&custodian, KeyCustodian::Pkcs11, &reference, &stranger).is_err(),
            "the custody holds another key than the certificate's"
        );
        let refused = held_in_custody(&custodian, KeyCustodian::Kms, &reference, &certificate)
            .expect_err("no KMS here");
        assert!(
            refused.contains("has no provider in this process"),
            "{refused}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A Control Plane whose credential key the Host's custody holds proves its identifier at a
    /// workspace's first contact through the custody: the proof verifies under the certificate it
    /// carries, and a certificate of another key is refused before anything is signed.
    #[test]
    fn sec_015_a_held_credential_key_signs_the_first_contact_proof_in_the_custody() {
        use crate::first_contact::{self, Claims, SigningCredential};
        use permguard_core::credential::KeyCustodian;

        const BILLING: &str =
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
        let dir = scratch("held-first-contact");
        let suite = crate::identity::Suite::P256Sha256V1;
        let pkcs8 = permguard_objects::crypto::suite::SigningKey::generate_pkcs8(suite)
            .expect("the workload's key");
        let custodian =
            crate::keys::custody::Custodian::development().with_hsm(std::sync::Arc::new(Token {
                pkcs8: pkcs8.to_vec(),
            }));
        let certificate = certificate_of_key(&dir, "billing", &pkcs8, BILLING);
        let (_, public) = public_key_of(&certificate).expect("a P-256 certificate");
        let thumbprint =
            permguard_objects::crypto::thumbprint::jwk_thumbprint(suite, &public).expect("a jkt");
        let key = std::sync::Arc::new(
            held_in_custody(
                &custodian,
                KeyCustodian::Pkcs11,
                &format!("{HELD}:{thumbprint}"),
                &certificate,
            )
            .expect("the custody holds the certificate's key"),
        );
        let billing = |certificate: PathBuf| SpaceCredential {
            space: None,
            identifier: PermguardId::parse(BILLING).expect("an identifier"),
            source: Source::Files {
                certificate,
                chain: None,
                key: KeyAt::Held(std::sync::Arc::clone(&key)),
            },
        };
        let claims = Claims {
            challenge: first_contact::challenge().expect("a challenge"),
            identifier: BILLING.to_owned(),
            host_identity: "sha256:21fe".to_owned(),
            key_ring: first_contact::ring_digest(b"statement"),
        };

        let credential =
            SigningCredential::of(&billing(certificate), None).expect("a certificate's credential");
        let proof = credential.sign(&claims).expect("signed in the custody");
        let (verified, chain) = first_contact::verify(&proof).expect("the proof verifies");
        assert_eq!(verified, claims);
        assert_eq!(chain.len(), 1);

        let other = permguard_objects::crypto::suite::SigningKey::generate_pkcs8(suite)
            .expect("another key");
        let stranger = certificate_of_key(&dir, "stranger", &other, BILLING);
        let refused = SigningCredential::of(&billing(stranger), None)
            .expect("a certificate's credential")
            .sign(&claims)
            .expect_err("a certificate of another key");
        assert!(
            refused.contains("not of the key the custody holds"),
            "{refused}"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_credential_names_exactly_one_identifier() {
        let dir = scratch("one");
        let one = certificate(
            &dir,
            &["permguard://acme.com/global/eu-west-1/platform/control-plane/billing"],
        );
        assert_eq!(
            identifier_of(&one).expect("one").to_string(),
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing"
        );
        for sans in [
            vec![],
            vec![
                "permguard://acme.com/global/eu-west-1/platform/control-plane/billing",
                "permguard://acme.com/global/eu-west-1/platform/control-plane/payments",
            ],
        ] {
            let path = certificate(&dir, &sans);
            assert!(identifier_of(&path).is_err(), "{sans:?}");
        }
        let foreign = scratch("foreign");
        let path = certificate(&foreign, &["spiffe://acme.com/ns/billing"]);
        assert!(identifier_of(&path).is_err(), "a SPIFFE ID");
    }

    /// An external PKI: a certificate that names its space's identifier as a `permguard://` URI
    /// SAN gives it; one named by the PKI's own names alone, a URI of its own or no URI, gives its
    /// chain for the published Identity Sources to map at start, and no identifier from the file.
    #[test]
    fn a_certificate_of_an_external_pki_s_own_names_leaves_its_identifier_to_the_published_rules() {
        let dir = scratch("unnamed");
        let named = certificate(
            &dir,
            &["permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"],
        );
        let config = config_with(DATA_PLANE.keys, &named);
        assert_eq!(unnamed_chain(&config, &DATA_PLANE).expect("read"), None);
        assert_eq!(
            own_identifier(&config, &DATA_PLANE)
                .expect("its URI SAN")
                .to_string(),
            "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"
        );
        for sans in [vec![], vec!["https://id.acme.internal/dp/billing-dp-01"]] {
            let unnamed = certificate(&scratch(&format!("unnamed-{}", sans.len())), &sans);
            let config = config_with(DATA_PLANE.keys, &unnamed);
            let chain = unnamed_chain(&config, &DATA_PLANE)
                .expect("read")
                .expect("its chain, for the published rules");
            assert_eq!(chain.len(), 1, "{sans:?}");
            let refused = own_identifier(&config, &DATA_PLANE).expect_err("no file names it");
            assert!(
                refused.contains("names no Permguard ID")
                    && refused.contains("dataPlane.credential.cert"),
                "{refused}"
            );
        }
    }

    /// Each person of development is an object of the identity pool `default` of `platform`, under
    /// the development Authority Plane's org, partition and region, in canonical form: the
    /// administrator of type `administration`, the developer of type `application`.
    #[test]
    fn the_development_people_are_identities_of_the_platform_s_pool() {
        let authority_plane = PermguardId::parse(
            AUTHORITY_PLANE
                .development_identifier
                .expect("the Authority Plane's development identifier"),
        )
        .expect("canonical");
        for person in DEVELOPMENT_PEOPLE {
            let identifier = PermguardId::parse(person.identifier).expect("canonical");
            assert_eq!(identifier.to_string(), person.identifier);
            assert_eq!(identifier.kind(), Kind::IdentityPool, "{identifier}");
            assert_eq!(identifier.tenant(), Tenant::Platform, "{identifier}");
            assert_eq!(
                identifier.pool().map(|pool| pool.as_str()),
                Some("default"),
                "{identifier}"
            );
            assert_eq!(
                identifier.object_kind(),
                Some(permguard_core::identifier::ObjectKind::Identity),
                "{identifier}"
            );
            assert_eq!(
                (identifier.org(), identifier.region()),
                (authority_plane.org(), authority_plane.region()),
                "{identifier}"
            );
        }
        assert_eq!(
            DEVELOPMENT_PEOPLE.map(|person| person.r#type),
            [TenantType::Administration, TenantType::Application]
        );
    }

    /// An external PKI, The chain: a space's credential keeps the chain file its `chain` names,
    /// which every handshake and `/token` send after the certificate; one without names none.
    #[test]
    fn a_spaces_credential_keeps_the_chain_its_setting_names() {
        let dir = scratch("chain");
        let path = certificate(
            &dir,
            &["permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"],
        );
        let chain = dir.join("chain.pem");
        let with_chain = |chain: Option<&Path>| {
            let mut file = vec![
                (DATA_CREDENTIAL.cert.to_owned(), path.display().to_string()),
                (DATA_CREDENTIAL.key.to_owned(), path.display().to_string()),
            ];
            file.extend(chain.map(|chain| {
                (
                    DATA_CREDENTIAL.chain.to_owned(),
                    chain.display().to_string(),
                )
            }));
            Config::from_layers(
                permguard_core::BuildSettings::new("0.0.0-test", "2026", "Test Holder"),
                DATA_CREDENTIAL.settings().to_vec(),
                permguard_core::config::Layers {
                    file: file.into_iter().collect(),
                    ..Default::default()
                },
            )
            .expect("the test configuration builds")
        };
        let read = |config: &Config| {
            let identifier = own_identifier(config, &DATA_PLANE).expect("its identifier");
            let credential = SpaceCredential::read(
                config,
                &DATA_PLANE,
                None,
                identifier,
                &crate::keys::custody::Custodian::development(),
            )
            .expect("read");
            match credential.source {
                Source::Files { chain, .. } => chain,
                Source::Svid { .. } => panic!("a certificate"),
            }
        };
        assert_eq!(read(&with_chain(Some(&chain))), Some(chain.clone()));
        assert_eq!(
            chain_of(&with_chain(Some(&chain)), &DATA_PLANE).expect("read"),
            Some(chain)
        );
        assert_eq!(read(&with_chain(None)), None);
    }

    #[test]
    fn a_space_takes_only_an_identifier_of_its_kind() {
        let dir = scratch("kind");
        let path = certificate(
            &dir,
            &["permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"],
        );
        let refused = own_identifier(&config_with(CONTROL_CREDENTIAL, &path), &CONTROL_PLANE)
            .expect_err("another kind");
        assert!(
            refused.contains("not the identifier of the Control Plane"),
            "{refused}"
        );
        assert_eq!(
            own_identifier(&config_with(DATA_CREDENTIAL, &path), &DATA_PLANE)
                .expect("its own kind")
                .to_string(),
            "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"
        );
    }
}
