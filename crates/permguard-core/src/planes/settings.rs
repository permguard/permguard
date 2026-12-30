// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a plane reads its listeners and its ring from: the setting keys, the
//! bundles that group them per plane, the configuration-file sections that
//! feed them, and the TLS material they resolve to.
//!
//! Every key is declared here and nowhere else, so the file, the
//! environment and the flags cannot disagree about a name.

use anyhow::{Context, Result};
use serde::Deserialize;

use crate::assurance::AssuranceProfile;
use crate::config::SETTING_MIRRORS_EXPIRE_AFTER;
use crate::credential::{Credential, CredentialKeys, CredentialSection};
use crate::decisions::{
    DecisionStoreSection, DecisionsSection, EventStoreSection, EventsSection, IncludeSection,
    LogDestination,
};
use crate::mirrors::MirrorsSection;
use crate::network::Network;
use crate::storage::StorageSection;
use crate::{Config, TlsSettings, TlsVersion, Value};

use super::PlaneAddresses;

pub use crate::config::SETTING_RUNTIME_PLANES;

mod egress_proxy;
pub use egress_proxy::{
    Bypass, EgressProxy, EgressProxyPassword, Resolve, SETTING_AUTHORITY_EGRESS_PROXY_BYPASS,
    SETTING_AUTHORITY_EGRESS_PROXY_CA, SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF,
    SETTING_AUTHORITY_EGRESS_PROXY_RESOLVE, SETTING_AUTHORITY_EGRESS_PROXY_URL,
    SETTING_AUTHORITY_EGRESS_PROXY_USER, authority_egress_proxy, authority_egress_proxy_password,
};

/// The selected planes that do not gate readiness: every selected plane is required unless named
/// here (P2, required versus optional).
pub const SETTING_RUNTIME_OPTIONAL_PLANES: &str = "PERMGUARD_RUNTIME_OPTIONAL_PLANES";

/// Runtime setting keys for control-plane public addresses.
/// Where this plane tells the world to reach it. See [`SETTING_DATA_HTTP_PUBLIC_URL`].
pub const SETTING_CONTROL_HTTP_PUBLIC_URL: &str = "PERMGUARD_CONTROL_HTTP_PUBLIC_URL";
/// Where this plane's gRPC is reached, when that is not where it binds: what the process registry
/// names as its `grpc_endpoint` (owner decision of 2026-11-15). See
/// [`SETTING_DATA_HTTP_PUBLIC_URL`].
pub const SETTING_CONTROL_GRPC_PUBLIC_URL: &str = "PERMGUARD_CONTROL_GRPC_PUBLIC_URL";
pub const SETTING_CONTROL_HTTP_ENABLED: &str = "PERMGUARD_CONTROL_HTTP_ENABLED";
pub const SETTING_CONTROL_HTTP_ADDR: &str = "PERMGUARD_CONTROL_HTTP_ADDR";
pub const SETTING_CONTROL_HTTP_TLS_ENABLED: &str = "PERMGUARD_CONTROL_HTTP_TLS_ENABLED";
pub const SETTING_CONTROL_HTTP_TLS_CERT: &str = "PERMGUARD_CONTROL_HTTP_TLS_CERT";
pub const SETTING_CONTROL_HTTP_TLS_KEY: &str = "PERMGUARD_CONTROL_HTTP_TLS_KEY";
pub const SETTING_CONTROL_HTTP_TLS_CLIENT_AUTH: &str = "PERMGUARD_CONTROL_HTTP_TLS_CLIENT_AUTH";
pub const SETTING_CONTROL_HTTP_TLS_MIN_VERSION: &str = "PERMGUARD_CONTROL_HTTP_TLS_MIN_VERSION";
pub const SETTING_CONTROL_HTTP_TLS_TERMINATED_UPSTREAM: &str =
    "PERMGUARD_CONTROL_HTTP_TLS_TERMINATED_UPSTREAM";
pub const SETTING_CONTROL_GRPC_ENABLED: &str = "PERMGUARD_CONTROL_GRPC_ENABLED";
pub const SETTING_CONTROL_GRPC_ADDR: &str = "PERMGUARD_CONTROL_GRPC_ADDR";
pub const SETTING_CONTROL_GRPC_TLS_ENABLED: &str = "PERMGUARD_CONTROL_GRPC_TLS_ENABLED";
pub const SETTING_CONTROL_GRPC_TLS_CERT: &str = "PERMGUARD_CONTROL_GRPC_TLS_CERT";
pub const SETTING_CONTROL_GRPC_TLS_KEY: &str = "PERMGUARD_CONTROL_GRPC_TLS_KEY";
pub const SETTING_CONTROL_GRPC_TLS_CLIENT_AUTH: &str = "PERMGUARD_CONTROL_GRPC_TLS_CLIENT_AUTH";
pub const SETTING_CONTROL_GRPC_TLS_MIN_VERSION: &str = "PERMGUARD_CONTROL_GRPC_TLS_MIN_VERSION";
pub const SETTING_CONTROL_GRPC_TLS_TERMINATED_UPSTREAM: &str =
    "PERMGUARD_CONTROL_GRPC_TLS_TERMINATED_UPSTREAM";

/// Runtime setting keys for data-plane public addresses.
/// Where this plane tells the world to reach it, when that is not where it binds.
///
/// A listener binds an address; a discovery document publishes one; behind a Service, an Ingress
/// or a load balancer they are not the same string. `0.0.0.0` in particular is a *listening*
/// address and nothing can dial it — a document naming it sends every client that follows a link
/// nowhere.
pub const SETTING_DATA_HTTP_PUBLIC_URL: &str = "PERMGUARD_DATA_HTTP_PUBLIC_URL";
/// Where this plane's gRPC is reached, when that is not where it binds. See
/// [`SETTING_CONTROL_GRPC_PUBLIC_URL`].
pub const SETTING_DATA_GRPC_PUBLIC_URL: &str = "PERMGUARD_DATA_GRPC_PUBLIC_URL";
pub const SETTING_DATA_HTTP_ENABLED: &str = "PERMGUARD_DATA_HTTP_ENABLED";
pub const SETTING_DATA_HTTP_ADDR: &str = "PERMGUARD_DATA_HTTP_ADDR";
pub const SETTING_DATA_HTTP_TLS_ENABLED: &str = "PERMGUARD_DATA_HTTP_TLS_ENABLED";
pub const SETTING_DATA_HTTP_TLS_CERT: &str = "PERMGUARD_DATA_HTTP_TLS_CERT";
pub const SETTING_DATA_HTTP_TLS_KEY: &str = "PERMGUARD_DATA_HTTP_TLS_KEY";
pub const SETTING_DATA_HTTP_TLS_CLIENT_AUTH: &str = "PERMGUARD_DATA_HTTP_TLS_CLIENT_AUTH";
pub const SETTING_DATA_HTTP_TLS_MIN_VERSION: &str = "PERMGUARD_DATA_HTTP_TLS_MIN_VERSION";
pub const SETTING_DATA_HTTP_TLS_TERMINATED_UPSTREAM: &str =
    "PERMGUARD_DATA_HTTP_TLS_TERMINATED_UPSTREAM";
pub use crate::config::{SETTING_DATA_GRPC_ADDR, SETTING_DATA_GRPC_ENABLED};
pub const SETTING_DATA_GRPC_TLS_ENABLED: &str = "PERMGUARD_DATA_GRPC_TLS_ENABLED";
pub const SETTING_DATA_GRPC_TLS_CERT: &str = "PERMGUARD_DATA_GRPC_TLS_CERT";
pub const SETTING_DATA_GRPC_TLS_KEY: &str = "PERMGUARD_DATA_GRPC_TLS_KEY";
pub const SETTING_DATA_GRPC_TLS_CLIENT_AUTH: &str = "PERMGUARD_DATA_GRPC_TLS_CLIENT_AUTH";
pub const SETTING_DATA_GRPC_TLS_MIN_VERSION: &str = "PERMGUARD_DATA_GRPC_TLS_MIN_VERSION";
pub const SETTING_DATA_GRPC_TLS_TERMINATED_UPSTREAM: &str =
    "PERMGUARD_DATA_GRPC_TLS_TERMINATED_UPSTREAM";

/// Runtime setting keys for authority-plane public addresses: its token endpoint, keys, lists and
/// identities, over HTTP and gRPC alike. See [`SETTING_DATA_HTTP_PUBLIC_URL`].
pub const SETTING_AUTHORITY_HTTP_PUBLIC_URL: &str = "PERMGUARD_AUTHORITY_HTTP_PUBLIC_URL";
/// Where this plane's gRPC is reached, when that is not where it binds. See
/// [`SETTING_CONTROL_GRPC_PUBLIC_URL`].
pub const SETTING_AUTHORITY_GRPC_PUBLIC_URL: &str = "PERMGUARD_AUTHORITY_GRPC_PUBLIC_URL";
pub const SETTING_AUTHORITY_HTTP_ENABLED: &str = "PERMGUARD_AUTHORITY_HTTP_ENABLED";
pub const SETTING_AUTHORITY_HTTP_ADDR: &str = "PERMGUARD_AUTHORITY_HTTP_ADDR";
pub const SETTING_AUTHORITY_HTTP_TLS_ENABLED: &str = "PERMGUARD_AUTHORITY_HTTP_TLS_ENABLED";
pub const SETTING_AUTHORITY_HTTP_TLS_CERT: &str = "PERMGUARD_AUTHORITY_HTTP_TLS_CERT";
pub const SETTING_AUTHORITY_HTTP_TLS_KEY: &str = "PERMGUARD_AUTHORITY_HTTP_TLS_KEY";
pub const SETTING_AUTHORITY_HTTP_TLS_CLIENT_AUTH: &str = "PERMGUARD_AUTHORITY_HTTP_TLS_CLIENT_AUTH";
pub const SETTING_AUTHORITY_HTTP_TLS_MIN_VERSION: &str = "PERMGUARD_AUTHORITY_HTTP_TLS_MIN_VERSION";
pub const SETTING_AUTHORITY_HTTP_TLS_TERMINATED_UPSTREAM: &str =
    "PERMGUARD_AUTHORITY_HTTP_TLS_TERMINATED_UPSTREAM";
pub const SETTING_AUTHORITY_GRPC_ENABLED: &str = "PERMGUARD_AUTHORITY_GRPC_ENABLED";
pub const SETTING_AUTHORITY_GRPC_ADDR: &str = "PERMGUARD_AUTHORITY_GRPC_ADDR";
pub const SETTING_AUTHORITY_GRPC_TLS_ENABLED: &str = "PERMGUARD_AUTHORITY_GRPC_TLS_ENABLED";
pub const SETTING_AUTHORITY_GRPC_TLS_CERT: &str = "PERMGUARD_AUTHORITY_GRPC_TLS_CERT";
pub const SETTING_AUTHORITY_GRPC_TLS_KEY: &str = "PERMGUARD_AUTHORITY_GRPC_TLS_KEY";
pub const SETTING_AUTHORITY_GRPC_TLS_CLIENT_AUTH: &str = "PERMGUARD_AUTHORITY_GRPC_TLS_CLIENT_AUTH";
pub const SETTING_AUTHORITY_GRPC_TLS_MIN_VERSION: &str = "PERMGUARD_AUTHORITY_GRPC_TLS_MIN_VERSION";
pub const SETTING_AUTHORITY_GRPC_TLS_TERMINATED_UPSTREAM: &str =
    "PERMGUARD_AUTHORITY_GRPC_TLS_TERMINATED_UPSTREAM";

/// The Control Plane's own credential (target): its certificate, key and chain, or its SVID.
pub const CONTROL_CREDENTIAL: CredentialKeys = CredentialKeys {
    cert: "PERMGUARD_CONTROL_CREDENTIAL_CERT",
    key: "PERMGUARD_CONTROL_CREDENTIAL_KEY",
    chain: "PERMGUARD_CONTROL_CREDENTIAL_CHAIN",
    spiffe_socket: "PERMGUARD_CONTROL_CREDENTIAL_SPIFFE_SOCKET",
    spiffe_id: "PERMGUARD_CONTROL_CREDENTIAL_SPIFFE_ID",
};
/// The Data Plane's own credential (target).
pub const DATA_CREDENTIAL: CredentialKeys = CredentialKeys {
    cert: "PERMGUARD_DATA_CREDENTIAL_CERT",
    key: "PERMGUARD_DATA_CREDENTIAL_KEY",
    chain: "PERMGUARD_DATA_CREDENTIAL_CHAIN",
    spiffe_socket: "PERMGUARD_DATA_CREDENTIAL_SPIFFE_SOCKET",
    spiffe_id: "PERMGUARD_DATA_CREDENTIAL_SPIFFE_ID",
};
/// The name of a Plane that is an instance (`req1-iam-community.md` Names, D-019 and D-020):
/// `controlPlane.name`, `dataPlane.name`, `auditPlane.name` and `inventoryPlane.name`. Read only
/// where the Host names the Plane itself, under `autogenerate` before its development CA issues the
/// Plane's certificate; anywhere else the Plane's name is the one its credential proves.
pub const SETTING_CONTROL_NAME: &str = "PERMGUARD_CONTROL_NAME";
pub const SETTING_DATA_NAME: &str = "PERMGUARD_DATA_NAME";
pub const SETTING_AUDIT_PLANE_NAME: &str = "PERMGUARD_AUDIT_PLANE_NAME";
pub const SETTING_INVENTORY_PLANE_NAME: &str = "PERMGUARD_INVENTORY_PLANE_NAME";

/// The Control Plane a Data Plane follows (`req1-iam-community.md` Run a Plane with its
/// credential): where to connect, its Peer API, and who must answer there.
pub const SETTING_DATA_CONTROL_URL: &str = "PERMGUARD_DATA_CONTROL_URL";
pub const SETTING_DATA_CONTROL_IDENTIFIER: &str = "PERMGUARD_DATA_CONTROL_IDENTIFIER";

/// The Authority Plane's own credential (target): the credential its listener serves as
/// `…/authority-plane`, never an authority it trusts, which is runtime state.
pub const AUTHORITY_CREDENTIAL: CredentialKeys = CredentialKeys {
    cert: "PERMGUARD_AUTHORITY_CREDENTIAL_CERT",
    key: "PERMGUARD_AUTHORITY_CREDENTIAL_KEY",
    chain: "PERMGUARD_AUTHORITY_CREDENTIAL_CHAIN",
    spiffe_socket: "PERMGUARD_AUTHORITY_CREDENTIAL_SPIFFE_SOCKET",
    spiffe_id: "PERMGUARD_AUTHORITY_CREDENTIAL_SPIFFE_ID",
};

/// The private networks the Authority Plane's trust fetcher may reach (target): addresses or
/// networks in CIDR notation, comma, space or line separated; none unless stated, so no bundle
/// endpoint or CRL address resolving to a loopback, private, link-local or unspecified address is
/// ever fetched.
pub const SETTING_AUTHORITY_EGRESS_ALLOW: &str = "PERMGUARD_AUTHORITY_EGRESS_ALLOW";

/// The recovery principals the Audit Plane admits (D-892): each the Host whose restored Authority
/// Plane it may reconcile and the SHA-256 fingerprint of the recovery principal's certificate,
/// `<host identifier> sha256:<hex>`, one a line, from `auditPlane.recovery`. Read by the Audit
/// Plane alone, for the export of that Authority Plane's space and nothing else.
pub const SETTING_AUDIT_RECOVERY: &str = "PERMGUARD_AUDIT_RECOVERY";

/// One recovery principal the Audit Plane admits: the Host whose Authority Plane's space it may
/// read over mutual TLS with no token, and its certificate's fingerprint, 64 lower-case hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPrincipal {
    pub host: crate::identifier::PermguardId,
    pub fingerprint: String,
}

/// The recovery principals `auditPlane.recovery` names: none unless stated. An entry whose `host`
/// is not a Host's identifier or whose `fingerprint` is not `sha256:<64 hex>` is refused.
pub fn audit_recovery(config: &Config) -> Result<Vec<RecoveryPrincipal>> {
    config
        .setting(SETTING_AUDIT_RECOVERY)
        .map_or(Ok(Vec::new()), recovery_principals)
        .with_context(|| format!("reading {SETTING_AUDIT_RECOVERY}"))
}

fn recovery_principals(text: &str) -> Result<Vec<RecoveryPrincipal>> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(|line| {
            let (host, fingerprint) = line
                .split_once(char::is_whitespace)
                .ok_or_else(|| anyhow::anyhow!("`{line}` names a `host` and a `fingerprint`"))?;
            recovery_principal(host.trim(), fingerprint.trim())
        })
        .collect()
}

fn recovery_principal(host: &str, fingerprint: &str) -> Result<RecoveryPrincipal> {
    let host = crate::identifier::PermguardId::parse(host)
        .map_err(|error| anyhow::anyhow!("`host` `{host}`: {error}"))?;
    if host.kind() != crate::identifier::Kind::Host {
        anyhow::bail!(
            "`host` is `{host}`: a recovery principal recovers the Authority Plane of a Host, \
             `…/host/<host_id>`"
        );
    }
    let lower = fingerprint.to_ascii_lowercase();
    let hex = lower.strip_prefix("sha256:").unwrap_or(&lower);
    if hex.len() != 64 || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        anyhow::bail!(
            "`fingerprint` is `{fingerprint}`: the SHA-256 of the recovery principal's \
             certificate, `sha256:<64 hex>`"
        );
    }
    Ok(RecoveryPrincipal {
        host,
        fingerprint: hex.to_owned(),
    })
}

/// The operations of Planes that run in other processes, which the Authority Plane's metadata
/// lists beside its own Planes' (HX-6): comma-separated, each `<plane>.<verb>`, from
/// `authorityPlane.operations`. Read by the Authority Plane alone.
pub const SETTING_AUTHORITY_OPERATIONS: &str = "PERMGUARD_AUTHORITY_OPERATIONS";

/// The operations `authorityPlane.operations` lists, each an operation of a Plane's own; one that
/// is not is refused by name.
pub fn authority_operations(config: &Config) -> Result<Vec<String>> {
    let Some(listed) = config.setting(SETTING_AUTHORITY_OPERATIONS) else {
        return Ok(Vec::new());
    };
    listed
        .split(',')
        .map(str::trim)
        .filter(|operation| !operation.is_empty())
        .map(|operation| match crate::authz::operations::plane_of(operation) {
            Some(_) => Ok(operation.to_owned()),
            None => anyhow::bail!(
                "{SETTING_AUTHORITY_OPERATIONS} names `{operation}`, which is not an operation of \
                 a Plane's own: `<plane>.<verb>`, under a Plane that is not the Host's or a \
                 first-party one"
            ),
        })
        .collect()
}

/// The setting keys of one plane's configuration section: its two endpoints, and its own signing
/// ring when it has one.
///
/// The first-party planes' keys are the constants below; a Plane written outside this workspace
/// builds its own with [`plane_setting_keys!`](crate::plane_setting_keys), which spells them the
/// same way under a prefix of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaneSettingKeys {
    /// Which plane these keys belong to, so a block that only one plane can
    /// answer for — `mirrors`, `decisions`, `storage` — is refused on the other by name.
    id: &'static str,
    http: PlaneEndpointKeys,
    grpc: PlaneEndpointKeys,
    /// The plane's signing ring: whether it is composed, and the directory setting that is refused
    /// now that its set lives in its space; none for the Authority Plane, whose sets are opened in
    /// its space with no setting of their own.
    keys: Option<(&'static str, &'static str)>,
    /// The plane's own credential, the credential its space proves who it is with (target).
    credential: CredentialKeys,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaneEndpointKeys {
    pub enabled: &'static str,
    pub addr: &'static str,
    /// Where this endpoint is advertised, when it differs from where it binds. Empty for gRPC:
    /// discovery documents publish HTTP addresses, and there is nothing to advertise for a
    /// surface no document links to.
    pub public_url: Option<&'static str>,
    pub tls: PlaneTlsKeys,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlaneTlsKeys {
    pub enabled: &'static str,
    pub cert: &'static str,
    pub key: &'static str,
    /// `none` or `credential` (`req1-iam-community.md` Configure a listener).
    pub client_auth: &'static str,
    pub min_version: &'static str,
    /// An ingress or a sidecar terminates TLS in front of the endpoint (WP-2.11).
    pub terminated_upstream: &'static str,
}

/// A plane's configuration-file section: its name, `controlPlane` say, and the keys it fills.
#[derive(Debug, Clone, Copy)]
pub struct PlaneSection {
    pub name: &'static str,
    pub keys: PlaneSettingKeys,
}

impl PlaneSettingKeys {
    /// The keys of a plane with no signing ring of its own, as
    /// [`plane_setting_keys!`](crate::plane_setting_keys) builds them.
    pub const fn new(
        id: &'static str,
        http: PlaneEndpointKeys,
        grpc: PlaneEndpointKeys,
        credential: CredentialKeys,
    ) -> Self {
        Self {
            id,
            http,
            grpc,
            keys: None,
            credential,
        }
    }

    /// The plane these keys belong to.
    pub const fn id(&self) -> &'static str {
        self.id
    }

    /// The keys of the HTTP endpoint.
    pub const fn http(&self) -> PlaneEndpointKeys {
        self.http
    }

    /// The keys of the gRPC endpoint.
    pub const fn grpc(&self) -> PlaneEndpointKeys {
        self.grpc
    }

    /// The keys of the plane's own credential.
    pub const fn credential(&self) -> CredentialKeys {
        self.credential
    }

    /// The setting that names the plane, `<plane>.name`, when it is an instance and so always
    /// named: the Control, Data, Audit and Inventory Plane. `None` for the Authority Plane and the
    /// Platform Plane, one per partition and never named, and for a plane of another product.
    pub fn name(&self) -> Option<&'static str> {
        match self.id {
            "control" => Some(SETTING_CONTROL_NAME),
            "data" => Some(SETTING_DATA_NAME),
            "audit" => Some(SETTING_AUDIT_PLANE_NAME),
            "inventory" => Some(SETTING_INVENTORY_PLANE_NAME),
            _ => None,
        }
    }

    pub const CONTROL: Self = Self {
        id: "control",
        http: PlaneEndpointKeys {
            enabled: SETTING_CONTROL_HTTP_ENABLED,
            addr: SETTING_CONTROL_HTTP_ADDR,
            public_url: Some(SETTING_CONTROL_HTTP_PUBLIC_URL),
            tls: PlaneTlsKeys {
                enabled: SETTING_CONTROL_HTTP_TLS_ENABLED,
                cert: SETTING_CONTROL_HTTP_TLS_CERT,
                key: SETTING_CONTROL_HTTP_TLS_KEY,
                client_auth: SETTING_CONTROL_HTTP_TLS_CLIENT_AUTH,
                min_version: SETTING_CONTROL_HTTP_TLS_MIN_VERSION,
                terminated_upstream: SETTING_CONTROL_HTTP_TLS_TERMINATED_UPSTREAM,
            },
        },
        grpc: PlaneEndpointKeys {
            enabled: SETTING_CONTROL_GRPC_ENABLED,
            addr: SETTING_CONTROL_GRPC_ADDR,
            public_url: Some(SETTING_CONTROL_GRPC_PUBLIC_URL),
            tls: PlaneTlsKeys {
                enabled: SETTING_CONTROL_GRPC_TLS_ENABLED,
                cert: SETTING_CONTROL_GRPC_TLS_CERT,
                key: SETTING_CONTROL_GRPC_TLS_KEY,
                client_auth: SETTING_CONTROL_GRPC_TLS_CLIENT_AUTH,
                min_version: SETTING_CONTROL_GRPC_TLS_MIN_VERSION,
                terminated_upstream: SETTING_CONTROL_GRPC_TLS_TERMINATED_UPSTREAM,
            },
        },
        keys: Some((
            crate::config::SETTING_CONTROL_KEYS_ENABLED,
            crate::config::SETTING_CONTROL_KEYS_DIRECTORY,
        )),
        credential: CONTROL_CREDENTIAL,
    };

    pub const DATA: Self = Self {
        id: "data",
        http: PlaneEndpointKeys {
            enabled: SETTING_DATA_HTTP_ENABLED,
            addr: SETTING_DATA_HTTP_ADDR,
            public_url: Some(SETTING_DATA_HTTP_PUBLIC_URL),
            tls: PlaneTlsKeys {
                enabled: SETTING_DATA_HTTP_TLS_ENABLED,
                cert: SETTING_DATA_HTTP_TLS_CERT,
                key: SETTING_DATA_HTTP_TLS_KEY,
                client_auth: SETTING_DATA_HTTP_TLS_CLIENT_AUTH,
                min_version: SETTING_DATA_HTTP_TLS_MIN_VERSION,
                terminated_upstream: SETTING_DATA_HTTP_TLS_TERMINATED_UPSTREAM,
            },
        },
        grpc: PlaneEndpointKeys {
            enabled: SETTING_DATA_GRPC_ENABLED,
            addr: SETTING_DATA_GRPC_ADDR,
            public_url: Some(SETTING_DATA_GRPC_PUBLIC_URL),
            tls: PlaneTlsKeys {
                enabled: SETTING_DATA_GRPC_TLS_ENABLED,
                cert: SETTING_DATA_GRPC_TLS_CERT,
                key: SETTING_DATA_GRPC_TLS_KEY,
                client_auth: SETTING_DATA_GRPC_TLS_CLIENT_AUTH,
                min_version: SETTING_DATA_GRPC_TLS_MIN_VERSION,
                terminated_upstream: SETTING_DATA_GRPC_TLS_TERMINATED_UPSTREAM,
            },
        },
        keys: Some((
            crate::config::SETTING_DATA_KEYS_ENABLED,
            crate::config::SETTING_DATA_KEYS_DIRECTORY,
        )),
        credential: DATA_CREDENTIAL,
    };

    pub const AUTHORITY: Self = Self {
        id: "authority",
        http: PlaneEndpointKeys {
            enabled: SETTING_AUTHORITY_HTTP_ENABLED,
            addr: SETTING_AUTHORITY_HTTP_ADDR,
            public_url: Some(SETTING_AUTHORITY_HTTP_PUBLIC_URL),
            tls: PlaneTlsKeys {
                enabled: SETTING_AUTHORITY_HTTP_TLS_ENABLED,
                cert: SETTING_AUTHORITY_HTTP_TLS_CERT,
                key: SETTING_AUTHORITY_HTTP_TLS_KEY,
                client_auth: SETTING_AUTHORITY_HTTP_TLS_CLIENT_AUTH,
                min_version: SETTING_AUTHORITY_HTTP_TLS_MIN_VERSION,
                terminated_upstream: SETTING_AUTHORITY_HTTP_TLS_TERMINATED_UPSTREAM,
            },
        },
        grpc: PlaneEndpointKeys {
            enabled: SETTING_AUTHORITY_GRPC_ENABLED,
            addr: SETTING_AUTHORITY_GRPC_ADDR,
            public_url: Some(SETTING_AUTHORITY_GRPC_PUBLIC_URL),
            tls: PlaneTlsKeys {
                enabled: SETTING_AUTHORITY_GRPC_TLS_ENABLED,
                cert: SETTING_AUTHORITY_GRPC_TLS_CERT,
                key: SETTING_AUTHORITY_GRPC_TLS_KEY,
                client_auth: SETTING_AUTHORITY_GRPC_TLS_CLIENT_AUTH,
                min_version: SETTING_AUTHORITY_GRPC_TLS_MIN_VERSION,
                terminated_upstream: SETTING_AUTHORITY_GRPC_TLS_TERMINATED_UPSTREAM,
            },
        },
        keys: None,
        credential: AUTHORITY_CREDENTIAL,
    };

    /// The Platform Plane's (target): one HTTP listener, served with its credential, and no
    /// gRPC; its section is read whole by [`platform_plane_settings`].
    pub const PLATFORM: Self = crate::plane_setting_keys!("platform", "PERMGUARD_PLATFORM_PLANE");

    /// The Audit Plane's (target): its public listener, HTTP and gRPC, and its credential.
    pub const AUDIT: Self = crate::plane_setting_keys!("audit", "PERMGUARD_AUDIT_PLANE");
    /// The Inventory Plane's (target): its public listeners and its credential, under
    /// `inventoryPlane`.
    pub const INVENTORY: Self =
        crate::plane_setting_keys!("inventory", "PERMGUARD_INVENTORY_PLANE");

    pub const fn addresses(self) -> PlaneAddresses {
        PlaneAddresses::settings(self.http, self.grpc)
    }

    pub fn settings(self) -> Vec<&'static str> {
        let mut settings: Vec<&'static str> = self.http.settings().to_vec();
        settings.extend(self.grpc.settings());
        if let Some((enabled, directory)) = self.keys {
            settings.extend([enabled, directory]);
        }
        settings.extend(self.credential.settings());
        settings.extend(self.name());
        // The trust fetcher, and the operations its metadata lists, are the Authority Plane's
        // alone.
        if self.id == "authority" {
            settings.extend([SETTING_AUTHORITY_EGRESS_ALLOW, SETTING_AUTHORITY_OPERATIONS]);
            settings.extend(egress_proxy::SETTINGS.map(|(key, _)| key));
        }
        // The recovery principals it admits are the Audit Plane's alone.
        if self.id == "audit" {
            settings.push(SETTING_AUDIT_RECOVERY);
        }
        // The Control Plane it follows is the Data Plane's alone.
        if self.id == "data" {
            settings.extend([SETTING_DATA_CONTROL_URL, SETTING_DATA_CONTROL_IDENTIFIER]);
        }
        // Where each transport is reached: the documents' links, and the registry's
        // `grpc_endpoint`.
        for key in [self.http.public_url, self.grpc.public_url]
            .into_iter()
            .flatten()
        {
            settings.push(key);
        }
        settings
    }
}

impl PlaneEndpointKeys {
    pub const fn settings(self) -> [&'static str; 8] {
        [
            self.enabled,
            self.addr,
            self.tls.enabled,
            self.tls.cert,
            self.tls.key,
            self.tls.client_auth,
            self.tls.min_version,
            self.tls.terminated_upstream,
        ]
    }
}

/// The setting keys of a plane's section, spelled as the first-party planes spell theirs, under
/// `prefix`: `plane_setting_keys!("edge", "PERMGUARD_EDGE")` names `PERMGUARD_EDGE_HTTP_ADDR`,
/// `PERMGUARD_EDGE_HTTP_TLS_CERT`, `PERMGUARD_EDGE_GRPC_ADDR`, `PERMGUARD_EDGE_CREDENTIAL_CERT`
/// and the rest.
///
/// A macro because every layer of the configuration keys its settings by `&'static str`: the
/// names are built at compile time, so nothing is leaked or allocated at run time.
///
/// ```
/// use permguard_core::planes::settings::PlaneSettingKeys;
///
/// const EDGE: PlaneSettingKeys = permguard_core::plane_setting_keys!("edge", "PERMGUARD_EDGE");
///
/// assert_eq!(EDGE.id(), "edge");
/// assert_eq!(EDGE.http().addr, "PERMGUARD_EDGE_HTTP_ADDR");
/// assert_eq!(EDGE.grpc().tls.cert, "PERMGUARD_EDGE_GRPC_TLS_CERT");
/// ```
#[macro_export]
macro_rules! plane_setting_keys {
    ($id:literal, $prefix:literal) => {
        $crate::planes::settings::PlaneSettingKeys::new(
            $id,
            $crate::plane_setting_keys!(@endpoint $prefix, "HTTP"),
            $crate::plane_setting_keys!(@endpoint $prefix, "GRPC"),
            $crate::credential::CredentialKeys {
                cert: concat!($prefix, "_CREDENTIAL_CERT"),
                key: concat!($prefix, "_CREDENTIAL_KEY"),
                chain: concat!($prefix, "_CREDENTIAL_CHAIN"),
                spiffe_socket: concat!($prefix, "_CREDENTIAL_SPIFFE_SOCKET"),
                spiffe_id: concat!($prefix, "_CREDENTIAL_SPIFFE_ID"),
            },
        )
    };
    (@endpoint $prefix:literal, $protocol:literal) => {
        $crate::planes::settings::PlaneEndpointKeys {
            enabled: concat!($prefix, "_", $protocol, "_ENABLED"),
            addr: concat!($prefix, "_", $protocol, "_ADDR"),
            public_url: Some(concat!($prefix, "_", $protocol, "_PUBLIC_URL")),
            tls: $crate::planes::settings::PlaneTlsKeys {
                enabled: concat!($prefix, "_", $protocol, "_TLS_ENABLED"),
                cert: concat!($prefix, "_", $protocol, "_TLS_CERT"),
                key: concat!($prefix, "_", $protocol, "_TLS_KEY"),
                client_auth: concat!($prefix, "_", $protocol, "_TLS_CLIENT_AUTH"),
                min_version: concat!($prefix, "_", $protocol, "_TLS_MIN_VERSION"),
                terminated_upstream: concat!($prefix, "_", $protocol, "_TLS_TERMINATED_UPSTREAM"),
            },
        }
    };
}

/// Returns the default setting-backed addresses for a known plane id.
pub const fn addresses_for_plane(id: &str) -> Option<PlaneAddresses> {
    match id.as_bytes() {
        b"control" => Some(PlaneSettingKeys::CONTROL.addresses()),
        b"data" => Some(PlaneSettingKeys::DATA.addresses()),
        b"authority" => Some(PlaneSettingKeys::AUTHORITY.addresses()),
        b"platform" => Some(PlaneSettingKeys::PLATFORM.addresses()),
        b"audit" => Some(PlaneSettingKeys::AUDIT.addresses()),
        b"inventory" => Some(PlaneSettingKeys::INVENTORY.addresses()),
        _ => None,
    }
}

/// The `platformPlane` section, read whole and checked ([`PlatformPlaneConfig::parse`]): the
/// settings of its one public listener, HTTP only, served over TLS with its own credential, which
/// proves who it is to every Host under `platform.anchor` (`req1-iam-community.md` Platform Plane,
/// Public, and proved). What it publishes is no setting: the Plane reads the section itself.
///
/// [`PlatformPlaneConfig::parse`]: crate::platform::PlatformPlaneConfig::parse
pub fn platform_plane_settings(value: &Value) -> Result<Vec<(String, String)>> {
    use crate::credential::Credential;

    let platform = crate::platform::PlatformPlaneConfig::parse(value)?;
    let keys = PlaneSettingKeys::PLATFORM;
    let path = |path: &std::path::Path| path.to_string_lossy().into_owned();
    // The listener serves the credential: the one stated, its key a file or held by the Host's
    // custody (D-961), or the development one `autogenerate` writes, below the volume as every TLS
    // path, when none is (the start refuses it otherwise).
    let (cert, key, chain) = match platform.credential() {
        Some(Credential::Files { cert, key, chain }) => (
            path(cert),
            key.file()
                .map_or_else(|| key.to_string(), |file| path(file)),
            chain.as_deref().map(path),
        ),
        Some(Credential::Spiffe { .. }) => anyhow::bail!(
            "platformPlane.credential is an SVID: the Platform Plane's listener serves its \
             credential, so it is a certificate and its key (platformPlane.credential.cert and \
             .key)"
        ),
        None => (
            "tls/platform-plane.pem".to_owned(),
            "tls/platform-plane.key".to_owned(),
            None,
        ),
    };
    let mut settings = vec![
        (keys.http.enabled, "true".to_owned()),
        (keys.http.addr, platform.addr().to_owned()),
        (keys.http.tls.enabled, "true".to_owned()),
        (keys.http.tls.cert, cert.clone()),
        (keys.http.tls.key, key.clone()),
        (keys.grpc.enabled, "false".to_owned()),
    ];
    if platform.credential().is_some() {
        settings.extend([(keys.credential.cert, cert), (keys.credential.key, key)]);
    }
    if let Some(chain) = chain {
        settings.push((keys.credential.chain, chain));
    }
    if let Some(public_url) = platform.stated_public_url() {
        settings.push((
            keys.http.public_url.unwrap_or_default(),
            public_url.to_owned(),
        ));
    }
    Ok(settings
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect())
}

pub fn runtime_settings(value: &Value) -> Result<Vec<(String, String)>> {
    let section: RuntimeSection =
        serde_norway::from_value(value.clone()).context("parsing the runtime section")?;

    let mut settings = Vec::new();
    if let Some(planes) = section.planes {
        settings.push((
            SETTING_RUNTIME_PLANES.to_owned(),
            planes.into_setting_value(),
        ));
    }
    if let Some(planes) = section.optional_planes {
        settings.push((
            SETTING_RUNTIME_OPTIONAL_PLANES.to_owned(),
            planes.into_setting_value(),
        ));
    }

    Ok(settings)
}

pub fn plane_settings(value: &Value, keys: PlaneSettingKeys) -> Result<Vec<(String, String)>> {
    let section: PlaneSectionConfig = plane_section(value)?;
    let mut settings = Vec::new();

    if let Some(public) = section.public {
        push_endpoint_settings(&mut settings, keys.http, public.http.as_ref());
        push_endpoint_settings(&mut settings, keys.grpc, public.grpc.as_ref());

        if matches!(public.http, Some(EndpointSection::Addr(_)))
            && public.grpc.is_none()
            && let Some(addr) = public.http.as_ref().and_then(EndpointSection::addr)
        {
            settings.push((keys.grpc.addr.to_owned(), addr));
        }
    }

    // Mirroring is the data plane's own business: it is the plane that answers
    // decisions that needs the policies, and a control plane has nothing to
    // mirror. Saying so under the wrong plane is a mistake worth a refusal
    // rather than a block that is silently never read.
    if let Some(mirrors) = &section.mirrors {
        if keys.id != "data" {
            anyhow::bail!(
                "`mirrors` belongs to the data plane: mirroring is the data plane's own business, \
                 and a control plane has nothing to mirror"
            );
        }
        settings.extend(mirrors.settings());
    }

    // `decisions` is the one block both planes declare, because it is one
    // subject seen from its two ends: under `dataPlane` it is where decisions
    // are made and recorded, under `controlPlane` where they are received and
    // kept. Each plane parses its own shape, so a member that belongs to the
    // other is refused by name rather than silently ignored.
    if let Some(decisions) = &section.decisions {
        match keys.id {
            "data" => {
                let section: DecisionsSection = serde_norway::from_value(decisions.clone())
                    .context("parsing `dataPlane.decisions`")?;
                settings.extend(section.settings());
            }
            "control" => {
                let section: DecisionStoreSection = serde_norway::from_value(decisions.clone())
                    .context("parsing `controlPlane.decisions`")?;
                settings.extend(section.settings());
            }
            other => anyhow::bail!(
                "`decisions` belongs to the Control Plane and the Data Plane, and the `{other}` \
                 plane records none"
            ),
        }
    }

    // `events` is the second block both planes declare, because it is one subject seen from its
    // two ends: under `dataPlane` it is the durable history a plane decides against and ships,
    // under `controlPlane` the store that receives it. Each plane parses its own shape, so a
    // member that belongs to the other is refused by name rather than silently ignored.
    if let Some(events) = &section.events {
        match keys.id {
            "data" => {
                let section: EventsSection = serde_norway::from_value(events.clone())
                    .context("parsing `dataPlane.events`")?;
                settings.extend(section.settings());
            }
            "control" => {
                let section: EventStoreSection = serde_norway::from_value(events.clone())
                    .context("parsing `controlPlane.events`")?;
                settings.extend(section.settings());
            }
            other => anyhow::bail!(
                "`events` belongs to the Control Plane and the Data Plane, and the `{other}` plane \
                 keeps none"
            ),
        }
    }

    if let Some(storage) = &section.storage {
        if keys.id != "control" {
            anyhow::bail!(
                "`storage` belongs to the control plane: it maintains the ledgers, and only the \
                 control plane owns those"
            );
        }
        settings.extend(storage.settings());
    }

    if let Some(credential) = &section.credential {
        let block = format!("{}Plane.credential", keys.id);
        let credential: CredentialSection = serde_norway::from_value(credential.clone())
            .with_context(|| {
                if keys.id == "authority" {
                    format!(
                        "`{block}` is the Authority Plane's own credential, `cert`, `key` and \
                         `chain` or `spiffe`: the Identity Sources it trusts live in its state, \
                         set at runtime with `permguard authority identity-sources`"
                    )
                } else {
                    format!("parsing `{block}`")
                }
            })?;
        credential.credential(&block)?;
        settings.extend(credential.settings(keys.credential));
    }

    if let Some(name) = &section.name {
        let Some(key) = keys.name() else {
            anyhow::bail!(
                "`name` belongs to a Plane that is an instance, a Control, Data, Audit or Inventory \
                 Plane: the `{}` plane is one per partition and never named",
                keys.id
            );
        };
        crate::identifier::Name::parse(name)
            .map_err(|error| anyhow::anyhow!("`{}Plane.name`: {error}", keys.id))?;
        settings.push((key.to_owned(), name.clone()));
    }

    if let Some(control) = &section.control {
        if keys.id != "data" {
            anyhow::bail!(
                "`control` belongs to the Data Plane: it names the Control Plane a Data Plane \
                 follows, and the `{}` plane follows none",
                keys.id
            );
        }
        settings.extend([
            (SETTING_DATA_CONTROL_URL.to_owned(), control.url.clone()),
            (
                SETTING_DATA_CONTROL_IDENTIFIER.to_owned(),
                control.identifier.clone(),
            ),
        ]);
    }

    if let Some(egress) = &section.egress {
        if keys.id != "authority" {
            anyhow::bail!(
                "`egress` belongs to the Authority Plane: it bounds what its trust fetcher reaches, \
                 and the `{}` plane fetches no trust material",
                keys.id
            );
        }
        if let Some(allow) = &egress.allow {
            let joined = allow.join("\n");
            egress_networks(&joined).context("authorityPlane.egress.allow")?;
            settings.push((SETTING_AUTHORITY_EGRESS_ALLOW.to_owned(), joined));
        }
        if let Some(proxy) = &egress.proxy {
            let stated = proxy.settings();
            egress_proxy::stated(|key| {
                stated
                    .iter()
                    .find(|(stated, _)| stated == key)
                    .map(|(_, value)| value.as_str())
            })?;
            settings.extend(stated);
        }
    }

    if let Some(recovery) = &section.recovery {
        if keys.id != "audit" {
            anyhow::bail!(
                "`recovery` belongs to the Audit Plane: it names the recovery principals that read \
                 a restored Authority Plane's export there, and the `{}` plane keeps no trail of \
                 Hosts",
                keys.id
            );
        }
        let lines: Vec<String> = recovery
            .iter()
            .map(|entry| {
                recovery_principal(&entry.host, &entry.fingerprint)
                    .map(|principal| format!("{} sha256:{}", principal.host, principal.fingerprint))
            })
            .collect::<Result<_>>()
            .context("auditPlane.recovery")?;
        settings.push((SETTING_AUDIT_RECOVERY.to_owned(), lines.join("\n")));
    }

    if let Some(operations) = &section.operations {
        if keys.id != "authority" {
            anyhow::bail!(
                "`operations` belongs to the Authority Plane: it names the operations of Planes \
                 in other processes its metadata lists, and the `{}` plane issues no token",
                keys.id
            );
        }
        settings.push((
            SETTING_AUTHORITY_OPERATIONS.to_owned(),
            operations.join(","),
        ));
    }

    if let Some(signing) = section.keys {
        let Some((enabled_key, directory_key)) = keys.keys else {
            if keys.id == "authority" {
                anyhow::bail!(
                    "`keys` names a Plane's own ring, and the Authority Plane signs under the \
                     Host's `authority.tokens`: set its custody in operations.keys.rings"
                );
            }
            anyhow::bail!(
                "`keys` names the Control or the Data Plane's own ring, and the `{}` plane has \
                 none: the sets it signs with are kept in its space, spaces/<plane_id>/keys",
                keys.id
            );
        };
        if let Some(enabled) = signing.enabled {
            settings.push((enabled_key.to_owned(), enabled));
        }
        if let Some(directory) = signing.directory {
            settings.push((directory_key.to_owned(), directory));
        }
    }

    Ok(settings)
}

/// The settings an endpoint section states.
fn push_endpoint_settings(
    settings: &mut Vec<(String, String)>,
    keys: PlaneEndpointKeys,
    endpoint: Option<&EndpointSection>,
) {
    let Some(endpoint) = endpoint else {
        return;
    };

    if let Some(enabled) = endpoint.enabled() {
        settings.push((keys.enabled.to_owned(), enabled));
    }

    if let Some(addr) = endpoint.addr() {
        settings.push((keys.addr.to_owned(), addr));
    }

    if let (Some(key), Some(url)) = (keys.public_url, endpoint.public_url()) {
        settings.push(((*key).to_owned(), url));
    }

    if let Some(tls) = endpoint.tls() {
        push_tls_settings(settings, keys.tls, tls);
    }
}

fn push_tls_settings(settings: &mut Vec<(String, String)>, keys: PlaneTlsKeys, tls: &TlsSection) {
    if let Some(enabled) = &tls.enabled {
        settings.push((keys.enabled.to_owned(), enabled.as_setting_value()));
    }
    if let Some(terminated) = &tls.terminated_upstream {
        settings.push((
            keys.terminated_upstream.to_owned(),
            terminated.as_setting_value(),
        ));
    }

    for (key, value) in [
        (keys.cert, tls.cert.as_ref()),
        (keys.key, tls.key.as_ref()),
        (keys.client_auth, tls.client_auth.as_ref()),
        (keys.min_version, tls.min_version.as_ref()),
    ] {
        if let Some(value) = value {
            settings.push((key.to_owned(), value.clone()));
        }
    }
}

/// A plane section read whole. A retired key is a field only so it is refused by name, so an
/// unknown field is never answered with it among the valid ones (BUG-0194).
fn plane_section(value: &Value) -> Result<PlaneSectionConfig> {
    serde_norway::from_value(value.clone()).map_err(|error| {
        let said = error.to_string();
        let said = if said.contains("unknown field") {
            said.replace("`servers`, ", "").replace(", `servers`", "")
        } else {
            said
        };
        anyhow::anyhow!(said).context("parsing a plane section")
    })
}

/// How the local task is narrowed (WP-7.7), from `mirrors.local`; a file still naming the retired
/// `mirrors.servers` is refused, saying what replaces it.
pub fn mirror_local(value: &Value) -> Result<Option<crate::mirrors::MirrorLocal>> {
    let section: PlaneSectionConfig = plane_section(value)?;
    let Some(mirrors) = section.mirrors.as_ref() else {
        return Ok(None);
    };
    if mirrors.names_servers() {
        anyhow::bail!(crate::mirrors::SERVERS_RETIRED);
    }

    Ok(mirrors.local())
}

/// The `policy.mirror` tasks this plane narrows (WP-7.2a), from the `mirrors.tasks` list.
pub fn mirror_task_selections(value: &Value) -> Result<Vec<crate::mirrors::MirrorTaskSelection>> {
    let section: PlaneSectionConfig = plane_section(value)?;

    Ok(section
        .mirrors
        .as_ref()
        .map(MirrorsSection::task_selections)
        .unwrap_or_default())
}

/// The aliases this plane assigns (WP-7.2d, F-17), as `dataPlane.mirrors.aliases` declares them.
pub fn mirror_aliases(value: &Value) -> Result<Vec<crate::mirrors::MirrorAlias>> {
    let section: PlaneSectionConfig = plane_section(value)?;

    section
        .mirrors
        .as_ref()
        .map_or_else(|| Ok(Vec::new()), MirrorsSection::aliases)
}

/// Where this plane ships decision records, and what it may record of a caller.
///
/// Structured, so it comes from the file rather than the layered pipeline: a
/// server with its own trust material has no single-variable form, and an
/// allow-list of attribute names has none either.
pub fn log_destination(value: &Value) -> Result<(Option<LogDestination>, IncludeSection)> {
    let section: PlaneSectionConfig = plane_section(value)?;
    let Some(decisions) = section.decisions.as_ref() else {
        return Ok((None, IncludeSection::default()));
    };
    let decisions: DecisionsSection =
        serde_norway::from_value(decisions.clone()).context("parsing `dataPlane.decisions`")?;

    Ok((decisions.destination(), decisions.include().clone()))
}

/// Where this plane ships event records and reads shared history.
pub fn events_destination(value: &Value) -> Result<Option<crate::decisions::EventDestination>> {
    let section: PlaneSectionConfig = plane_section(value)?;
    let Some(events) = section.events.as_ref() else {
        return Ok(None);
    };
    let events: EventsSection =
        serde_norway::from_value(events.clone()).context("parsing `dataPlane.events`")?;

    Ok(events.destination())
}

/// The producers a control plane accepts decision records from.
///
/// Structured, so it comes from the file only: a binding of key-set path to producer identity
/// has no sensible single-variable form. Every entry names both halves — a set that only said
/// "these keys are trusted" would let any authorized data plane sign an envelope claiming
/// another's identity.
pub fn producer_keys(value: &Value) -> Result<Vec<crate::decisions::DecisionProducerSource>> {
    let section: PlaneSectionConfig = plane_section(value)?;
    let Some(decisions) = section.decisions.as_ref() else {
        return Ok(Vec::new());
    };
    let decisions: DecisionStoreSection = serde_norway::from_value(decisions.clone()).context(
        "parsing `controlPlane.decisions` (each `producer_keys` entry is `{path, pdp}`: the \
         JWKS document and the exact producer it signs for)",
    )?;
    for source in decisions.producer_keys() {
        if source.path.trim().is_empty() || source.pdp.trim().is_empty() || source.pdp == "*" {
            anyhow::bail!(
                "every decision producer key names a non-empty `path` and an exact `pdp`: the \
                 binding of key to producer is what stops one plane signing as another"
            );
        }
        // The same rule the store applies when it makes a directory of the name: refused here,
        // at load, rather than at the first batch — a `pdp` the store cannot hold is a producer
        // that could never ship.
        let held = source.pdp.as_str();
        if !crate::names::is_portable_name(held) {
            anyhow::bail!(
                "`{held}` cannot name a decision producer: the name becomes a directory, so \
                 only an unchanged portable name is accepted"
            );
        }
    }

    Ok(decisions.producer_keys().to_vec())
}

/// What a control plane accepts in clear in a decision record: `controlPlane.decisions.accept`.
///
/// Structured, so it comes from the file only: an allow-list of names has no single-variable form.
pub fn decision_accept(value: &Value) -> Result<Option<IncludeSection>> {
    let section: PlaneSectionConfig = plane_section(value)?;
    let Some(decisions) = section.decisions.as_ref() else {
        return Ok(None);
    };
    let decisions: DecisionStoreSection =
        serde_norway::from_value(decisions.clone()).context("parsing `controlPlane.decisions`")?;

    Ok(decisions.accept().cloned())
}

/// What `controlPlane.events.producer_keys` declares: retired (WP-6.2b), read only so the control
/// plane's start can refuse a configuration that still names it.
pub fn event_producer_keys(value: &Value) -> Result<Vec<crate::decisions::EventProducerSource>> {
    let section: PlaneSectionConfig = plane_section(value)?;
    let Some(events) = section.events.as_ref() else {
        return Ok(Vec::new());
    };
    let events: EventStoreSection =
        serde_norway::from_value(events.clone()).context("parsing `controlPlane.events`")?;

    Ok(events.producer_keys().to_vec())
}

/// The plane's own credential, as the settings in force state it (target); `None` when none is.
pub fn plane_credential(config: &Config, keys: PlaneSettingKeys) -> Result<Option<Credential>> {
    Credential::stated(keys.credential, |key| config.setting(key))
}

/// The private networks `authorityPlane.egress.allow` lets the trust fetcher reach: none unless
/// stated.
pub fn authority_egress_allow(config: &Config) -> Result<Vec<Network>> {
    config
        .setting(SETTING_AUTHORITY_EGRESS_ALLOW)
        .map_or(Ok(Vec::new()), egress_networks)
        .with_context(|| format!("reading {SETTING_AUTHORITY_EGRESS_ALLOW}"))
}

/// The name the configuration gives the plane of `keys` (`<plane>.name`), checked: `None` when it
/// states none, or when the plane is one per partition and takes no name.
pub fn plane_name(
    config: &Config,
    keys: PlaneSettingKeys,
) -> Result<Option<crate::identifier::Name>> {
    let Some(key) = keys.name() else {
        return Ok(None);
    };
    config
        .setting(key)
        .map(|text| {
            crate::identifier::Name::parse(text.trim())
                .map_err(|error| anyhow::anyhow!("reading {key}: {error}"))
        })
        .transpose()
}

/// The Control Plane a Data Plane follows (`req1-iam-community.md` Run a Plane with its
/// credential, `dataPlane.control`): the URL says where to connect, its Peer API, the identifier
/// who must answer there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FollowedControl {
    pub url: String,
    pub identifier: crate::identifier::PermguardId,
}

/// The Control Plane the Data Plane of `config` follows, as `dataPlane.control` states it: `None`
/// when it names none. Refused when only one of the two is stated, when the identifier is not a
/// Control Plane's, or when the URL is not `https`.
pub fn followed_control(config: &Config) -> Result<Option<FollowedControl>> {
    let (url, identifier) = (
        config.setting(SETTING_DATA_CONTROL_URL),
        config.setting(SETTING_DATA_CONTROL_IDENTIFIER),
    );
    let (url, identifier) = match (url, identifier) {
        (None, None) => return Ok(None),
        (Some(url), Some(identifier)) => (url.trim(), identifier.trim()),
        _ => anyhow::bail!(
            "`dataPlane.control` names the Control Plane a Data Plane follows by both its `url` \
             ({SETTING_DATA_CONTROL_URL}) and its `identifier` ({SETTING_DATA_CONTROL_IDENTIFIER})"
        ),
    };
    let identifier = crate::identifier::PermguardId::parse(identifier)
        .map_err(|error| anyhow::anyhow!("`dataPlane.control.identifier`: {error}"))?;
    if identifier.kind() != crate::identifier::Kind::ControlPlane {
        anyhow::bail!(
            "`dataPlane.control.identifier` is `{identifier}`: a Data Plane follows a Control \
             Plane, `…/control-plane/<name>`"
        );
    }
    if !url.starts_with("https://") {
        anyhow::bail!(
            "`dataPlane.control.url` is `{url}`: the Control Plane's Peer API is reached over \
             `https`, its credential proving who answers"
        );
    }
    Ok(Some(FollowedControl {
        url: url.to_owned(),
        identifier,
    }))
}

/// Refuses, at start, a plane's target settings that cannot be read or that its profile forbids:
/// its own credential, the Authority Plane's egress rules and proxy, the Audit Plane's recovery
/// principals, a Data Plane under `regulated` without `mirrors.expire_after`, and the Control
/// Plane a Data Plane follows.
pub fn check_plane_settings(config: &Config, keys: PlaneSettingKeys) -> Result<()> {
    plane_credential(config, keys)?;
    if keys.id == PlaneSettingKeys::AUTHORITY.id {
        authority_egress_allow(config)?;
        authority_egress_proxy(config)?;
    }
    if keys.id == PlaneSettingKeys::AUDIT.id {
        audit_recovery(config)?;
    }
    if keys.id == PlaneSettingKeys::DATA.id {
        regulated_mirrors_bound(config)?;
        followed_control(config)?;
    }
    Ok(())
}

/// Under `regulated` a Data Plane bounds how long it serves from mirrors it cannot refresh:
/// `dataPlane.mirrors.expire_after` is the bound of a tenant fence on a Data Plane cut off from its
/// Control Plane, so it is required, and above zero, which states no bound.
fn regulated_mirrors_bound(config: &Config) -> Result<()> {
    if config.assurance().profile() == AssuranceProfile::Regulated
        && config.mirrors_expire_after().is_none()
    {
        anyhow::bail!(
            "the `regulated` profile requires `dataPlane.mirrors.expire_after` \
             ({SETTING_MIRRORS_EXPIRE_AFTER}), a duration above zero: past it a Data Plane cut off \
             from its Control Plane refuses its zones, so a tenant fence takes effect within a bound"
        );
    }
    Ok(())
}

/// The networks of a list written comma, space or line separated.
fn egress_networks(text: &str) -> Result<Vec<Network>> {
    text.split(|character: char| character == ',' || character.is_whitespace())
        .filter(|entry| !entry.is_empty())
        .map(|entry| entry.parse::<Network>().map_err(anyhow::Error::msg))
        .collect()
}

/// A Plane setting written as a boolean, read as every other one is: the same spellings, and a
/// refusal that names them all (BUG-0218).
pub fn parse_bool(value: &str) -> Result<bool> {
    crate::config::parse_bool(value)
}

/// Whether the endpoint of `keys` states any TLS material or policy of its own.
fn states_tls(config: &Config, keys: PlaneTlsKeys) -> bool {
    [
        keys.enabled,
        keys.cert,
        keys.key,
        keys.client_auth,
        keys.min_version,
    ]
    .into_iter()
    .any(|key| config.setting(key).is_some())
}

/// The endpoint's own `tls.terminated_upstream`, when it states one.
fn own_termination(config: &Config, keys: PlaneTlsKeys) -> Result<Option<bool>> {
    config
        .setting(keys.terminated_upstream)
        .map(|value| {
            parse_bool(value).with_context(|| format!("reading {}", keys.terminated_upstream))
        })
        .transpose()
}

/// Whether the endpoint of `keys` declares an upstream TLS termination (WP-2.11): its own setting;
/// otherwise the process's `public.tls.terminated_upstream`, but only where the endpoint also
/// takes the process's `public.tls`, stating no TLS of its own.
pub fn terminated_upstream_for(config: &Config, keys: PlaneTlsKeys) -> Result<bool> {
    Ok(match own_termination(config, keys)? {
        Some(declared) => declared,
        None if states_tls(config, keys) => false,
        None => config.public_tls_terminated_upstream(),
    })
}

pub fn tls_for(config: &Config, keys: PlaneTlsKeys) -> Result<Option<TlsSettings>> {
    if !states_tls(config, keys) {
        // An endpoint whose one TLS statement is that something upstream terminates it serves
        // the clear, rather than the process's `public.tls` (WP-2.11).
        if own_termination(config, keys)? == Some(true) {
            return Ok(None);
        }
        return Ok(config.public_tls());
    }

    if let Some(enabled) = config.setting(keys.enabled)
        && !parse_bool(enabled).with_context(|| format!("reading {}", keys.enabled))?
    {
        return Ok(None);
    }

    let client_auth = config
        .setting(keys.client_auth)
        .map(|client_auth| {
            client_auth
                .parse::<crate::ClientAuth>()
                .with_context(|| format!("reading {}", keys.client_auth))
        })
        .transpose()?;
    // A proxy that ends TLS in front of the listener drops the client certificate: no key could be
    // proved (`req1-iam-community.md` Configure a listener).
    if client_auth == Some(crate::ClientAuth::Credential)
        && own_termination(config, keys)? == Some(true)
    {
        anyhow::bail!(
            "{} is `credential` beside {}: a proxy that ends TLS in front of the listener drops \
             the client certificate, so no key is proved; a `credential` listener does its own \
             TLS",
            keys.client_auth,
            keys.terminated_upstream
        );
    }

    let cert = config.setting(keys.cert);
    let key = config.setting(keys.key);

    let mut tls = match (cert, key) {
        (Some(cert), Some(key)) => TlsSettings::new(cert, key),
        (None, None) => {
            anyhow::bail!(
                "{} is enabled but no certificate and key are configured",
                keys.enabled
            );
        }
        (Some(_), None) => anyhow::bail!("{} is set but {} is not", keys.cert, keys.key),
        (None, Some(_)) => anyhow::bail!("{} is set but {} is not", keys.key, keys.cert),
    };

    if let Some(min_version) = config.setting(keys.min_version) {
        tls = tls.with_min_version(
            min_version
                .parse::<TlsVersion>()
                .with_context(|| format!("reading {}", keys.min_version))?,
        );
    }

    if let Some(client_auth) = client_auth {
        tls = tls.with_client_auth(client_auth);
    }

    let tls = tls.resolved_in(config.working_dir());
    let tls = if config.tls_reload() {
        tls.with_reload(config.tls_reload_interval())
    } else {
        tls.without_reload()
    };

    Ok(Some(tls))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeSection {
    #[serde(default)]
    planes: Option<PlaneList>,
    #[serde(default, alias = "optionalPlanes")]
    optional_planes: Option<PlaneList>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum PlaneList {
    List(Vec<String>),
    Text(String),
}

impl PlaneList {
    fn into_setting_value(self) -> String {
        match self {
            // An empty list is a statement — host no plane — and it must survive the layer
            // pipeline, which drops empty values as "not supplied". It travels as a word no
            // plane id will ever match instead.
            Self::List(planes) if planes.is_empty() => "none".to_owned(),
            Self::List(planes) => planes.join(","),
            Self::Text(value) => value,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaneSectionConfig {
    #[serde(default)]
    public: Option<PlanePublicSection>,
    /// What this plane mirrors, and how often. Data plane only — see
    /// [`plane_settings`].
    #[serde(default)]
    mirrors: Option<MirrorsSection>,
    /// The decision log, from whichever end this plane is: what the decision
    /// path may spend and what it records (`dataPlane`), or where the records
    /// are received and kept (`controlPlane`). Held untyped so each plane
    /// parses its own shape — see [`plane_settings`].
    #[serde(default)]
    decisions: Option<Value>,
    /// The event history, from whichever end this plane is: the durable journal a data plane
    /// decides against and ships (`dataPlane`), or the store that receives it (`controlPlane`).
    /// Held untyped so each plane parses its own shape — see [`plane_settings`].
    #[serde(default)]
    events: Option<Value>,
    /// The store's own maintenance — reclaiming what nothing references.
    /// Control plane only: it is the plane that owns the ledgers.
    #[serde(default)]
    storage: Option<StorageSection>,
    /// The plane's signing ring — the ring that signs what this plane answers, never the
    /// operations ring that seals the audit trail.
    #[serde(default)]
    keys: Option<PlaneKeysSection>,
    /// The plane's own credential (target). Held untyped so the Authority Plane's refusal names
    /// where its trusted authorities live — see [`plane_settings`].
    #[serde(default)]
    credential: Option<Value>,
    /// The plane's name, an instance's: read where the Host names the plane itself, under
    /// `autogenerate` (target).
    #[serde(default)]
    name: Option<String>,
    /// The Control Plane a Data Plane follows (target): Data Plane only.
    #[serde(default)]
    control: Option<ControlSection>,
    /// What the Authority Plane's trust fetcher may reach beyond the public network (target).
    #[serde(default)]
    egress: Option<EgressSection>,
    /// The operations of Planes in other processes the Authority Plane's metadata lists (HX-6).
    #[serde(default)]
    operations: Option<Vec<String>>,
    /// The recovery principals the Audit Plane admits for a restored Authority Plane's export
    /// (D-892): Audit Plane only.
    #[serde(default)]
    recovery: Option<Vec<RecoverySection>>,
}

/// `dataPlane.control`: the Control Plane a Data Plane follows, by its Peer API and its identifier.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ControlSection {
    url: String,
    identifier: String,
}

/// One entry of `auditPlane.recovery`: the Host whose restored Authority Plane the recovery
/// principal reconciles, and its certificate's fingerprint.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoverySection {
    host: String,
    fingerprint: String,
}

/// `authorityPlane.egress`: the private destinations the trust fetcher may reach, and the
/// forward proxy it reaches the others through.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EgressSection {
    #[serde(default)]
    allow: Option<Vec<String>>,
    #[serde(default)]
    proxy: Option<ProxySection>,
}

/// `authorityPlane.egress.proxy` as the file writes it (`req4-egress-proxy-otlp-tls.md` Part 2),
/// checked whole by [`egress_proxy`] before it becomes settings.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProxySection {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    ca: Option<String>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    password_ref: Option<String>,
    #[serde(default)]
    bypass: Option<Vec<String>>,
    #[serde(default)]
    resolve: Option<String>,
}

impl ProxySection {
    /// The settings the block states, `bypass` one entry a line.
    fn settings(&self) -> Vec<(String, String)> {
        [
            (SETTING_AUTHORITY_EGRESS_PROXY_URL, self.url.clone()),
            (SETTING_AUTHORITY_EGRESS_PROXY_CA, self.ca.clone()),
            (SETTING_AUTHORITY_EGRESS_PROXY_USER, self.user.clone()),
            (
                SETTING_AUTHORITY_EGRESS_PROXY_PASSWORD_REF,
                self.password_ref.clone(),
            ),
            (
                SETTING_AUTHORITY_EGRESS_PROXY_BYPASS,
                self.bypass.as_ref().map(|bypass| bypass.join("\n")),
            ),
            (SETTING_AUTHORITY_EGRESS_PROXY_RESOLVE, self.resolve.clone()),
        ]
        .into_iter()
        .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value)))
        .collect()
    }
}

/// A plane's signing-ring block: whether the ring is composed, and where it lives. The lifecycle
/// (publish-ahead, rotation, retention) follows `operations.keys` — one discipline for every ring.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlaneKeysSection {
    #[serde(default)]
    enabled: Option<String>,
    #[serde(default)]
    directory: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanePublicSection {
    #[serde(default)]
    http: Option<EndpointSection>,
    #[serde(default)]
    grpc: Option<EndpointSection>,
}

#[derive(Debug)]
// Boxed because the two arms are lopsided — a bare address is a string, the settings form now
// carries a public URL on top of the TLS block — and this is deserialized once at startup,
// where an indirection costs nothing and the size of the enum matters even less.
enum EndpointSection {
    Addr(String),
    Settings(Box<EndpointSettings>),
}

/// An address, or a map of the endpoint's settings, told apart by the YAML node itself rather than
/// by trying each in turn: what is wrong inside the map is then said, key and expected type,
/// instead of "data did not match any variant" (BUG-0423).
impl<'de> Deserialize<'de> for EndpointSection {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Section;

        impl<'de> serde::de::Visitor<'de> for Section {
            type Value = EndpointSection;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("an address, or a map of the endpoint's settings")
            }

            fn visit_str<E: serde::de::Error>(self, addr: &str) -> Result<Self::Value, E> {
                Ok(EndpointSection::Addr(addr.to_owned()))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<Self::Value, A::Error> {
                EndpointSettings::deserialize(serde::de::value::MapAccessDeserializer::new(map))
                    .map(|settings| EndpointSection::Settings(Box::new(settings)))
            }
        }

        deserializer.deserialize_any(Section)
    }
}

impl EndpointSection {
    fn enabled(&self) -> Option<String> {
        match self {
            Self::Addr(_) => None,
            Self::Settings(settings) => settings
                .enabled
                .as_ref()
                .map(EndpointValue::as_setting_value),
        }
    }

    fn addr(&self) -> Option<String> {
        match self {
            Self::Addr(addr) => Some(addr.clone()),
            Self::Settings(settings) => settings.addr.clone(),
        }
    }

    fn tls(&self) -> Option<&TlsSection> {
        match self {
            Self::Addr(_) => None,
            Self::Settings(settings) => settings.tls.as_ref(),
        }
    }

    /// Where this endpoint is advertised, when it differs from where it binds.
    fn public_url(&self) -> Option<String> {
        match self {
            Self::Addr(_) => None,
            Self::Settings(settings) => settings.public_url.clone(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EndpointSettings {
    #[serde(default)]
    enabled: Option<EndpointValue>,
    #[serde(default)]
    addr: Option<String>,
    /// What the discovery documents publish, when that is not `addr`. A pod binds `0.0.0.0` and
    /// is reached at its Service; the two are different strings and both have to be stated.
    #[serde(default)]
    public_url: Option<String>,
    #[serde(default)]
    tls: Option<TlsSection>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsSection {
    #[serde(default)]
    enabled: Option<EndpointValue>,
    #[serde(default)]
    cert: Option<String>,
    #[serde(default)]
    key: Option<String>,
    /// `none` (TLS, the default) or `credential` (mTLS).
    #[serde(default)]
    client_auth: Option<String>,
    #[serde(default, deserialize_with = "tls_version")]
    min_version: Option<String>,
    /// An ingress or a sidecar terminates TLS in front of the endpoint, which serves in the clear
    /// (WP-2.11): the relaxation `tls.terminated_upstream`.
    #[serde(default)]
    terminated_upstream: Option<EndpointValue>,
}

/// A TLS version as the file writes it: `"1.3"`, or `1.3` unquoted, which YAML reads as a number.
/// `public.tls` and `admin.tls` read both, and a plane's TLS block reads them the same (BUG-0423);
/// which versions exist is [`TlsVersion`]'s to say, where the setting is read.
fn tls_version<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    match Option::<Value>::deserialize(deserializer)? {
        None => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(Value::Number(number)) => Ok(Some(number.to_string())),
        Some(_) => Err(serde::de::Error::custom(
            "`tls.min_version` is a TLS version, `1.2` or `1.3`",
        )),
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum EndpointValue {
    Bool(bool),
    Text(String),
}

impl EndpointValue {
    fn as_setting_value(&self) -> String {
        match self {
            Self::Bool(value) => value.to_string(),
            Self::Text(value) => value.clone(),
        }
    }
}

/// The ledgers a data plane imports history from.
///
/// Structured rather than a scalar for the same reason `mirrors.tasks` is: a subscription is
/// three facts that travel together, and a scalar form would be a string somebody has to parse —
/// which is a place two spellings become two subscriptions.
pub fn pull_ledgers(value: &Value) -> anyhow::Result<Vec<crate::config::PullSubscription>> {
    let Some(events) = value.get("events") else {
        return Ok(Vec::new());
    };
    let section: EventsSection =
        serde_norway::from_value(events.clone()).context("parsing `dataPlane.events`")?;

    section
        .pull_ledgers()
        .iter()
        .map(|held| {
            if held.zone.trim().is_empty() || held.ledger.trim().is_empty() {
                anyhow::bail!(
                    "a pull subscription names a zone and a ledger: there is no default store to \
                     import history from"
                );
            }

            Ok(crate::config::PullSubscription {
                zone: held.zone.clone(),
                ledger: held.ledger.clone(),
                event_types: held.event_types.clone(),
            })
        })
        .collect()
}

/// Read from `dataPlane.events.pull.producer_keys`, which is retired (WP-6.2c2b2): read only so
/// the Data Plane refuses a configuration still naming it.
pub fn pull_producer_keys(
    value: &Value,
) -> anyhow::Result<Vec<crate::decisions::EventProducerSource>> {
    let Some(events) = value.get("events") else {
        return Ok(Vec::new());
    };
    let section: EventsSection =
        serde_norway::from_value(events.clone()).context("parsing `dataPlane.events`")?;

    Ok(section.pull_producer_keys().to_vec())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn value(text: &str) -> Value {
        serde_norway::from_str(text).expect("the YAML parses")
    }

    /// HX-6: `authorityPlane.operations` travels as one setting, and names Planes' own operations
    /// alone; another Plane's section refuses it.
    #[test]
    fn the_authority_plane_lists_the_operations_of_planes_elsewhere() {
        let settings = plane_settings(
            &value("operations: [reme.rules.write, reme.events.read]\n"),
            PlaneSettingKeys::AUTHORITY,
        )
        .expect("the section reads");
        assert!(settings.contains(&(
            SETTING_AUTHORITY_OPERATIONS.to_owned(),
            "reme.rules.write,reme.events.read".to_owned()
        )));
        assert!(
            plane_settings(
                &value("operations: [reme.rules.write]\n"),
                PlaneSettingKeys::CONTROL
            )
            .is_err()
        );
        let config = |listed: &str| {
            crate::Config::from_layers(
                crate::config::BuildSettings::new("0.0.0-test", "2022", "Nitro Agility S.r.l."),
                [SETTING_AUTHORITY_OPERATIONS],
                crate::config::Layers::new()
                    .with_file([(SETTING_AUTHORITY_OPERATIONS.to_owned(), listed.to_owned())]),
            )
            .expect("a configuration")
        };
        assert_eq!(
            authority_operations(&config("reme.rules.write, reme.events.read"))
                .expect("Planes' own"),
            vec!["reme.rules.write", "reme.events.read"]
        );
        let error = authority_operations(&config("reme.rules.write,catalog.read"))
            .expect_err("a registered operation")
            .to_string();
        assert!(error.contains("catalog.read"), "{error}");
    }

    /// The macro spells a plane's keys exactly as the first-party planes' were written by hand:
    /// one scheme for every plane, whoever wrote it (HX-2).
    #[test]
    fn the_macro_spells_the_first_party_keys_as_they_were_written() {
        for (built, written) in [
            (
                crate::plane_setting_keys!("control", "PERMGUARD_CONTROL"),
                PlaneSettingKeys::CONTROL,
            ),
            (
                crate::plane_setting_keys!("data", "PERMGUARD_DATA"),
                PlaneSettingKeys::DATA,
            ),
            (
                crate::plane_setting_keys!("authority", "PERMGUARD_AUTHORITY"),
                PlaneSettingKeys::AUTHORITY,
            ),
        ] {
            assert_eq!(built.id(), written.id());
            assert_eq!(built.http(), written.http(), "{}", written.id());
            assert_eq!(built.grpc(), written.grpc(), "{}", written.id());
            assert_eq!(built.addresses(), written.addresses(), "{}", written.id());
            assert_eq!(built.credential(), written.credential(), "{}", written.id());
        }
    }

    /// A Config holding `pairs` as its environment, the keys of `planes` declared.
    fn config_of(planes: &[PlaneSettingKeys], pairs: &[(&str, &str)]) -> Config {
        crate::Config::from_layers(
            crate::BuildSettings::new("1.2.3", "2026", "Build Holder"),
            planes.iter().flat_map(|keys| keys.settings()),
            crate::Layers::new().with_environment(
                pairs
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
            ),
        )
        .expect("the layers build a config")
    }

    /// Target: a Data Plane names the Control Plane it follows by its Peer API's URL and its
    /// identifier, both, a Control Plane's, over `https`; no other Plane names one
    /// (`req1-iam-community.md` Run a Plane with its credential).
    #[test]
    fn a_data_plane_names_the_control_plane_it_follows() {
        const BILLING: &str =
            "permguard://acme.com/global/eu-west-1/platform/control-plane/billing";
        let settings = plane_settings(
            &value(&format!(
                "control:\n  url: https://cp.billing.acme.internal:5445\n  identifier: {BILLING}\n"
            )),
            PlaneSettingKeys::DATA,
        )
        .expect("the section reads");
        let pairs: Vec<(&str, &str)> = settings
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        let followed = followed_control(&config_of(&[PlaneSettingKeys::DATA], &pairs))
            .expect("read")
            .expect("named");
        assert_eq!(followed.url, "https://cp.billing.acme.internal:5445");
        assert_eq!(followed.identifier.to_string(), BILLING);
        assert_eq!(
            followed_control(&config_of(&[PlaneSettingKeys::DATA], &[])).expect("read"),
            None
        );

        let refused = plane_settings(
            &value(&format!(
                "control:\n  url: https://cp:5445\n  identifier: {BILLING}\n"
            )),
            PlaneSettingKeys::CONTROL,
        )
        .expect_err("a Control Plane follows none");
        assert!(
            refused.to_string().contains("belongs to the Data Plane"),
            "{refused}"
        );
        for (url, identifier, why) in [
            ("https://cp:5445", "", "both"),
            ("http://cp:5445", BILLING, "https"),
            (
                "https://cp:5445",
                "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02",
                "follows a Control Plane",
            ),
        ] {
            let mut pairs = vec![(SETTING_DATA_CONTROL_URL, url)];
            if !identifier.is_empty() {
                pairs.push((SETTING_DATA_CONTROL_IDENTIFIER, identifier));
            }
            let refused = check_plane_settings(
                &config_of(&[PlaneSettingKeys::DATA], &pairs),
                PlaneSettingKeys::DATA,
            )
            .expect_err("refused at start");
            assert!(format!("{refused:#}").contains(why), "{refused:#}");
        }
    }

    /// Names (D-019, D-020): a Plane that is an instance, Control, Data, Audit or Inventory, may
    /// be named in its section, a name of either form, read back typed; one per partition, the
    /// Authority Plane, takes no name, and a name of neither form is refused naming the setting.
    #[test]
    fn an_instance_is_named_in_its_section_and_a_singleton_never() {
        for (keys, key) in [
            (PlaneSettingKeys::CONTROL, SETTING_CONTROL_NAME),
            (PlaneSettingKeys::DATA, SETTING_DATA_NAME),
            (PlaneSettingKeys::AUDIT, SETTING_AUDIT_PLANE_NAME),
            (PlaneSettingKeys::INVENTORY, SETTING_INVENTORY_PLANE_NAME),
        ] {
            assert_eq!(keys.name(), Some(key));
            assert!(keys.settings().contains(&key), "{key} is declared");
            for name in ["default", "0198f2aa-0000-7000-8000-000000000002"] {
                let settings = plane_settings(&value(&format!("name: {name}\n")), keys)
                    .expect("the section reads");
                assert_eq!(settings, vec![(key.to_owned(), name.to_owned())]);
                let config = config_of(&[keys], &[(key, name)]);
                assert_eq!(
                    plane_name(&config, keys)
                        .expect("read")
                        .map(|name| name.to_string()),
                    Some(name.to_owned())
                );
            }
            assert_eq!(
                plane_name(&config_of(&[keys], &[]), keys).expect("read"),
                None
            );
            for wrong in [
                "Billing",
                "billing-",
                "0198f2aa-0000-4000-8000-000000000002",
            ] {
                let refused = plane_settings(&value(&format!("name: \"{wrong}\"\n")), keys)
                    .expect_err("no name");
                assert!(
                    format!("{refused:#}").contains(&format!("`{}Plane.name`", keys.id())),
                    "{refused:#}"
                );
                let refused =
                    plane_name(&config_of(&[keys], &[(key, wrong)]), keys).expect_err("no name");
                assert!(format!("{refused:#}").contains(key), "{refused:#}");
            }
        }
        assert_eq!(PlaneSettingKeys::AUTHORITY.name(), None);
        assert_eq!(PlaneSettingKeys::PLATFORM.name(), None);
        let refused = plane_settings(&value("name: default\n"), PlaneSettingKeys::AUTHORITY)
            .expect_err("a singleton is never named");
        assert!(refused.to_string().contains("never named"), "{refused}");
    }

    /// SEC-058 (D30): a Plane's section, and the Platform Plane's, name what the space proves
    /// itself with `credential`; any other name of it is refused at start as an unknown key.
    #[test]
    fn a_credential_named_otherwise_in_a_section_is_refused() {
        let section = "attestation:\n  cert: data-plane.pem\n  key: data-plane.key\n";
        for keys in [
            PlaneSettingKeys::DATA,
            PlaneSettingKeys::CONTROL,
            PlaneSettingKeys::AUTHORITY,
        ] {
            let refused = plane_settings(&value(section), keys).expect_err("refused");
            assert!(
                format!("{refused:#}").contains("unknown field `attestation`"),
                "{}: {refused:#}",
                keys.id
            );
        }
        let refused = crate::platform::PlatformPlaneConfig::parse(&value(&format!(
            "{section}addr: 0.0.0.0:11443\n"
        )))
        .expect_err("refused");
        assert!(
            format!("{refused:#}").contains("parsing `platformPlane`")
                && format!("{refused:#}").contains("unknown field `attestation`"),
            "{refused:#}"
        );
    }

    /// Target: each space states its own credential in its section, files or an SVID, read back
    /// typed from the settings in force.
    #[test]
    fn a_plane_reads_its_own_credential_from_its_section() {
        let settings = plane_settings(
            &value(
                "credential:\n  cert: data-plane.pem\n  key: data-plane.key\n  chain: chain.pem\n",
            ),
            PlaneSettingKeys::DATA,
        )
        .expect("the section reads");
        assert_eq!(
            settings,
            vec![
                (DATA_CREDENTIAL.cert.to_owned(), "data-plane.pem".to_owned()),
                (DATA_CREDENTIAL.key.to_owned(), "data-plane.key".to_owned()),
                (DATA_CREDENTIAL.chain.to_owned(), "chain.pem".to_owned()),
            ]
        );
        let pairs: Vec<(&str, &str)> = settings
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_str()))
            .collect();
        assert_eq!(
            plane_credential(
                &config_of(&[PlaneSettingKeys::DATA], &pairs),
                PlaneSettingKeys::DATA
            )
            .expect("read"),
            Some(Credential::Files {
                cert: "data-plane.pem".into(),
                key: crate::credential::CredentialKey::File("data-plane.key".into()),
                chain: Some("chain.pem".into()),
            })
        );

        let svid = plane_settings(
            &value(
                "credential:\n  spiffe:\n    socket: unix:///run/spire/sockets/agent.sock\n    id: spiffe://acme.com/global/eu-west-1/platform/control-plane/billing\n",
            ),
            PlaneSettingKeys::CONTROL,
        )
        .expect("an SVID");
        assert_eq!(svid.len(), 2);
        assert_eq!(svid[1].0, CONTROL_CREDENTIAL.spiffe_id);

        let refused = format!(
            "{:#}",
            plane_settings(
                &value("credential:\n  key: a.key\n"),
                PlaneSettingKeys::DATA
            )
            .expect_err("a key alone")
        );
        assert!(
            refused.contains("`dataPlane.credential.cert` and `dataPlane.credential.key`"),
            "{refused}"
        );
    }

    /// Target: `authorityPlane.credential` is the Authority Plane's own credential; the Identity
    /// Sources it trusts are runtime state, refused in the file naming the command that sets them,
    /// and a key no Plane's section has is refused as unknown.
    #[test]
    fn the_authority_plane_takes_its_own_credential_never_the_identity_sources_it_trusts() {
        plane_settings(
            &value("credential:\n  cert: authority-plane.pem\n  key: authority-plane.key\n"),
            PlaneSettingKeys::AUTHORITY,
        )
        .expect("its own credential");
        for governance in [
            "credential:\n  id: acme-ca\n  format: x509\n  anchor: { file: ./acme-ca.pem }\n  prefixes: [\"permguard://acme.com/global/eu-west-1/\"]\n",
            "credential:\n  - id: acme-ca\n",
        ] {
            let refused = format!(
                "{:#}",
                plane_settings(&value(governance), PlaneSettingKeys::AUTHORITY)
                    .expect_err("an Identity Source it trusts")
            );
            assert!(
                refused.contains("`permguard authority identity-sources`"),
                "{refused}"
            );
        }
        for keys in [
            PlaneSettingKeys::AUTHORITY,
            PlaneSettingKeys::CONTROL,
            PlaneSettingKeys::DATA,
        ] {
            let refused = format!(
                "{:#}",
                plane_settings(&value("rights: []\n"), keys).expect_err("an unknown key")
            );
            assert!(refused.contains("unknown field `rights`"), "{refused}");
        }
    }

    /// Target: `authorityPlane.egress.allow` lists the private networks the trust fetcher may
    /// reach, none unless stated; another Plane has no fetcher, and a network of every address
    /// lifts the rules, so both are refused.
    #[test]
    fn the_authority_plane_reads_the_private_networks_its_fetcher_may_reach() {
        let settings = plane_settings(
            &value("egress:\n  allow: [10.20.0.0/16, \"192.0.2.7\", \"fd00::/8\"]\n"),
            PlaneSettingKeys::AUTHORITY,
        )
        .expect("the egress block reads");
        assert_eq!(
            settings,
            vec![(
                SETTING_AUTHORITY_EGRESS_ALLOW.to_owned(),
                "10.20.0.0/16\n192.0.2.7\nfd00::/8".to_owned()
            )]
        );
        let config = config_of(
            &[PlaneSettingKeys::AUTHORITY],
            &[(&settings[0].0, &settings[0].1)],
        );
        let allowed = authority_egress_allow(&config).expect("read");
        assert_eq!(allowed.len(), 3);
        assert!(allowed[0].contains("10.20.3.4".parse().expect("an address")));
        assert!(!allowed[0].contains("10.21.0.1".parse().expect("an address")));
        assert!(
            authority_egress_allow(&config_of(&[PlaneSettingKeys::AUTHORITY], &[]))
                .expect("read")
                .is_empty(),
            "no private destination unless stated"
        );

        let refused = plane_settings(
            &value("egress:\n  allow: [10.0.0.0/8]\n"),
            PlaneSettingKeys::DATA,
        )
        .expect_err("a Data Plane fetches no trust material")
        .to_string();
        assert!(
            refused.contains("belongs to the Authority Plane"),
            "{refused}"
        );
        for every in ["0.0.0.0/0", "::/0", "intranet.acme.internal"] {
            let refused = format!(
                "{:#}",
                plane_settings(
                    &value(&format!("egress:\n  allow: [\"{every}\"]\n")),
                    PlaneSettingKeys::AUTHORITY
                )
                .expect_err("refused")
            );
            assert!(refused.contains("authorityPlane.egress.allow"), "{refused}");
        }
    }

    /// D-892: `auditPlane.recovery` names each recovery principal the Audit Plane admits for a
    /// restored Authority Plane's export, a Host's identifier and its certificate's fingerprint;
    /// another Plane holds none, and a malformed entry is refused by name.
    #[test]
    fn the_audit_plane_names_its_recovery_principals() {
        let host = "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf";
        let fingerprint = "AB".repeat(32);
        let settings = plane_settings(
            &value(&format!(
                "recovery:\n  - host: {host}\n    fingerprint: sha256:{fingerprint}\n"
            )),
            PlaneSettingKeys::AUDIT,
        )
        .expect("the recovery block reads");
        let config = config_of(
            &[PlaneSettingKeys::AUDIT],
            &[(&settings[0].0, &settings[0].1)],
        );
        assert_eq!(
            audit_recovery(&config).expect("read"),
            vec![RecoveryPrincipal {
                host: crate::identifier::PermguardId::parse(host).expect("a Host"),
                fingerprint: "ab".repeat(32),
            }]
        );
        assert!(
            audit_recovery(&config_of(&[PlaneSettingKeys::AUDIT], &[]))
                .expect("read")
                .is_empty(),
            "no recovery principal unless stated"
        );
        let refused = plane_settings(
            &value(&format!(
                "recovery:\n  - host: {host}\n    fingerprint: sha256:{fingerprint}\n"
            )),
            PlaneSettingKeys::CONTROL,
        )
        .expect_err("a Control Plane keeps no trail of Hosts")
        .to_string();
        assert!(refused.contains("belongs to the Audit Plane"), "{refused}");
        for (named, print) in [
            (
                "permguard://acme.com/global/eu-west-1/platform/authority-plane",
                format!("sha256:{fingerprint}"),
            ),
            (host, "sha256:abc".to_owned()),
        ] {
            let refused = format!(
                "{:#}",
                plane_settings(
                    &value(&format!(
                        "recovery:\n  - host: {named}\n    fingerprint: {print}\n"
                    )),
                    PlaneSettingKeys::AUDIT
                )
                .expect_err("refused")
            );
            assert!(refused.contains("auditPlane.recovery"), "{refused}");
        }
    }

    /// Target: what the environment states of a plane's credential or egress rules is refused at
    /// start by its setting, as the file's is.
    #[test]
    fn a_plane_setting_the_environment_breaks_is_refused_at_start_by_name() {
        let planes = [PlaneSettingKeys::DATA, PlaneSettingKeys::AUTHORITY];
        check_plane_settings(&config_of(&planes, &[]), PlaneSettingKeys::DATA)
            .expect("nothing stated");
        let refused = format!(
            "{:#}",
            check_plane_settings(
                &config_of(&planes, &[(DATA_CREDENTIAL.cert, "data-plane.pem")]),
                PlaneSettingKeys::DATA
            )
            .expect_err("a certificate without its key")
        );
        assert!(
            refused.contains("PERMGUARD_DATA_CREDENTIAL_CERT and PERMGUARD_DATA_CREDENTIAL_KEY"),
            "{refused}"
        );
        let refused = format!(
            "{:#}",
            check_plane_settings(
                &config_of(&planes, &[(SETTING_AUTHORITY_EGRESS_ALLOW, "0.0.0.0/0")]),
                PlaneSettingKeys::AUTHORITY
            )
            .expect_err("every address")
        );
        assert!(
            refused.contains("PERMGUARD_AUTHORITY_EGRESS_ALLOW"),
            "{refused}"
        );
    }

    /// Target (Revocation bounds, Extension points: Fence bound): under `regulated` a Data Plane
    /// states `mirrors.expire_after`, above zero, or does not start; below `regulated`, and for
    /// every other Plane, it stays optional.
    #[test]
    fn a_regulated_data_plane_without_mirrors_expire_after_is_refused_at_start() {
        let planes = [PlaneSettingKeys::DATA, PlaneSettingKeys::CONTROL];
        let regulated = (crate::config::SETTING_ASSURANCE_PROFILE, "regulated");
        for stated in [None, Some("0s")] {
            let mut pairs = vec![regulated];
            pairs.extend(stated.map(|bound| (SETTING_MIRRORS_EXPIRE_AFTER, bound)));
            let refused = format!(
                "{:#}",
                check_plane_settings(&config_of(&planes, &pairs), PlaneSettingKeys::DATA)
                    .expect_err("a regulated Data Plane without a bound")
            );
            assert!(
                refused.contains("dataPlane.mirrors.expire_after")
                    && refused.contains(SETTING_MIRRORS_EXPIRE_AFTER),
                "{refused}"
            );
        }
        check_plane_settings(
            &config_of(&planes, &[regulated, (SETTING_MIRRORS_EXPIRE_AFTER, "10m")]),
            PlaneSettingKeys::DATA,
        )
        .expect("a regulated Data Plane with its bound");
        check_plane_settings(&config_of(&planes, &[regulated]), PlaneSettingKeys::CONTROL)
            .expect("a Control Plane mirrors nothing");
        check_plane_settings(
            &config_of(
                &planes,
                &[(crate::config::SETTING_ASSURANCE_PROFILE, "production")],
            ),
            PlaneSettingKeys::DATA,
        )
        .expect("optional in production");
    }

    const EDGE: PlaneSettingKeys = crate::plane_setting_keys!("edge", "PERMGUARD_EDGE");

    /// A Plane written outside the workspace reads its listeners from its own section, as the
    /// first-party planes do.
    #[test]
    fn an_outside_plane_reads_its_listeners_and_tls_from_its_section() {
        let settings = plane_settings(
            &value(
                "public:\n  http:\n    addr: 127.0.0.1:9443\n    public_url: https://edge.example\n    tls:\n      cert: certs/edge.pem\n      key: certs/edge.key\n  grpc: 127.0.0.1:9444\n",
            ),
            EDGE,
        )
        .expect("the section reads");

        for (key, expected) in [
            ("PERMGUARD_EDGE_HTTP_ADDR", "127.0.0.1:9443"),
            ("PERMGUARD_EDGE_HTTP_PUBLIC_URL", "https://edge.example"),
            ("PERMGUARD_EDGE_HTTP_TLS_CERT", "certs/edge.pem"),
            ("PERMGUARD_EDGE_HTTP_TLS_KEY", "certs/edge.key"),
            ("PERMGUARD_EDGE_GRPC_ADDR", "127.0.0.1:9444"),
        ] {
            assert!(
                settings
                    .iter()
                    .any(|(name, value)| name == key && value == expected),
                "{key} = {expected} in {settings:?}"
            );
        }
        assert!(
            EDGE.settings()
                .contains(&"PERMGUARD_EDGE_HTTP_TLS_CLIENT_AUTH")
        );
        assert!(!EDGE.settings().contains(&"PERMGUARD_EDGE_HTTP_TLS_CRL"));
    }

    /// The blocks that belong to the Control and the Data Plane are refused by name on any other,
    /// never read as one of their shapes.
    #[test]
    fn an_outside_plane_is_refused_every_block_it_does_not_own() {
        for (block, says) in [
            ("mirrors: {}\n", "`mirrors` belongs to the data plane"),
            (
                "decisions: {}\n",
                "`decisions` belongs to the Control Plane and the Data Plane",
            ),
            (
                "events: {}\n",
                "`events` belongs to the Control Plane and the Data Plane",
            ),
            ("storage: {}\n", "`storage` belongs to the control plane"),
            (
                "keys:\n  directory: keys/edge\n",
                "the `edge` plane has none",
            ),
        ] {
            let refused = format!(
                "{:#}",
                plane_settings(&value(block), EDGE).expect_err(block)
            );
            assert!(refused.contains(says), "{block}: {refused}");
        }
    }

    /// BUG-0423: `min_version` reads the same in a plane's TLS block as in `public.tls`, quoted or
    /// not, and what is wrong inside an endpoint is said by key, never as "did not match any
    /// variant".
    #[test]
    fn a_plane_tls_block_reads_an_unquoted_version_and_names_what_is_wrong() {
        for (written, read) in [("1.3", "1.3"), ("1.2", "1.2"), ("\"1.3\"", "1.3")] {
            let block = format!(
                "public:\n  http:\n    addr: 127.0.0.1:9094\n    tls:\n      min_version: {written}\n"
            );
            let settings = plane_settings(&value(&block), PlaneSettingKeys::CONTROL)
                .unwrap_or_else(|error| panic!("{written}: {error:#}"));
            assert!(
                settings.contains(&(
                    PlaneSettingKeys::CONTROL.http.tls.min_version.to_owned(),
                    read.to_owned()
                )),
                "{written}: {settings:?}"
            );
        }
        for (tls, says) in [
            ("min_version: [1.3]", "`tls.min_version` is a TLS version"),
            ("min_versio: 1.3", "unknown field `min_versio`"),
        ] {
            let block =
                format!("public:\n  http:\n    addr: 127.0.0.1:9094\n    tls:\n      {tls}\n");
            let refused = format!(
                "{:#}",
                plane_settings(&value(&block), PlaneSettingKeys::CONTROL).expect_err(tls)
            );
            assert!(
                refused.contains(says) && !refused.contains("did not match any variant"),
                "{tls}: {refused}"
            );
        }
    }

    /// `req1-iam-community.md` Configure a listener: `terminated_upstream` is refused with
    /// `client_auth: credential`, naming both, since a proxy that ends TLS drops the client
    /// certificate; `credential` with TLS of its own reads.
    #[test]
    fn credential_is_refused_behind_an_upstream_termination() {
        let keys = PlaneSettingKeys::DATA.grpc.tls;
        let behind = config_of(
            &[PlaneSettingKeys::DATA],
            &[
                (keys.client_auth, "credential"),
                (keys.terminated_upstream, "true"),
            ],
        );
        let refused = format!("{:#}", tls_for(&behind, keys).expect_err("refused"));
        assert!(
            refused.contains(keys.client_auth) && refused.contains(keys.terminated_upstream),
            "{refused}"
        );
        let own = config_of(
            &[PlaneSettingKeys::DATA],
            &[
                (keys.client_auth, "credential"),
                (keys.cert, "tls/server.pem"),
                (keys.key, "tls/server.key"),
            ],
        );
        assert!(tls_for(&own, keys).expect("read").expect("TLS").is_mutual());
    }

    /// `controlPlane.decisions.accept`: absent is `None`, declared is its three lists, a member the
    /// block does not know is refused by name, and the plane's `controlPlane` settings still read.
    #[test]
    fn the_decision_store_ceiling_is_read_from_its_block() {
        assert_eq!(
            decision_accept(&value("decisions:\n  enabled: 'true'\n")).expect("parses"),
            None
        );
        let declared = decision_accept(&value(
            "decisions:\n  accept:\n    subject_properties: [department]\n    context: ['*']\n",
        ))
        .expect("parses")
        .expect("declared");
        assert_eq!(declared.subject_properties, ["department"]);
        assert!(declared.resource_properties.is_empty());
        assert_eq!(declared.context, ["*"]);
        assert!(
            decision_accept(&value(
                "decisions:\n  accept:\n    principal_properties: [x]\n"
            ))
            .is_err()
        );
        plane_settings(
            &value("decisions:\n  enabled: 'true'\n  accept:\n    context: [mfa]\n"),
            PlaneSettingKeys::CONTROL,
        )
        .expect("the plane section still parses");
    }

    #[test]
    fn runtime_section_names_enabled_planes() {
        assert_eq!(
            runtime_settings(&value("planes: [control, data]")).expect("runtime parses"),
            vec![(SETTING_RUNTIME_PLANES.to_owned(), "control,data".to_owned())]
        );
    }

    #[test]
    fn runtime_section_names_the_optional_planes() {
        assert_eq!(
            runtime_settings(&value(
                "planes: [control, data]\noptional_planes: [control]"
            ))
            .expect("runtime parses"),
            vec![
                (SETTING_RUNTIME_PLANES.to_owned(), "control,data".to_owned()),
                (
                    SETTING_RUNTIME_OPTIONAL_PLANES.to_owned(),
                    "control".to_owned()
                ),
            ]
        );
        // The camel-cased spelling the other sections accept, and a file that names none.
        assert_eq!(
            runtime_settings(&value("optionalPlanes: [data]")).expect("runtime parses"),
            vec![(
                SETTING_RUNTIME_OPTIONAL_PLANES.to_owned(),
                "data".to_owned()
            )]
        );
        assert!(
            runtime_settings(&value("planes: [data]"))
                .expect("runtime parses")
                .iter()
                .all(|(key, _)| key != SETTING_RUNTIME_OPTIONAL_PLANES),
            "absent means every selected plane is required"
        );
    }

    #[test]
    fn plane_section_maps_public_protocols_to_declared_settings() {
        assert_eq!(
            plane_settings(
                &value(
                    "public:\n  http:\n    enabled: true\n    addr: 127.0.0.1:6443\n  grpc:\n    enabled: false\n"
                ),
                PlaneSettingKeys::CONTROL,
            )
            .expect("plane section parses"),
            vec![
                (SETTING_CONTROL_HTTP_ENABLED.to_owned(), "true".to_owned()),
                (
                    SETTING_CONTROL_HTTP_ADDR.to_owned(),
                    "127.0.0.1:6443".to_owned()
                ),
                (SETTING_CONTROL_GRPC_ENABLED.to_owned(), "false".to_owned()),
            ]
        );
    }

    #[test]
    fn a_bare_http_address_also_defaults_grpc_to_the_same_address() {
        assert_eq!(
            plane_settings(
                &value("public:\n  http: 127.0.0.1:7443\n"),
                PlaneSettingKeys::DATA,
            )
            .expect("plane section parses"),
            vec![
                (
                    SETTING_DATA_HTTP_ADDR.to_owned(),
                    "127.0.0.1:7443".to_owned()
                ),
                (
                    SETTING_DATA_GRPC_ADDR.to_owned(),
                    "127.0.0.1:7443".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn the_data_plane_mirrors_block_becomes_settings_and_the_control_plane_refuses_it() {
        let block = "mirrors:\n  enabled: \"true\"\n  interval: \"15s\"\n";

        assert_eq!(
            plane_settings(&value(block), PlaneSettingKeys::DATA).expect("the data plane mirrors"),
            vec![
                (
                    crate::config::SETTING_MIRRORS_ENABLED.to_owned(),
                    "true".to_owned()
                ),
                (
                    crate::config::SETTING_MIRRORS_INTERVAL.to_owned(),
                    "15s".to_owned()
                ),
            ]
        );

        let refused = plane_settings(&value(block), PlaneSettingKeys::CONTROL)
            .expect_err("a control plane has nothing to mirror")
            .to_string();
        assert!(refused.contains("belongs to the data plane"), "{refused}");
    }

    #[test]
    fn the_control_plane_storage_block_becomes_settings_and_the_data_plane_refuses_it() {
        let block = "storage:\n  gc:\n    enabled: \"true\"\n    grace: 24h\n";

        assert_eq!(
            plane_settings(&value(block), PlaneSettingKeys::CONTROL)
                .expect("the control plane maintains its ledgers"),
            vec![
                (
                    crate::config::SETTING_GC_ENABLED.to_owned(),
                    "true".to_owned()
                ),
                (crate::config::SETTING_GC_GRACE.to_owned(), "24h".to_owned()),
            ]
        );

        let refused = plane_settings(&value(block), PlaneSettingKeys::DATA)
            .expect_err("a data plane owns no ledgers")
            .to_string();
        assert!(
            refused.contains("belongs to the control plane"),
            "{refused}"
        );
    }

    /// WP-7.7: the retired server list stops the start, saying what replaces it; the local task's
    /// narrowing arrives as structured configuration.
    #[test]
    fn the_server_list_is_refused_and_the_local_narrowing_arrives() {
        let refused = mirror_local(&value(
            "mirrors:\n  servers:\n    - url: \"grpcs://control:6443\"\n      zones: [\"acme-.*\"]\n",
        ))
        .expect_err("the server list is retired")
        .to_string();
        assert!(
            refused.contains("is retired") && refused.contains("dataPlane.control"),
            "{refused}"
        );

        let local = mirror_local(&value("mirrors:\n  local:\n    zones: [\"acme-.*\"]\n"))
            .expect("the local narrowing parses")
            .expect("declared");
        assert_eq!(local.zones, vec!["acme-.*".to_owned()]);
        assert!(local.ledgers.is_empty());

        // A section with no `mirrors` block narrows nothing.
        assert!(
            mirror_local(&value("public:\n  http: 127.0.0.1:7443\n"))
                .expect("a plane may narrow nothing")
                .is_none()
        );
    }

    /// WP-7.2a: the tasks a plane narrows arrive as structured configuration, by membership and
    /// task with their patterns and nothing else; a key the block does not define is refused, and
    /// a task narrowed twice stops the start.
    #[test]
    fn the_mirrored_tasks_arrive_by_membership_and_task_with_their_patterns() {
        let selections = mirror_task_selections(&value(
            "mirrors:\n  tasks:\n    - membership: \"0193A1B2-C3D4-7E5F-8A9B-0C1D2E3F4A5B\"\n      task: mirror\n      ledgers: [\"main\"]\n",
        ))
        .expect("the tasks parse");
        assert_eq!(
            selections,
            vec![crate::mirrors::MirrorTaskSelection {
                membership: "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b".to_owned(),
                task: "mirror".to_owned(),
                zones: Vec::new(),
                ledgers: vec!["main".to_owned()],
            }]
        );
        assert!(
            mirror_task_selections(&value(
                "mirrors:\n  tasks:\n    - membership: m\n      task: t\n      url: \"https://x\"\n",
            ))
            .is_err(),
            "a task names no URL: the membership binds it"
        );
        assert!(
            mirror_task_selections(&value("public:\n  http: 127.0.0.1:7443\n"))
                .expect("none")
                .is_empty()
        );

        let twice = vec![selections[0].clone(), selections[0].clone()];
        let config = crate::Config::from_layers(
            crate::config::BuildSettings::new("0.0.0-test", "2022", "Nitro Agility S.r.l."),
            Vec::<String>::new(),
            crate::config::Layers::new(),
        )
        .expect("a configuration");
        assert!(config.clone().with_mirror_task_selections(twice).is_err());
        let mut undashed = selections[0].clone();
        undashed.membership = "0193a1b2c3d47e5f8a9b0c1d2e3f4a5b".to_owned();
        assert!(
            config
                .clone()
                .with_mirror_task_selections(vec![undashed])
                .is_err(),
            "a membership id is the dashed UUID `host members list` shows"
        );
        let mut nameless = selections[0].clone();
        nameless.task = String::new();
        assert!(
            config
                .clone()
                .with_mirror_task_selections(vec![nameless])
                .is_err()
        );
        assert!(config.with_mirror_task_selections(selections).is_ok());
    }

    /// WP-7.2d (F-17): the aliases come from the file, and one pair assigned twice, or an
    /// authority that is not a dashed UUID, refuses the configuration.
    #[test]
    fn mirror_aliases_come_from_the_file_and_a_pair_is_assigned_once() {
        let aliases = mirror_aliases(&value(
            "mirrors:\n  aliases:\n    - zone: acme\n      ledger: main\n      authority: 0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b\n",
        ))
        .expect("the aliases parse");
        assert_eq!(
            aliases,
            vec![crate::mirrors::MirrorAlias {
                zone: "acme".to_owned(),
                ledger: "main".to_owned(),
                authority: crate::identifier::HostId::parse_hyphenated(
                    "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b"
                )
                .expect("a Host's id"),
            }]
        );
        assert!(
            mirror_aliases(&value("public:\n  http: 127.0.0.1:7443\n"))
                .expect("none")
                .is_empty()
        );
        let config = crate::Config::from_layers(
            crate::config::BuildSettings::new("0.0.0-test", "2022", "Nitro Agility S.r.l."),
            Vec::<String>::new(),
            crate::config::Layers::new(),
        )
        .expect("a configuration");
        let twice = vec![aliases[0].clone(), aliases[0].clone()];
        let refused = config
            .clone()
            .with_mirror_aliases(twice)
            .expect_err("one pair, two aliases");
        assert!(refused.to_string().contains("assigned twice"), "{refused}");
        assert!(
            mirror_aliases(&value(
                "mirrors:\n  aliases:\n    - zone: acme\n      ledger: main\n      authority: 0193a1b2c3d47e5f8a9b0c1d2e3f4a5b\n",
            ))
            .is_err(),
            "an authority is the dashed UUID `host peers list` shows"
        );
        let held = config
            .with_mirror_aliases(aliases.clone())
            .expect("one alias");
        assert_eq!(held.mirror_aliases(), aliases.as_slice());
    }

    #[test]
    fn endpoint_tls_maps_to_protocol_specific_settings() {
        assert_eq!(
            plane_settings(
                &value(
                    "public:\n  grpc:\n    addr: 127.0.0.1:6443\n    tls:\n      enabled: true\n      cert: tls/grpc.pem\n      key: tls/grpc.key\n      client_auth: credential\n      min_version: '1.3'\n"
                ),
                PlaneSettingKeys::CONTROL,
            )
            .expect("plane section parses"),
            vec![
                (
                    SETTING_CONTROL_GRPC_ADDR.to_owned(),
                    "127.0.0.1:6443".to_owned()
                ),
                (SETTING_CONTROL_GRPC_TLS_ENABLED.to_owned(), "true".to_owned()),
                (
                    SETTING_CONTROL_GRPC_TLS_CERT.to_owned(),
                    "tls/grpc.pem".to_owned()
                ),
                (
                    SETTING_CONTROL_GRPC_TLS_KEY.to_owned(),
                    "tls/grpc.key".to_owned()
                ),
                (
                    SETTING_CONTROL_GRPC_TLS_CLIENT_AUTH.to_owned(),
                    "credential".to_owned()
                ),
                (
                    SETTING_CONTROL_GRPC_TLS_MIN_VERSION.to_owned(),
                    "1.3".to_owned()
                ),
            ]
        );
    }

    /// `req1-iam-community.md` Files on the volume, A structural change (S-001): the Data Plane
    /// keeps its records only on its Host's stream, so the settings of its legacy stores, the
    /// version 1 decision spool's directory, the event journals' directory and their segment size,
    /// are gone: a file naming one is refused at start by name, never read.
    #[test]
    fn the_data_plane_legacy_store_settings_are_refused_by_name() {
        for (block, says) in [
            (
                "decisions:\n  log:\n    spool:\n      directory: data/decisions/spool\n",
                "unknown field `directory`",
            ),
            (
                "events:\n  directory: data/events\n",
                "unknown field `directory`",
            ),
            (
                "events:\n  stream:\n    segment_bytes: 32M\n",
                "unknown field `segment_bytes`",
            ),
        ] {
            let refused = format!(
                "{:#}",
                plane_settings(&value(block), PlaneSettingKeys::DATA).expect_err(block)
            );
            assert!(refused.contains(says), "{block}: {refused}");
        }
    }
}
