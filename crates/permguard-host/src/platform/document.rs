// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Platform Plane's document (`req1-iam-community.md` Platform Plane; `contracts/openapi/
//! platform.json`): the same at `GET /.well-known/permguard-platform` and `GET /platform/v1`, a
//! projection of named fields of its configuration, never the file, so no key, credential,
//! database string, secret reference or Operations API address is in it; the infrastructure's
//! sources by name and kind only, never their certificates, bundles or rules.
//!
//! `digest` is `sha256:` and the hex SHA-256 of the document without it, in its RFC 8785 form
//! (D-020): what tells a change from a refresh. The document is built as a [`PlatformRecord`] from
//! the configuration ([`publish`]), and read back as one ([`decode`]), so the Platform Plane and
//! every Host judge it by one check.

use permguard_core::identifier::PermguardId;
use permguard_core::platform::{
    AuthorityPlane, InfrastructureSource, PlatformPlaneConfig, PlatformRecord, Predecessor,
    SharedPlane, SourceKind,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

/// The discovery path the document is served at.
pub const WELL_KNOWN_PATH: &str = "/.well-known/permguard-platform";
/// The API path the same document is served at.
pub const API_PATH: &str = "/platform/v1";
/// The most bytes a document takes: a handful of Planes and their history.
pub const MAX_DOCUMENT_BYTES: usize = 64 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    version: u64,
    platform: String,
    org: String,
    partition: String,
    infrastructure: InfrastructureBody,
    authority: AuthorityBody,
    audit: SharedBody,
    inventory: SharedBody,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InfrastructureBody {
    sources: Vec<SourceBody>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceBody {
    name: String,
    kind: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorityBody {
    identifier: String,
    url: String,
    issuer: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SharedBody {
    identifier: String,
    peer: String,
    url: String,
    history: Vec<HistoryBody>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryBody {
    identifier: String,
    url: String,
}

/// The document of `platform` naming these sources and Planes, without its digest.
fn body(
    platform: &PermguardId,
    infrastructure: &[InfrastructureSource],
    authority: &AuthorityPlane,
    audit: &SharedPlane,
    inventory: &SharedPlane,
) -> Body {
    let shared = |plane: &SharedPlane| SharedBody {
        identifier: plane.identifier.to_string(),
        peer: plane.peer.clone(),
        url: plane.url.clone(),
        history: plane
            .history
            .iter()
            .map(|before| HistoryBody {
                identifier: before.identifier.to_string(),
                url: before.url.clone(),
            })
            .collect(),
    };
    Body {
        version: PlatformRecord::VERSION,
        platform: platform.to_string(),
        org: platform.org().to_string(),
        partition: platform.partition().to_string(),
        infrastructure: InfrastructureBody {
            sources: infrastructure
                .iter()
                .map(|source| SourceBody {
                    name: source.name.clone(),
                    kind: source.kind.as_str().to_owned(),
                })
                .collect(),
        },
        authority: AuthorityBody {
            identifier: authority.identifier.to_string(),
            url: authority.url.clone(),
            issuer: authority.issuer.clone(),
        },
        audit: shared(audit),
        inventory: shared(inventory),
        digest: None,
    }
}

/// `body` in its RFC 8785 form.
fn canonical(body: &Body) -> Result<Vec<u8>, String> {
    let value = serde_json::to_value(body).map_err(|error| error.to_string())?;
    permguard_canonical::jcs::canonicalize(&value).map_err(|error| error.to_string())
}

/// `sha256:` and the hex SHA-256 of `body` without its digest.
fn digest_of(body: &Body) -> Result<String, String> {
    let hex: String = Sha256::digest(canonical(body)?)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Ok(format!("sha256:{hex}"))
}

/// The document the Platform Plane `own`, as its credential states it, publishes from its
/// configuration: the infrastructure's sources `infrastructure` and its Planes, checked as every
/// Host checks them, its digest computed.
pub fn publish(
    config: &PlatformPlaneConfig,
    own: &PermguardId,
    infrastructure: Vec<InfrastructureSource>,
) -> Result<PlatformRecord, String> {
    config
        .check_own(own)
        .map_err(|error| format!("{error:#}"))?;
    let (authority, audit, inventory) = config.planes();
    sealed(own.clone(), infrastructure, authority, audit, inventory)
}

/// The record of the document `platform` publishes naming these sources and Planes, checked, its
/// digest the one its content gives.
pub fn sealed(
    platform: PermguardId,
    infrastructure: Vec<InfrastructureSource>,
    authority: AuthorityPlane,
    audit: SharedPlane,
    inventory: SharedPlane,
) -> Result<PlatformRecord, String> {
    let digest = digest_of(&body(
        &platform,
        &infrastructure,
        &authority,
        &audit,
        &inventory,
    ))?;
    PlatformRecord::new(
        PlatformRecord::VERSION,
        platform,
        infrastructure,
        authority,
        audit,
        inventory,
        digest,
    )
    .map_err(|error| error.to_string())
}

/// `record` as the Platform Plane serves it: its RFC 8785 form, `digest` included.
pub fn encode(record: &PlatformRecord) -> Result<Vec<u8>, String> {
    let mut body = body(
        record.platform(),
        record.infrastructure(),
        record.authority(),
        record.audit(),
        record.inventory(),
    );
    body.digest = Some(record.digest().to_owned());
    canonical(&body)
}

/// Reads a document: its members exactly those of the contract, every identifier in its canonical
/// form, `org` and `partition` those of the Platform Plane that publishes it, the record's check,
/// and its `digest` the one its content gives. Anything else is no document a Host holds.
pub fn decode(bytes: &[u8]) -> Result<PlatformRecord, String> {
    if bytes.len() > MAX_DOCUMENT_BYTES {
        return Err(format!(
            "the platform document takes {} bytes, over the {MAX_DOCUMENT_BYTES} allowed",
            bytes.len()
        ));
    }
    let value = permguard_canonical::jcs::parse_strict(bytes)
        .map_err(|error| format!("the platform document is not JSON: {error}"))?;
    let mut read: Body = serde_json::from_value(value)
        .map_err(|error| format!("the platform document does not read: {error}"))?;
    let digest = read
        .digest
        .take()
        .ok_or("the platform document has no digest")?;
    let parse = |field: &str, text: &str| {
        PermguardId::parse(text).map_err(|error| {
            format!("the platform document's `{field}` is no identifier, `{text}`: {error}")
        })
    };
    let platform = parse("platform", &read.platform)?;
    if read.org != platform.org().to_string() || read.partition != platform.partition().to_string()
    {
        return Err(format!(
            "the platform document names the org `{}` and the partition `{}`, not those of \
             `{platform}` that publishes it",
            read.org, read.partition
        ));
    }
    let shared = |field: &str, plane: &SharedBody| -> Result<SharedPlane, String> {
        Ok(SharedPlane {
            identifier: parse(&format!("{field}.identifier"), &plane.identifier)?,
            peer: plane.peer.clone(),
            url: plane.url.clone(),
            history: plane
                .history
                .iter()
                .map(|before| {
                    Ok(Predecessor {
                        identifier: parse(&format!("{field}.history"), &before.identifier)?,
                        url: before.url.clone(),
                    })
                })
                .collect::<Result<_, String>>()?,
        })
    };
    let authority = AuthorityPlane {
        identifier: parse("authority.identifier", &read.authority.identifier)?,
        url: read.authority.url.clone(),
        issuer: read.authority.issuer.clone(),
    };
    let infrastructure = read
        .infrastructure
        .sources
        .iter()
        .map(|source| {
            Ok(InfrastructureSource {
                name: source.name.clone(),
                kind: SourceKind::parse(&source.kind).ok_or_else(|| {
                    format!(
                        "the platform document's `infrastructure.sources` names `{}` of kind \
                         `{}`: the infrastructure's sources are `x509` or `spiffe`",
                        source.name, source.kind
                    )
                })?,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    let audit = shared("audit", &read.audit)?;
    let inventory = shared("inventory", &read.inventory)?;
    for (field, url) in std::iter::once(("authority.url", &authority.url))
        .chain([("audit.peer", &audit.peer), ("audit.url", &audit.url)])
        .chain([
            ("inventory.peer", &inventory.peer),
            ("inventory.url", &inventory.url),
        ])
        .chain(
            audit
                .history
                .iter()
                .map(|before| ("audit.history", &before.url)),
        )
        .chain(
            inventory
                .history
                .iter()
                .map(|before| ("inventory.history", &before.url)),
        )
    {
        permguard_core::authz::check_service_url(url, false).map_err(|why| {
            format!("the platform document's `{field}` is no https address: {why}")
        })?;
    }
    let computed = digest_of(&body(
        &platform,
        &infrastructure,
        &authority,
        &audit,
        &inventory,
    ))?;
    if computed != digest {
        return Err(format!(
            "the platform document's digest `{digest}` is not the one its content gives, \
             `{computed}`"
        ));
    }
    PlatformRecord::new(
        read.version,
        platform,
        infrastructure,
        authority,
        audit,
        inventory,
        digest,
    )
    .map_err(|error| error.to_string())
}
