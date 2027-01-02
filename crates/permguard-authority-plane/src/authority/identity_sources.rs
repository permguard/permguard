// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Identity Sources at runtime (`req1-iam-community.md` Register the CA as an Identity Source,
//! An external PKI, Authority Plane and SPIFFE): `IdentitySourceService`, under
//! `identity-sources.read` and `identity-sources.write`: a source of `platform` of type
//! `administration` on `plane/authority` alone, one of type `application` on
//! `plane/authority/tenant/platform` too, and an Account ID tenant's on
//! `plane/authority/tenant/<t>` too. A caller that holds only the narrower resource of `platform`
//! sees no source of type `administration`: one it names is answered as one that does not exist.
//!
//! | Rule                          | Where                                                                        |
//! | ----------------------------- | ---------------------------------------------------------------------------- |
//! | Tenant's scope                | every call acts on the sources of one tenant, named by `tenant`              |
//! | Type                          | a source of `platform` carries `type`, required at creation, never changed; `list`, `export` and `apply` act on one type's; another tenant's carry none (`invalid_argument`) |
//! | Kinds                         | [`check::check`]: a kind this Authority Plane serves (`invalid_argument`)    |
//! | Rules                         | [`check::check`]: each of its kind's forms, every Permguard ID in the namespace |
//! | What a tenant's source proves | [`check::check`]: `identity_source_forbidden`                                |
//! | One CA, one source            | [`check::one_source_each`]: `conflict`; two sources stored holding together what one alone may are answered by `list` and reported at start ([`Authority::report_overlaps`]) |
//! | Name                          | a UUID v7 or a chosen name (Names); a create that gives none is given a UUID v7 here, never by the client, and answers it |
//! | States                        | `active`, `disabled`, `retired` for good; `DELETE` empties a retired source no identity admits, its name kept |
//! | Never locked out              | [`administrators`] before and after: `admin_lockout`                         |
//! | Revision                      | the tenant's, one for both types of `platform`, against `expected_revision`; the sources' rises too |
//! | Revocation                    | every token of a source disabled or retired, of an anchor or a bundle root taken out, of a subject mapped elsewhere, of a certificate a CRL revokes |
//! | Audit                         | a security mutation, the whole source before and after in its tenant's trail |
//!
//! [`check::check`]: crate::identity_sources::check::check
//! [`check::one_source_each`]: crate::identity_sources::check::one_source_each
//! [`administrators`]: crate::identities::check::administrators

use std::collections::BTreeMap;

use permguard_authority_contract::management::{
    self, FetchFailed, IdentitySourceAnswer, IdentitySourceChange, IdentitySourceDeleted,
    IdentitySourceGot, IdentitySourceList, IdentitySourcesApplied, Jwks, JwksKey, MAX_PAGE_BYTES,
    RefusedMaterial, TenantIdentitySource,
};
use permguard_core::authz::{Actor, operations};
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{Name, Tenant, TenantType};
use permguard_core::{ApiError, ErrorClass, Fact, codes};
use permguard_host::operations::mutation::{Applied, Applying, Failure};
use serde::{Deserialize, Serialize};

use super::ChangeError;
use super::answers::state_failure;
use super::exports::{self, Exported};
use super::identities::type_named;
use super::plans::{self, Controlled};
use super::{
    Authority, Refusal, RevokedTokens, conflict, failure, invalid, not_found, page, resource,
    token_failure, unavailable,
};
use crate::identities::check::{administrators, identities_resource};
use crate::identity_sources::check::{self, Invalid};
use crate::identity_sources::settings::{
    self, Material, Profile, SpiffeSettings, X509Settings, pem_of,
};
use crate::identity_sources::{
    ANCHOR, DOMAIN, IdentitySource, OIDC, SPIFFE, Settings, SourceRef, SourceState, actions, oidc,
};
use crate::ports::IdentitySourcesChange;
use crate::revocations::{Revocation, Revoked, Standing};
use crate::tokens::IssuedToken;
use permguard_host_core::spiffe;

/// How many keys one change of the revocations denies: on a volume a change is one frame of its
/// journal, which this many stay far below the bound of.
const KEYS_A_CHANGE: usize = 10_000;

/// The source of a change as the change's plan and its idempotency digest bind it: its `name`
/// written even when the request gave none, which an answer leaves out. A plan held and a request
/// made before a restart so stay the ones their caller asked.
fn named_or_not<S: serde::Serializer>(
    source: &management::IdentitySource,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Asked<'a> {
        name: &'a str,
        kind: &'a str,
        #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
        r#type: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        state: Option<&'a str>,
        #[serde(flatten)]
        settings: &'a Settings,
    }
    Asked {
        name: &source.name,
        kind: &source.kind,
        r#type: source.r#type.as_deref(),
        state: source.state.as_deref(),
        settings: &source.settings,
    }
    .serialize(serializer)
}

/// `source` as it is answered: what its tenant stated, never what the fetcher read.
fn source_view(source: &IdentitySource) -> management::IdentitySource {
    management::IdentitySource {
        name: source.name.clone(),
        kind: source.kind.clone(),
        r#type: source.r#type.map(|tenant_type| tenant_type.to_string()),
        state: Some(source.state.as_str().to_owned()),
        settings: source.settings.clone(),
    }
}

/// The source `body` states, of `tenant`, in `state`, at `now`: its certificates in the
/// one form a source holds them ([`armoured_again`](crate::identity_sources::armoured_again));
/// a first bundle handed over, `bundle.initial`, read as what the fetcher holds of it and
/// never kept in its settings.
pub(super) fn stated(
    body: &management::IdentitySource,
    tenant: Tenant,
    state: SourceState,
    now: u64,
) -> Result<IdentitySource, Refusal> {
    let name = body.name.clone();
    let tenant_type = type_named(body.r#type.as_deref())?;
    let mut settings = body.settings.clone();
    crate::identity_sources::armoured_again(&mut settings)
        .map_err(|why| invalid(format!("the settings of `{name}`: {why}")))?;
    let mut material = None;
    let initial = settings
        .get_mut("bundle")
        .and_then(serde_json::Value::as_object_mut)
        .and_then(|bundle| bundle.remove("initial"));
    if let Some(initial) = initial {
        let text = initial
            .as_str()
            .ok_or_else(|| invalid(format!("the first bundle of `{name}` is text")))?;
        let read = spiffe::Bundle::parse(text.as_bytes())
            .map_err(|why| invalid(format!("the first bundle of `{name}`: {why}")))?;
        material = Material {
            bundle_at: Some(now),
            roots: read.roots.iter().map(|der| pem_of(der)).collect(),
            sequence: Some(read.sequence),
            refresh_hint: read.refresh_hint,
            ..Material::default()
        }
        .kept()
        .map_err(unavailable)?;
    }
    Ok(IdentitySource {
        tenant,
        name,
        r#type: tenant_type,
        kind: body.kind.trim().to_owned(),
        state,
        settings,
        material,
    })
}

/// The failed fetches `source` keeps, by their address.
fn failed_fetches(source: &IdentitySource) -> Vec<FetchFailed> {
    Material::of(source)
        .map(|material| {
            material
                .fetch_failed
                .into_iter()
                .map(|(url, failed)| FetchFailed {
                    url,
                    at: failed.at,
                    reason: failed.reason,
                })
                .collect()
        })
        .unwrap_or_default()
}

/// `source`'s JWKS in force at `now`, when it is an `oidc` source, as `get` shows
/// it: nothing of a JWT is ever shown.
pub(super) fn jwks_view(source: &IdentitySource, now: u64) -> Option<Jwks> {
    if source.kind != crate::identity_sources::OIDC {
        return None;
    }
    let settings: crate::identity_sources::settings::OidcSettings =
        crate::identity_sources::settings::read(&source.settings).ok()?;
    let material = Material::of(source).ok().unwrap_or_default();
    let text = |key: &serde_json::Value, name: &str| {
        key.get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let serves_until = material
        .jwks_at
        .zip(settings.max_age().ok())
        .map(|(at, max_age)| at.saturating_add(max_age));
    Some(Jwks {
        url: settings
            .jwks_url()
            .map(str::to_owned)
            .or_else(|| material.jwks_uri.clone()),
        from_discovery: settings.jwks_url().is_none(),
        keys: material
            .keys
            .iter()
            .map(|key| JwksKey {
                kid: text(key, "kid").unwrap_or_default(),
                kty: text(key, "kty").unwrap_or_default(),
                crv: text(key, "crv"),
                thumbprint: permguard_host_core::token::thumbprint(key).unwrap_or_default(),
            })
            .collect(),
        fetched_at: material.jwks_at,
        serves_until,
        fresh: serves_until.is_some_and(|until| now < until),
        not_fetched: None,
    })
}

/// `POST …/identity-sources` and `PATCH …/identity-sources/{name}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteIdentitySource {
    #[serde(serialize_with = "named_or_not")]
    pub identity_source: management::IdentitySource,
    #[serde(default)]
    pub expected_revision: Option<u64>,
    /// Under `operations.dual_control`, the plan another principal approved for this change.
    #[serde(default)]
    pub plan: Option<String>,
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// `POST …/identity-sources/{name}:disable`, `:enable`, `:retire`, and `DELETE …/{name}`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySourceAction {
    #[serde(default)]
    pub expected_revision: Option<u64>,
    /// Under `operations.dual_control`, the plan another principal approved for this change.
    #[serde(default)]
    pub plan: Option<String>,
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

/// One tenant's sources as `export` writes them and `apply` reads them: version 1; for
/// `platform`, the sources of one type, which the document names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentitySourcesDocument {
    pub version: u64,
    pub tenant: String,
    /// The type of `platform`'s sources the document holds; none for another tenant's.
    #[serde(rename = "type", default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<u64>,
    pub identity_sources: Vec<management::IdentitySource>,
}

/// `POST …/identity-sources:apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplyIdentitySources {
    pub document: IdentitySourcesDocument,
    #[serde(default)]
    pub prune: bool,
    #[serde(default)]
    pub dry_run: bool,
    /// Under `operations.dual_control`, the plan another principal approved for this change.
    #[serde(default)]
    pub plan: Option<String>,
    /// The request's idempotency key and what it is bound to: `Idempotency-Key` over REST,
    /// `idempotency_key` over gRPC, never a member of the body.
    #[serde(skip)]
    pub idempotency: Idempotency,
}

fn coded(class: ErrorClass, code: &'static str, message: impl Into<String>) -> ChangeError {
    ChangeError::Refused(ApiError::new(class, code, message))
}

/// What a refusal of [`check::check`] is.
fn invalid_source(invalid: Invalid) -> ChangeError {
    match invalid {
        Invalid::Argument(why) => {
            coded(ErrorClass::Validation, codes::common::INVALID_ARGUMENT, why)
        }
        Invalid::Forbidden(why) => ChangeError::Denied(permguard_core::AccessDenial::Forbidden {
            code: codes::iam::IDENTITY_SOURCE_FORBIDDEN,
            message: why,
        }),
        Invalid::Taken(why) => coded(ErrorClass::Conflict, codes::common::CONFLICT, why),
    }
}

/// What judging a change found.
pub(super) struct Judged {
    /// Every source once it applies.
    pub(super) after: Vec<IdentitySource>,
    /// The tenant's revision before it.
    pub(super) tenant_revision: u64,
}

impl Authority {
    /// The resource the sources of `tenant` of `tenant_type` are managed on: `plane/authority`
    /// for `platform`'s of type `administration`, `plane/authority/tenant/<t>`, which
    /// `plane/authority` covers, for `platform`'s of type `application` and an Account ID
    /// tenant's.
    fn sources_resource(
        tenant: Tenant,
        tenant_type: Option<TenantType>,
    ) -> permguard_core::authz::Resource {
        identities_resource(tenant, tenant_type)
    }

    /// The resource `source` is managed on.
    fn source_resource(source: &IdentitySource) -> permguard_core::authz::Resource {
        Self::sources_resource(source.tenant, Some(source.source_type()))
    }

    /// Whether `actor` may read every source of `tenant`: what a refusal may name of them.
    fn reads_sources(&self, actor: &Actor, tenant: Tenant) -> bool {
        self.authorization
            .authorize(
                actor,
                operations::IDENTITY_SOURCES_READ,
                &Self::sources_resource(tenant, Some(TenantType::Administration)),
            )
            .is_ok()
    }

    /// How far `actor` reaches the sources of `tenant` for `operation`: `None`, every source,
    /// holding it where a source of type `administration` is managed; `Some(application)`, those
    /// of type `application` alone, holding it on `plane/authority/tenant/platform` only; refused
    /// when it holds neither.
    fn source_reach(
        &self,
        actor: &Actor,
        operation: &str,
        tenant: Tenant,
    ) -> Result<Option<TenantType>, Refusal> {
        if self
            .authorization
            .authorize(
                actor,
                operation,
                &Self::sources_resource(tenant, Some(TenantType::Administration)),
            )
            .is_ok()
        {
            return Ok(None);
        }
        self.admit_on(
            actor,
            operation,
            &Self::sources_resource(tenant, Some(TenantType::Application)),
        )?;
        Ok(Some(TenantType::Application))
    }

    /// The type a call on `tenant`'s sources names: required for `platform` when `required`,
    /// refused for an Account ID tenant, whose sources carry none (`invalid_argument`).
    fn sources_type(
        tenant: Tenant,
        text: Option<&str>,
        required: bool,
    ) -> Result<Option<TenantType>, Refusal> {
        let tenant_type = type_named(text)?;
        match (tenant, tenant_type) {
            (Tenant::Account(_), Some(_)) => Err(invalid(format!(
                "the sources of `{tenant}` carry no type: `type` is `platform`'s alone"
            ))),
            (Tenant::Platform, None) if required => Err(invalid(
                "`type`, `administration` or `application`, names the type of `platform`'s \
                 sources the call acts on",
            )),
            _ => Ok(tenant_type),
        }
    }

    /// The tenant a call names, which every call on the sources but `list` names.
    fn sources_tenant(&self, tenant: &str) -> Result<Tenant, Refusal> {
        if tenant.is_empty() {
            return Err(invalid(
                "`tenant` names the tenant whose Identity Sources the call acts on",
            ));
        }
        self.tenant(tenant)
    }

    /// Every source the state holds.
    pub(super) fn held_sources(&self) -> Result<Vec<IdentitySource>, Refusal> {
        self.identity_sources.all().map_err(unavailable)
    }

    /// How many identities, of every tenant, admit each source an identity admits: what `list`
    /// and `get` show of a source beside its settings.
    fn admissions(&self) -> Result<BTreeMap<SourceRef, u64>, Refusal> {
        let mut admitting = BTreeMap::new();
        for identity in self.identities.all().map_err(unavailable)? {
            for source in identity.sources {
                *admitting.entry(source).or_insert(0) += 1;
            }
        }
        Ok(admitting)
    }

    /// The source `name` of `tenant`, when the state holds it.
    pub(super) fn source_of(
        &self,
        tenant: Tenant,
        name: &str,
    ) -> Result<Option<IdentitySource>, Refusal> {
        self.identity_sources
            .get(&SourceRef {
                tenant,
                name: name.to_owned(),
            })
            .map_err(unavailable)
    }

    /// `GET …/identity-sources[?tenant=…][&type=…]`: one tenant's, of one type of `platform`'s
    /// when `type` names it, else of both types the caller reaches; or, for a caller that manages
    /// the platform's and names none, every tenant's held.
    pub fn list_identity_sources(
        &self,
        actor: &Actor,
        tenant: Option<&str>,
        tenant_type: Option<&str>,
        page_size: Option<usize>,
        page_token: Option<&str>,
    ) -> Result<IdentitySourceList, Refusal> {
        let named = tenant
            .map(str::trim)
            .filter(|tenant| !tenant.is_empty())
            .map(|tenant| self.tenant(tenant))
            .transpose()?;
        let wanted = Self::sources_type(named.unwrap_or(Tenant::Platform), tenant_type, false)?;
        let of_type =
            |source: &IdentitySource| wanted.is_none_or(|wanted| source.r#type == Some(wanted));
        let (listed, revision) = match named {
            Some(tenant) => {
                let reach = self.source_reach(actor, operations::IDENTITY_SOURCES_READ, tenant)?;
                let sources = self
                    .identity_sources
                    .of_tenant(tenant)
                    .map_err(unavailable)?
                    .into_iter()
                    .filter(|source| reaches(reach, source) && of_type(source))
                    .collect();
                (
                    sources,
                    self.identity_sources
                        .tenant_revision(tenant)
                        .map_err(unavailable)?,
                )
            }
            None => {
                self.admit_on(actor, operations::IDENTITY_SOURCES_READ, &resource())?;
                let mut held = self.held_sources()?;
                held.retain(|source| of_type(source));
                held.sort_by(|a, b| {
                    (a.tenant.to_string(), &a.name).cmp(&(b.tenant.to_string(), &b.name))
                });
                (held, self.identity_sources.revision().map_err(unavailable)?)
            }
        };
        let first = page_token.is_none_or(str::is_empty);
        let overlaps = if first {
            check::overlaps(&listed, &self.kinds, &self.own)
        } else {
            Vec::new()
        };
        let (listed, mut next_page_token) = page(
            listed,
            |source| source.reference().key(),
            page_size,
            page_token,
        )?;
        let admissions = self.admissions()?;
        let mut identity_sources: Vec<TenantIdentitySource> = Vec::new();
        let mut bytes = 0;
        for (at, source) in listed.iter().enumerate() {
            let view = TenantIdentitySource {
                tenant: source.tenant.to_string(),
                identities: admissions
                    .get(&source.reference())
                    .copied()
                    .unwrap_or_default(),
                identity_source: source_view(source),
            };
            bytes += serde_json::to_vec(&view).map_err(unavailable)?.len() as u64;
            // A source weighs what its CRLs do, so the page also ends before what a client reads.
            if bytes > MAX_PAGE_BYTES && at > 0 {
                next_page_token = listed[at - 1].reference().key();
                break;
            }
            identity_sources.push(view);
        }
        Ok(IdentitySourceList {
            overlaps,
            identity_sources,
            revision,
            next_page_token,
        })
    }

    /// `GET …/identity-sources/{name}`.
    pub fn get_identity_source(
        &self,
        actor: &Actor,
        tenant: &str,
        name: &str,
    ) -> Result<IdentitySourceGot, Refusal> {
        let tenant = self.sources_tenant(tenant)?;
        let reach = self.source_reach(actor, operations::IDENTITY_SOURCES_READ, tenant)?;
        let source = self
            .source_of(tenant, name)?
            .filter(|source| reaches(reach, source))
            .ok_or_else(|| not_found(format!("no Identity Source `{name}` of `{tenant}`")))?;
        Ok(IdentitySourceGot {
            identities: self
                .admissions()?
                .get(&source.reference())
                .copied()
                .unwrap_or_default(),
            identity_source: source_view(&source),
            revision: self
                .identity_sources
                .tenant_revision(tenant)
                .map_err(unavailable)?,
            jwks: jwks_view(&source, self.now()),
            refused_material: Material::of(&source)
                .ok()
                .and_then(|material| material.refused)
                .map(|refused| RefusedMaterial {
                    at: refused.at,
                    reason: refused.reason,
                }),
            fetch_failed: failed_fetches(&source),
        })
    }

    /// Every two sources the state holds, of every tenant, that hold together what one source
    /// alone may (One CA, one source): written on a release that did not judge them so, or read by
    /// the fetcher before it did. Reported at start, never refusing it, so the operator disables
    /// or changes one; `list` answers them too.
    pub fn report_overlaps(&self) {
        let held = match self.held_sources() {
            Ok(held) => held,
            Err(refusal) => {
                tracing::warn!(
                    event.name = "authority.overlaps_unread",
                    component = crate::COMPONENT,
                    refusal = ?refusal,
                    "the Identity Sources could not be read for two holding what one source alone may"
                );
                return;
            }
        };
        for overlap in check::overlaps(&held, &self.kinds, &self.own) {
            tracing::warn!(
                event.name = "authority.identity_sources_overlap",
                component = crate::COMPONENT,
                identity_source = %overlap.sources[0],
                other_identity_source = %overlap.sources[1],
                shared = %overlap.shared,
                "two Identity Sources hold what one source of one tenant alone may: a write of \
                 either is refused until the other is disabled or changed"
            );
        }
    }

    /// `GET …/identity-sources:export[?type=…]`: one tenant's sources, of the type `type` names
    /// for `platform`, in the format `apply` reads, with the tenant's revision, one for both
    /// types. Refused where the store would not write them back at once; what the transport that
    /// answers it would not read back is its own to refuse ([`exports::fits_apply`]).
    pub fn export_identity_sources(
        &self,
        actor: &Actor,
        tenant: &str,
        tenant_type: Option<&str>,
    ) -> Result<IdentitySourcesDocument, Refusal> {
        let tenant = self.sources_tenant(tenant)?;
        let tenant_type = Self::sources_type(tenant, tenant_type, true)?;
        self.admit_on(
            actor,
            operations::IDENTITY_SOURCES_READ,
            &Self::sources_resource(tenant, tenant_type.or(Some(TenantType::Application))),
        )?;
        let mut sources: Vec<IdentitySource> = self
            .identity_sources
            .of_tenant(tenant)
            .map_err(unavailable)?
            .into_iter()
            .filter(|source| source.r#type == tenant_type)
            .collect();
        sources.sort_by(|a, b| a.name.cmp(&b.name));
        // Applied where none of them is, each is written, and what its addresses give comes after.
        let heavy = self
            .identity_sources
            .past_one_change(&IdentitySourcesChange {
                written: sources
                    .iter()
                    .map(|source| IdentitySource {
                        material: None,
                        ..source.clone()
                    })
                    .collect(),
                removed: Vec::new(),
            })
            .map_err(unavailable)?;
        exports::fits_store(Exported::IdentitySources, tenant, heavy)?;
        Ok(IdentitySourcesDocument {
            version: 1,
            tenant: tenant.to_string(),
            r#type: tenant_type.map(|tenant_type| tenant_type.to_string()),
            revision: Some(
                self.identity_sources
                    .tenant_revision(tenant)
                    .map_err(unavailable)?,
            ),
            identity_sources: sources.iter().map(source_view).collect(),
        })
    }

    /// `POST …/identity-sources`: a new source of `tenant`, `active`. The same source again is a
    /// success; another under a name its tenant holds, or held once, is refused.
    pub fn create_identity_source(
        &self,
        actor: &Actor,
        tenant: &str,
        write: WriteIdentitySource,
    ) -> Result<IdentitySourceAnswer, Refusal> {
        let tenant = self.sources_tenant(tenant)?;
        let now = self.now();
        let mut body = write.identity_source.clone();
        // A source the request names none is named here, once, a UUID v7 (Names): never by its
        // client, and answered, so its identifier is known as soon as it exists.
        if body.name.is_empty() {
            body.name = generated_name(now)?.to_string();
        }
        let proposed = stated(&body, tenant, SourceState::Active, now)?;
        let name = proposed.name.clone();
        self.change_source(
            actor,
            tenant,
            &name,
            Some(proposed.r#type),
            actions::CREATED,
            "authority.identity-sources.create",
            &write.idempotency,
            &write,
            write.expected_revision,
            write.plan.as_deref(),
            &|held: Option<&IdentitySource>| match held {
                Some(held) if held.same(&proposed) => Ok(held.clone()),
                Some(_) => Err(coded(
                    ErrorClass::Conflict,
                    codes::common::CONFLICT,
                    format!("`{name}` is a source of `{tenant}` already, or was, of either type"),
                )),
                None => Ok(proposed.clone()),
            },
        )
    }

    /// `PATCH …/identity-sources/{name}`: the source replaced by what the body states, its kind
    /// and its state kept; never a retired one.
    pub fn update_identity_source(
        &self,
        actor: &Actor,
        tenant: &str,
        name: &str,
        write: WriteIdentitySource,
    ) -> Result<IdentitySourceAnswer, Refusal> {
        let tenant = self.sources_tenant(tenant)?;
        if write.identity_source.name != name {
            return Err(invalid(format!(
                "the body names the source `{}`, the path `{name}`",
                write.identity_source.name
            )));
        }
        let proposed = stated(
            &write.identity_source,
            tenant,
            SourceState::Active,
            self.now(),
        )?;
        self.change_source(
            actor,
            tenant,
            name,
            Some(proposed.r#type),
            actions::UPDATED,
            "authority.identity-sources.update",
            &write.idempotency,
            &(name, &write),
            write.expected_revision,
            write.plan.as_deref(),
            &|held: Option<&IdentitySource>| {
                let held = held.ok_or_else(|| {
                    ChangeError::NotFound(format!("no Identity Source `{name}` of `{tenant}`"))
                })?;
                if held.state == SourceState::Retired {
                    return Err(coded(
                        ErrorClass::Conflict,
                        codes::common::CONFLICT,
                        format!("`{name}` is retired, for good"),
                    ));
                }
                if held.kind != proposed.kind {
                    return Err(coded(
                        ErrorClass::Validation,
                        codes::common::INVALID_ARGUMENT,
                        format!("a source's kind never changes: `{name}` is `{}`", held.kind),
                    ));
                }
                if held.r#type != proposed.r#type {
                    return Err(type_unchanged(name));
                }
                Ok(crate::fetcher::carried(
                    IdentitySource {
                        state: held.state,
                        ..proposed.clone()
                    },
                    Some(held),
                ))
            },
        )
    }

    /// `POST …/identity-sources/{name}:disable` or `:enable`.
    pub fn set_identity_source_state(
        &self,
        actor: &Actor,
        tenant: &str,
        name: &str,
        enable: bool,
        change: IdentitySourceAction,
    ) -> Result<IdentitySourceAnswer, Refusal> {
        let tenant = self.sources_tenant(tenant)?;
        let (action, operation) = if enable {
            (actions::ENABLED, "authority.identity-sources.enable")
        } else {
            (actions::DISABLED, "authority.identity-sources.disable")
        };
        self.change_source(
            actor,
            tenant,
            name,
            None,
            action,
            operation,
            &change.idempotency,
            &(name, enable, &change),
            change.expected_revision,
            change.plan.as_deref(),
            &|held: Option<&IdentitySource>| {
                let held = held.cloned().ok_or_else(|| {
                    ChangeError::NotFound(format!("no Identity Source `{name}` of `{tenant}`"))
                })?;
                if held.state == SourceState::Retired {
                    return Err(coded(
                        ErrorClass::Conflict,
                        codes::common::CONFLICT,
                        format!("`{name}` is retired, for good"),
                    ));
                }
                Ok(IdentitySource {
                    state: if enable {
                        SourceState::Active
                    } else {
                        SourceState::Disabled
                    },
                    ..held
                })
            },
        )
    }

    /// `POST …/identity-sources/{name}:retire`: disabled for good, its name never used again by
    /// its tenant.
    pub fn retire_identity_source(
        &self,
        actor: &Actor,
        tenant: &str,
        name: &str,
        retire: IdentitySourceAction,
    ) -> Result<IdentitySourceAnswer, Refusal> {
        let tenant = self.sources_tenant(tenant)?;
        self.change_source(
            actor,
            tenant,
            name,
            None,
            actions::RETIRED,
            "authority.identity-sources.retire",
            &retire.idempotency,
            &(name, &retire),
            retire.expected_revision,
            retire.plan.as_deref(),
            &|held: Option<&IdentitySource>| {
                let held = held.ok_or_else(|| {
                    ChangeError::NotFound(format!("no Identity Source `{name}` of `{tenant}`"))
                })?;
                Ok(IdentitySource {
                    state: SourceState::Retired,
                    ..held.clone()
                })
            },
        )
    }

    /// `DELETE …/identity-sources/{name}`: a retired source no identity admits loses its
    /// certificates, rules and material; its tenant keeps its name, `retired`, so no other source
    /// ever takes it.
    pub fn delete_identity_source(
        &self,
        actor: &Actor,
        tenant: &str,
        name: &str,
        delete: IdentitySourceAction,
    ) -> Result<IdentitySourceDeleted, Refusal> {
        let tenant = self.sources_tenant(tenant)?;
        let reference = SourceRef {
            tenant,
            name: name.to_owned(),
        };
        let answer = self.change_source(
            actor,
            tenant,
            name,
            None,
            actions::DELETED,
            "authority.identity-sources.delete",
            &delete.idempotency,
            &(name, &delete),
            delete.expected_revision,
            delete.plan.as_deref(),
            &|held: Option<&IdentitySource>| {
                let held = held.ok_or_else(|| {
                    ChangeError::NotFound(format!("no Identity Source `{name}` of `{tenant}`"))
                })?;
                if held.state != SourceState::Retired {
                    return Err(coded(
                        ErrorClass::Conflict,
                        codes::common::CONFLICT,
                        format!("`{name}` is not retired: retire it first"),
                    ));
                }
                let admitted = self
                    .identities
                    .all()
                    .map_err(|error| ChangeError::Unavailable(error.to_string()))?
                    .iter()
                    .any(|identity| identity.sources.contains(&reference));
                if admitted {
                    return Err(coded(
                        ErrorClass::Conflict,
                        codes::common::CONFLICT,
                        format!("an identity admits `{name}`: take it from the identity first"),
                    ));
                }
                Ok(IdentitySource {
                    settings: Settings::new(),
                    material: None,
                    ..held.clone()
                })
            },
        )?;
        Ok(IdentitySourceDeleted {
            answer: answer.answer,
            name: name.to_owned(),
        })
    }

    /// One source's change, decided by `next` on the source as it stands when the change applies,
    /// in its turn. `stated` is the type the body states, for a create or an
    /// update, which it is admitted on; any other change is admitted on the type of the source
    /// held, and one beyond the caller's reach is answered as one that does not exist.
    #[allow(clippy::too_many_arguments)]
    fn change_source<R: Serialize>(
        &self,
        actor: &Actor,
        tenant: Tenant,
        name: &str,
        stated: Option<Option<TenantType>>,
        action: &'static str,
        operation: &'static str,
        idempotency: &Idempotency,
        request: &R,
        expected_revision: Option<u64>,
        plan: Option<&str>,
        next: &dyn Fn(Option<&IdentitySource>) -> Result<IdentitySource, ChangeError>,
    ) -> Result<IdentitySourceAnswer, Refusal> {
        let reach = self.source_reach(actor, operations::IDENTITY_SOURCES_WRITE, tenant)?;
        let held = self.source_of(tenant, name)?;
        let resource = match (stated, &held) {
            (Some(_), Some(held)) if action != actions::CREATED && !reaches(reach, held) => {
                return Err(not_found(format!(
                    "no Identity Source `{name}` of `{tenant}`"
                )));
            }
            (Some(tenant_type), _) => {
                Self::sources_resource(tenant, Some(tenant_type.unwrap_or(TenantType::Application)))
            }
            (None, Some(held)) if reaches(reach, held) => Self::source_resource(held),
            (None, _) => {
                return Err(not_found(format!(
                    "no Identity Source `{name}` of `{tenant}`"
                )));
            }
        };
        let principal = self.admit_on(actor, operations::IDENTITY_SOURCES_WRITE, &resource)?;
        self.admitted(actor, Some(tenant), operations::IDENTITY_SOURCES_WRITE)?;
        let key = SourceRef {
            tenant,
            name: name.to_owned(),
        }
        .key();
        let now = self.now();
        let approved = self.dual_controlled(
            actor,
            Controlled {
                action,
                operation: operations::IDENTITY_SOURCES_WRITE,
                resource,
                target: &key,
                request: plans::asked(request)?,
                plan,
            },
            now,
        )?;
        let approval = approved.as_ref().map(plans::Approval::of);
        let (answer, _) = self.transact(
            &principal,
            DOMAIN,
            operation,
            action,
            idempotency,
            request,
            &key,
            || Ok(()),
            |applying| {
                let held = self.identity_sources.all().map_err(backend_failure)?;
                let before = held
                    .iter()
                    .find(|source| source.reference().key() == key)
                    .cloned();
                let after = next(before.as_ref()).map_err(failure)?;
                if let Some(held) = &approved {
                    self.consume_plan(applying, held, &principal, now)?;
                }
                let judged = self
                    .judge_sources(
                        tenant,
                        expected_revision,
                        &held,
                        std::slice::from_ref(&after),
                        true,
                        &|holder| self.reads_sources(actor, holder),
                    )
                    .map_err(failure)?;
                // A source that holds already what is asked is no change (Management APIs,
                // Create): nothing is written, its tenant's revision stays and no token is
                // revoked.
                let (revision, tenant_revision, revoked) = if before.as_ref() == Some(&after) {
                    (
                        self.identity_sources.revision().map_err(backend_failure)?,
                        judged.tenant_revision,
                        RevokedTokens::default(),
                    )
                } else {
                    let (revision, revoked) = self.write_sources(
                        applying,
                        &principal,
                        &judged.after,
                        &[(before.as_ref(), &after)],
                        approval.as_ref(),
                        now,
                    )?;
                    (revision, judged.tenant_revision + 1, revoked)
                };
                Ok(Applied {
                    revision,
                    target: Some(key.clone()),
                    value: IdentitySourceAnswer {
                        answer: self.answer(
                            applying.operation_id().to_string(),
                            tenant_revision,
                            revoked,
                            now,
                            false,
                        ),
                        identity_source: source_view(&after),
                        jwks: None,
                    },
                })
            },
            |_| {
                Err(conflict(
                    "the change was made before a restart: read the source again",
                ))
            },
        )?;
        self.follow_identity_sources();
        Ok(answer)
    }

    /// `POST …/identity-sources:apply`: one tenant's document in one change, all of it or
    /// nothing; `prune` retires, never deletes, a source of that tenant the document lacks.
    pub fn apply_identity_sources(
        &self,
        actor: &Actor,
        tenant: &str,
        apply: ApplyIdentitySources,
    ) -> Result<IdentitySourcesApplied, Refusal> {
        let tenant = self.sources_tenant(tenant)?;
        if apply.document.version != 1 {
            return Err(invalid("the document is version 1"));
        }
        if apply.document.tenant != tenant.to_string() {
            return Err(invalid(format!(
                "the document is `{}`'s, the call `{tenant}`'s: a file of another tenant is never \
                 applied",
                apply.document.tenant
            )));
        }
        let tenant_type = Self::sources_type(tenant, apply.document.r#type.as_deref(), true)?;
        let resource =
            Self::sources_resource(tenant, tenant_type.or(Some(TenantType::Application)));
        let principal = self.admit_on(actor, operations::IDENTITY_SOURCES_WRITE, &resource)?;
        let now = self.now();
        let mut proposed = Vec::new();
        for body in &apply.document.identity_sources {
            let state = match body.state.as_deref() {
                None => SourceState::Active,
                Some(state) => SourceState::parse(state)
                    .ok_or_else(|| invalid(format!("`{state}` is not a source's state")))?,
            };
            let source = stated(body, tenant, state, now)?;
            if source.r#type != tenant_type {
                return Err(invalid(format!(
                    "`{}` is not of the type the document names: a document holds the sources of \
                     one type",
                    source.name
                )));
            }
            proposed.push(source);
        }
        let plan = |held: &[IdentitySource]| -> Result<(Vec<IdentitySource>, Vec<IdentitySourceChange>), ChangeError> {
            let mut written = Vec::new();
            let mut changes = Vec::new();
            for source in &proposed {
                let before = held
                    .iter()
                    .find(|held| held.reference() == source.reference());
                match before {
                    Some(before)
                        if before.state == SourceState::Retired
                            && source.state != SourceState::Retired =>
                    {
                        return Err(coded(
                            ErrorClass::Conflict,
                            codes::common::CONFLICT,
                            format!("`{}` is retired: apply never brings it back", source.name),
                        ));
                    }
                    Some(before) if before.kind != source.kind => {
                        return Err(coded(
                            ErrorClass::Validation,
                            codes::common::INVALID_ARGUMENT,
                            format!("a source's kind never changes: `{}` is `{}`", source.name, before.kind),
                        ));
                    }
                    Some(before) if before.r#type != source.r#type => {
                        return Err(type_unchanged(&source.name));
                    }
                    Some(before) if before.same(source) => {}
                    Some(before) => {
                        changes.push(IdentitySourceChange {
                            name: source.name.clone(),
                            action: if source.state == SourceState::Retired {
                                "retired"
                            } else {
                                "changed"
                            }
                            .to_owned(),
                        });
                        written.push(crate::fetcher::carried(source.clone(), Some(before)));
                    }
                    None => {
                        changes.push(IdentitySourceChange {
                            name: source.name.clone(),
                            action: "added".to_owned(),
                        });
                        written.push(source.clone());
                    }
                }
            }
            if apply.prune {
                for held in held.iter().filter(|held| {
                    held.tenant == tenant
                        && held.r#type == tenant_type
                        && held.state != SourceState::Retired
                        && !proposed.iter().any(|kept| kept.name == held.name)
                }) {
                    changes.push(IdentitySourceChange {
                        name: held.name.clone(),
                        action: "retired".to_owned(),
                    });
                    written.push(IdentitySource {
                        state: SourceState::Retired,
                        ..held.clone()
                    });
                }
            }
            Ok((written, changes))
        };
        let held = self.held_sources()?;
        let (written, changes) = plan(&held).map_err(super::refusal_of)?;
        if apply.dry_run {
            let judged = self
                .judge_sources(
                    tenant,
                    apply.document.revision,
                    &held,
                    &written,
                    true,
                    &|holder| self.reads_sources(actor, holder),
                )
                .map_err(super::refusal_of)?;
            return Ok(IdentitySourcesApplied {
                answer: self.answer(
                    String::new(),
                    judged.tenant_revision,
                    RevokedTokens::default(),
                    now,
                    true,
                ),
                changes,
            });
        }
        // No plan is made, nor spent, for a change the store would not take.
        self.fits_one_change(&written).map_err(super::refusal_of)?;
        let approved = self.dual_controlled(
            actor,
            Controlled {
                action: actions::APPLIED,
                operation: operations::IDENTITY_SOURCES_WRITE,
                resource,
                target: &tenant.to_string(),
                request: plans::asked(&apply)?,
                plan: apply.plan.as_deref(),
            },
            now,
        )?;
        let approval = approved.as_ref().map(plans::Approval::of);
        self.admitted(actor, Some(tenant), operations::IDENTITY_SOURCES_WRITE)?;
        if written.is_empty() {
            return Ok(IdentitySourcesApplied {
                answer: self.answer(
                    String::new(),
                    self.identity_sources
                        .tenant_revision(tenant)
                        .map_err(unavailable)?,
                    RevokedTokens::default(),
                    now,
                    false,
                ),
                changes,
            });
        }
        let target = tenant.to_string();
        let (answer, _) = self.transact(
            &principal,
            DOMAIN,
            "authority.identity-sources.apply",
            actions::APPLIED,
            &apply.idempotency,
            &apply,
            &target,
            || Ok(()),
            |applying| {
                let held = self.identity_sources.all().map_err(backend_failure)?;
                let (written, changes) = plan(&held).map_err(failure)?;
                if let Some(approved) = &approved {
                    self.consume_plan(applying, approved, &principal, now)?;
                }
                let judged = self
                    .judge_sources(
                        tenant,
                        apply.document.revision,
                        &held,
                        &written,
                        true,
                        &|holder| self.reads_sources(actor, holder),
                    )
                    .map_err(failure)?;
                let recorded: Vec<(Option<&IdentitySource>, &IdentitySource)> = written
                    .iter()
                    .map(|after| {
                        (
                            held.iter()
                                .find(|before| before.reference() == after.reference()),
                            after,
                        )
                    })
                    .collect();
                let revoked = self.write_sources(
                    applying,
                    &principal,
                    &judged.after,
                    &recorded,
                    approval.as_ref(),
                    now,
                )?;
                Ok(Applied {
                    revision: revoked.0,
                    target: Some(target.clone()),
                    value: IdentitySourcesApplied {
                        answer: self.answer(
                            applying.operation_id().to_string(),
                            judged.tenant_revision + 1,
                            revoked.1,
                            now,
                            false,
                        ),
                        changes,
                    },
                })
            },
            |_| {
                Err(conflict(
                    "the change was made before a restart: export again",
                ))
            },
        )?;
        self.follow_identity_sources();
        Ok(answer)
    }

    /// The Identity Sources of the bootstrap bundle, written inside the bootstrap's change
    /// `applying` (Manage identities and permissions, `bootstrap`): each `platform`'s, of type
    /// `administration` and `active`, new or replaced whole, never a retired one, judged as `apply` judges them but for
    /// `admin_lockout`, since bootstrap is the way back. Answers each by its tenant and name.
    pub(super) fn bootstrap_sources(
        &self,
        applying: &Applying<'_>,
        by: &str,
        bodies: &[management::IdentitySource],
        now: u64,
    ) -> Result<Vec<SourceRef>, Failure<ChangeError>> {
        let tenant = Tenant::Platform;
        let refused = |refusal: Refusal| Failure::Refused(refusal.into());
        let held = self.identity_sources.all().map_err(backend_failure)?;
        let mut written = Vec::with_capacity(bodies.len());
        for body in bodies {
            let source = stated(body, tenant, SourceState::Active, now).map_err(refused)?;
            if source.r#type != Some(TenantType::Administration) {
                return Err(refused(invalid(format!(
                    "`{}`: each source of the bootstrap bundle is of type `administration`",
                    source.name
                ))));
            }
            let before = held
                .iter()
                .find(|before| before.reference() == source.reference());
            if before.is_some_and(|before| before.state == SourceState::Retired) {
                return Err(refused(conflict(format!(
                    "`{}` is retired: its tenant never uses the name again",
                    source.name
                ))));
            }
            written.push(crate::fetcher::carried(source, before));
        }
        if written.is_empty() {
            return Ok(Vec::new());
        }
        // Offline, by whoever holds the volume or the server's configuration: every source may be
        // named.
        let judged = self
            .judge_sources(tenant, None, &held, &written, false, &|_| true)
            .map_err(failure)?;
        let recorded: Vec<(Option<&IdentitySource>, &IdentitySource)> = written
            .iter()
            .map(|after| {
                (
                    held.iter()
                        .find(|before| before.reference() == after.reference()),
                    after,
                )
            })
            .collect();
        self.write_sources(applying, by, &judged.after, &recorded, None, now)?;
        Ok(written.iter().map(IdentitySource::reference).collect())
    }

    /// Judges `written`, the sources a change writes, against `held`, the sources as they stand.
    /// The tenant's revision is the one expected. Each source is well formed, of a kind served,
    /// its rules inside its tenant. Each is the one source of any tenant holding its CA
    /// certificates, its trust domain or its issuer with its audience, and no source of another
    /// tenant holds a CA of their chain ([`check::one_source_each`]); a refusal names another
    /// tenant's holder only to a writer of `platform`'s sources of type `administration` that may
    /// read that tenant, as `readable` says. An endpoint trusted by an SVID is handed its first
    /// bundle. With `lockout`, an administrator is still proved by an `active` source when one
    /// was; `lockout` is false only for the offline bootstrap, which is the way back.
    pub(super) fn judge_sources(
        &self,
        tenant: Tenant,
        expected_revision: Option<u64>,
        held: &[IdentitySource],
        written: &[IdentitySource],
        lockout: bool,
        readable: &dyn Fn(Tenant) -> bool,
    ) -> Result<Judged, ChangeError> {
        let tenant_revision = self
            .identity_sources
            .tenant_revision(tenant)
            .map_err(|error| ChangeError::Unavailable(error.to_string()))?;
        if let Some(expected) = expected_revision
            && expected != tenant_revision
        {
            return Err(coded(
                ErrorClass::Conflict,
                codes::catalog::REVISION_CONFLICT,
                format!(
                    "the change expected revision {expected}, the tenant's is {tenant_revision}"
                ),
            ));
        }
        let mut after: BTreeMap<String, IdentitySource> = held
            .iter()
            .map(|source| (source.reference().key(), source.clone()))
            .collect();
        for source in written {
            if !(source.state == SourceState::Retired && source.settings.is_empty()) {
                check::check(source, &self.own, &self.kinds).map_err(invalid_source)?;
                self.anchor_is_the_platform_s(source)?;
                self.tls_anchor_in_force(held, source)?;
            }
            let endpoint_held = source.kind != SPIFFE
                || settings::read::<SpiffeSettings>(&source.settings)
                    .ok()
                    .and_then(|settings| settings.bundle)
                    .is_none_or(|bundle| bundle.profile != Profile::HttpsSpiffe)
                || Material::of(source).is_ok_and(|material| !material.roots.is_empty());
            if !endpoint_held {
                return Err(coded(
                    ErrorClass::Validation,
                    codes::common::INVALID_ARGUMENT,
                    format!(
                        "`{}` reads its bundle from an endpoint that shows an SVID: give its first \
                         bundle (`bundle.initial`), handed over once",
                        source.name
                    ),
                ));
            }
            crate::identity_sources::fits_its_record(source)
                .map_err(|why| invalid_source(Invalid::Argument(why)))?;
            after.insert(source.reference().key(), source.clone());
        }
        self.fits_one_change(written)?;
        let after: Vec<IdentitySource> = after.into_values().collect();
        check::one_source_each(written, &after, &self.kinds, readable).map_err(invalid_source)?;
        let held_by_tenant = after
            .iter()
            .filter(|source| source.tenant == tenant)
            .count();
        if held_by_tenant > settings::MAX_SOURCES_PER_TENANT
            && held_by_tenant > held.iter().filter(|source| source.tenant == tenant).count()
        {
            return Err(coded(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                format!(
                    "the tenant `{tenant}` would hold {held_by_tenant} Identity Sources, past \
                     {}: delete a retired one first",
                    settings::MAX_SOURCES_PER_TENANT
                ),
            ));
        }
        let identities = self
            .identities
            .all()
            .map_err(|error| ChangeError::Unavailable(error.to_string()))?;
        self.fits_published((held, &identities), (&after, &identities))
            .map_err(|why| coded(ErrorClass::Validation, codes::common::INVALID_ARGUMENT, why))?;
        if lockout {
            let permissions = self
                .permissions
                .permissions()
                .map_err(|error| ChangeError::Unavailable(error.to_string()))?;
            let administrators = |sources: &[IdentitySource]| {
                administrators(&self.own, &identities, sources, &permissions)
            };
            if administrators(held) > 0 && administrators(&after) == 0 {
                return Err(coded(
                    ErrorClass::Conflict,
                    codes::iam::ADMIN_LOCKOUT,
                    "no person of type administration with identities.write on plane/authority \
                     would be proved by an active source it admits: the way back is `permguard \
                     authority bootstrap`",
                ));
            }
        }
        Ok(Judged {
            after,
            tenant_revision,
        })
    }

    /// Refuses a change that writes more of the sources than the store takes at once, before
    /// anything of it is written: on a volume, one frame of the tenant's journal.
    fn fits_one_change(&self, written: &[IdentitySource]) -> Result<(), ChangeError> {
        let heavy = self
            .identity_sources
            .past_one_change(&IdentitySourcesChange {
                written: written.to_vec(),
                removed: Vec::new(),
            })?;
        heavy.map_or(Ok(()), |heavy| Err(ChangeError::Invalid(heavy.to_string())))
    }

    /// Checks that `source`, an `oidc` source whose `tls.anchor` this change gives or changes
    /// against `held`, names CA certificates within their validity now
    /// (`req3-oidc-private-issuers.md` Content); an anchor the source holds already is judged by
    /// its fetches (Expiry later), so a change that keeps it, a disable among them, is never
    /// refused for its dates.
    fn tls_anchor_in_force(
        &self,
        held: &[IdentitySource],
        source: &IdentitySource,
    ) -> Result<(), ChangeError> {
        let kept = held.iter().any(|before| {
            before.reference() == source.reference()
                && before.settings.get("tls") == source.settings.get("tls")
        });
        if source.kind != OIDC || kept {
            return Ok(());
        }
        oidc::check_anchor_in_force(&source.settings, self.now())
            .map_err(|why| invalid_source(Invalid::Argument(format!("`{}`: {why}", source.name))))
    }

    /// Checks that `source`, when it is `anchor`, the trust root's, holds the CA certificates of
    /// `platform.anchor` and no other: refused when they differ, or when this Authority Plane
    /// knows no `platform.anchor`, so no other CA proves the trust root (SEC-050).
    fn anchor_is_the_platform_s(&self, source: &IdentitySource) -> Result<(), ChangeError> {
        if source.tenant != Tenant::Platform || source.name != ANCHOR {
            return Ok(());
        }
        let refused = |why: &str| {
            coded(
                ErrorClass::Validation,
                codes::iam::INFRASTRUCTURE_MISMATCH,
                format!(
                    "`{ANCHOR}` is the trust root's source, made from `platform.anchor`: {why}"
                ),
            )
        };
        let Some(platform) = &self.platform_anchor else {
            return Err(refused(
                "this Authority Plane knows no `platform.anchor`; give its configuration \
                 (--server-config) to the command that writes it",
            ));
        };
        let held = settings::read::<X509Settings>(&source.settings)
            .and_then(|settings| settings.anchor.der())
            .map_err(|why| refused(&why))?;
        let as_set = |certificates: &[Vec<u8>]| -> std::collections::BTreeSet<Vec<u8>> {
            certificates.iter().cloned().collect()
        };
        if as_set(&held) != as_set(platform) {
            return Err(refused(
                "it holds other CA certificates than `platform.anchor`",
            ));
        }
        Ok(())
    }

    /// Writes the sources of `recorded`, each before and after, inside the change `applying`
    /// names; `after` is every source of the Plane as the change leaves it. In order:
    ///
    /// 1. the record of each source, whole, and of the keys denied;
    /// 2. the keys that a CRL of `after` denies;
    /// 3. the sources themselves;
    /// 4. the tokens the state now revokes.
    ///
    /// Answers the sources' revision and the tokens revoked.
    pub(super) fn write_sources(
        &self,
        applying: &Applying<'_>,
        principal: &str,
        after: &[IdentitySource],
        recorded: &[(Option<&IdentitySource>, &IdentitySource)],
        approval: Option<&plans::Approval>,
        now: u64,
    ) -> Result<(u64, RevokedTokens), Failure<ChangeError>> {
        let (standing, denied) = self.denials(after, now)?;
        self.record_sources(applying, principal, recorded, approval, &denied)?;
        self.deny_keys(applying, &denied, principal, now)?;
        let revision = self
            .identity_sources
            .change(
                Some(applying),
                IdentitySourcesChange {
                    written: recorded.iter().map(|(_, after)| (*after).clone()).collect(),
                    removed: Vec::new(),
                },
                principal,
                now,
            )
            .map_err(backend_failure)?;
        let revoked = self.revoke_standing(&standing, principal, now)?;
        Ok((revision, revoked))
    }

    /// Revokes every live token `standing`, what a change leaves, revokes: its
    /// source no longer `active`, or gone, its anchor or bundle root out, its subject mapped
    /// elsewhere, its certificate revoked by a CRL, its key denied, or its Host revoked
    /// (Revocation).
    pub(super) fn revoke_standing(
        &self,
        standing: &Standing,
        by: &str,
        now: u64,
    ) -> Result<RevokedTokens, Failure<ChangeError>> {
        self.revoke(
            None,
            &|token: &IssuedToken| standing.revokes(token),
            by,
            now,
        )
    }

    /// What a change leaving the sources `after` says of the tokens, and the keys it denies: those
    /// of the certificates given a token that a CRL of `after` revokes (Revocation, Certificate
    /// revoked), not denied already.
    pub(super) fn denials(
        &self,
        after: &[IdentitySource],
        now: u64,
    ) -> Result<(Standing, Vec<Revoked>), Failure<ChangeError>> {
        let revoked = self.revocations.all().map_err(state_failure)?;
        let mut standing = Standing::read(after, &revoked, &self.kinds, &*self.registry, now)
            .map_err(token_failure)?;
        let denied = standing.crl_denials(now);
        standing.add(&denied);
        Ok((standing, denied))
    }

    /// Writes the keys `denied`, inside the change `applying` names, before the sources it
    /// changes: a crash between the two leaves a key denied that the CRL revoked, never a CRL in
    /// force whose key is not. They are written by [`KEYS_A_CHANGE`], so no CRL is refused for how
    /// many keys it denies; a crash between two of those leaves the first ones denied, and the
    /// change made again denies the rest.
    pub(super) fn deny_keys(
        &self,
        applying: &Applying<'_>,
        denied: &[Revoked],
        by: &str,
        now: u64,
    ) -> Result<(), Failure<ChangeError>> {
        for (at, keys) in denied.chunks(KEYS_A_CHANGE).enumerate() {
            self.revocations
                .change(
                    // One operation names its first change: what recovery observes.
                    (at == 0).then_some(applying),
                    keys.iter()
                        .cloned()
                        .map(crate::state::Written::put)
                        .collect(),
                    by,
                    now,
                )
                .map_err(state_failure)?;
        }
        Ok(())
    }

    /// Records each source a change writes, whole before and after, its certificates whole, and
    /// the keys its CRLs deny, many a record, with the space's next `security_seq`, in the trail of
    /// the source's tenant, before the change writes anything: a replay rebuilds it.
    pub(super) fn record_sources(
        &self,
        applying: &Applying<'_>,
        principal: &str,
        changes: &[(Option<&IdentitySource>, &IdentitySource)],
        approval: Option<&plans::Approval>,
        denied: &[Revoked],
    ) -> Result<(), Failure<ChangeError>> {
        let taken = self.counter.next(applying).map_err(state_failure)?;
        let denied = Revocation::of(denied);
        let parts = (changes.len() + denied.len()) as u64;
        for (part, (before, after)) in changes.iter().enumerate() {
            let encode = |source: &IdentitySource| {
                crate::identity_sources::recorded(source).map_err(|error| {
                    Failure::Refused(ChangeError::Invalid(format!(
                        "the source did not encode: {error}"
                    )))
                })
            };
            let before_text = before.map(encode).transpose()?;
            let after_text = encode(after)?;
            let tenant = after.tenant.to_string();
            let mut facts: Vec<(&str, Fact<'_>)> = vec![
                ("tenant", Fact::Text(&tenant)),
                ("name", Fact::Text(&after.name)),
                ("after", Fact::Text(&after_text)),
                ("security_epoch", Fact::Uint(taken.epoch())),
                ("security_number", Fact::Uint(taken.number())),
                ("part", Fact::Uint(part as u64 + 1)),
                ("parts", Fact::Uint(parts)),
            ];
            if let Some(text) = &before_text {
                facts.push(("before", Fact::Text(text)));
            }
            if let Some(approval) = approval {
                facts.extend(approval.facts());
            }
            self.record_security(
                applying,
                actions::RECORDED,
                principal,
                &Self::source_resource(after),
                &after.reference().key(),
                &facts,
            )?;
        }
        for (part, revocation) in denied.iter().enumerate() {
            self.record_revocation(
                applying,
                principal,
                &resource(),
                revocation,
                taken,
                (changes.len() + part) as u64 + 1,
                parts,
            )?;
        }
        Ok(())
    }
}

/// Whether `source` lies within `reach`, as [`Authority::source_reach`] answers it.
fn reaches(reach: Option<TenantType>, source: &IdentitySource) -> bool {
    reach.is_none_or(|_| source.source_type() == TenantType::Application)
}

/// The refusal of a change of a source's type, which never changes.
/// A name the Authority Plane gives a source created without one: a UUID v7 of `now`, in seconds,
/// and ten bytes of the operating system's random generator (`req1-iam-community.md` Names).
fn generated_name(now: u64) -> Result<Name, Refusal> {
    use ring::rand::{SecureRandom as _, SystemRandom};
    let mut random = [0u8; 10];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| unavailable("the system's random generator failed"))?;
    Ok(Name::generate_v7(now.saturating_mul(1_000), random))
}

fn type_unchanged(name: &str) -> ChangeError {
    coded(
        ErrorClass::Validation,
        codes::common::INVALID_ARGUMENT,
        format!("a source's type never changes: delete `{name}` and create it again"),
    )
}

/// A backend's error, as a change fails on it.
pub(super) fn backend_failure(error: crate::ports::BackendError) -> Failure<ChangeError> {
    match error {
        crate::ports::BackendError::Invalid(detail) => {
            Failure::Refused(ChangeError::Invalid(detail))
        }
        crate::ports::BackendError::Unavailable(detail) => {
            Failure::Indeterminate(ChangeError::Unavailable(detail))
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// A change is bound to its plan and to its idempotency key by the JSON of its request: that
    /// JSON is fixed, the empty name of a create that names none included, so a plan held and a key
    /// kept by an earlier version still bind the same change.
    #[test]
    fn the_request_a_source_s_change_is_bound_to_keeps_its_json() {
        let write =
            |text: &str| -> WriteIdentitySource { serde_json::from_str(text).expect("a request") };
        for (sent, bound) in [
            (
                r#"{"identity_source":{"kind":"x509","type":"application","anchors":["a"]}}"#,
                r#"{"identity_source":{"name":"","kind":"x509","type":"application","anchors":["a"]},"expected_revision":null,"plan":null}"#,
            ),
            (
                r#"{"identity_source":{"name":"corporate","state":"active","kind":"x509","rules":{}},"expected_revision":7,"plan":"p1"}"#,
                r#"{"identity_source":{"name":"corporate","kind":"x509","state":"active","rules":{}},"expected_revision":7,"plan":"p1"}"#,
            ),
        ] {
            let write = write(sent);
            assert_eq!(serde_json::to_string(&write).expect("JSON"), bound);
        }
        let asked = plans::asked(&write(
            r#"{"identity_source":{"kind":"x509"},"expected_revision":7,"plan":"p1"}"#,
        ))
        .expect("what the plan binds");
        assert_eq!(
            asked,
            serde_json::json!({
                "identity_source": { "name": "", "kind": "x509" },
                "expected_revision": 7,
            })
        );
    }
}
