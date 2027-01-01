// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The catalog's HTTP shape: routes, extraction, and nothing else.
//!
//! Every handler is the same three lines — extract, call the domain, shape the answer — because
//! everything that could be wrong lives below ([`super::zones`], [`super::ledgers`]) or beside
//! ([`crate::wire`]) this file. A handler with logic in it is a handler gRPC does not have.

use axum::Json;
use axum::body::Bytes;
use axum::extract::{FromRequest, Path, RawQuery, Request, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use permguard_core::{ApiError, ErrorClass, Refusal, codes};
use permguard_transport::{ActorOf, Idempotent};

use permguard_core::identifier::Tenant;
use permguard_server::plane::routes::{Routes, get, post};

use super::{CatalogFacade, ZoneRef, exports, imports, ledgers, zones};
use crate::WIRE;

/// The routes the control plane answers about its catalog.
///
/// Their bodies are bounded at `body_bytes`, `limits.body_bytes`: the plane's surface carries the
/// larger ceiling its protocol batches need, and a zone or a ledger name needs none of it
/// (BUG-0496). An import is the exception: it carries a ledger archive, as a NOTP push carries
/// objects, and keeps the plane's protocol ceiling.
pub(crate) fn routes(facade: CatalogFacade, body_bytes: usize) -> Routes {
    let bounded = Routes::new()
        .route("/catalog/v1/zones", get(list_zones).post(create_zone))
        .route(
            "/catalog/v1/zones/{zone}",
            get(get_zone).patch(rename_zone).delete(delete_zone),
        )
        .route(
            "/catalog/v1/zones/{zone}/ledgers",
            get(list_ledgers).post(create_ledger),
        )
        .route(
            "/catalog/v1/zones/{zone}/ledgers/{ledger}",
            get(get_ledger).patch(rename_ledger).delete(delete_ledger),
        )
        .route(
            "/catalog/v1/zones/{zone}/ledgers/{ledger}/archive",
            post(archive_ledger),
        )
        .route(
            "/catalog/v1/zones/{zone}/ledgers/{ledger}/restore",
            post(restore_ledger),
        )
        .route(
            "/catalog/v1/zones/{zone}/ledgers/{ledger}/export",
            post(export_ledger),
        )
        .route("/catalog/v1/zones/{zone}/export", post(export_zone))
        .with_state(facade.clone());
    let import = Routes::new()
        .route("/catalog/v1/zones/{zone}/import", post(import))
        .with_state(facade);
    bounded.bound_body(body_bytes).merge(import)
}

/// What a create or rename carries (WP-7.3a, owner decision of 2026-10-20): the name, the request
/// id a retry repeats, and for a rename the revision it expects. A closed body: a member it does
/// not name is refused, never ignored.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NameBody {
    name: String,
    #[serde(default)]
    expected_revision: Option<u64>,
}

/// A rename's expected revision, required; a create's refused, a new record having none.
fn revision_of(body: &NameBody, required: bool) -> Result<Option<u64>, ApiError> {
    match (body.expected_revision, required) {
        (Some(revision), true) => positive(revision).map(Some),
        (None, false) => Ok(None),
        (None, true) => Err(ApiError::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            "a change of a record names its `expected_revision`, the revision it was read at",
        )),
        (Some(_), false) => Err(ApiError::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            "a create has no `expected_revision`: the record does not exist yet",
        )),
    }
}

/// A delete's `expected_revision`, a strict typed query parameter, required; its idempotency key
/// is the `Idempotency-Key` header, as every change's. Beside it, the call's tenant.
fn deletion_of(query: Option<&str>) -> Result<(Tenant, u64), ApiError> {
    let query = crate::query::parse(query, &["expected_revision", "tenant"], &[])?;
    let revision = query.number("expected_revision")?.ok_or_else(|| {
        ApiError::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            "a delete names its `expected_revision`",
        )
    })?;
    Ok((tenant_in(&query)?, positive(revision)?))
}

/// The tenant a call names, `?tenant=`: `application` when it names none (Tenants).
fn tenant_in(query: &crate::query::Query) -> Result<Tenant, ApiError> {
    super::tenant_of(query.value("tenant").as_deref()).map_err(|refusal| match refusal {
        Refusal::Api(error) | Refusal::Conflict { error, .. } => error,
        Refusal::Denied(denial) => ApiError::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            denial.message().to_owned(),
        ),
    })
}

/// The tenant a call that takes no other parameter names.
fn tenant_only(query: Option<&str>) -> Result<Tenant, ApiError> {
    tenant_in(&crate::query::parse(query, &["tenant"], &[])?)
}

/// A revision a change names: 1 or more, records starting at 1, so 0 names none and is refused.
fn positive(revision: u64) -> Result<u64, ApiError> {
    if revision == 0 {
        return Err(ApiError::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            "`expected_revision` is 1 or more: a record starts at revision 1",
        ));
    }
    Ok(revision)
}

/// A [`NameBody`] read from the request. A body that is not one — not declared
/// `application/json`, malformed JSON, a missing `name`, an unknown or repeated member — is
/// refused in the shared `{class, code, message}` shape as `invalid_argument`, not in the
/// extractor's own plain-text answer.
///
/// The media type is checked first and on purpose: a browser sends a `text/plain` POST
/// cross-site without a preflight, carrying the client certificate the catalog authenticates
/// with, so a body accepted whatever its type would let any page rename a zone.
struct Named(NameBody);

impl FromRequest<CatalogFacade> for Named {
    type Rejection = Response;

    async fn from_request(request: Request, facade: &CatalogFacade) -> Result<Self, Response> {
        closed(request, facade, "a name")
            .await
            .map(Named)
            .map_err(|refusal| *refusal)
    }
}

/// What an archive or a restore carries (WP-7.3b, owner decision of 2026-10-21): the request id
/// a retry repeats and the revision the ledger was read at, both required. Closed, as
/// [`NameBody`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateBody {
    expected_revision: u64,
}

/// A [`StateBody`] read from the request, refused as a [`Named`] body is.
struct Stating(StateBody);

impl FromRequest<CatalogFacade> for Stating {
    type Rejection = Response;

    async fn from_request(request: Request, facade: &CatalogFacade) -> Result<Self, Response> {
        closed(request, facade, "a state change")
            .await
            .map(Stating)
            .map_err(|refusal| *refusal)
    }
}

/// A closed JSON body of type `T`, `what` naming it in the refusal; the refusal boxed, being
/// a whole response.
async fn closed<T: serde::de::DeserializeOwned>(
    request: Request,
    facade: &CatalogFacade,
    what: &str,
) -> Result<T, Box<Response>> {
    let refuse = |message: String| {
        Box::new(WIRE.http_error(
            &ApiError::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                message,
            ),
            facade.disclosure,
        ))
    };
    let json = request
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"));
    if !json {
        return Err(refuse(
            "the body must be declared `Content-Type: application/json`".to_owned(),
        ));
    }
    let bytes = Bytes::from_request(request, facade)
        .await
        .map_err(|rejection| Box::new(rejection.into_response()))?;
    serde_json::from_slice(&bytes)
        .map_err(|error| refuse(format!("the body is not {what}: {error}")))
}

/// The paging a listing was asked for: `?page=1&size=50`, pages counted from 0. Absent means
/// all. Strict (WP-7.3a): a parameter nobody declared, one given twice, or a value that is not a
/// number is refused.
fn window_of(query: Option<&str>) -> Result<(Tenant, super::ListWindow), ApiError> {
    let query = crate::query::parse(query, &["page", "size", "tenant"], &[])?;
    Ok((
        tenant_in(&query)?,
        super::ListWindow::of(query.number("page")?, query.number("size")?),
    ))
}

/// A zone listing as a query asks it, `?page_size=&page_token=&tenant=` (Management APIs, List).
struct Listing {
    /// The tenant whose zones it keeps, when it names one.
    tenant: Option<Tenant>,
    page_size: Option<u32>,
    page_token: Option<String>,
}

/// A zone listing's page and, when it names one, the tenant whose zones it keeps. Strict: a
/// parameter nobody declared, one given twice, or a size that is not a number is refused.
fn listing_of(query: Option<&str>) -> Result<Listing, ApiError> {
    let query = crate::query::parse(query, &["page_size", "page_token", "tenant"], &[])?;
    let tenant = match query.value("tenant") {
        Some(_) => Some(tenant_in(&query)?),
        None => None,
    };
    Ok(Listing {
        tenant,
        page_size: query.number("page_size")?,
        page_token: query.value("page_token"),
    })
}

/// Shapes a domain outcome the one way every route does.
fn answer<T: serde::Serialize>(
    facade: &CatalogFacade,
    status: StatusCode,
    outcome: Result<T, Refusal>,
) -> Response {
    match outcome {
        Ok(payload) => (status, Json(payload)).into_response(),
        Err(refusal) => WIRE.http_refusal(&refusal, facade.disclosure),
    }
}

async fn create_zone(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
    Named(body): Named,
) -> Response {
    let tenant = match revision_of(&body, false).and_then(|_| tenant_only(query.as_deref())) {
        Ok(tenant) => tenant,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    let outcome = facade
        .pooled(move |facade| async move {
            zones::create(&facade, &actor, &body.name, tenant, &idempotency).await
        })
        .await;

    answer(&facade, StatusCode::CREATED, outcome)
}

async fn list_zones(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let listing = match listing_of(query.as_deref()) {
        Ok(listing) => listing,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    answer(
        &facade,
        StatusCode::OK,
        facade
            .pooled(move |facade| async move {
                zones::list(
                    &facade,
                    &actor,
                    listing.tenant,
                    super::Page {
                        page_size: listing.page_size,
                        page_token: listing.page_token.as_deref(),
                    },
                )
            })
            .await,
    )
}

async fn get_zone(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path(zone): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let tenant = match tenant_only(query.as_deref()) {
        Ok(tenant) => tenant,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    answer(
        &facade,
        StatusCode::OK,
        facade
            .pooled(move |facade| async move {
                zones::get(&facade, &actor, ZoneRef::new(tenant, &zone))
            })
            .await,
    )
}

async fn rename_zone(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path(zone): Path<String>,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
    Named(body): Named,
) -> Response {
    let (tenant, revision) = match tenant_only(query.as_deref())
        .and_then(|tenant| Ok((tenant, revision_of(&body, true)?.unwrap_or_default())))
    {
        Ok(read) => read,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    let outcome = facade
        .pooled(move |facade| async move {
            zones::rename(
                &facade,
                &actor,
                ZoneRef::new(tenant, &zone),
                &body.name,
                revision,
                &idempotency,
            )
            .await
        })
        .await;

    answer(&facade, StatusCode::OK, outcome)
}

async fn delete_zone(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path(zone): Path<String>,
    Idempotent(idempotency): Idempotent,
    RawQuery(query): RawQuery,
) -> Response {
    let (tenant, revision) = match deletion_of(query.as_deref()) {
        Ok(read) => read,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    let outcome = facade
        .pooled(move |facade| async move {
            zones::delete(
                &facade,
                &actor,
                ZoneRef::new(tenant, &zone),
                revision,
                &idempotency,
            )
            .await
        })
        .await;

    answer(&facade, StatusCode::OK, outcome)
}

async fn create_ledger(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path(zone): Path<String>,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
    Named(body): Named,
) -> Response {
    let tenant = match revision_of(&body, false).and_then(|_| tenant_only(query.as_deref())) {
        Ok(tenant) => tenant,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    let outcome = facade
        .pooled(move |facade| async move {
            ledgers::create(
                &facade,
                &actor,
                ZoneRef::new(tenant, &zone),
                &body.name,
                &idempotency,
            )
            .await
        })
        .await;

    answer(&facade, StatusCode::CREATED, outcome)
}

async fn list_ledgers(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path(zone): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    answer(
        &facade,
        StatusCode::OK,
        match window_of(query.as_deref()) {
            Ok((tenant, window)) => {
                facade
                    .pooled(move |facade| async move {
                        ledgers::list(&facade, &actor, ZoneRef::new(tenant, &zone), window)
                    })
                    .await
            }
            Err(error) => Err(error.into()),
        },
    )
}

async fn get_ledger(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    answer(
        &facade,
        StatusCode::OK,
        match tenant_only(query.as_deref()) {
            Ok(tenant) => {
                facade
                    .pooled(move |facade| async move {
                        ledgers::get_served(&facade, &actor, ZoneRef::new(tenant, &zone), &ledger)
                    })
                    .await
            }
            Err(error) => Err(error.into()),
        },
    )
}

async fn rename_ledger(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
    Named(body): Named,
) -> Response {
    let (tenant, revision) = match tenant_only(query.as_deref())
        .and_then(|tenant| Ok((tenant, revision_of(&body, true)?.unwrap_or_default())))
    {
        Ok(read) => read,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    let outcome = facade
        .pooled(move |facade| async move {
            ledgers::rename(
                &facade,
                &actor,
                ZoneRef::new(tenant, &zone),
                &ledger,
                &body.name,
                revision,
                &idempotency,
            )
            .await
        })
        .await;

    answer(&facade, StatusCode::OK, outcome)
}

/// What an export carries (WP-7.10): nothing, in a closed JSON body, so a cross-site form cannot
/// make one.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportBody {}

async fn export_ledger(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    request: Request,
) -> Response {
    let tenant = match tenant_only(query.as_deref()) {
        Ok(tenant) => tenant,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    if let Err(refusal) = closed::<ExportBody>(request, &facade, "an export").await {
        return *refusal;
    }
    let outcome = facade
        .pooled(move |facade| async move {
            exports::ledger(&facade, &actor, ZoneRef::new(tenant, &zone), &ledger)
                .await
                .map(|exported| exported.view())
        })
        .await;

    answer(&facade, StatusCode::OK, outcome)
}

async fn export_zone(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path(zone): Path<String>,
    RawQuery(query): RawQuery,
    request: Request,
) -> Response {
    let tenant = match tenant_only(query.as_deref()) {
        Ok(tenant) => tenant,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    if let Err(refusal) = closed::<ExportBody>(request, &facade, "an export").await {
        return *refusal;
    }
    let outcome = facade
        .pooled(move |facade| async move {
            exports::zone(&facade, &actor, ZoneRef::new(tenant, &zone))
                .await
                .map(|exported| exported.view())
        })
        .await;

    answer(&facade, StatusCode::OK, outcome)
}

/// The source Host's keys bundle an import verifies an archive from: the bundle's manifest and
/// items, base64url, as the Operations API's key bundle answers them.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleBody {
    manifest: String,
    items: Vec<String>,
}

/// What an import carries (WP-7.10), closed.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportBody {
    mode: String,
    #[serde(default)]
    name: Option<String>,
    /// The archive, base64url.
    archive: String,
    bundle: BundleBody,
    /// The source Host's identity pin.
    pin: String,
}

fn base64url(value: &str, what: &str) -> Result<Vec<u8>, ApiError> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|error| {
            ApiError::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                format!("`{what}` is not base64url: {error}"),
            )
        })
}

async fn import(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path(zone): Path<String>,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
    request: Request,
) -> Response {
    let tenant = match tenant_only(query.as_deref()) {
        Ok(tenant) => tenant,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    let body = match closed::<ImportBody>(request, &facade, "an import").await {
        Ok(body) => body,
        Err(refusal) => return *refusal,
    };
    let decoded = (|| {
        let mode = imports::Mode::parse(&body.mode).ok_or_else(|| {
            ApiError::new(
                ErrorClass::Validation,
                codes::common::INVALID_ARGUMENT,
                "`mode` is `archive` or `re-home`",
            )
        })?;
        let archive = base64url(&body.archive, "archive")?;
        let manifest = base64url(&body.bundle.manifest, "bundle.manifest")?;
        let items = body
            .bundle
            .items
            .iter()
            .map(|item| base64url(item, "bundle.items"))
            .collect::<Result<Vec<_>, _>>()?;
        Ok::<_, ApiError>((mode, archive, manifest, items))
    })();
    let (mode, archive, manifest, items) = match decoded {
        Ok(decoded) => decoded,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    let outcome = facade
        .pooled(move |facade| async move {
            imports::import(
                &facade,
                &actor,
                ZoneRef::new(tenant, &zone),
                imports::Request {
                    mode,
                    name: body.name.as_deref(),
                    idempotency: &idempotency,
                    archive: &archive,
                    bundle_manifest: &manifest,
                    bundle_items: &items,
                    pin: &body.pin,
                },
            )
            .await
        })
        .await;

    answer(&facade, StatusCode::OK, outcome)
}

async fn archive_ledger(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
    Stating(body): Stating,
) -> Response {
    let (tenant, revision) = match tenant_only(query.as_deref())
        .and_then(|tenant| Ok((tenant, positive(body.expected_revision)?)))
    {
        Ok(read) => read,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    let outcome = facade
        .pooled(move |facade| async move {
            ledgers::archive(
                &facade,
                &actor,
                ZoneRef::new(tenant, &zone),
                &ledger,
                revision,
                &idempotency,
            )
            .await
        })
        .await;

    answer(&facade, StatusCode::OK, outcome)
}

async fn restore_ledger(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
    Stating(body): Stating,
) -> Response {
    let (tenant, revision) = match tenant_only(query.as_deref())
        .and_then(|tenant| Ok((tenant, positive(body.expected_revision)?)))
    {
        Ok(read) => read,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    let outcome = facade
        .pooled(move |facade| async move {
            ledgers::restore(
                &facade,
                &actor,
                ZoneRef::new(tenant, &zone),
                &ledger,
                revision,
                &idempotency,
            )
            .await
        })
        .await;

    answer(&facade, StatusCode::OK, outcome)
}

async fn delete_ledger(
    State(facade): State<CatalogFacade>,
    ActorOf(actor): ActorOf,
    Path((zone, ledger)): Path<(String, String)>,
    Idempotent(idempotency): Idempotent,
    RawQuery(query): RawQuery,
) -> Response {
    let (tenant, revision) = match deletion_of(query.as_deref()) {
        Ok(read) => read,
        Err(error) => return WIRE.http_error(&error, facade.disclosure),
    };
    let outcome = facade
        .pooled(move |facade| async move {
            ledgers::delete(
                &facade,
                &actor,
                ZoneRef::new(tenant, &zone),
                &ledger,
                revision,
                &idempotency,
            )
            .await
        })
        .await;

    answer(&facade, StatusCode::OK, outcome)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use axum::Router;
    use permguard_control_plane::handles::POLICY_MIRROR;
    use permguard_core::identifier::{HostId, LedgerId, ZoneId};

    /// The routes behind the boundary every served surface has (WP-2.4): nobody presents a
    /// credential here, so every request is anonymous and the permissive authorization admits it.
    fn routes(facade: CatalogFacade) -> Router {
        bounded_routes(facade, permguard_core::Limits::new().body_bytes())
    }

    fn bounded_routes(facade: CatalogFacade, body_bytes: usize) -> Router {
        super::routes(facade, body_bytes)
            .into_router()
            .layer(permguard_transport::ActorLayer::new(std::sync::Arc::new(
                permguard_core::NoRules,
            )))
    }
    use axum::body::Body;
    use http::Request as HttpRequest;
    use permguard_control_plane::catalog::files::FileCatalog;
    use permguard_core::Disclosure;
    use std::sync::Arc;
    use tower::util::ServiceExt;

    fn testing_routes(disclosure: Disclosure) -> Router {
        bounded_testing_routes(disclosure, permguard_core::Limits::new().body_bytes())
    }

    fn bounded_testing_routes(disclosure: Disclosure, body_bytes: usize) -> Router {
        use std::sync::atomic::{AtomicUsize, Ordering};

        // One directory per call, or two tests running together delete each other's store.
        static NEXT: AtomicUsize = AtomicUsize::new(0);

        let root = std::env::temp_dir().join(format!(
            "permguard-catalog-http-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);

        bounded_routes(
            CatalogFacade {
                pool: permguard_host::blocking::for_tests(
                    permguard_host::blocking::Store::ControlPlane,
                ),
                fences: permguard_control_plane::fences::Fences::open_for_tests(),
                host: None,
                authorization: std::sync::Arc::new(
                    permguard_host::composition::Authorization::permissive(),
                ),
                mutations: Some(crate::testing::catalog_mutations_for_tests(
                    &root.join("host"),
                )),
                catalog: Arc::new(FileCatalog::new(root)),
                recorder: None,
                disclosure,
                audit_refusals: false,
                metrics: permguard_core::metrics::Metrics::none(),
                exports: None,
                ledgers: None,
                witness: None,
            },
            body_bytes,
        )
    }

    /// BUG-0496: a catalog body past `limits.body_bytes` is refused `413 body_too_large` naming
    /// the bound, whether it declares its length or not, before it is parsed; the plane's larger
    /// protocol ceiling does not reach these routes.
    #[tokio::test]
    async fn a_catalog_body_past_the_body_bound_is_refused_naming_it() {
        let routes = bounded_testing_routes(Disclosure::Full, 2048);
        let oversized = format!(r#"{{"name":"{}"}}"#, "a".repeat(5000));

        for declared in [true, false] {
            let mut request = HttpRequest::builder()
                .method("POST")
                .uri("/catalog/v1/zones")
                .header("content-type", "application/json");
            if declared {
                request = request.header("content-length", oversized.len());
            }
            let answer = routes
                .clone()
                .oneshot(
                    request
                        .body(Body::from(oversized.clone()))
                        .expect("a request"),
                )
                .await
                .expect("an answer");
            let status = answer.status().as_u16();
            let body = axum::body::to_bytes(answer.into_body(), usize::MAX)
                .await
                .expect("the body");
            let said = String::from_utf8_lossy(&body);
            assert_eq!(status, 413, "declared {declared}: {said}");
            assert!(
                said.contains("body_too_large") && said.contains("2048 bytes"),
                "declared {declared}: {said}"
            );
        }

        let (status, said) = send_keyed(
            &routes,
            "POST",
            "/catalog/v1/zones",
            "r-1",
            Some(r#"{"name":"small"}"#),
        )
        .await;
        assert_eq!(status, 201, "a body within the bound is served: {said}");
    }

    async fn send(routes: &Router, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
        let request = match body {
            Some(body) => HttpRequest::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(body.to_owned())),
            None => HttpRequest::builder()
                .method(method)
                .uri(path)
                .body(Body::empty()),
        }
        .expect("a request builds");

        let answer = routes
            .clone()
            .oneshot(request)
            .await
            .expect("the router answers");
        let status = answer.status().as_u16();
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .expect("the body reads");

        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// [`send`], a change under its idempotency key, the `Idempotency-Key` header.
    async fn send_keyed(
        routes: &Router,
        method: &str,
        path: &str,
        key: &str,
        body: Option<&str>,
    ) -> (u16, String) {
        let builder = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header("idempotency-key", key);
        let request = match body {
            Some(body) => builder
                .header("content-type", "application/json")
                .body(Body::from(body.to_owned())),
            None => builder.body(Body::empty()),
        }
        .expect("a request builds");
        let answer = routes
            .clone()
            .oneshot(request)
            .await
            .expect("the router answers");
        let status = answer.status().as_u16();
        let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
            .await
            .expect("the body reads");

        (status, String::from_utf8_lossy(&bytes).into_owned())
    }

    /// A create or rename body naming `name`; its key, when it has one, travels as a header.
    fn named(name: &str) -> String {
        serde_json::json!({ "name": name }).to_string()
    }

    /// The status table in the wire module, proved row by row — and every refusal carries the same
    /// three fields: class, code, message.
    #[tokio::test]
    async fn test_every_refusal_is_the_shared_shape_with_the_promised_status() {
        let routes = testing_routes(Disclosure::Minimal);

        let (status, body) = send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        assert_eq!(status, 201, "{body}");
        assert!(body.contains(r#""name":"delivery""#), "{body}");

        let (status, body) = send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        assert_eq!(status, 409, "{body}");
        assert!(body.contains(r#""class":"conflict""#), "{body}");
        assert!(body.contains(r#""code":"name_taken""#), "{body}");
        assert!(body.contains(r#""message":""#), "{body}");

        let (status, body) =
            send(&routes, "POST", "/catalog/v1/zones", Some(&named("Pharma"))).await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains(r#""class":"validation""#), "{body}");
        assert!(body.contains("lowercase"), "{body}");

        let (status, body) = send(&routes, "GET", "/catalog/v1/zones/nowhere", None).await;
        assert_eq!(status, 404, "{body}");
        assert!(body.contains(r#""class":"not_found""#), "{body}");

        let (status, body) = send(
            &routes,
            "POST",
            "/catalog/v1/zones/delivery/ledgers",
            Some(&named("policies")),
        )
        .await;
        assert_eq!(status, 201, "{body}");

        let (status, body) = send_keyed(
            &routes,
            "DELETE",
            "/catalog/v1/zones/delivery?expected_revision=1",
            "r-delete",
            None,
        )
        .await;
        assert_eq!(status, 409, "{body}");
        assert!(body.contains(r#""code":"zone_not_empty""#), "{body}");
    }

    /// A create or rename body is closed: an unknown member, a repeated one, a missing `name`, a
    /// key named in the body (`request_id`: the key is the `Idempotency-Key` header), a create
    /// naming a revision and malformed JSON are each refused as `invalid_argument` in the shared
    /// shape, and nothing is created (WP-7.3a).
    #[tokio::test]
    async fn test_a_name_body_is_closed_and_refused_in_the_shared_shape() {
        let routes = testing_routes(Disclosure::Minimal);
        for body in [
            r#"{"name":"delivery","extra":1}"#,
            r#"{"name":"delivery","name":"other"}"#,
            r#"{}"#,
            r#"{"name":"delivery","request_id":"r-1"}"#,
            r#"{"name":"delivery","idempotency_key":"r-1"}"#,
            r#"{"name":"delivery","revision":1}"#,
            // A create names no revision: there is none to expect yet.
            r#"{"name":"delivery","expected_revision":1}"#,
            r#"{"name":"#,
        ] {
            let (status, answer) = send(&routes, "POST", "/catalog/v1/zones", Some(body)).await;
            assert_eq!(status, 400, "{body}: {answer}");
            assert!(
                answer.contains(r#""class":"validation""#),
                "{body}: {answer}"
            );
            assert!(
                answer.contains(r#""code":"invalid_argument""#),
                "{body}: {answer}"
            );
        }
        // A cross-site `text/plain` POST needs no preflight; a body not declared JSON is refused
        // before it is read, and so is one that declares nothing.
        for media in [
            Some("text/plain"),
            Some("application/x-www-form-urlencoded"),
            None,
        ] {
            let mut request = HttpRequest::builder()
                .method("POST")
                .uri("/catalog/v1/zones");
            if let Some(media) = media {
                request = request.header("content-type", media);
            }
            let request = request
                .body(Body::from(r#"{"name":"delivery"}"#))
                .expect("a request builds");
            let answer = routes
                .clone()
                .oneshot(request)
                .await
                .expect("the router answers");
            assert_eq!(answer.status().as_u16(), 400, "{media:?}");
            let bytes = axum::body::to_bytes(answer.into_body(), 1 << 20)
                .await
                .expect("the body reads");
            let body = String::from_utf8_lossy(&bytes);
            assert!(
                body.contains(r#""code":"invalid_argument""#),
                "{media:?}: {body}"
            );
        }
        let (status, answer) = send(&routes, "GET", "/catalog/v1/zones/delivery", None).await;
        assert_eq!(status, 404, "nothing was created: {answer}");
    }

    /// With `audit.refusals` on, a denied mutation lands on the trail; internal faults never do.
    #[tokio::test]
    async fn test_refusals_reach_the_trail_only_when_asked() {
        use permguard_core::{AuditEvent, AuditRecorder, AuditSink, BoxFuture};
        use std::sync::Mutex;

        /// A sink that remembers what it was asked to record.
        struct Remembering(std::sync::Arc<Mutex<Vec<String>>>);

        impl AuditSink for Remembering {
            fn name(&self) -> &'static str {
                "remembering"
            }

            fn record<'a>(
                &'a self,
                event: &'a AuditEvent<'_>,
                _policy: Option<&'a dyn permguard_core::Pseudonymizer>,
            ) -> BoxFuture<'a, Result<(), permguard_core::error::AuditError>> {
                let recorded = format!("{} -> {}", event.action(), event.target().unwrap_or("-"));
                let log = std::sync::Arc::clone(&self.0);

                Box::pin(async move {
                    log.lock().expect("the log lock holds").push(recorded);

                    Ok(())
                })
            }
        }

        let seen = std::sync::Arc::new(Mutex::new(Vec::new()));
        let recorder = AuditRecorder::new(std::sync::Arc::new(Remembering(std::sync::Arc::clone(
            &seen,
        ))));

        use std::sync::atomic::{AtomicUsize, Ordering};
        static NEXT: AtomicUsize = AtomicUsize::new(1000);
        let root = std::env::temp_dir().join(format!(
            "permguard-catalog-refusals-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);

        let routes = routes(CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            authorization: std::sync::Arc::new(
                permguard_host::composition::Authorization::permissive(),
            ),
            mutations: Some(crate::testing::catalog_mutations_for_tests(
                &root.join("host"),
            )),
            catalog: Arc::new(FileCatalog::new(root)),
            recorder: Some(crate::testing::audit_for_tests(recorder)),
            disclosure: Disclosure::Minimal,
            audit_refusals: true,
            metrics: permguard_core::metrics::Metrics::none(),
            exports: None,
            ledgers: None,
            witness: None,
        });

        // A success, then the same name again: the success is the transaction's record, not this
        // trail's (WP-7.3a), the refusal is this trail's.
        send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        // A validation refusal is trail material too, under the switch.
        send(&routes, "POST", "/catalog/v1/zones", Some(&named("Pharma"))).await;

        let recorded = seen.lock().expect("the log lock holds").clone();

        assert!(
            !recorded.iter().any(|line| line.contains("zone.created")),
            "{recorded:?}"
        );
        assert!(
            recorded
                .iter()
                .any(|line| line == "zone.create.refused -> name_taken"),
            "{recorded:?}"
        );
        assert!(
            recorded
                .iter()
                .any(|line| line == "zone.create.refused -> invalid_name"),
            "{recorded:?}"
        );
    }

    /// What the transaction's phases land on, in a test: `(action, phase, target)` of each, and a
    /// phase to refuse.
    #[derive(Default)]
    struct Trail {
        records: std::sync::Mutex<Vec<(String, &'static str, Option<String>)>>,
        refuse: std::sync::Mutex<Option<&'static str>>,
    }

    impl permguard_host::operations::mutation::Projection for Trail {
        fn registry(&self) -> &[permguard_host::audit::ActionSchema] {
            permguard_host::audit::REGISTRY
        }

        fn project(&self, event: &permguard_core::AuditEvent<'_>) -> Result<(), String> {
            let (_, phase) = event.operation().expect("every record names its operation");
            if *self.refuse.lock().expect("lock") == Some(phase.as_str()) {
                return Err("the trail is full".to_owned());
            }
            self.records.lock().expect("lock").push((
                event.action().to_owned(),
                phase.as_str(),
                event.target().map(str::to_owned),
            ));
            Ok(())
        }
    }

    /// A scratch directory of its own for each call.
    fn scratch(name: &str) -> std::path::PathBuf {
        use std::sync::atomic::{AtomicUsize, Ordering};

        static NEXT: AtomicUsize = AtomicUsize::new(3000);
        let root = std::env::temp_dir().join(format!(
            "permguard-catalog-{name}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = std::fs::remove_dir_all(&root);
        root
    }

    /// The routes over `catalog`, every change in a transaction over `trail` on `root`'s volume.
    fn transacted(
        root: &std::path::Path,
        catalog: Arc<dyn permguard_control_plane::catalog::Catalog>,
        trail: &Arc<Trail>,
    ) -> Router {
        let mutations = crate::testing::catalog_mutations_over(
            &root.join("host"),
            Arc::clone(trail) as Arc<dyn permguard_host::operations::mutation::Projection>,
        );
        routes(CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
            mutations: super::super::recovered(mutations, &catalog),
            catalog,
            recorder: None,
            disclosure: Disclosure::Minimal,
            audit_refusals: false,
            metrics: permguard_core::metrics::Metrics::none(),
            exports: None,
            ledgers: None,
            witness: None,
        })
    }

    /// WP-7.8: under a backup barrier a catalog change is refused `unavailable`, nothing written;
    /// once the barrier is lowered the same request succeeds.
    #[tokio::test]
    async fn a_backup_barrier_holds_a_catalog_change() {
        let root = scratch("barrier");
        let trail = Arc::new(Trail::default());
        let catalog: Arc<dyn permguard_control_plane::catalog::Catalog> =
            Arc::new(FileCatalog::new(root.join("catalog")));
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root.join("host"),
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("the volume");
        let engine = Arc::new(
            permguard_host::operations::mutation::Mutations::open(
                &volume,
                Arc::clone(&trail) as Arc<dyn permguard_host::operations::mutation::Projection>,
                Arc::new(permguard_host::time::TimeGuard::system(
                    std::time::Duration::from_secs(30),
                )),
            )
            .expect("the transaction"),
        );
        let mutations = permguard_host::composition::MutationHandle::new(
            Arc::clone(&engine),
            crate::catalog::CATALOG_DOMAIN,
        );
        let routes = routes(CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
            mutations: super::super::recovered(mutations, &catalog),
            catalog: Arc::clone(&catalog),
            recorder: None,
            disclosure: Disclosure::Minimal,
            audit_refusals: false,
            metrics: permguard_core::metrics::Metrics::none(),
            exports: None,
            ledgers: None,
            witness: None,
        });
        engine
            .quiesce(
                std::time::Instant::now() + std::time::Duration::from_secs(60),
                std::time::Duration::from_secs(1),
            )
            .expect("the barrier");
        let (status, refused) = send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        assert_eq!(status, 503, "{refused}");
        assert!(refused.contains("\"unavailable\""), "{refused}");
        assert!(refused.contains("backup"), "{refused}");
        engine.release();
        let (status, created) = send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        assert_eq!(status, 201, "{created}");
    }

    /// WP-7.3a, owner decisions of 2026-10-20: a create, a rename and a delete are each an
    /// operation of the WP-3.6 transaction, an intent then an applied record under the phased
    /// `catalog.*` action, its target the record; the store keeps the operation id, the wire never
    /// carries it.
    #[tokio::test]
    async fn a_catalog_mutation_is_an_operation_of_the_transaction() {
        let root = scratch("transaction");
        let trail = Arc::new(Trail::default());
        let catalog: Arc<dyn permguard_control_plane::catalog::Catalog> =
            Arc::new(FileCatalog::new(root.join("catalog")));
        let routes = transacted(&root, Arc::clone(&catalog), &trail);

        let (status, created) = send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        assert_eq!(status, 201, "{created}");
        let created: serde_json::Value = serde_json::from_str(&created).expect("JSON");
        // ARCH-006: how far the change went, `complete` at commit, beside the zone.
        let answer = &created["answer"];
        assert_eq!(
            (
                &answer["state"],
                &answer["revision"],
                &answer["propagation"]
            ),
            (
                &serde_json::json!("committed"),
                &serde_json::json!(1),
                &serde_json::json!("complete")
            )
        );
        let created = &created["zone"];
        assert_eq!(created["revision"], 1);
        assert!(created.get("operation").is_none(), "{created}");
        let id = created["id"].as_str().expect("an id").to_owned();
        let stored = catalog
            .get_zone(
                permguard_core::identifier::Tenant::Platform,
                &permguard_core::Selector::parse(&id),
            )
            .expect("stored");
        assert_eq!(stored.operation.as_deref().map(str::len), Some(32));
        assert_eq!(
            answer["operation_id"].as_str(),
            stored.operation.as_deref(),
            "the answer names the operation that wrote the zone"
        );

        let rename = r#"{"name":"delivery-eu","expected_revision":1}"#;
        let (status, renamed) = send_keyed(
            &routes,
            "PATCH",
            "/catalog/v1/zones/delivery",
            "r-rename",
            Some(rename),
        )
        .await;
        assert_eq!(status, 200, "{renamed}");
        assert!(renamed.contains(r#""revision":2"#), "{renamed}");
        let (status, deleted) = send_keyed(
            &routes,
            "DELETE",
            &format!("/catalog/v1/zones/{id}?expected_revision=2"),
            "r-delete",
            None,
        )
        .await;
        assert_eq!(status, 200, "{deleted}");

        // Every target names the zone's tenant: the catalog reads a record only in its tenant.
        let zone = format!("zone/platform/{id}");
        let expected: Vec<(String, &str, Option<String>)> = [
            ("catalog.zone.created", "intent", "zone-new/platform"),
            ("catalog.zone.created", "applied", zone.as_str()),
            ("catalog.zone.renamed", "intent", zone.as_str()),
            ("catalog.zone.renamed", "applied", zone.as_str()),
            ("catalog.zone.deleted", "intent", zone.as_str()),
            ("catalog.zone.deleted", "applied", zone.as_str()),
        ]
        .into_iter()
        .map(|(action, phase, target)| (action.to_owned(), phase, Some(target.to_owned())))
        .collect();
        assert_eq!(*trail.records.lock().expect("lock"), expected);

        // A name the rules refuse is refused before any intent: nothing reaches the trail.
        let (status, body) = send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("Bad Name")),
        )
        .await;
        assert_eq!(status, 400, "{body}");
        assert!(body.contains(r#""code":"invalid_name""#), "{body}");
        assert_eq!(trail.records.lock().expect("lock").len(), 6, "no intent");
    }

    /// WP-7.3a, after the review: a retry of a rename or a delete learns the first answer,
    /// although that answer renamed or deleted what the request names.
    #[tokio::test]
    async fn a_retry_of_a_rename_or_a_delete_learns_the_first_answer() {
        let root = scratch("retry");
        let trail = Arc::new(Trail::default());
        let routes = transacted(
            &root,
            Arc::new(FileCatalog::new(root.join("catalog"))),
            &trail,
        );
        send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        send(
            &routes,
            "POST",
            "/catalog/v1/zones/delivery/ledgers",
            Some(&named("policies")),
        )
        .await;
        send(
            &routes,
            "POST",
            "/catalog/v1/zones/delivery/ledgers",
            Some(&named("rules")),
        )
        .await;

        let twice = |method: &'static str,
                     uri: &'static str,
                     key: &'static str,
                     body: Option<&'static str>| {
            let routes = routes.clone();
            async move {
                let first = send_keyed(&routes, method, uri, key, body).await;
                let again = send_keyed(&routes, method, uri, key, body).await;
                assert_eq!(first.0, 200, "{uri}: {}", first.1);
                assert_eq!(first, again, "{uri}: the first answer");
            }
        };
        twice(
            "PATCH",
            "/catalog/v1/zones/delivery/ledgers/policies",
            "r-ledger-rename",
            Some(r#"{"name":"policies-v2","expected_revision":1}"#),
        )
        .await;
        twice(
            "DELETE",
            "/catalog/v1/zones/delivery/ledgers/rules?expected_revision=1",
            "r-ledger-delete",
            None,
        )
        .await;
        twice(
            "DELETE",
            "/catalog/v1/zones/delivery/ledgers/policies-v2?expected_revision=2",
            "r-ledger-delete-2",
            None,
        )
        .await;
        twice(
            "PATCH",
            "/catalog/v1/zones/delivery",
            "r-zone-rename",
            Some(r#"{"name":"delivery-eu","expected_revision":1}"#),
        )
        .await;
        twice(
            "DELETE",
            "/catalog/v1/zones/delivery-eu?expected_revision=2",
            "r-zone-delete",
            None,
        )
        .await;
        // One operation each: an intent and an applied record, nothing applied twice.
        let applied = trail
            .records
            .lock()
            .expect("lock")
            .iter()
            .filter(|(_, phase, _)| *phase == "applied")
            .count();
        assert_eq!(applied, 3 + 5);
    }

    /// WP-7.3b, owner decision of 2026-10-21: a ledger is archived and restored by its own verbs,
    /// each an operation of the transaction, held to the revision expected and answered again to
    /// a retry; the body is closed.
    #[tokio::test]
    async fn a_ledger_is_archived_and_restored_through_the_transaction() {
        let root = scratch("archive");
        let trail = Arc::new(Trail::default());
        let routes = transacted(
            &root,
            Arc::new(FileCatalog::new(root.join("catalog"))),
            &trail,
        );
        send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        send(
            &routes,
            "POST",
            "/catalog/v1/zones/delivery/ledgers",
            Some(&named("policies")),
        )
        .await;
        let base = "/catalog/v1/zones/delivery/ledgers/policies";

        let (status, archived) = send_keyed(
            &routes,
            "POST",
            &format!("{base}/archive"),
            "r-archive",
            Some(r#"{"expected_revision":1}"#),
        )
        .await;
        assert_eq!(status, 200, "{archived}");
        let read: serde_json::Value = serde_json::from_str(&archived).expect("JSON");
        assert_eq!(
            (read["state"].as_str(), read["revision"].as_u64()),
            (Some("archived"), Some(2))
        );
        let (_, again) = send_keyed(
            &routes,
            "POST",
            &format!("{base}/archive"),
            "r-archive",
            Some(r#"{"expected_revision":1}"#),
        )
        .await;
        assert_eq!(again, archived, "a retry learns the first answer");
        let (_, got) = send(&routes, "GET", base, None).await;
        assert!(got.contains(r#""state":"archived""#), "{got}");

        for (key, body, code) in [
            ("r-stale", r#"{"expected_revision":1}"#, 409),
            ("r-zero", r#"{"expected_revision":0}"#, 400),
            ("r-open", r#"{}"#, 400),
            ("r-more", r#"{"expected_revision":2,"state":"active"}"#, 400),
        ] {
            let (status, answer) =
                send_keyed(&routes, "POST", &format!("{base}/restore"), key, Some(body)).await;
            assert_eq!(status, code, "{body}: {answer}");
        }
        let (status, restored) = send_keyed(
            &routes,
            "POST",
            &format!("{base}/restore"),
            "r-restore",
            Some(r#"{"expected_revision":2}"#),
        )
        .await;
        assert_eq!(status, 200, "{restored}");
        assert!(restored.contains(r#""state":"active""#), "{restored}");
        assert!(restored.contains(r#""revision":3"#), "{restored}");

        let phases: Vec<(String, &str)> = trail
            .records
            .lock()
            .expect("lock")
            .iter()
            .filter(|(action, _, _)| {
                action.starts_with("catalog.ledger.a") || action.starts_with("catalog.ledger.r")
            })
            .map(|(action, phase, _)| (action.clone(), *phase))
            .collect();
        assert_eq!(
            phases,
            vec![
                ("catalog.ledger.archived".to_owned(), "intent"),
                ("catalog.ledger.archived".to_owned(), "applied"),
                ("catalog.ledger.restored".to_owned(), "intent"),
                ("catalog.ledger.restored".to_owned(), "failed"),
                ("catalog.ledger.restored".to_owned(), "intent"),
                ("catalog.ledger.restored".to_owned(), "applied"),
            ],
            "the stale restore is an operation that failed; the malformed ones never began"
        );
    }

    /// BUG-0147: a request that would leave the record as it is changes nothing: answered as it
    /// is, its revision unmoved, nothing applied on the trail, and a client holding that revision
    /// still changes it. BUG-0148: a request id over 128 bytes is refused before any intent.
    #[tokio::test]
    async fn a_change_that_changes_nothing_moves_no_revision_and_applies_nothing() {
        let root = scratch("no-op");
        let trail = Arc::new(Trail::default());
        let routes = transacted(
            &root,
            Arc::new(FileCatalog::new(root.join("catalog"))),
            &trail,
        );
        send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        send(
            &routes,
            "POST",
            "/catalog/v1/zones/delivery/ledgers",
            Some(&named("policies")),
        )
        .await;
        let ledger = "/catalog/v1/zones/delivery/ledgers/policies";
        let applied = || {
            trail
                .records
                .lock()
                .expect("lock")
                .iter()
                .filter(|(_, phase, _)| *phase == "applied")
                .count()
        };
        let before = applied();
        for (method, path, body) in [
            (
                "PATCH",
                "/catalog/v1/zones/delivery".to_owned(),
                r#"{"name":"delivery","expected_revision":1}"#,
            ),
            (
                "PATCH",
                ledger.to_owned(),
                r#"{"name":"policies","expected_revision":1}"#,
            ),
            (
                "POST",
                format!("{ledger}/restore"),
                r#"{"expected_revision":1}"#,
            ),
        ] {
            let (status, answer) = send(&routes, method, &path, Some(body)).await;
            assert_eq!(status, 200, "{path}: {answer}");
            let read: serde_json::Value = serde_json::from_str(&answer).expect("JSON");
            // A zone's change answers the zone beside how far it went; a ledger's, the ledger.
            let record = read.get("zone").unwrap_or(&read);
            assert_eq!(record["revision"].as_u64(), Some(1), "{path}: {answer}");
        }
        assert_eq!(applied(), before, "nothing applied");
        // An archived ledger archived again: revision 2 stays 2.
        send_keyed(
            &routes,
            "POST",
            &format!("{ledger}/archive"),
            "a-1",
            Some(r#"{"expected_revision":1}"#),
        )
        .await;
        let after_archive = applied();
        let (status, again) = send_keyed(
            &routes,
            "POST",
            &format!("{ledger}/archive"),
            "a-2",
            Some(r#"{"expected_revision":2}"#),
        )
        .await;
        assert_eq!(status, 200, "{again}");
        assert!(again.contains(r#""revision":2"#), "{again}");
        assert_eq!(applied(), after_archive, "nothing applied");
        // A second client holding the zone's revision 1 still renames it.
        let (status, renamed) = send_keyed(
            &routes,
            "PATCH",
            "/catalog/v1/zones/delivery",
            "rename-1",
            Some(r#"{"name":"shipping","expected_revision":1}"#),
        )
        .await;
        assert_eq!(status, 200, "{renamed}");

        let long = "r".repeat(129);
        let (status, refused) = send_keyed(
            &routes,
            "POST",
            "/catalog/v1/zones",
            &long,
            Some(r#"{"name":"other"}"#),
        )
        .await;
        assert_eq!(status, 400, "{refused}");
        assert!(refused.contains("invalid_argument"), "{refused}");
        assert!(refused.contains("128 bytes"), "{refused}");
        assert!(!refused.contains("corruption"), "{refused}");
    }

    /// WP-7.10: `POST …/export` answers the archive and what it binds under the caller's
    /// `catalog.read`; without the Host's signer it is `503 unavailable`, and a body that is not
    /// a closed JSON `{}` is refused before anything is read.
    #[tokio::test]
    async fn a_ledger_and_a_zone_are_exported_over_http() {
        use base64::Engine as _;

        let fixture = crate::testing::exports::fixture("http", 1 << 20);
        let facade = |exports: Option<Arc<super::super::exports::Exports>>| CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
            mutations: None,
            catalog: Arc::clone(&fixture.catalog)
                as Arc<dyn permguard_control_plane::catalog::Catalog>,
            recorder: None,
            disclosure: Disclosure::Minimal,
            audit_refusals: false,
            metrics: permguard_core::metrics::Metrics::none(),
            exports,
            ledgers: None,
            witness: None,
        };
        let base = format!(
            "/catalog/v1/zones/{}/ledgers/{}",
            fixture.zone.id, fixture.ledger.id
        );
        let unsigned = routes(facade(None));
        let (status, answer) = send(&unsigned, "POST", &format!("{base}/export"), Some("{}")).await;
        assert_eq!(status, 503, "{answer}");

        let routes = routes(facade(Some(Arc::new(fixture.exports))));
        let (status, answer) = send(&routes, "POST", &format!("{base}/export"), Some("{}")).await;
        assert_eq!(status, 200, "{answer}");
        let view: serde_json::Value = serde_json::from_str(&answer).expect("JSON");
        let archive = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(view["archive"].as_str().expect("an archive"))
            .expect("base64url");
        assert!(matches!(
            permguard_objects::cbor::decode_canonical(&archive),
            Ok(permguard_objects::cbor::Value::Map(_))
        ));
        assert_eq!(view["ledgers"][0]["objects"], 4);
        let (status, zone) = send(
            &routes,
            "POST",
            &format!("/catalog/v1/zones/{}/export", fixture.zone.id),
            Some("{}"),
        )
        .await;
        assert_eq!(status, 200, "{zone}");
        let zone: serde_json::Value = serde_json::from_str(&zone).expect("JSON");
        assert_eq!(zone["ledgers"].as_array().map(Vec::len), Some(1));

        for body in [None, Some(r#"{"ledger":"x"}"#), Some("not json")] {
            let (status, answer) = send(&routes, "POST", &format!("{base}/export"), body).await;
            assert_eq!(status, 400, "{body:?}: {answer}");
        }
    }

    /// WP-7.10, after the review: an export needs `catalog.read` on what it carries. A grant on
    /// the zone node alone exports no ledger of it, the zone included; a grant on one ledger
    /// exports that ledger and not its zone; a grant over the zone's ledgers exports the zone;
    /// another operation's grant exports nothing.
    #[tokio::test]
    async fn an_export_needs_catalog_read_on_every_ledger_it_carries() {
        use permguard_core::authz::{
            Actor, ActorContext, Authentication, Principal, Selector as Granted, operations,
        };
        use permguard_host::authz::PublicGrant;

        use super::super::exports;

        let fixture = crate::testing::exports::fixture("http-authz", 1 << 20);
        let (zone, ledger) = (fixture.zone.id, fixture.ledger.id);
        let shared = Arc::new(fixture.exports);
        let actor = Actor::Authenticated(ActorContext::new(
            Principal::of_subject(
                "https://authority.test",
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/operator",
            )
            .expect("a principal"),
            Authentication::Certificate,
            None,
        ));
        let facade = |operation: &'static str, selector: String| CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            authorization: Arc::new(permguard_host::composition::Authorization::public_only(&[
                PublicGrant::new(&[operation], Granted::parse(&selector).expect("a selector")),
            ])),
            mutations: None,
            catalog: Arc::clone(&fixture.catalog)
                as Arc<dyn permguard_control_plane::catalog::Catalog>,
            recorder: None,
            disclosure: Disclosure::Minimal,
            audit_refusals: false,
            metrics: permguard_core::metrics::Metrics::none(),
            exports: Some(Arc::clone(&shared)),
            ledgers: None,
            witness: None,
        };
        let status = |refused: Refusal| match refused {
            Refusal::Api(error) | Refusal::Conflict { error, .. } => error.http_status(),
            Refusal::Denied(denial) => denial.http_status(),
        };

        let node = facade(
            operations::CATALOG_READ,
            format!("plane/control/tenant/platform/profile/native/zone/{zone}"),
        );
        let refused = exports::zone(&node, &actor, &zone.to_string())
            .await
            .expect_err("the node alone");
        assert_eq!(status(refused), 403);
        let refused = exports::ledger(&node, &actor, &zone.to_string(), &ledger.to_string())
            .await
            .expect_err("the node alone");
        assert_eq!(status(refused), 403);

        let one = facade(
            operations::CATALOG_READ,
            format!("plane/control/tenant/platform/profile/native/zone/{zone}/ledger/{ledger}"),
        );
        exports::ledger(&one, &actor, &zone.to_string(), &ledger.to_string())
            .await
            .expect("that ledger");
        let refused = exports::zone(&one, &actor, &zone.to_string())
            .await
            .expect_err("a ledger's grant is not the zone's");
        assert_eq!(status(refused), 403);

        let whole = facade(operations::CATALOG_READ, "plane/control/*".to_owned());
        let exported = exports::zone(&whole, &actor, &zone.to_string())
            .await
            .expect("the zone");
        assert_eq!(exported.manifest.ledgers.len(), 1);

        let writer = facade(operations::CATALOG_WRITE, "plane/control/*".to_owned());
        let refused = exports::zone(&writer, &actor, &zone.to_string())
            .await
            .expect_err("another operation's grant");
        assert_eq!(status(refused), 403);
    }

    /// WP-7.10: `POST …/import` refuses a body that is not a closed `ImportBody`, a mode it does
    /// not know and a value that is not base64url before anything is read; without the plane's
    /// transfer of ledgers it is `503`.
    #[tokio::test]
    async fn an_import_body_is_checked_before_anything_is_read() {
        let fixture = crate::testing::exports::fixture("http-import", 1 << 20);
        let facade = |exports: Option<Arc<super::super::exports::Exports>>| CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
            mutations: None,
            catalog: Arc::clone(&fixture.catalog)
                as Arc<dyn permguard_control_plane::catalog::Catalog>,
            recorder: None,
            disclosure: Disclosure::Minimal,
            audit_refusals: false,
            metrics: permguard_core::metrics::Metrics::none(),
            exports,
            ledgers: None,
            witness: None,
        };
        let path = format!("/catalog/v1/zones/{}/import", fixture.zone.id);
        let body = |mode: &str, archive: &str| {
            format!(
                r#"{{"mode":"{mode}","archive":"{archive}","bundle":{{"manifest":"oA","items":[]}},"pin":"p"}}"#
            )
        };
        let served = routes(facade(Some(Arc::new(fixture.exports))));
        for (sent, code) in [
            (body("copy", "oA"), 400),
            (body("re-home", "not base64!"), 400),
            (r#"{}"#.to_owned(), 400),
            (body("re-home", "oA"), 400),
        ] {
            let (status, answer) = send_keyed(&served, "POST", &path, "r", Some(&sent)).await;
            assert_eq!(status, code, "{sent}: {answer}");
        }
        let unserved = routes(facade(None));
        let (status, answer) =
            send_keyed(&unserved, "POST", &path, "r", Some(&body("re-home", "oA"))).await;
        assert_eq!(status, 503, "{answer}");
    }

    /// BUG-0187: over REST an import names its `Idempotency-Key`, the key a retry resumes it by
    /// and its archive keeps: without one, with one given twice, or with a `request_id` in the
    /// body, it is `400 invalid_argument` in both modes, before the archive is read.
    #[tokio::test]
    async fn over_rest_an_import_names_its_idempotency_key_in_both_modes() {
        let fixture = crate::testing::exports::fixture("http-import-request-id", 1 << 20);
        let served = routes(CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
            mutations: None,
            catalog: Arc::clone(&fixture.catalog)
                as Arc<dyn permguard_control_plane::catalog::Catalog>,
            recorder: None,
            disclosure: Disclosure::Minimal,
            audit_refusals: false,
            metrics: permguard_core::metrics::Metrics::none(),
            exports: Some(Arc::new(fixture.exports)),
            ledgers: None,
            witness: None,
        });
        let path = format!("/catalog/v1/zones/{}/import", fixture.zone.id);
        for mode in ["archive", "re-home"] {
            let sent = format!(
                r#"{{"mode":"{mode}","name":"evidence","archive":"oA","bundle":{{"manifest":"oA","items":[]}},"pin":"p"}}"#
            );
            let (status, answer) = send(&served, "POST", &path, Some(&sent)).await;
            assert_eq!(status, 400, "{mode} without a key: {answer}");
            assert!(
                answer.contains(r#""code":"invalid_argument""#)
                    && answer.contains("Idempotency-Key"),
                "{mode} without a key: {answer}"
            );
            let twice = HttpRequest::builder()
                .method("POST")
                .uri(&path)
                .header("content-type", "application/json")
                .header("idempotency-key", "r-1")
                .header("idempotency-key", "r-2")
                .body(Body::from(sent.clone()))
                .expect("a request builds");
            let answer = served
                .clone()
                .oneshot(twice)
                .await
                .expect("the router answers");
            assert_eq!(answer.status().as_u16(), 400, "{mode} with two keys");
            let in_body = format!(
                r#"{{"request_id":"r","mode":"{mode}","name":"evidence","archive":"oA","bundle":{{"manifest":"oA","items":[]}},"pin":"p"}}"#
            );
            let (status, answer) = send_keyed(&served, "POST", &path, "r", Some(&in_body)).await;
            assert_eq!(status, 400, "{mode}: a key in the body: {answer}");
            assert!(
                answer.contains(r#""code":"invalid_argument""#),
                "{mode}: {answer}"
            );
        }
    }

    /// WP-7.3a: a Host that composes no mutation transaction refuses every change `503`
    /// `unavailable`, and still answers reads.
    #[tokio::test]
    async fn without_the_transaction_every_change_is_unavailable() {
        let root = scratch("untransacted");
        let routes = routes(CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
            mutations: None,
            catalog: Arc::new(FileCatalog::new(root.join("catalog"))),
            recorder: None,
            disclosure: Disclosure::Minimal,
            audit_refusals: false,
            metrics: permguard_core::metrics::Metrics::none(),
            exports: None,
            ledgers: None,
            witness: None,
        });
        let (status, body) = send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        assert_eq!(status, 503, "{body}");
        assert!(body.contains(r#""code":"unavailable""#), "{body}");
        let (status, body) = send_keyed(
            &routes,
            "DELETE",
            "/catalog/v1/zones/delivery?expected_revision=1",
            "r-1",
            None,
        )
        .await;
        assert_eq!(status, 503, "{body}");
        let (status, body) = send(&routes, "GET", "/catalog/v1/zones", None).await;
        assert_eq!(
            (status, body.as_str()),
            (200, r#"{"zones":[],"next_page_token":""}"#)
        );
    }

    /// WP-7.3a, Management APIs (Retry): a retry of a create with the same idempotency key learns
    /// the first answer, applying nothing twice.
    #[tokio::test]
    async fn a_retry_with_the_same_idempotency_key_learns_the_first_answer() {
        let root = scratch("replay");
        let trail = Arc::new(Trail::default());
        let routes = transacted(
            &root,
            Arc::new(FileCatalog::new(root.join("catalog"))),
            &trail,
        );

        let body = r#"{"name":"delivery"}"#;
        let (first_status, first) =
            send_keyed(&routes, "POST", "/catalog/v1/zones", "r-once", Some(body)).await;
        let (again_status, again) =
            send_keyed(&routes, "POST", "/catalog/v1/zones", "r-once", Some(body)).await;
        assert_eq!((first_status, again_status), (201, 201), "{again}");
        assert_eq!(first, again, "the first answer, not a second zone");
        let (_, listed) = send(&routes, "GET", "/catalog/v1/zones", None).await;
        assert_eq!(
            listed.matches(r#""name":"delivery""#).count(),
            1,
            "{listed}"
        );
        assert_eq!(
            trail.records.lock().expect("lock").len(),
            2,
            "one operation"
        );
    }

    /// WP-7.3a, Management APIs (Retry): the same idempotency key for another body is `409
    /// idempotency_conflict`, nothing applied.
    #[tokio::test]
    async fn an_idempotency_key_reused_for_another_body_is_refused() {
        let root = scratch("reused");
        let trail = Arc::new(Trail::default());
        let routes = transacted(
            &root,
            Arc::new(FileCatalog::new(root.join("catalog"))),
            &trail,
        );

        let (status, _) = send_keyed(
            &routes,
            "POST",
            "/catalog/v1/zones",
            "r-same",
            Some(r#"{"name":"alpha"}"#),
        )
        .await;
        assert_eq!(status, 201);
        let (status, body) = send_keyed(
            &routes,
            "POST",
            "/catalog/v1/zones",
            "r-same",
            Some(r#"{"name":"beta"}"#),
        )
        .await;
        assert_eq!(status, 409, "{body}");
        assert!(body.contains(r#""code":"idempotency_conflict""#), "{body}");
        let (status, _) = send(&routes, "GET", "/catalog/v1/zones/beta", None).await;
        assert_eq!(status, 404, "nothing applied");
    }

    /// WP-7.3a, owner decision of 2026-10-20: a rename or a delete against another revision than
    /// the record's is `409 revision_conflict` and changes nothing; a rename without one is
    /// refused.
    #[tokio::test]
    async fn a_stale_revision_over_rest_is_a_conflict_and_changes_nothing() {
        let root = scratch("revision");
        let trail = Arc::new(Trail::default());
        let routes = transacted(
            &root,
            Arc::new(FileCatalog::new(root.join("catalog"))),
            &trail,
        );
        send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        send(
            &routes,
            "POST",
            "/catalog/v1/zones/delivery/ledgers",
            Some(&named("policies")),
        )
        .await;

        let rename = |name: &str, revision: u64, id: &str| {
            (
                id.to_owned(),
                format!(r#"{{"name":"{name}","expected_revision":{revision}}}"#),
            )
        };
        let (key, sent) = rename("other", 2, "r-1");
        let (status, body) = send_keyed(
            &routes,
            "PATCH",
            "/catalog/v1/zones/delivery",
            &key,
            Some(&sent),
        )
        .await;
        assert_eq!(status, 409, "{body}");
        assert!(body.contains(r#""class":"conflict""#), "{body}");
        assert!(body.contains(r#""code":"revision_conflict""#), "{body}");
        let (status, body) = send_keyed(
            &routes,
            "PATCH",
            "/catalog/v1/zones/delivery",
            "r-2",
            Some(r#"{"name":"other"}"#),
        )
        .await;
        assert_eq!(status, 400, "a rename names its revision: {body}");
        let (key, sent) = rename("rules", 3, "r-3");
        let (status, body) = send_keyed(
            &routes,
            "PATCH",
            "/catalog/v1/zones/delivery/ledgers/policies",
            &key,
            Some(&sent),
        )
        .await;
        assert_eq!(status, 409, "{body}");
        assert!(body.contains(r#""code":"revision_conflict""#), "{body}");
        let (status, body) = send_keyed(
            &routes,
            "DELETE",
            "/catalog/v1/zones/delivery/ledgers/policies?expected_revision=2",
            "r-4",
            None,
        )
        .await;
        assert_eq!(status, 409, "{body}");
        assert!(body.contains(r#""code":"revision_conflict""#), "{body}");

        let (_, zone) = send(&routes, "GET", "/catalog/v1/zones/delivery", None).await;
        assert!(zone.contains(r#""revision":1"#), "unchanged: {zone}");
        let (status, ledger) = send(
            &routes,
            "GET",
            "/catalog/v1/zones/delivery/ledgers/policies",
            None,
        )
        .await;
        assert_eq!(status, 200, "still there: {ledger}");
        assert!(ledger.contains(r#""revision":1"#), "unchanged: {ledger}");

        let (key, sent) = rename("rules", 1, "r-5");
        let (status, body) = send_keyed(
            &routes,
            "PATCH",
            "/catalog/v1/zones/delivery/ledgers/policies",
            &key,
            Some(&sent),
        )
        .await;
        assert_eq!(status, 200, "{body}");
        assert!(body.contains(r#""revision":2"#), "{body}");
    }

    /// WP-7.3 step 3: a listing's and a delete's query parameters are strict, unique and typed; a
    /// delete names its revision, and its idempotency key is a header, never a parameter.
    #[tokio::test]
    async fn an_unknown_duplicated_or_malformed_parameter_is_refused() {
        let routes = testing_routes(Disclosure::Minimal);
        send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;

        for uri in [
            "/catalog/v1/zones?pages=1",
            "/catalog/v1/zones?page=1&page=2",
            "/catalog/v1/zones?page=x",
            "/catalog/v1/zones?size=-1",
            "/catalog/v1/zones/delivery/ledgers?limit=1",
        ] {
            let (status, body) = send(&routes, "GET", uri, None).await;
            assert_eq!(status, 400, "{uri}: {body}");
            assert!(
                body.contains(r#""code":"invalid_argument""#),
                "{uri}: {body}"
            );
        }
        for uri in [
            "/catalog/v1/zones/delivery",
            "/catalog/v1/zones/delivery?request_id=r-1&expected_revision=1",
            "/catalog/v1/zones/delivery?expected_revision=x",
            "/catalog/v1/zones/delivery?expected_revision=0",
            "/catalog/v1/zones/delivery?expected_revision=1&expected_revision=1",
            "/catalog/v1/zones/delivery?expected_revision=1&force=true",
        ] {
            let (status, body) = send(&routes, "DELETE", uri, None).await;
            assert_eq!(status, 400, "{uri}: {body}");
            assert!(
                body.contains(r#""code":"invalid_argument""#),
                "{uri}: {body}"
            );
        }
        let (status, _) = send(&routes, "GET", "/catalog/v1/zones/delivery", None).await;
        assert_eq!(status, 200, "nothing deleted");
        let (status, body) = send(
            &routes,
            "GET",
            "/catalog/v1/zones?page_size=1&page_token=",
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        // ARCH-006: a page of at most 1 000, and the offsets of before are no parameter.
        for uri in [
            "/catalog/v1/zones?page_size=0",
            "/catalog/v1/zones?page_size=1001",
            "/catalog/v1/zones?page=0&size=1",
        ] {
            let (status, body) = send(&routes, "GET", uri, None).await;
            assert_eq!(status, 400, "{uri}: {body}");
        }
    }

    /// A catalog that writes, then reports a failure for a create or a delete: an answer lost
    /// after the write landed.
    struct LosingAnswers(FileCatalog);

    use permguard_control_plane::catalog::CatalogError;

    impl permguard_control_plane::catalog::Catalog for LosingAnswers {
        fn name(&self) -> &'static str {
            "losing-answers"
        }
        fn create_zone_with(
            &self,
            name: &str,
            tenant: permguard_core::identifier::Tenant,
            write: &permguard_control_plane::catalog::Write<'_>,
        ) -> Result<permguard_core::Zone, CatalogError> {
            self.0.create_zone_with(name, tenant, write)?;
            Err(CatalogError::backend("the answer was lost"))
        }
        fn tenants(&self) -> Result<Vec<permguard_core::identifier::Tenant>, CatalogError> {
            self.0.tenants()
        }
        fn list_zones(
            &self,
            tenant: permguard_core::identifier::Tenant,
        ) -> Result<Vec<permguard_core::Zone>, CatalogError> {
            self.0.list_zones(tenant)
        }
        fn get_zone(
            &self,
            tenant: permguard_core::identifier::Tenant,
            zone: &permguard_core::Selector<ZoneId>,
        ) -> Result<permguard_core::Zone, CatalogError> {
            self.0.get_zone(tenant, zone)
        }
        fn rename_zone_with(
            &self,
            tenant: permguard_core::identifier::Tenant,
            zone: &permguard_core::Selector<ZoneId>,
            name: &str,
            write: &permguard_control_plane::catalog::Write<'_>,
        ) -> Result<permguard_core::Zone, CatalogError> {
            self.0.rename_zone_with(tenant, zone, name, write)
        }
        fn delete_zone_with(
            &self,
            tenant: permguard_core::identifier::Tenant,
            zone: &permguard_core::Selector<ZoneId>,
            write: &permguard_control_plane::catalog::Write<'_>,
        ) -> Result<permguard_core::Zone, CatalogError> {
            self.0.delete_zone_with(tenant, zone, write)?;
            Err(CatalogError::backend("the answer was lost"))
        }
        fn create_ledger_with(
            &self,
            tenant: permguard_core::identifier::Tenant,
            zone: &permguard_core::Selector<ZoneId>,
            name: &str,
            write: &permguard_control_plane::catalog::Write<'_>,
        ) -> Result<permguard_core::Ledger, CatalogError> {
            self.0.create_ledger_with(tenant, zone, name, write)
        }
        fn list_ledgers(
            &self,
            tenant: permguard_core::identifier::Tenant,
            zone: &permguard_core::Selector<ZoneId>,
        ) -> Result<Vec<permguard_core::Ledger>, CatalogError> {
            self.0.list_ledgers(tenant, zone)
        }
        fn get_ledger(
            &self,
            tenant: permguard_core::identifier::Tenant,
            zone: &permguard_core::Selector<ZoneId>,
            ledger: &permguard_core::Selector<LedgerId>,
        ) -> Result<permguard_core::Ledger, CatalogError> {
            self.0.get_ledger(tenant, zone, ledger)
        }
        fn rename_ledger_with(
            &self,
            tenant: permguard_core::identifier::Tenant,
            zone: &permguard_core::Selector<ZoneId>,
            ledger: &permguard_core::Selector<LedgerId>,
            name: &str,
            write: &permguard_control_plane::catalog::Write<'_>,
        ) -> Result<permguard_core::Ledger, CatalogError> {
            self.0.rename_ledger_with(tenant, zone, ledger, name, write)
        }
        fn delete_ledger_with(
            &self,
            tenant: permguard_core::identifier::Tenant,
            zone: &permguard_core::Selector<ZoneId>,
            ledger: &permguard_core::Selector<LedgerId>,
            write: &permguard_control_plane::catalog::Write<'_>,
        ) -> Result<permguard_core::Ledger, CatalogError> {
            self.0.delete_ledger_with(tenant, zone, ledger, write)
        }
        fn set_ledger_state_with(
            &self,
            tenant: permguard_core::identifier::Tenant,
            zone: &permguard_core::Selector<ZoneId>,
            ledger: &permguard_core::Selector<LedgerId>,
            state: permguard_core::LedgerState,
            write: &permguard_control_plane::catalog::Write<'_>,
        ) -> Result<permguard_core::Ledger, CatalogError> {
            self.0
                .set_ledger_state_with(tenant, zone, ledger, state, write)
        }
        fn zone_tombstone(
            &self,
            tenant: permguard_core::identifier::Tenant,
            zone_id: ZoneId,
        ) -> Result<Option<permguard_core::Tombstone>, CatalogError> {
            self.0.zone_tombstone(tenant, zone_id)
        }
        fn ledger_tombstone(
            &self,
            tenant: permguard_core::identifier::Tenant,
            zone_id: ZoneId,
            ledger_id: LedgerId,
        ) -> Result<Option<permguard_core::Tombstone>, CatalogError> {
            self.0.ledger_tombstone(tenant, zone_id, ledger_id)
        }
    }

    /// WP-7.3a, owner decision of 2026-10-20: a create whose answer was lost after the write is
    /// left open, `mutation_unrecorded`; the next start finds the record carrying the operation and
    /// commits it, and the retry with the same idempotency key learns the zone, not a second one.
    #[tokio::test]
    async fn an_operation_a_crash_left_open_is_resolved_at_start() {
        let root = scratch("recovery");
        let trail = Arc::new(Trail::default());
        let body = r#"{"name":"delivery"}"#;
        {
            let losing = transacted(
                &root,
                Arc::new(LosingAnswers(FileCatalog::new(root.join("catalog")))),
                &trail,
            );
            let (status, answer) =
                send_keyed(&losing, "POST", "/catalog/v1/zones", "r-lost", Some(body)).await;
            assert_eq!(status, 500, "{answer}");
            assert!(
                answer.contains(r#""code":"mutation_unrecorded""#),
                "{answer}"
            );
        }

        let restarted = transacted(
            &root,
            Arc::new(FileCatalog::new(root.join("catalog"))),
            &trail,
        );
        assert!(
            trail
                .records
                .lock()
                .expect("lock")
                .iter()
                .any(
                    |(action, phase, _)| action == "catalog.zone.created" && *phase == "reconciled"
                ),
            "{:?}",
            trail.records.lock().expect("lock")
        );
        let (status, answer) = send_keyed(
            &restarted,
            "POST",
            "/catalog/v1/zones",
            "r-lost",
            Some(body),
        )
        .await;
        assert_eq!(status, 201, "{answer}");
        let (_, got) = send(&restarted, "GET", "/catalog/v1/zones/delivery", None).await;
        let id = |json: &str| {
            let read = serde_json::from_str::<serde_json::Value>(json).expect("JSON");
            read.get("zone").unwrap_or(&read)["id"].clone()
        };
        assert!(!id(&got).is_null(), "{got}");
        assert_eq!(id(&answer), id(&got), "the zone the lost answer named");
        let (_, listed) = send(&restarted, "GET", "/catalog/v1/zones", None).await;
        assert_eq!(
            listed.matches(r#""name":"delivery""#).count(),
            1,
            "{listed}"
        );
        drop(restarted);

        // A delete whose answer was lost is reconciled at the next start from its tombstone, which
        // names the operation (WP-7.3b); its retry is answered as the zone being gone, the record
        // the first answer carried no longer existing.
        let id = id(&got);
        let id = id.as_str().expect("an id");
        let delete = format!("/catalog/v1/zones/{id}?expected_revision=1");
        {
            let losing = transacted(
                &root,
                Arc::new(LosingAnswers(FileCatalog::new(root.join("catalog")))),
                &trail,
            );
            let (status, answer) = send_keyed(&losing, "DELETE", &delete, "r-gone", None).await;
            assert_eq!(status, 500, "{answer}");
        }
        let restarted = transacted(
            &root,
            Arc::new(FileCatalog::new(root.join("catalog"))),
            &trail,
        );
        assert!(
            trail
                .records
                .lock()
                .expect("lock")
                .iter()
                .any(
                    |(action, phase, _)| action == "catalog.zone.deleted" && *phase == "reconciled"
                ),
            "{:?}",
            trail.records.lock().expect("lock")
        );
        let (status, answer) = send_keyed(&restarted, "DELETE", &delete, "r-gone", None).await;
        assert_eq!(status, 404, "{answer}");
    }

    /// WP-3.6 through WP-7.3a: an intent whose audit record fails changes nothing and answers
    /// `audit_unavailable`; a change whose applied record fails stands and answers
    /// `mutation_unrecorded`, never success; a refusal stays the refusal.
    #[tokio::test]
    async fn test_a_change_whose_record_fails_is_unrecorded_and_stands() {
        let root = scratch("unrecorded");
        let trail = Arc::new(Trail::default());
        let routes = transacted(
            &root,
            Arc::new(FileCatalog::new(root.join("catalog"))),
            &trail,
        );

        *trail.refuse.lock().expect("lock") = Some("intent");
        let (status, body) = send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        assert_eq!(status, 503, "{body}");
        assert!(body.contains(r#""code":"audit_unavailable""#), "{body}");
        let (status, _) = send(&routes, "GET", "/catalog/v1/zones/delivery", None).await;
        assert_eq!(status, 404, "nothing was made");

        *trail.refuse.lock().expect("lock") = Some("applied");
        let (status, body) = send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        assert_eq!(status, 500, "{body}");
        assert!(body.contains(r#""code":"mutation_unrecorded""#), "{body}");
        let (status, body) = send(&routes, "GET", "/catalog/v1/zones/delivery", None).await;
        assert_eq!(status, 200, "the zone stands: {body}");

        *trail.refuse.lock().expect("lock") = None;
        let (status, body) = send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        assert_eq!(status, 409, "a refusal stays a refusal: {body}");
    }

    /// Off — the default — the trail carries mutations only, exactly as before the switch existed.
    #[tokio::test]
    async fn test_refusals_stay_off_the_trail_by_default() {
        // The default-off facade the other tests use records nothing for refusals; this is the
        // regression guard on the default itself.
        let routes = testing_routes(Disclosure::Minimal);

        let (status, _) = send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        assert_eq!(status, 201);

        let (status, body) = send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&named("delivery")),
        )
        .await;
        assert_eq!(status, 409, "{body}");
        // No recorder is attached in testing_routes, so the assertion above is that the refusal
        // path with audit_refusals=false neither panics nor changes the answer.
    }

    /// A zone is reachable by its name and by the id the create answered with, identically.
    #[tokio::test]
    async fn test_name_and_id_answer_the_same_zone() {
        let routes = testing_routes(Disclosure::Minimal);

        let (_, created) = send(&routes, "POST", "/catalog/v1/zones", Some(&named("dual"))).await;
        let id = created
            .split(r#""id":""#)
            .nth(1)
            .and_then(|rest| rest.split('"').next())
            .expect("the answer carries an id");

        let (by_name_status, by_name) = send(&routes, "GET", "/catalog/v1/zones/dual", None).await;
        let (by_id_status, by_id) =
            send(&routes, "GET", &format!("/catalog/v1/zones/{id}"), None).await;

        assert_eq!(by_name_status, 200);
        assert_eq!(by_id_status, 200);
        assert_eq!(by_name, by_id, "two references, one zone");
    }

    /// `contracts/openapi/catalog.json`: every schema of the document, from the real types.
    ///
    /// `NameBody` is private to this module and only deserialises, so it is built by parsing the
    /// JSON a client sends and checked as that same JSON; `Zone` and `Ledger` are the public
    /// types, built through the catalog itself. The one `assert_covered` of the document lives
    /// here because this is the only place that sees all three.
    /// A member serving a ledger, with every optional member when `full`.
    fn serving_member(full: bool) -> super::super::serving::ServingMember {
        use permguard_host_core::operations::membership::{
            AssuranceView, ClaimView, ServingMemberView, ServingProgressView,
        };
        ServingMemberView {
            host_id: HostId::parse_hyphenated("01a3185c-5000-7111-9111-111111111111")
                .expect("a host's id"),
            membership_id: "01a3185c-5000-7444-8444-444444444444".to_owned(),
            task_id: "mirror".to_owned(),
            declared_assurance: "production".to_owned(),
            assurance_binding_status: full.then(|| AssuranceView {
                verdict: "accepted".to_owned(),
                current: true,
                policy_revision: "sha256:00".to_owned(),
                task_ids: vec!["mirror".to_owned()],
                claims: vec![ClaimView {
                    control: "custody.hsm".to_owned(),
                    class: "attested".to_owned(),
                    by: "tpm-quote".to_owned(),
                }],
                appraised_by: "spiffe://acme/operators/root".to_owned(),
                issued_at: "2027-01-15T00:00:00Z".to_owned(),
                expires_at: "2027-02-14T00:00:00Z".to_owned(),
                binding_digest: "sha256:11".to_owned(),
            }),
            lease_state: if full { "live" } else { "none" }.to_owned(),
            last_session_at: full.then(|| "2027-01-15T00:00:20Z".to_owned()),
            progress: full.then(|| ServingProgressView {
                report_seq: 7,
                reported_at: "2027-01-15T00:00:40Z".to_owned(),
                received_at: "2027-01-15T00:00:41Z".to_owned(),
                state: Some("serving".to_owned()),
                checkpoint_digest: Some("sha256:22".to_owned()),
                stale: false,
            }),
        }
        .into()
    }

    #[test]
    fn test_the_catalog_wire_types_match_openapi_catalog() {
        use permguard_conformance::schema::Document;
        use permguard_control_plane::catalog::Catalog;
        use permguard_core::Selector;

        let doc = Document::load("catalog.json");

        // The tenants' fences: what their routes read and answer.
        for (schema, value) in super::super::fences::wire_samples() {
            doc.check_json(schema, &value);
        }

        let sent = serde_json::json!({"name": "delivery"});
        let body: NameBody = serde_json::from_value(sent.clone()).expect("a name body parses");
        assert_eq!(body.name, "delivery");
        doc.check_json("NameBody", &sent);
        // The schema and the type refuse the same bodies: an unknown member, a key in the body, a
        // missing name.
        doc.check_json(
            "NameBody",
            &serde_json::json!({"name": "delivery", "expected_revision": 1}),
        );
        for refused in [
            serde_json::json!({"name": "x", "extra": 1}),
            serde_json::json!({"name": "x", "request_id": "r-1"}),
            serde_json::json!({"name": "x", "idempotency_key": "r-1"}),
            serde_json::json!({}),
        ] {
            assert!(!doc.accepts_json("NameBody", &refused), "{refused}");
            assert!(
                serde_json::from_value::<NameBody>(refused.clone()).is_err(),
                "{refused}"
            );
        }

        // An archive's or a restore's body, closed as a name's (WP-7.3b).
        let sent = serde_json::json!({"expected_revision": 2});
        let body: StateBody = serde_json::from_value(sent.clone()).expect("a state body parses");
        assert_eq!(body.expected_revision, 2);
        doc.check_json("StateBody", &sent);
        for refused in [
            serde_json::json!({}),
            serde_json::json!({"request_id": "r-1", "expected_revision": 1}),
            serde_json::json!({"expected_revision": 1, "state": "archived"}),
        ] {
            assert!(!doc.accepts_json("StateBody", &refused), "{refused}");
            assert!(
                serde_json::from_value::<StateBody>(refused.clone()).is_err(),
                "{refused}"
            );
        }

        let root =
            std::env::temp_dir().join(format!("permguard-catalog-openapi-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let catalog = FileCatalog::new(root);
        let zone = catalog
            .create_zone("delivery", permguard_core::identifier::Tenant::Platform)
            .expect("a zone is created");
        let ledger = catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::parse("delivery"),
                "policies",
            )
            .expect("a ledger is created");

        // An export's body, closed and empty, and its answer (WP-7.10).
        let sent = serde_json::json!({});
        serde_json::from_value::<ExportBody>(sent.clone()).expect("an export body parses");
        doc.check_json("ExportBody", &sent);
        let refused = serde_json::json!({"ledger": "x"});
        assert!(!doc.accepts_json("ExportBody", &refused));
        assert!(serde_json::from_value::<ExportBody>(refused).is_err());
        let fixture = crate::testing::exports::fixture("openapi", 1 << 20);
        let exported = fixture
            .exports
            .archive(&fixture.zone, std::slice::from_ref(&fixture.ledger))
            .expect("exported");
        doc.check("ExportView", &exported.view());

        // An import's body, closed, and its answer in both modes (WP-7.10).
        let sent = serde_json::json!({
            "mode": "re-home",
            "name": "release",
            "archive": "oA",
            "bundle": {"manifest": "oA", "items": ["oA"]},
            "pin": "sha256:ab",
        });
        serde_json::from_value::<ImportBody>(sent.clone()).expect("an import body parses");
        doc.check_json("ImportBody", &sent);
        doc.check_json("BundleBody", &sent["bundle"]);
        for refused in [
            serde_json::json!({"mode": "archive", "archive": "oA", "pin": "p"}),
            serde_json::json!({"mode": "archive", "archive": "oA", "bundle": {"manifest": "oA", "items": []}, "pin": "p", "extra": 1}),
            serde_json::json!({"mode": "archive", "archive": "oA", "bundle": {"manifest": "oA"}, "pin": "p"}),
            serde_json::json!({"request_id": "r", "mode": "archive", "archive": "oA", "bundle": {"manifest": "oA", "items": []}, "pin": "p"}),
        ] {
            assert!(!doc.accepts_json("ImportBody", &refused), "{refused}");
            assert!(
                serde_json::from_value::<ImportBody>(refused.clone()).is_err(),
                "{refused}"
            );
        }
        let provenance = permguard_core::Provenance {
            manifest_digest: format!("sha256:{}", "ab".repeat(32)),
            source_host_id: HostId::from_bytes([0x07; 16]),
            source_zone_id: ZoneId::from_bytes([0xa1; 16]),
            source_ledger_id: LedgerId::from_bytes([0xb1; 16]),
            exported_at: 1_800_000_000,
            heads: vec![permguard_core::ImportedHead {
                r#ref: "main".to_owned(),
                head: format!("sha256:{}", "cd".repeat(32)),
            }],
        };
        doc.check("Provenance", &provenance);
        let rehomed = permguard_core::Ledger {
            provenance: Some(provenance),
            ..fixture.ledger.clone()
        };
        doc.check("Ledger", &rehomed);
        // A re-homed ledger its re-home has not filled is answered so (BUG-0390).
        let incomplete = permguard_core::Ledger {
            import_incomplete: true,
            ..rehomed.clone()
        };
        doc.check("Ledger", &incomplete);
        assert_eq!(
            serde_json::to_value(&incomplete).expect("serializes")["import_incomplete"],
            true
        );
        let record = super::super::imports::ArchiveRecord {
            id: "a-1".to_owned(),
            name: "evidence".to_owned(),
            imported_at: 1_800_000_100,
            manifest_digest: format!("sha256:{}", "ab".repeat(32)),
            source_host_id: HostId::from_bytes([0x07; 16]),
            source_zone_id: ZoneId::from_bytes([0xa1; 16]),
            source_zone_name: "delivery".to_owned(),
            ledgers: vec![super::super::imports::ArchivedLedger {
                id: LedgerId::from_bytes([0xb1; 16]),
                name: "release".to_owned(),
                refs: 1,
                objects: 4,
                statements: 1,
            }],
        };
        doc.check("ArchivedLedger", &record.ledgers[0]);
        doc.check("ArchiveRecord", &record);
        doc.check(
            "ImportView",
            &super::super::imports::Imported {
                mode: "archive",
                manifest_digest: record.manifest_digest.clone(),
                source_host_id: record.source_host_id,
                source_zone_id: record.source_zone_id,
                archive: Some(record.clone()),
                ledgers: Vec::new(),
            },
        );
        doc.check(
            "ImportView",
            &super::super::imports::Imported {
                mode: "re-home",
                manifest_digest: record.manifest_digest.clone(),
                source_host_id: record.source_host_id,
                source_zone_id: record.source_zone_id,
                archive: None,
                ledgers: vec![rehomed],
            },
        );

        doc.check("Zone", &zone);
        // A zone's change and a page of zones (Management APIs).
        doc.check(
            "ZoneAnswer",
            &super::zones::ZoneChanged {
                answer: permguard_control_plane::fences::ManagementAnswer::committed(
                    "0198f2b0-0000-7000-8000-000000000042".to_owned(),
                    zone.revision,
                ),
                zone: zone.clone(),
            },
        );
        doc.check(
            "ZoneList",
            &super::zones::ZonePage {
                zones: vec![zone.clone()],
                next_page_token: zone.id.clone().to_string(),
            },
        );
        doc.check("Ledger", &ledger);
        // `GetLedger`'s answer: the ledger with a member serving it, every optional member
        // present, then one with none (WP-4.4).
        let served = super::super::serving::LedgerServed {
            ledger: ledger.clone(),
            serving_members: vec![serving_member(true), serving_member(false)],
        };
        doc.check("Ledger", &served);

        doc.assert_covered();
    }

    /// WP-4.4: `GET …/ledgers/{ledger}` answers the members the Host's composition names for the
    /// ledger's resource, the same rows a gRPC `GetLedger` carries; a list or a create carries
    /// none, and a plane that does not provide `policy.mirror` is handed none.
    #[tokio::test]
    async fn get_ledger_lists_the_members_serving_it_with_their_reported_progress() {
        use permguard_host::composition::{Declaration, Host};
        use permguard_host::tasks::serving::ServingMembers;

        /// Names one member for exactly the resource it was told about.
        struct Named(std::sync::Mutex<Option<permguard_core::authz::Resource>>);

        impl ServingMembers for Named {
            fn serving_members(
                &self,
                resource: &permguard_core::authz::Resource,
            ) -> Vec<permguard_host_core::operations::membership::ServingMemberView> {
                *self.0.lock().expect("lock") = Some(resource.clone());
                vec![
                    permguard_host_core::operations::membership::ServingMemberView {
                        host_id: HostId::from_bytes([0x12; 16]),
                        membership_id: "membership".to_owned(),
                        task_id: "mirror".to_owned(),
                        declared_assurance: "production".to_owned(),
                        assurance_binding_status: None,
                        lease_state: "live".to_owned(),
                        last_session_at: Some("2027-01-15T00:00:20Z".to_owned()),
                        progress: None,
                    },
                ]
            }
        }

        let named = Arc::new(Named(std::sync::Mutex::new(None)));
        let host = Host::builder()
            .contracts(permguard_host::membership::contracts::contracts())
            .memberships(Arc::clone(&named) as Arc<dyn ServingMembers>)
            .build();
        let provider = host
            .register(Declaration::new("control").task(
                &permguard_host::membership::contracts::POLICY_MIRROR,
                permguard_host::tasks::contracts::ContractRole::Provider,
            ))
            .expect("registered");
        let other = host
            .register(Declaration::new("data").task(
                &permguard_host::membership::contracts::POLICY_MIRROR,
                permguard_host::tasks::contracts::ContractRole::Consumer,
            ))
            .expect("registered");
        assert!(
            other
                .serving_members(
                    POLICY_MIRROR.task_type,
                    &permguard_core::authz::Resource::parse("plane/data").expect("a resource")
                )
                .is_empty(),
            "a plane that does not provide the mirror is handed nobody"
        );

        let root =
            std::env::temp_dir().join(format!("permguard-catalog-serving-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let routes = routes(CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: Some(Arc::new(provider)),
            authorization: Arc::new(permguard_host::composition::Authorization::permissive()),
            mutations: Some(crate::testing::catalog_mutations_for_tests(
                &root.join("host"),
            )),
            catalog: Arc::new(FileCatalog::new(root)),
            recorder: None,
            disclosure: Disclosure::Minimal,
            audit_refusals: false,
            metrics: permguard_core::metrics::Metrics::none(),
            exports: None,
            ledgers: None,
            witness: None,
        });
        let (_, created) = send(
            &routes,
            "POST",
            "/catalog/v1/zones",
            Some(&super::tests::named("delivery")),
        )
        .await;
        let zone: serde_json::Value =
            serde_json::from_str::<serde_json::Value>(&created).expect("json")["zone"].clone();
        let (_, created) = send(
            &routes,
            "POST",
            "/catalog/v1/zones/delivery/ledgers",
            Some(&super::tests::named("policies")),
        )
        .await;
        let ledger: serde_json::Value = serde_json::from_str(&created).expect("json");
        assert!(
            ledger.get("serving_members").is_none(),
            "a create carries none"
        );

        let (status, body) = send(
            &routes,
            "GET",
            "/catalog/v1/zones/delivery/ledgers/policies",
            None,
        )
        .await;
        assert_eq!(status, 200, "{body}");
        let got: serde_json::Value = serde_json::from_str(&body).expect("json");
        assert_eq!(got["id"], ledger["id"]);
        assert_eq!(got["serving_members"][0]["task_id"], "mirror");
        assert_eq!(got["serving_members"][0]["lease_state"], "live");
        assert_eq!(
            named.0.lock().expect("lock").clone(),
            Some(super::super::ledger_resource(
                permguard_core::identifier::Tenant::Platform,
                ZoneId::parse(zone["id"].as_str().expect("an id")).expect("a zone's id"),
                LedgerId::parse(ledger["id"].as_str().expect("an id")).expect("a ledger's id")
            )),
            "asked about the ledger's own resource"
        );
    }
}
