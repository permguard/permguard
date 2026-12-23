// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The REST binding of the Authority Plane: `/authority/v1/…` and its metadata, each route one
//! call into the facade.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use serde::de::DeserializeOwned;

use permguard_authority_contract::status::StatusListIds;
use permguard_authority_contract::token::TokenAnswer;
use permguard_core::{ApiError, Disclosure, ErrorClass, codes};
use permguard_transport::{ActorOf, Idempotent};
use zeroize::Zeroizing;

use crate::authority::{
    ApplySources, Authority, DpopProof, Refusal, ReportKeys, RevokeHost, RevokeToken, SourceAction,
    TokenRefusal, TokenRequest, WriteSource,
};
use crate::wire;

/// The token endpoint's path: where `Authorization: Basic` is the client's own credential.
pub const TOKEN_PATH: &str = "/authority/v1/token";
/// The key sets every verifier fetches.
pub const KEYS_PATH: &str = "/authority/v1/keys";
/// The published Identity Sources every Host fetches.
pub const IDENTITY_SOURCES_PATH: &str = permguard_authority_contract::published::PATH;
/// The index of the status lists; each list is under it.
pub const STATUS_LISTS_PATH: &str = "/authority/v1/status-lists";
/// The Identity Sources, `AttestationService`'s REST side: of the tenant `?tenant=` names.
pub const ATTESTATIONS_PATH: &str = "/authority/v1/attestations";
/// The plans of the changes under `operations.dual_control`, `PlanService`'s REST side.
pub const PLANS_PATH: &str = "/authority/v1/plans";
/// The Hosts revoked and the keys denied, `RevocationService`'s REST side.
pub const REVOCATIONS_PATH: &str = "/authority/v1/revocations";
/// The request header of a DPoP proof (RFC 9449, section 4.1).
const DPOP: &str = "dpop";
/// The most bytes a token request's form takes.
const MAX_TOKEN_FORM_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub(crate) struct Served {
    pub(crate) authority: Arc<Authority>,
    pub(crate) disclosure: Disclosure,
}

/// The routes of the Authority Plane's API.
pub(crate) fn routes(served: Served) -> Router {
    Router::new()
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route(TOKEN_PATH, post(token))
        .route(KEYS_PATH, get(keys))
        .route(IDENTITY_SOURCES_PATH, get(identity_sources))
        .route(STATUS_LISTS_PATH, get(status_lists))
        .route(&format!("{STATUS_LISTS_PATH}/{{id}}"), get(status_list))
        .route("/authority/v1/tokens", get(list_tokens))
        .route("/authority/v1/tokens/{jti}/revoke", post(revoke_token))
        .route(
            "/authority/v1/tenants/{tenant}/service-accounts/{name}/tokens",
            get(list_identity_tokens),
        )
        .route(
            ATTESTATIONS_PATH,
            get(list_identity_sources).post(create_identity_source),
        )
        .route(
            &format!("{ATTESTATIONS_PATH}:export"),
            get(export_identity_sources),
        )
        .route(
            &format!("{ATTESTATIONS_PATH}:apply"),
            post(apply_identity_sources),
        )
        .route(
            &format!("{ATTESTATIONS_PATH}/{{name}}"),
            get(get_identity_source)
                .patch(update_identity_source)
                .delete(delete_identity_source)
                .post(identity_source_action),
        )
        .route(
            &format!("{PLANS_PATH}/{{id}}"),
            get(get_plan).post(plan_action),
        )
        .route(REVOCATIONS_PATH, get(list_revocations))
        .route(&format!("{REVOCATIONS_PATH}/hosts"), post(revoke_host))
        .route(&format!("{REVOCATIONS_PATH}/keys"), post(report_keys))
        .with_state(served)
}

fn answer<T: Serialize>(
    served: &Served,
    status: StatusCode,
    result: Result<T, Refusal>,
) -> Response {
    match result {
        Ok(value) => (status, Json(value)).into_response(),
        Err(refusal) => wire::http_refusal(&refusal, served.disclosure),
    }
}

/// Reads a JSON body of the request's shape, refusing anything else as the contract's shape.
fn body<T: DeserializeOwned>(bytes: &Bytes) -> Result<T, Refusal> {
    serde_json::from_slice(bytes).map_err(|error| {
        Refusal::Api(ApiError::new(
            ErrorClass::Validation,
            codes::common::INVALID_ARGUMENT,
            format!("the body is not this request's shape: {error}"),
        ))
    })
}

/// A body that may be left out, its defaults then.
fn body_or_default<T: DeserializeOwned + Default>(bytes: &Bytes) -> Result<T, Refusal> {
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(T::default());
    }
    body(bytes)
}

/// Runs a change off the async workers: a journal write, a secret's hash.
async fn blocking<T: Send + 'static>(
    served: &Served,
    call: impl FnOnce(&Authority) -> Result<T, Refusal> + Send + 'static,
) -> Result<T, Refusal> {
    let authority = Arc::clone(&served.authority);
    tokio::task::spawn_blocking(move || call(&authority))
        .await
        .unwrap_or_else(|error| {
            Err(Refusal::Api(ApiError::new(
                ErrorClass::Internal,
                codes::common::INTERNAL,
                format!("the call did not finish: {error}"),
            )))
        })
}

/// Decodes `%XX` and `+` of a form or query member.
pub(crate) fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'+' => out.push(b' '),
            b'%' if at + 2 < bytes.len() => {
                match u8::from_str_radix(text.get(at + 1..at + 3).unwrap_or(""), 16) {
                    Ok(byte) => {
                        out.push(byte);
                        at += 2;
                    }
                    Err(_) => out.push(b'%'),
                }
            }
            byte => out.push(byte),
        }
        at += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The first value of each of `names` in `query`.
fn query_members(query: Option<&str>, names: &[&str]) -> Vec<Option<String>> {
    let mut found = vec![None; names.len()];
    for pair in query.unwrap_or_default().split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if let Some(position) = names.iter().position(|wanted| *wanted == name)
            && found[position].is_none()
        {
            found[position] = Some(percent_decode(value));
        }
    }
    found
}

fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

/// RFC 6749's error answer: `no-store`, and on a failed client proof the `Mutual-TLS` challenge,
/// since a client proves itself by its certificate and never by a secret (SEC-059).
fn token_refused(refusal: &TokenRefusal) -> Response {
    let status = StatusCode::from_u16(refusal.status()).unwrap_or(StatusCode::BAD_REQUEST);
    if let TokenRefusal::Unavailable(detail) = refusal {
        tracing::warn!(
            event.name = "authority.token_unavailable",
            component = crate::COMPONENT,
            detail = %detail,
            "the token endpoint could not answer"
        );
    }
    let mut response = no_store(
        (
            status,
            Json(serde_json::json!({
                "error": refusal.error(),
                "error_description": refusal.description(),
            })),
        )
            .into_response(),
    );
    let headers = response.headers_mut();
    if status == StatusCode::UNAUTHORIZED {
        headers.insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static(permguard_core::api::MUTUAL_TLS_CHALLENGE),
        );
    }
    if let TokenRefusal::SlowDown(seconds) = refusal
        && let Ok(value) = HeaderValue::from_str(&seconds.to_string())
    {
        headers.insert(header::RETRY_AFTER, value);
    }
    response
}

/// Whether the request authenticates its client by a header, `client_secret_basic` (RFC 6749
/// §2.3.1) or any other: Permguard holds no secret of any identity, so a client is proved by its
/// certificate and never by a header (SEC-059).
fn header_authenticated(headers: &axum::http::HeaderMap) -> bool {
    headers.contains_key(header::AUTHORIZATION)
}

/// Reads the form of a token request: each member once, an unknown one ignored as RFC 6749 asks;
/// a `client_secret`, `client_secret_post`, is `invalid_client`, since Permguard holds no secret of
/// any identity (SEC-059).
pub(crate) fn token_request(pairs: Vec<(String, String)>) -> Result<TokenRequest, TokenRefusal> {
    let mut request = TokenRequest::default();
    let mut seen = std::collections::BTreeSet::new();
    for (name, value) in pairs {
        if matches!(
            name.as_str(),
            "grant_type"
                | "client_id"
                | "scope"
                | "requested_lifetime"
                | "resource"
                | "authorization_details"
                | "client_assertion_type"
                | "client_assertion"
        ) && !seen.insert(name.clone())
        {
            return Err(TokenRefusal::InvalidRequest(format!(
                "`{name}` is given more than once"
            )));
        }
        match name.as_str() {
            "grant_type" => request.grant_type = value,
            "client_id" => request.client_id = value,
            "client_secret" => return Err(TokenRefusal::InvalidClient),
            "scope" => request.scope = Some(value),
            "resource" => request.resource = Some(value),
            "authorization_details" => request.authorization_details = Some(value),
            "client_assertion_type" => request.client_assertion_type = Some(value),
            "client_assertion" => request.client_assertion = Zeroizing::new(value),
            "requested_lifetime" => {
                request.requested_lifetime = Some(value.trim().parse().map_err(|_| {
                    TokenRefusal::InvalidRequest(
                        "`requested_lifetime` is a number of seconds".to_owned(),
                    )
                })?);
            }
            _ => {}
        }
    }
    Ok(request)
}

/// `POST /authority/v1/token`: a form, as RFC 6749 requires.
async fn token(State(served): State<Served>, request: Request) -> Response {
    let form = request
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
    if !form {
        return token_refused(&TokenRefusal::InvalidRequest(
            "the request is `application/x-www-form-urlencoded`".to_owned(),
        ));
    }
    if header_authenticated(request.headers()) {
        return token_refused(&TokenRefusal::InvalidClient);
    }
    let source = request
        .extensions()
        .get::<Arc<permguard_transport::PeerAddress>>()
        .map_or_else(|| "unknown".to_owned(), |address| address.0.to_string());
    let chain = presented(
        request
            .extensions()
            .get::<Arc<permguard_core::PeerIdentity>>(),
    );
    let dpop = match dpop_proof(
        request
            .headers()
            .get_all(DPOP)
            .iter()
            .map(HeaderValue::to_str),
        request
            .extensions()
            .get::<permguard_transport::ListenerUrl>(),
        TOKEN_PATH,
    ) {
        Ok(dpop) => dpop,
        Err(refusal) => {
            served.authority.record_refused("", &source, &refusal).await;
            return with_nonce(&served.authority, token_refused(&refusal));
        }
    };
    let proved = dpop.is_some();
    let Ok(bytes) = axum::body::to_bytes(request.into_body(), MAX_TOKEN_FORM_BYTES).await else {
        return token_refused(&TokenRefusal::InvalidRequest(format!(
            "the form is at most {MAX_TOKEN_FORM_BYTES} bytes"
        )));
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return token_refused(&TokenRefusal::InvalidRequest(
            "the form is not UTF-8".to_owned(),
        ));
    };
    let pairs = text
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (percent_decode(name), percent_decode(value))
        })
        .collect();
    let parsed = match token_request(pairs) {
        Ok(parsed) => TokenRequest {
            chain,
            dpop,
            ..parsed
        },
        Err(refusal) => {
            served.authority.record_refused("", &source, &refusal).await;
            return token_refused(&refusal);
        }
    };
    let answered = match issue(&served.authority, parsed, source).await {
        Ok(answer) => no_store((StatusCode::OK, Json(answer)).into_response()),
        Err(refusal) => token_refused(&refusal),
    };
    // Every answer to a request with a proof carries the nonce the next proof signs (RFC 9449,
    // section 8).
    if proved {
        with_nonce(&served.authority, answered)
    } else {
        answered
    }
}

/// The DPoP proof a token request carries, one at most, with the URL its `htu` must name: the
/// listener's public URL and `path`. Two proofs, one that is not text, or a listener that cannot
/// say its URL refuse the request as an invalid proof. Shared by both transports: the `DPoP` header
/// on HTTP, the `dpop` metadata on gRPC.
pub(crate) fn dpop_proof<'a, E>(
    mut proofs: impl Iterator<Item = Result<&'a str, E>>,
    listener: Option<&permguard_transport::ListenerUrl>,
    path: &str,
) -> Result<Option<DpopProof>, TokenRefusal> {
    use permguard_host::authz::dpop::{self, Refusal as Proof};
    let Some(proof) = proofs.next() else {
        return Ok(None);
    };
    let invalid = |why| Err(TokenRefusal::Dpop(Proof::Invalid(why)));
    if proofs.next().is_some() {
        return invalid("a request carries one DPoP proof, not several");
    }
    let Ok(proof) = proof else {
        return invalid("the DPoP proof is not text");
    };
    let Some(listener) = listener else {
        return invalid("this listener cannot say its URL, which a DPoP proof names");
    };
    Ok(Some(DpopProof {
        proof: proof.trim().to_owned(),
        url: dpop::url_of(&listener.0, path),
    }))
}

/// `response` with the token endpoint's current `DPoP-Nonce`.
fn with_nonce(authority: &Authority, mut response: Response) -> Response {
    if let Some(nonce) = authority
        .dpop_nonce()
        .and_then(|nonce| HeaderValue::from_str(&nonce).ok())
    {
        response
            .headers_mut()
            .insert(permguard_core::api::DPOP_NONCE_HEADER, nonce);
    }
    response
}

/// The chain of the client certificate the connection's TLS handshake proved the key of, on either
/// transport: the credential `tls_client_auth` verifies (RFC 8705). A certificate a proxy
/// asserted in a header is never read: behind `terminated_upstream` there is none.
pub(crate) fn presented(peer: Option<&Arc<permguard_core::PeerIdentity>>) -> Vec<Vec<u8>> {
    peer.map(|peer| peer.chain().to_vec()).unwrap_or_default()
}

/// Issues a token off the async workers, the request held to the per-source rate alone. Shared by
/// both transports.
pub(crate) async fn issue(
    authority: &Arc<Authority>,
    request: TokenRequest,
    source: String,
) -> Result<TokenAnswer, TokenRefusal> {
    let client_id = request.client_id.clone();
    let (issuing, from) = (Arc::clone(authority), source.clone());
    let answered = tokio::task::spawn_blocking(move || issuing.issue_token(&request, &from))
        .await
        .unwrap_or_else(|_| {
            Err(TokenRefusal::Unavailable(
                "the token request was cut short".to_owned(),
            ))
        });
    match answered {
        Ok(issued) => {
            authority.record_issued(&issued).await;
            Ok(issued.answer)
        }
        Err(refusal) => {
            authority
                .record_refused(&client_id, &source, &refusal)
                .await;
            Err(refusal)
        }
    }
}

async fn metadata(State(served): State<Served>) -> Response {
    (StatusCode::OK, Json(served.authority.metadata())).into_response()
}

async fn keys(State(served): State<Served>) -> Response {
    match served.authority.keys_document() {
        Ok(document) => {
            let mut response = (StatusCode::OK, Json(document)).into_response();
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=60"),
            );
            response
        }
        Err(refusal) => wire::http_refusal(&refusal, served.disclosure),
    }
}

async fn identity_sources(State(served): State<Served>) -> Response {
    // A new document reads the sources and signs: off the async workers.
    match blocking(&served, Authority::identity_sources_document).await {
        Ok(document) => {
            let mut response = (StatusCode::OK, document).into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/jwt"),
            );
            response
        }
        Err(refusal) => wire::http_refusal(&refusal, served.disclosure),
    }
}

async fn status_lists(State(served): State<Served>) -> Response {
    match served.authority.list_ids() {
        Ok(lists) => (StatusCode::OK, Json(StatusListIds { lists })).into_response(),
        Err(refusal) => wire::http_refusal(&refusal, served.disclosure),
    }
}

async fn status_list(State(served): State<Served>, Path(id): Path<String>) -> Response {
    match served.authority.list_token(&id) {
        Ok(token) => {
            let mut response = (StatusCode::OK, token).into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/statuslist+jwt"),
            );
            response
        }
        Err(refusal) => wire::http_refusal(&refusal, served.disclosure),
    }
}

async fn list_tokens(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["status", "page_size", "page_token"]);
    let result = page_size(found[1].as_deref()).and_then(|size| {
        served
            .authority
            .list_tokens(&actor, None, found[0].as_deref(), size, found[2].as_deref())
    });
    answer(&served, StatusCode::OK, result)
}

async fn list_identity_tokens(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["status", "page_size", "page_token"]);
    let result = served.authority.tenant(&tenant).and_then(|tenant| {
        served.authority.list_tokens(
            &actor,
            Some((tenant, &name)),
            found[0].as_deref(),
            page_size(found[1].as_deref())?,
            found[2].as_deref(),
        )
    });
    answer(&served, StatusCode::OK, result)
}

async fn revoke_token(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(jti): Path<String>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<RevokeToken>(&bytes) {
        Ok(mut revoke) => {
            revoke.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.revoke_token(&actor, &jti, revoke)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/revocations[?page_size=…&page_token=…]`.
async fn list_revocations(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["page_size", "page_token"]);
    let result = page_size(found[0].as_deref()).and_then(|size| {
        served
            .authority
            .list_revocations(&actor, size, found[1].as_deref())
    });
    answer(&served, StatusCode::OK, result)
}

/// `POST /authority/v1/revocations/hosts`.
async fn revoke_host(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<RevokeHost>(&bytes) {
        Ok(mut revoke) => {
            revoke.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.revoke_host(&actor, revoke)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `POST /authority/v1/revocations/keys`.
async fn report_keys(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<ReportKeys>(&bytes) {
        Ok(mut report) => {
            report.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.report_keys(&actor, report)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// The tenant `?tenant=` names: every call on the sources but `list` names one.
fn tenant_query(query: Option<&str>) -> String {
    query_members(query, &["tenant"])[0]
        .clone()
        .unwrap_or_default()
}

/// `GET /authority/v1/attestations[?tenant=…&page_size=…&page_token=…]`.
async fn list_identity_sources(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["tenant", "page_size", "page_token"]);
    let result = match found[1].as_deref().map(str::parse::<usize>).transpose() {
        Ok(size) => served.authority.list_identity_sources(
            &actor,
            found[0].as_deref(),
            size,
            found[2].as_deref(),
        ),
        Err(_) => Err(invalid_argument("`page_size` is a number")),
    };
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/attestations/{name}?tenant=…`.
async fn get_identity_source(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(name): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let tenant = tenant_query(query.as_deref());
    answer(
        &served,
        StatusCode::OK,
        served.authority.get_identity_source(&actor, &tenant, &name),
    )
}

/// `POST /authority/v1/attestations?tenant=…`.
async fn create_identity_source(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let tenant = tenant_query(query.as_deref());
    let result = match body::<WriteSource>(&bytes) {
        Ok(mut write) => {
            write.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.create_identity_source(&actor, &tenant, write)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `PATCH /authority/v1/attestations/{name}?tenant=…`.
async fn update_identity_source(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(name): Path<String>,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let tenant = tenant_query(query.as_deref());
    let result = match body::<WriteSource>(&bytes) {
        Ok(mut write) => {
            write.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.update_identity_source(&actor, &tenant, &name, write)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `DELETE /authority/v1/attestations/{name}?tenant=…`.
async fn delete_identity_source(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(name): Path<String>,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let tenant = tenant_query(query.as_deref());
    let result = match body_or_default::<SourceAction>(&bytes) {
        Ok(mut delete) => {
            delete.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.delete_identity_source(&actor, &tenant, &name, delete)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `POST /authority/v1/attestations/{name}:disable`, `:enable` and `:retire`, `?tenant=…`.
async fn identity_source_action(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(named): Path<String>,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let Some((name, action)) = named.rsplit_once(':') else {
        return wire::http_refusal(
            &invalid_argument("POST `{name}:disable`, `{name}:enable` or `{name}:retire`"),
            served.disclosure,
        );
    };
    let (name, action) = (name.to_owned(), action.to_owned());
    let tenant = tenant_query(query.as_deref());
    let change = match body_or_default::<SourceAction>(&bytes) {
        Ok(mut change) => {
            change.idempotency = idempotency;
            change
        }
        Err(refusal) => return wire::http_refusal(&refusal, served.disclosure),
    };
    let result = match action.as_str() {
        "disable" | "enable" => {
            blocking(&served, move |authority| {
                authority.set_identity_source_state(
                    &actor,
                    &tenant,
                    &name,
                    action == "enable",
                    change,
                )
            })
            .await
        }
        "retire" => {
            blocking(&served, move |authority| {
                authority.retire_identity_source(&actor, &tenant, &name, change)
            })
            .await
        }
        other => Err(invalid_argument(format!(
            "`{other}` is not an action on an Identity Source: `disable`, `enable` or `retire`"
        ))),
    };
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/attestations:export?tenant=…`.
async fn export_identity_sources(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let tenant = tenant_query(query.as_deref());
    answer(
        &served,
        StatusCode::OK,
        served.authority.export_identity_sources(&actor, &tenant),
    )
}

/// `POST /authority/v1/attestations:apply?tenant=…`.
async fn apply_identity_sources(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let tenant = tenant_query(query.as_deref());
    let result = match body::<ApplySources>(&bytes) {
        Ok(mut apply) => {
            apply.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.apply_identity_sources(&actor, &tenant, apply)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// A page size a query names, read.
fn page_size(text: Option<&str>) -> Result<Option<usize>, Refusal> {
    text.filter(|text| !text.is_empty())
        .map(str::parse::<usize>)
        .transpose()
        .map_err(|_| invalid_argument("`page_size` is a number"))
}

fn invalid_argument(message: impl Into<String>) -> Refusal {
    Refusal::Api(ApiError::new(
        ErrorClass::Validation,
        codes::common::INVALID_ARGUMENT,
        message,
    ))
}

/// `GET /authority/v1/plans/{id}`.
async fn get_plan(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
) -> Response {
    answer(
        &served,
        StatusCode::OK,
        served.authority.get_plan(&actor, &id),
    )
}

/// `POST /authority/v1/plans/{id}:approve`: the path's last segment holds the action.
async fn plan_action(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let Some(id) = id.strip_suffix(":approve").map(str::to_owned) else {
        return wire::http_refusal(&invalid_argument("POST `{id}:approve`"), served.disclosure);
    };
    let result = match body::<permguard_authority_plane::authority::ApprovePlan>(&bytes) {
        Ok(mut approve) => {
            approve.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.approve_plan(&actor, &id, approve)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-059: a form reads each member once; a client secret, `client_secret_post`, is
    /// `invalid_client`, as an `Authorization` header is, `client_secret_basic`: Permguard holds no
    /// secret of any identity, and proves a client by its certificate alone.
    #[test]
    fn a_form_reads_once_and_a_client_secret_is_refused() {
        let pairs = |items: &[(&str, &str)]| {
            items
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect::<Vec<_>>()
        };
        let attested = token_request(pairs(&[
            ("grant_type", "client_credentials"),
            (
                "client_id",
                "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
            ),
            (
                "resource",
                "permguard://acme.com/global/eu-west-1/control-plane/billing",
            ),
            ("scope", "decision.evaluate"),
        ]))
        .unwrap_or_else(|_| unreachable!("read"));
        assert_eq!(
            attested.client_id,
            "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01"
        );
        assert_eq!(attested.scope.as_deref(), Some("decision.evaluate"));
        assert_eq!(
            attested.resource.as_deref(),
            Some("permguard://acme.com/global/eu-west-1/control-plane/billing")
        );
        assert!(token_request(pairs(&[("scope", "a"), ("scope", "b")])).is_err());
        for secret in [
            pairs(&[("grant_type", "client_credentials"), ("client_secret", "x")]),
            pairs(&[
                (
                    "client_id",
                    "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
                ),
                ("client_secret", "y"),
            ]),
        ] {
            assert!(matches!(
                token_request(secret),
                Err(TokenRefusal::InvalidClient)
            ));
        }
        let mut headers = axum::http::HeaderMap::new();
        assert!(!header_authenticated(&headers));
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic YTpi"),
        );
        assert!(header_authenticated(&headers), "client_secret_basic");
        // The refusal asks for a certificate, never a password.
        let refused = token_refused(&TokenRefusal::InvalidClient);
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            refused.headers().get(header::WWW_AUTHENTICATE),
            Some(&HeaderValue::from_static(
                permguard_core::api::MUTUAL_TLS_CHALLENGE
            ))
        );
        assert_eq!(percent_decode("a%2Fb+c%zz"), "a/b c%zz");
        // A client assertion (RFC 7523, section 2.2): read once, never beside a secret.
        let asserted = token_request(pairs(&[
            ("grant_type", "client_credentials"),
            (
                "client_assertion_type",
                permguard_authority_contract::token::JWT_BEARER,
            ),
            ("client_assertion", "h.p.s"),
        ]))
        .unwrap_or_else(|_| unreachable!("read"));
        assert_eq!(asserted.client_assertion.as_str(), "h.p.s");
        assert_eq!(
            asserted.client_assertion_type.as_deref(),
            Some(permguard_authority_contract::token::JWT_BEARER)
        );
        assert!(!format!("{asserted:?}").contains("h.p.s"), "never shown");
        assert!(
            token_request(pairs(&[
                ("client_assertion", "a"),
                ("client_assertion", "b")
            ]))
            .is_err()
        );
        // A secret beside an assertion is still a secret: refused as every secret is.
        assert!(
            matches!(
                token_request(pairs(&[
                    ("client_assertion", "h.p.s"),
                    ("client_secret", "y")
                ])),
                Err(TokenRefusal::InvalidClient)
            ),
            "one proof, never a secret"
        );
    }

    /// A token request's DPoP proof: one at most, its `htu` the listener's public URL and the
    /// endpoint's path, never what the request says its host was.
    #[test]
    fn a_token_request_carries_one_dpop_proof_named_by_the_listeners_url() {
        use permguard_host::authz::dpop::Refusal as Proof;
        let listener = permguard_transport::ListenerUrl(Arc::from("https://ap.acme.com:8443/"));
        let none: [Result<&str, ()>; 0] = [];
        assert!(matches!(
            dpop_proof(none.into_iter(), Some(&listener), TOKEN_PATH),
            Ok(None)
        ));
        let one = dpop_proof(
            [Ok::<_, ()>(" a.b.c ")].into_iter(),
            Some(&listener),
            TOKEN_PATH,
        )
        .unwrap_or_else(|_| unreachable!("read"))
        .unwrap_or_else(|| unreachable!("a proof"));
        assert_eq!(one.proof, "a.b.c");
        assert_eq!(one.url, "https://ap.acme.com:8443/authority/v1/token");
        for refused in [
            dpop_proof(
                [Ok::<_, ()>("a.b.c"), Ok("d.e.f")].into_iter(),
                Some(&listener),
                TOKEN_PATH,
            ),
            dpop_proof(
                [Err::<&str, ()>(())].into_iter(),
                Some(&listener),
                TOKEN_PATH,
            ),
            dpop_proof([Ok::<_, ()>("a.b.c")].into_iter(), None, TOKEN_PATH),
        ] {
            assert!(
                matches!(refused, Err(TokenRefusal::Dpop(Proof::Invalid(_)))),
                "{refused:?}"
            );
        }
    }
}
