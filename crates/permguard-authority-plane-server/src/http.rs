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
use zeroize::Zeroizing;

use permguard_authority_contract::status::StatusListIds;
use permguard_authority_contract::token::TokenAnswer;
use permguard_core::{ApiError, Disclosure, ErrorClass, codes};
use permguard_transport::{ActorOf, Idempotent};

use crate::authority::{
    ApplyAuthorities, ApplyRights, Authority, Change, CreateAccount, CreateKey, DeleteGrant,
    DpopProof, Refusal, ReportKeys, RetireAuthority, RevokeHost, RevokeToken, SetAuthority,
    SetGrant, StateChange, TokenRefusal, TokenRequest, UpdateAccount,
};
use crate::wire;

/// The token endpoint's path: where `Authorization: Basic` is the client's own credential.
pub const TOKEN_PATH: &str = "/authority/v1/token";
/// The key sets every verifier fetches.
pub const KEYS_PATH: &str = "/authority/v1/keys";
/// The published authorities every Plane fetches.
pub const AUTHORITIES_PATH: &str = "/authority/v1/authorities";
/// The index of the status lists; each list is under it.
pub const STATUS_LISTS_PATH: &str = "/authority/v1/status-lists";
/// The trusted authorities, `AttestationService`'s REST side.
pub const ATTESTATIONS_PATH: &str = "/authority/v1/attestations";
/// The rights table, `RightsService`'s REST side.
pub const RIGHTS_PATH: &str = "/authority/v1/rights";
/// The built-in roles, `RolesService`'s REST side.
pub const ROLES_PATH: &str = "/authority/v1/roles";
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
        .route(AUTHORITIES_PATH, get(authorities))
        .route(STATUS_LISTS_PATH, get(status_lists))
        .route(&format!("{STATUS_LISTS_PATH}/{{id}}"), get(status_list))
        .route("/authority/v1/tokens", get(list_tokens))
        .route("/authority/v1/tokens/{jti}/revoke", post(revoke_token))
        .route("/authority/v1/service-accounts", get(list_accounts))
        .route(
            "/authority/v1/tenants/{tenant}/service-accounts",
            get(list_tenant_accounts).post(create_account),
        )
        .route(
            "/authority/v1/tenants/{tenant}/service-accounts/{name}",
            get(get_account)
                .patch(update_account)
                .delete(delete_account),
        )
        .route(
            "/authority/v1/tenants/{tenant}/service-accounts/{name}/suspend",
            post(suspend_account),
        )
        .route(
            "/authority/v1/tenants/{tenant}/service-accounts/{name}/resume",
            post(resume_account),
        )
        .route(
            "/authority/v1/tenants/{tenant}/service-accounts/{name}/keys",
            get(list_keys).post(create_key),
        )
        .route(
            "/authority/v1/tenants/{tenant}/service-accounts/{name}/keys/{access_key}",
            axum::routing::delete(delete_key),
        )
        .route(
            "/authority/v1/tenants/{tenant}/service-accounts/{name}/tokens",
            get(list_account_tokens),
        )
        .route(ATTESTATIONS_PATH, get(list_authorities))
        .route(
            &format!("{ATTESTATIONS_PATH}:export"),
            get(export_authorities),
        )
        .route(
            &format!("{ATTESTATIONS_PATH}:apply"),
            post(apply_authorities),
        )
        .route(
            &format!("{ATTESTATIONS_PATH}/{{id}}"),
            get(get_authority).put(set_authority).post(authority_action),
        )
        .route(RIGHTS_PATH, get(list_rights))
        .route(
            &format!("{RIGHTS_PATH}/entry"),
            get(get_rights).put(set_grant).delete(delete_grant),
        )
        .route(&format!("{RIGHTS_PATH}/explain"), get(explain_right))
        .route(&format!("{RIGHTS_PATH}/export"), get(export_rights))
        .route(&format!("{RIGHTS_PATH}/apply"), post(apply_rights))
        .route(ROLES_PATH, get(list_roles))
        .route(&format!("{ROLES_PATH}/{{role}}"), get(get_role))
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

/// RFC 6749's error answer: `no-store`, and `WWW-Authenticate: Basic` on a failed client proof.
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
            HeaderValue::from_static("Basic realm=\"permguard\""),
        );
    }
    if let TokenRefusal::SlowDown(seconds) = refusal
        && let Ok(value) = HeaderValue::from_str(&seconds.to_string())
    {
        headers.insert(header::RETRY_AFTER, value);
    }
    response
}

/// `client_secret_basic` (RFC 6749 §2.3.1): the id and secret form-encoded, then Basic.
fn basic_client(headers: &axum::http::HeaderMap) -> Result<Option<(String, String)>, ()> {
    use base64::Engine as _;
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return Ok(None);
    };
    let (scheme, encoded) = value
        .to_str()
        .ok()
        .and_then(|value| value.split_once(' '))
        .ok_or(())?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return Err(());
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .map_err(|_| ())?;
    let text = Zeroizing::new(String::from_utf8(decoded).map_err(|_| ())?);
    let (id, secret) = text.split_once(':').ok_or(())?;
    Ok(Some((percent_decode(id), percent_decode(secret))))
}

/// Reads the form of a token request: each member once, an unknown one ignored as RFC 6749 asks.
pub(crate) fn token_request(
    pairs: Vec<(String, String)>,
    basic: Option<(String, String)>,
) -> Result<TokenRequest, TokenRefusal> {
    let mut request = TokenRequest::default();
    let mut seen = std::collections::BTreeSet::new();
    for (name, value) in pairs {
        if matches!(
            name.as_str(),
            "grant_type"
                | "client_id"
                | "client_secret"
                | "scope"
                | "requested_lifetime"
                | "resource"
                | "authorization_details"
        ) && !seen.insert(name.clone())
        {
            return Err(TokenRefusal::InvalidRequest(format!(
                "`{name}` is given more than once"
            )));
        }
        match name.as_str() {
            "grant_type" => request.grant_type = value,
            "client_id" => request.client_id = value,
            "client_secret" => request.client_secret = Zeroizing::new(value),
            "scope" => request.scope = Some(value),
            "resource" => request.resource = Some(value),
            "authorization_details" => request.authorization_details = Some(value),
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
    if let Some((id, secret)) = basic {
        // One proof: the header, or the form, never both.
        if seen.contains("client_secret") {
            return Err(TokenRefusal::InvalidRequest(
                "the client authenticates once: the Authorization header or the form".to_owned(),
            ));
        }
        if seen.contains("client_id") && request.client_id != id {
            return Err(TokenRefusal::InvalidRequest(
                "`client_id` is not the header's".to_owned(),
            ));
        }
        request.client_id = id;
        request.client_secret = Zeroizing::new(secret);
        request.basic = true;
    }
    // A secret, or an attestation the connection presents: which, the endpoint decides.
    if request.client_id.is_empty() && !request.client_secret.is_empty() {
        return Err(TokenRefusal::InvalidClient);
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
    let Ok(basic) = basic_client(request.headers()) else {
        return token_refused(&TokenRefusal::InvalidClient);
    };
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
    let parsed = match token_request(pairs, basic) {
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
/// transport: the attestation `tls_client_auth` verifies (RFC 8705). A certificate a proxy
/// asserted in a header is never read: behind `terminated_upstream` there is none.
pub(crate) fn presented(peer: Option<&Arc<permguard_core::PeerIdentity>>) -> Vec<Vec<u8>> {
    peer.map(|peer| peer.chain().to_vec()).unwrap_or_default()
}

/// The place `request` takes in the bound every Argon2id verification shares: one when it carries
/// a secret key to verify, `Err` when the bound is full; none for a request that hashes nothing.
fn hashing_slot(
    hashing: &Arc<tokio::sync::Semaphore>,
    request: &TokenRequest,
) -> Result<Option<tokio::sync::OwnedSemaphorePermit>, ()> {
    if request.client_secret.is_empty() {
        return Ok(None);
    }
    Arc::clone(hashing)
        .try_acquire_owned()
        .map(Some)
        .map_err(|_| ())
}

/// Issues a token off the async workers. A request that carries a secret key is verified with
/// Argon2id within the bound every such verification shares: past it the request is answered
/// `slow_down` rather than queued. A request proved by its certificate hashes nothing, and takes
/// no part of that bound: it is held to the per-client and per-source rates alone, so a Host's
/// Planes renewing their tokens never refuse a person's or a service account's (D-WP83-8).
/// Shared by both transports.
pub(crate) async fn issue(
    authority: &Arc<Authority>,
    request: TokenRequest,
    source: String,
) -> Result<TokenAnswer, TokenRefusal> {
    let client_id = request.client_id.clone();
    let Ok(_slot) = hashing_slot(&authority.hashing, &request) else {
        let refusal = TokenRefusal::SlowDown(1);
        authority
            .record_refused(&client_id, &source, &refusal)
            .await;
        return Err(refusal);
    };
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

async fn authorities(State(served): State<Served>) -> Response {
    // A new document reads the authorities' table and signs: off the async workers.
    match blocking(&served, Authority::authorities_document).await {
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

async fn list_account_tokens(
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

/// `GET /authority/v1/service-accounts[?page_size=…&page_token=…]`.
async fn list_accounts(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["page_size", "page_token"]);
    let result = page_size(found[0].as_deref()).and_then(|size| {
        served
            .authority
            .list_accounts(&actor, size, found[1].as_deref())
    });
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/tenants/{tenant}/service-accounts[?page_size=…&page_token=…]`.
async fn list_tenant_accounts(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["page_size", "page_token"]);
    let result = served.authority.tenant(&tenant).and_then(|tenant| {
        served.authority.list_tenant_accounts(
            &actor,
            tenant,
            page_size(found[0].as_deref())?,
            found[1].as_deref(),
        )
    });
    answer(&served, StatusCode::OK, result)
}

async fn create_account(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<CreateAccount>(&bytes) {
        Ok(mut create) => {
            create.idempotency = idempotency;
            blocking(&served, move |authority| {
                let tenant = authority.tenant(&tenant)?;
                authority.create_account(&actor, tenant, create)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::CREATED, result)
}

async fn get_account(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
) -> Response {
    let result = served
        .authority
        .tenant(&tenant)
        .and_then(|tenant| served.authority.get_account(&actor, tenant, &name));
    answer(&served, StatusCode::OK, result)
}

async fn update_account(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<UpdateAccount>(&bytes) {
        Ok(mut update) => {
            update.idempotency = idempotency;
            blocking(&served, move |authority| {
                let tenant = authority.tenant(&tenant)?;
                authority.update_account(&actor, tenant, &name, update)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

async fn delete_account(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<Change>(&bytes) {
        Ok(mut change) => {
            change.idempotency = idempotency;
            blocking(&served, move |authority| {
                let tenant = authority.tenant(&tenant)?;
                authority.delete_account(&actor, tenant, &name, change)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

async fn suspend_account(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    status_change(served, actor, tenant, name, true, idempotency, bytes).await
}

async fn resume_account(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    status_change(served, actor, tenant, name, false, idempotency, bytes).await
}

async fn status_change(
    served: Served,
    actor: Arc<permguard_core::authz::Actor>,
    tenant: String,
    name: String,
    suspended: bool,
    idempotency: permguard_core::idempotency::Idempotency,
    bytes: Bytes,
) -> Response {
    let result = match body::<Change>(&bytes) {
        Ok(mut change) => {
            change.idempotency = idempotency;
            blocking(&served, move |authority| {
                let tenant = authority.tenant(&tenant)?;
                authority.set_account_status(&actor, tenant, &name, suspended, change)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/tenants/{tenant}/service-accounts/{name}/keys[?page_size=…&page_token=…]`.
async fn list_keys(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["page_size", "page_token"]);
    let result = served.authority.tenant(&tenant).and_then(|tenant| {
        served.authority.list_keys(
            &actor,
            tenant,
            &name,
            page_size(found[0].as_deref())?,
            found[1].as_deref(),
        )
    });
    answer(&served, StatusCode::OK, result)
}

async fn create_key(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<CreateKey>(&bytes) {
        Ok(mut create) => {
            create.idempotency = idempotency;
            blocking(&served, move |authority| {
                let tenant = authority.tenant(&tenant)?;
                authority.create_key(&actor, tenant, &name, create)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    match result {
        Ok(created) => no_store((StatusCode::CREATED, Json(created)).into_response()),
        Err(refusal) => wire::http_refusal(&refusal, served.disclosure),
    }
}

async fn delete_key(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name, access_key)): Path<(String, String, String)>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<Change>(&bytes) {
        Ok(mut change) => {
            change.idempotency = idempotency;
            blocking(&served, move |authority| {
                let tenant = authority.tenant(&tenant)?;
                authority.delete_key(&actor, tenant, &name, &access_key, change)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/attestations[?tenant=…&page_size=…&page_token=…]`.
async fn list_authorities(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["tenant", "page_size", "page_token"]);
    let result = match found[1].as_deref().map(str::parse::<usize>).transpose() {
        Ok(size) => served.authority.list_authorities(
            &actor,
            found[0].as_deref(),
            size,
            found[2].as_deref(),
        ),
        Err(_) => Err(invalid_argument("`page_size` is a number")),
    };
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/attestations/{id}[?tenant=…]`.
async fn get_authority(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["tenant"]);
    answer(
        &served,
        StatusCode::OK,
        served
            .authority
            .get_authority(&actor, &id, found[0].as_deref()),
    )
}

/// `PUT /authority/v1/attestations/{id}`.
async fn set_authority(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<SetAuthority>(&bytes) {
        Ok(mut set) => {
            set.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.set_authority(&actor, &id, set)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `POST /authority/v1/attestations/{id}:disable`, `:enable` and `:retire`.
async fn authority_action(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(named): Path<String>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let Some((id, action)) = named.rsplit_once(':') else {
        return wire::http_refusal(
            &invalid_argument("POST `{id}:disable`, `{id}:enable` or `{id}:retire`"),
            served.disclosure,
        );
    };
    let (id, action) = (id.to_owned(), action.to_owned());
    let result = match action.as_str() {
        "disable" | "enable" => match body::<StateChange>(&bytes) {
            Ok(mut change) => {
                change.idempotency = idempotency;
                blocking(&served, move |authority| {
                    authority.set_authority_state(&actor, &id, action == "enable", change)
                })
                .await
            }
            Err(refusal) => Err(refusal),
        },
        "retire" => match body::<RetireAuthority>(&bytes) {
            Ok(mut retire) => {
                retire.idempotency = idempotency;
                blocking(&served, move |authority| {
                    authority.retire_authority(&actor, &id, retire)
                })
                .await
            }
            Err(refusal) => Err(refusal),
        },
        other => Err(invalid_argument(format!(
            "`{other}` is not an action on an authority: `disable`, `enable` or `retire`"
        ))),
    };
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/attestations:export[?tenant=…]`.
async fn export_authorities(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["tenant"]);
    answer(
        &served,
        StatusCode::OK,
        served
            .authority
            .export_authorities(&actor, found[0].as_deref()),
    )
}

/// `POST /authority/v1/attestations:apply`.
async fn apply_authorities(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<ApplyAuthorities>(&bytes) {
        Ok(mut apply) => {
            apply.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.apply_authorities(&actor, apply)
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

/// `GET /authority/v1/rights[?identifier=…&page_size=…&page_token=…]`.
async fn list_rights(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["identifier", "page_size", "page_token"]);
    let result = page_size(found[1].as_deref()).and_then(|size| {
        served
            .authority
            .list_rights(&actor, found[0].as_deref(), size, found[2].as_deref())
    });
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/rights/entry?identifier=…`.
async fn get_rights(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["identifier"]);
    let result = served
        .authority
        .get_rights(&actor, found[0].as_deref().unwrap_or_default());
    answer(&served, StatusCode::OK, result)
}

/// `PUT /authority/v1/rights/entry`.
async fn set_grant(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<SetGrant>(&bytes) {
        Ok(mut set) => {
            set.idempotency = idempotency;
            blocking(&served, move |authority| authority.set_grant(&actor, set)).await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `DELETE /authority/v1/rights/entry?identifier=…[&resource=…][&expected_revision=…][&allow_widen=true]`.
async fn delete_grant(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(
        query.as_deref(),
        &["identifier", "resource", "expected_revision", "allow_widen"],
    );
    let read = (|| {
        let expected_revision = found[2]
            .as_deref()
            .filter(|text| !text.is_empty())
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|_| invalid_argument("`expected_revision` is a number"))?;
        let allow_widen = match found[3].as_deref() {
            None | Some("" | "false") => false,
            Some("true") => true,
            Some(_) => return Err(invalid_argument("`allow_widen` is `true` or `false`")),
        };
        Ok(DeleteGrant {
            identifier: found[0].clone().unwrap_or_default(),
            resource: found[1].clone(),
            expected_revision,
            allow_widen,
            idempotency,
        })
    })();
    let result = match read {
        Ok(delete) => {
            blocking(&served, move |authority| {
                authority.delete_grant(&actor, delete)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/rights/explain?identifier=…&resource=…`.
async fn explain_right(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["identifier", "resource"]);
    let result = served.authority.explain_right(
        &actor,
        found[0].as_deref().unwrap_or_default(),
        found[1].as_deref().unwrap_or_default(),
    );
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/rights/export`.
async fn export_rights(State(served): State<Served>, ActorOf(actor): ActorOf) -> Response {
    answer(
        &served,
        StatusCode::OK,
        served.authority.export_rights(&actor),
    )
}

/// `POST /authority/v1/rights/apply`.
async fn apply_rights(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<ApplyRights>(&bytes) {
        Ok(mut apply) => {
            apply.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.apply_rights(&actor, apply)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/roles[?page_size=…&page_token=…]`.
async fn list_roles(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["page_size", "page_token"]);
    let result = page_size(found[0].as_deref()).and_then(|size| {
        served
            .authority
            .list_roles(&actor, size, found[1].as_deref())
    });
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/roles/{role}`.
async fn get_role(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(role): Path<String>,
) -> Response {
    answer(
        &served,
        StatusCode::OK,
        served.authority.get_role(&actor, &role),
    )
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

    #[test]
    fn a_form_reads_once_and_takes_one_proof() {
        let pairs = |items: &[(&str, &str)]| {
            items
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect::<Vec<_>>()
        };
        let read = token_request(
            pairs(&[
                ("grant_type", "client_credentials"),
                ("client_id", "pgak_A"),
                ("client_secret", "pgsk_B"),
                ("scope", "decision.evaluate"),
            ]),
            None,
        )
        .unwrap_or_else(|_| unreachable!("read"));
        assert_eq!(read.client_id, "pgak_A");
        assert_eq!(read.scope.as_deref(), Some("decision.evaluate"));
        assert!(token_request(pairs(&[("scope", "a"), ("scope", "b")]), None).is_err());
        assert!(
            token_request(
                pairs(&[("grant_type", "client_credentials"), ("client_secret", "x")]),
                Some(("pgak_A".to_owned(), "pgsk_B".to_owned()))
            )
            .is_err(),
            "two proofs"
        );
        let basic = token_request(
            pairs(&[("grant_type", "client_credentials")]),
            Some(("pgak_A".to_owned(), "pgsk_B".to_owned())),
        )
        .unwrap_or_else(|_| unreachable!("read"));
        assert_eq!(basic.client_secret.as_str(), "pgsk_B");
        assert!(basic.basic, "the secret came in the header");
        let attested = token_request(
            pairs(&[
                ("grant_type", "client_credentials"),
                (
                    "client_id",
                    "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01",
                ),
                (
                    "resource",
                    "permguard://acme.com/global/eu-west-1/control-plane/billing",
                ),
            ]),
            None,
        )
        .unwrap_or_else(|_| unreachable!("read"));
        assert!(
            attested.client_secret.is_empty(),
            "an attestation carries no secret"
        );
        assert_eq!(
            attested.resource.as_deref(),
            Some("permguard://acme.com/global/eu-west-1/control-plane/billing")
        );
        assert!(matches!(
            token_request(pairs(&[("client_secret", "pgsk_B")]), None),
            Err(TokenRefusal::InvalidClient)
        ));
        assert_eq!(percent_decode("a%2Fb+c%zz"), "a/b c%zz");
    }

    /// The Argon2id bound holds only the requests that carry a secret key: with every place taken,
    /// an access key's request is refused `slow_down`, and a request proved by its certificate,
    /// which hashes nothing, still goes on to be issued (D-WP83-8).
    #[test]
    fn only_a_secret_key_takes_a_place_in_the_hashing_bound() {
        let hashing = Arc::new(tokio::sync::Semaphore::new(
            permguard_authority_plane::authority::CONCURRENT_HASHES,
        ));
        let keyed = TokenRequest {
            client_id: "pgak_A".to_owned(),
            client_secret: Zeroizing::new("pgsk_B".to_owned()),
            ..TokenRequest::default()
        };
        let attested = TokenRequest {
            client_id: "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01".to_owned(),
            chain: vec![vec![0x30]],
            ..TokenRequest::default()
        };
        let held: Vec<_> = (0..permguard_authority_plane::authority::CONCURRENT_HASHES)
            .map(|_| {
                hashing_slot(&hashing, &keyed)
                    .unwrap_or_else(|()| unreachable!("a place is free"))
                    .unwrap_or_else(|| unreachable!("a secret key takes a place"))
            })
            .collect();
        assert!(
            hashing_slot(&hashing, &keyed).is_err(),
            "every place taken: the access key's request is refused"
        );
        assert!(
            matches!(hashing_slot(&hashing, &attested), Ok(None)),
            "a certificate's request takes no place and is never refused for the bound"
        );
        drop(held);
        assert!(matches!(hashing_slot(&hashing, &keyed), Ok(Some(_))));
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
