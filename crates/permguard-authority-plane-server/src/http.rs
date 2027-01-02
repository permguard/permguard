// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The REST binding of the Authority Plane: `/authority/v1/…` and its metadata, each route one
//! call into the facade.

use std::sync::Arc;

use axum::Json;
use axum::body::Bytes;
use axum::extract::{Path, RawQuery, Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;

use permguard_authority_contract::management::{EVERY_TENANT, IdentitySourceAnswer};
use permguard_authority_contract::paths::{
    IDENTITY_SOURCES, KEYS, REVOCATIONS, REVOKED_HOSTS, REVOKED_KEYS, STATUS_LIST, STATUS_LISTS,
    TOKEN,
};
use permguard_authority_contract::status::StatusListIds;
use permguard_authority_contract::token::TokenAnswer;
use permguard_core::idempotency::Idempotency;
use permguard_core::{ApiError, Disclosure, ErrorClass, Refusal, codes};
use permguard_host::blocking::Blocking;
use permguard_transport::{ActorOf, Idempotent};
use zeroize::{Zeroize as _, Zeroizing};

use crate::WIRE;
use crate::authority::{
    ApplyIdentities, ApplyIdentitySources, AttachPermission, Authority, ChangeIdentity,
    CreateIdentity, DetachPermission, DpopProof, Exported, IdentitiesDocument,
    IdentitySourceAction, IdentitySourcesDocument, ReportKeys, RevokeHost, RevokeToken,
    TokenRefusal, TokenRequest, UpdateIdentity, WriteIdentitySource, fits_apply,
};
use permguard_authority_plane::identities::IdentityState;
use permguard_server::plane::routes::{self, Routes, get, post};

/// Every token issued, `TokenService`'s list; each token under it by its `jti`.
pub const TOKENS_PATH: &str = "/authority/v1/tokens";
/// The tenants, under which every resource of the management level is: `{tenant}/identities`
/// and `{tenant}/identity-sources`.
pub const TENANTS_PATH: &str = "/authority/v1/tenants";
/// The permission catalogue, `PermissionService`'s REST side.
pub const PERMISSIONS_PATH: &str = "/authority/v1/permissions";
/// The plans of the changes under `operations.dual_control`, `PlanService`'s REST side.
pub const PLANS_PATH: &str = "/authority/v1/plans";
/// The request header of a DPoP proof (RFC 9449, section 4.1).
const DPOP: &str = "dpop";
/// The most bytes a token request's form takes.
const MAX_TOKEN_FORM_BYTES: usize = 16 * 1024;

#[derive(Clone)]
pub(crate) struct Served {
    pub(crate) authority: Arc<Authority>,
    pub(crate) disclosure: Disclosure,
    /// The Authority Plane's store pool, its changes and token issuance run in (req5 P8).
    pub(crate) pool: Blocking,
    /// The composition, whose trust fetcher reads an `oidc` source's JWKS after its create or
    /// its update.
    pub(crate) composition: Arc<permguard_authority_plane::plane::Composition>,
    /// The most bytes a request's body takes, `limits.body_bytes`: an export past it is refused.
    pub(crate) body_bytes: usize,
}

impl Served {
    /// `answer`, a create or an update of a source of `tenant`, with the JWKS of an `oidc` source
    /// after one fetch ([`permguard_authority_plane::fetcher::answer_jwks`]).
    async fn with_jwks(
        &self,
        tenant: String,
        answer: IdentitySourceAnswer,
    ) -> IdentitySourceAnswer {
        permguard_authority_plane::fetcher::answer_jwks(
            Arc::clone(&self.authority),
            self.composition.fetcher(),
            tenant,
            answer,
        )
        .await
    }
}

/// The routes of the Authority Plane's API (`req1-iam-community.md` Manage identities and
/// permissions, Register the CA as an Identity Source): every resource under its tenant, every
/// action a `:verb` method on the last segment, which its handler reads.
pub(crate) fn routes(served: Served) -> Routes {
    let tenant = format!("{TENANTS_PATH}/{{tenant}}");
    Routes::new()
        .route("/.well-known/oauth-authorization-server", get(metadata))
        .route(TOKEN, post(token))
        .route(KEYS, get(keys))
        .route(IDENTITY_SOURCES, get(identity_sources))
        .route(STATUS_LISTS, get(status_lists))
        .route(STATUS_LIST, get(status_list))
        .route(TOKENS_PATH, get(list_tokens))
        .route(&format!("{TOKENS_PATH}/{{jti}}"), post(token_action))
        .route(
            &format!("{tenant}/identity-sources"),
            get(list_identity_sources).post(create_identity_source),
        )
        .route(
            &format!("{tenant}/identity-sources:export"),
            get(export_identity_sources),
        )
        .route(
            &format!("{tenant}/identity-sources:apply"),
            post(apply_identity_sources),
        )
        .route(
            &format!("{tenant}/identity-sources/{{name}}"),
            get(get_identity_source)
                .patch(update_identity_source)
                .delete(delete_identity_source)
                .post(identity_source_action),
        )
        .route(
            &format!("{tenant}/identities"),
            get(list_identities).post(create_identity),
        )
        .route(
            &format!("{tenant}/identities:export"),
            get(export_identities),
        )
        .route(
            &format!("{tenant}/identities:apply"),
            post(apply_identities),
        )
        .route(&format!("{tenant}/identities:whoami"), get(whoami))
        .route(
            &format!("{tenant}/identities/{{name}}"),
            get(get_identity)
                .patch(update_identity)
                .delete(delete_identity)
                .post(identity_action),
        )
        .route(
            &format!("{tenant}/identities/{{name}}/permissions"),
            get(list_assignments)
                .post(attach_permission)
                .delete(detach_destination),
        )
        .route(
            &format!("{tenant}/identities/{{name}}/permissions/{{id}}"),
            routes::delete(detach_assignment),
        )
        .route(
            &format!("{tenant}/identities/{{name}}/tokens"),
            get(list_identity_tokens),
        )
        .route(PERMISSIONS_PATH, get(list_permissions))
        .route(&format!("{PERMISSIONS_PATH}/{{name}}"), get(get_permission))
        .route(
            &format!("{PERMISSIONS_PATH}/{{name}}/holders"),
            get(list_holders),
        )
        .route(
            &format!("{PLANS_PATH}/{{id}}"),
            get(get_plan).post(plan_action),
        )
        .route(REVOCATIONS, get(list_revocations))
        .route(REVOKED_HOSTS, post(revoke_host))
        .route(REVOKED_KEYS, post(report_keys))
        .with_state(served)
}

fn answer<T: Serialize>(
    served: &Served,
    status: StatusCode,
    result: Result<T, Refusal>,
) -> Response {
    match result {
        Ok(value) => (status, Json(value)).into_response(),
        Err(refusal) => WIRE.http_refusal(&refusal, served.disclosure),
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

/// Runs a change off the async workers, in the plane's store pool: a journal write, a secret's
/// hash. A full pool sheds it, `overloaded` (503).
async fn blocking<T: Send + 'static>(
    served: &Served,
    call: impl FnOnce(&Authority) -> Result<T, Refusal> + Send + 'static,
) -> Result<T, Refusal> {
    served
        .pool
        .call(crate::COMPONENT, &served.authority, call)
        .await
}

/// Records a refused token request in the plane's store pool, since its audit record is a store
/// write (req5 P8). A full pool leaves it unrecorded, warned as a record the trail did not take.
pub(crate) async fn record_refused(
    authority: &Arc<Authority>,
    pool: &Blocking,
    source: &str,
    refusal: &TokenRefusal,
) {
    let (recording, source, refusal) = (Arc::clone(authority), source.to_owned(), refusal.clone());
    let recorded = pool
        .run_to_end(&[], move || async move {
            recording.record_refused("", &source, &refusal).await;
        })
        .await;
    if let Err(refused) = recorded {
        tracing::warn!(
            event.name = "authority.token_unrecorded",
            component = crate::COMPONENT,
            error = %refused,
            "a refused token request could not be recorded in the audit trail"
        );
    }
}

/// The tenant `name` names, as the tenant directory holds it, read in the plane's store pool.
async fn tenant_of(
    served: &Served,
    name: &str,
) -> Result<permguard_core::identifier::Tenant, Refusal> {
    let name = name.to_owned();
    blocking(served, move |authority| authority.tenant(&name)).await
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
    // The decoded bytes become the text itself, never a copy left behind: a member may be a
    // client assertion, a credential.
    String::from_utf8(out).unwrap_or_else(|error| {
        let mut bytes = error.into_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        bytes.zeroize();
        text
    })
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
/// any identity (SEC-059). Each value is held zeroized until it is read, and the client assertion
/// stays so.
pub(crate) fn token_request(
    pairs: Vec<(String, Zeroizing<String>)>,
) -> Result<TokenRequest, TokenRefusal> {
    let mut request = TokenRequest::default();
    let mut seen = std::collections::BTreeSet::new();
    for (name, mut value) in pairs {
        if name == "client_assertion" && seen.insert(name.clone()) {
            request.client_assertion = value;
            continue;
        }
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
        let value = std::mem::take(&mut *value);
        match name.as_str() {
            "grant_type" => request.grant_type = value,
            "client_id" => request.client_id = value,
            "client_secret" => return Err(TokenRefusal::InvalidClient),
            "scope" => request.scope = Some(value),
            "resource" => request.resource = Some(value),
            "authorization_details" => request.authorization_details = Some(value),
            "client_assertion_type" => request.client_assertion_type = Some(value),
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
        TOKEN,
    ) {
        Ok(dpop) => dpop,
        Err(refusal) => {
            record_refused(&served.authority, &served.pool, &source, &refusal).await;
            return with_nonce(&served.authority, token_refused(&refusal));
        }
    };
    let proved = dpop.is_some();
    // The form may carry a client assertion, a credential: read into a buffer zeroized when it
    // is dropped.
    let Ok(bytes) = axum::body::to_bytes(request.into_body(), MAX_TOKEN_FORM_BYTES).await else {
        return token_refused(&TokenRefusal::InvalidRequest(format!(
            "the form is at most {MAX_TOKEN_FORM_BYTES} bytes"
        )));
    };
    let bytes = Zeroizing::new(Vec::from(bytes));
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
            (percent_decode(name), Zeroizing::new(percent_decode(value)))
        })
        .collect();
    let parsed = match token_request(pairs) {
        Ok(parsed) => TokenRequest {
            chain,
            dpop,
            ..parsed
        },
        Err(refusal) => {
            record_refused(&served.authority, &served.pool, &source, &refusal).await;
            return token_refused(&refusal);
        }
    };
    let answered = match issue(&served.authority, &served.pool, parsed, source).await {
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

/// Issues a token off the async workers, in the plane's store pool, the request held to the
/// per-source rate alone, and records it there, issued or refused, since its audit record is a
/// store write (req5 P8); a full pool sheds it as `temporarily_unavailable` (503), the shed warned
/// as a record the trail did not take. Shared by both transports.
pub(crate) async fn issue(
    authority: &Arc<Authority>,
    pool: &Blocking,
    request: TokenRequest,
    source: String,
) -> Result<TokenAnswer, TokenRefusal> {
    let client_id = request.client_id.clone();
    let (issuing, from) = (Arc::clone(authority), source.clone());
    let answered = pool
        .run_to_end(&[], move || async move {
            match issuing.issue_token(&request, &from) {
                Ok(issued) => {
                    issuing.record_issued(&issued).await;
                    Ok(issued.answer)
                }
                Err(refusal) => {
                    issuing.record_refused(&client_id, &from, &refusal).await;
                    Err(refusal)
                }
            }
        })
        .await;
    match answered {
        Ok(answered) => answered,
        Err(refused) => {
            let refusal =
                TokenRefusal::Unavailable(refused.refusal(crate::COMPONENT).message().to_owned());
            record_refused(authority, pool, &source, &refusal).await;
            Err(refusal)
        }
    }
}

async fn metadata(State(served): State<Served>) -> Response {
    (StatusCode::OK, Json(served.authority.metadata())).into_response()
}

async fn keys(State(served): State<Served>) -> Response {
    // The keys are read from the plane's ring: in the store pool (req5 P8).
    match blocking(&served, Authority::keys_document).await {
        Ok(document) => {
            let mut response = (StatusCode::OK, Json(document)).into_response();
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=60"),
            );
            response
        }
        Err(refusal) => WIRE.http_refusal(&refusal, served.disclosure),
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
        Err(refusal) => WIRE.http_refusal(&refusal, served.disclosure),
    }
}

async fn status_lists(State(served): State<Served>) -> Response {
    match blocking(&served, Authority::list_ids).await {
        Ok(lists) => (StatusCode::OK, Json(StatusListIds { lists })).into_response(),
        Err(refusal) => WIRE.http_refusal(&refusal, served.disclosure),
    }
}

async fn status_list(State(served): State<Served>, Path(id): Path<String>) -> Response {
    match blocking(&served, move |authority| authority.list_token(&id)).await {
        Ok(token) => {
            let mut response = (StatusCode::OK, token).into_response();
            response.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/statuslist+jwt"),
            );
            response
        }
        Err(refusal) => WIRE.http_refusal(&refusal, served.disclosure),
    }
}

async fn list_tokens(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["status", "page_size", "page_token"]);
    let result = blocking(&served, move |authority| {
        page_size(found[1].as_deref()).and_then(|size| {
            authority.list_tokens(&actor, None, found[0].as_deref(), size, found[2].as_deref())
        })
    })
    .await;
    answer(&served, StatusCode::OK, result)
}

/// `POST /authority/v1/tokens/{jti}:revoke`: the path's last segment holds the action.
async fn token_action(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(named): Path<String>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let Some(jti) = named.strip_suffix(":revoke").map(str::to_owned) else {
        return WIRE.http_refusal(&invalid_argument("POST `{jti}:revoke`"), served.disclosure);
    };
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
    let result = blocking(&served, move |authority| {
        page_size(found[0].as_deref())
            .and_then(|size| authority.list_revocations(&actor, size, found[1].as_deref()))
    })
    .await;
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

/// The tenant a list names: `-` every tenant the caller manages, none of them by name; an empty
/// one names nothing and is refused, and so is one with whitespace around it, never trimmed
/// (WP-11 F-5). Shared by both transports.
pub(crate) fn listed(tenant: &str) -> Result<Option<&str>, Refusal> {
    match tenant {
        EVERY_TENANT => Ok(None),
        named if named.is_empty() || named.trim() != named => Err(invalid_argument(
            "`tenant` names a tenant, or `-` every tenant the caller manages, spelled once, with \
             no whitespace around it",
        )),
        named => Ok(Some(named)),
    }
}

/// The name a path's last segment holds and the `:verb` after it, when it carries one.
fn action_of(named: &str) -> (&str, Option<&str>) {
    match named.split_once(':') {
        Some((name, action)) => (name, Some(action)),
        None => (named, None),
    }
}

/// A query member that is a number, read.
fn number(text: Option<&str>, name: &str) -> Result<Option<u64>, Refusal> {
    text.filter(|text| !text.is_empty())
        .map(str::parse::<u64>)
        .transpose()
        .map_err(|_| invalid_argument(format!("`{name}` is a number")))
}

/// A query member that is `true` or `false`, read; `false` when absent.
fn flag(text: Option<&str>, name: &str) -> Result<bool, Refusal> {
    match text {
        None | Some("" | "false") => Ok(false),
        Some("true") => Ok(true),
        Some(_) => Err(invalid_argument(format!("`{name}` is `true` or `false`"))),
    }
}

/// The body of `:suspend` and `:resume`: the revision read, and nothing else.
#[derive(Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct StateBody {
    #[serde(default)]
    expected_revision: Option<u64>,
}

/// `GET …/tenants/{tenant}/identity-sources[?type=…&page_size=…&page_token=…]`, `{tenant}` `-`
/// for every tenant the caller manages, `type` one type of `platform`'s sources.
async fn list_identity_sources(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["type", "page_size", "page_token"]);
    let result = blocking(&served, move |authority| {
        listed(&tenant).and_then(|tenant| {
            authority.list_identity_sources(
                &actor,
                tenant,
                found[0].as_deref(),
                page_size(found[1].as_deref())?,
                found[2].as_deref(),
            )
        })
    })
    .await;
    answer(&served, StatusCode::OK, result)
}

/// `GET …/tenants/{tenant}/identity-sources/{name}`.
async fn get_identity_source(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
) -> Response {
    answer(
        &served,
        StatusCode::OK,
        blocking(&served, move |authority| {
            authority.get_identity_source(&actor, &tenant, &name)
        })
        .await,
    )
}

/// `POST …/tenants/{tenant}/identity-sources`.
async fn create_identity_source(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<WriteIdentitySource>(&bytes) {
        Ok(mut write) => {
            write.idempotency = idempotency;
            let of = tenant.clone();
            match blocking(&served, move |authority| {
                authority.create_identity_source(&actor, &of, write)
            })
            .await
            {
                Ok(created) => Ok(served.with_jwks(tenant, created).await),
                Err(refusal) => Err(refusal),
            }
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::CREATED, result)
}

/// `PATCH …/tenants/{tenant}/identity-sources/{name}`.
async fn update_identity_source(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<WriteIdentitySource>(&bytes) {
        Ok(mut write) => {
            write.idempotency = idempotency;
            let of = tenant.clone();
            match blocking(&served, move |authority| {
                authority.update_identity_source(&actor, &of, &name, write)
            })
            .await
            {
                Ok(updated) => Ok(served.with_jwks(tenant, updated).await),
                Err(refusal) => Err(refusal),
            }
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `DELETE …/tenants/{tenant}/identity-sources/{name}`, body `expected_revision`.
async fn delete_identity_source(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body_or_default::<IdentitySourceAction>(&bytes) {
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

/// `POST …/tenants/{tenant}/identity-sources/{name}:disable`, `:enable` and `:retire`.
async fn identity_source_action(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, named)): Path<(String, String)>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let (name, action) = action_of(&named);
    let (name, action) = (name.to_owned(), action.unwrap_or_default().to_owned());
    let change = match body_or_default::<IdentitySourceAction>(&bytes) {
        Ok(mut change) => {
            change.idempotency = idempotency;
            change
        }
        Err(refusal) => return WIRE.http_refusal(&refusal, served.disclosure),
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
        _ => Err(invalid_argument(
            "POST `{name}:disable`, `{name}:enable` or `{name}:retire`",
        )),
    };
    answer(&served, StatusCode::OK, result)
}

/// `GET …/tenants/{tenant}/identity-sources:export[?type=…]`, `type` required for `platform`.
async fn export_identity_sources(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["type"]);
    let body_bytes = served.body_bytes;
    answer(
        &served,
        StatusCode::OK,
        blocking(&served, move |authority| {
            let document =
                authority.export_identity_sources(&actor, &tenant, found[0].as_deref())?;
            sources_apply_back(document, body_bytes)
        })
        .await,
    )
}

/// `document`, where the body that applies it back is one this surface reads.
fn sources_apply_back(
    document: IdentitySourcesDocument,
    body_bytes: usize,
) -> Result<IdentitySourcesDocument, Refusal> {
    let apply = ApplyIdentitySources {
        document,
        prune: false,
        dry_run: false,
        plan: Some(WIDEST_PLAN.to_owned()),
        idempotency: Idempotency::none(),
    };
    let bytes = json_bytes(&apply)?;
    fits_apply(
        Exported::IdentitySources,
        &apply.document.tenant,
        bytes,
        body_bytes,
    )?;
    Ok(apply.document)
}

/// The same, of a tenant's identities.
fn identities_apply_back(
    document: IdentitiesDocument,
    body_bytes: usize,
) -> Result<IdentitiesDocument, Refusal> {
    let apply = ApplyIdentities {
        document,
        prune: false,
        dry_run: false,
        allow_widen: false,
        idempotency: Idempotency::none(),
    };
    let bytes = json_bytes(&apply)?;
    fits_apply(
        Exported::Identities,
        &apply.document.tenant,
        bytes,
        body_bytes,
    )?;
    Ok(apply.document)
}

/// A plan's id, as wide as one is: what the request that applies a document under one carries.
pub(crate) const WIDEST_PLAN: &str = "00000000000000000000000000000000";

/// How many bytes `value` takes as the JSON of a request's body, counted and not kept.
fn json_bytes(value: &impl Serialize) -> Result<usize, Refusal> {
    struct Counted(usize);
    impl std::io::Write for Counted {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counted = Counted(0);
    serde_json::to_writer(&mut counted, value).map_err(|why| {
        Refusal::new(
            ErrorClass::Internal,
            codes::common::INTERNAL,
            why.to_string(),
        )
    })?;
    Ok(counted.0)
}

/// `POST …/tenants/{tenant}/identity-sources:apply`.
async fn apply_identity_sources(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match body::<ApplyIdentitySources>(&bytes) {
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

/// `GET …/tenants/{tenant}/identities[?identifier=…][&source=…][&page_size=…&page_token=…]`,
/// `{tenant}` `-` for every tenant the caller manages.
async fn list_identities(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(
        query.as_deref(),
        &["identifier", "source", "page_size", "page_token"],
    );
    let result = blocking(&served, move |authority| {
        listed(&tenant)
            .and_then(|tenant| tenant.map(|tenant| authority.tenant(tenant)).transpose())
            .and_then(|tenant| {
                authority.list_identities(
                    &actor,
                    tenant,
                    found[0].as_deref().filter(|text| !text.is_empty()),
                    found[1].as_deref().filter(|text| !text.is_empty()),
                    page_size(found[2].as_deref())?,
                    found[3].as_deref(),
                )
            })
    })
    .await;
    answer(&served, StatusCode::OK, result)
}

/// `GET …/tenants/{tenant}/identities/{name}`, and `{name}:explain?resource=…`.
async fn get_identity(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, named)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let tenant = match tenant_of(&served, &tenant).await {
        Ok(tenant) => tenant,
        Err(refusal) => return WIRE.http_refusal(&refusal, served.disclosure),
    };
    match action_of(&named) {
        (name, None) => {
            let name = name.to_owned();
            answer(
                &served,
                StatusCode::OK,
                blocking(&served, move |authority| {
                    authority.get_identity(&actor, tenant, &name)
                })
                .await,
            )
        }
        (name, Some("explain")) => {
            let name = name.to_owned();
            let resource = query_members(query.as_deref(), &["resource"])[0]
                .clone()
                .unwrap_or_default();
            answer(
                &served,
                StatusCode::OK,
                blocking(&served, move |authority| {
                    authority.explain_identity(&actor, tenant, &name, &resource)
                })
                .await,
            )
        }
        _ => WIRE.http_refusal(
            &invalid_argument("GET `{name}` or `{name}:explain?resource=…`"),
            served.disclosure,
        ),
    }
}

/// `GET …/tenants/{tenant}/identities:whoami[?resource=…]`: the caller's own identity.
async fn whoami(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let resource = query_members(query.as_deref(), &["resource"])[0].clone();
    let result = blocking(&served, move |authority| {
        authority
            .tenant(&tenant)
            .and_then(|tenant| authority.whoami(&actor, tenant, resource.as_deref()))
    })
    .await;
    answer(&served, StatusCode::OK, result)
}

/// `POST …/tenants/{tenant}/identities`.
async fn create_identity(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match (
        tenant_of(&served, &tenant).await,
        body::<CreateIdentity>(&bytes),
    ) {
        (Ok(tenant), Ok(mut create)) => {
            create.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.create_identity(&actor, tenant, create)
            })
            .await
        }
        (Err(refusal), _) | (_, Err(refusal)) => Err(refusal),
    };
    answer(&served, StatusCode::CREATED, result)
}

/// `PATCH …/tenants/{tenant}/identities/{name}`.
async fn update_identity(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match (
        tenant_of(&served, &tenant).await,
        body::<UpdateIdentity>(&bytes),
    ) {
        (Ok(tenant), Ok(mut update)) => {
            update.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.update_identity(&actor, tenant, &name, update)
            })
            .await
        }
        (Err(refusal), _) | (_, Err(refusal)) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `POST …/tenants/{tenant}/identities/{name}:suspend` and `:resume`, body `expected_revision`.
async fn identity_action(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, named)): Path<(String, String)>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let (name, action) = action_of(&named);
    let state = match action {
        Some("suspend") => IdentityState::Suspended,
        Some("resume") => IdentityState::Active,
        _ => {
            return WIRE.http_refusal(
                &invalid_argument("POST `{name}:suspend` or `{name}:resume`"),
                served.disclosure,
            );
        }
    };
    let name = name.to_owned();
    let result = match (
        tenant_of(&served, &tenant).await,
        body_or_default::<StateBody>(&bytes),
    ) {
        (Ok(tenant), Ok(asked)) => {
            let change = ChangeIdentity {
                idempotency,
                expected_revision: asked.expected_revision,
                allow_widen: false,
            };
            blocking(&served, move |authority| {
                authority.set_identity_state(&actor, tenant, &name, state, change)
            })
            .await
        }
        (Err(refusal), _) | (_, Err(refusal)) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `DELETE …/tenants/{tenant}/identities/{name}[?expected_revision=…][&allow_widen=true]`.
async fn delete_identity(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
) -> Response {
    let found = query_members(query.as_deref(), &["expected_revision", "allow_widen"]);
    let asked = blocking(&served, move |authority| {
        authority.tenant(&tenant).and_then(|tenant| {
            Ok((
                tenant,
                ChangeIdentity {
                    idempotency,
                    expected_revision: number(found[0].as_deref(), "expected_revision")?,
                    allow_widen: flag(found[1].as_deref(), "allow_widen")?,
                },
            ))
        })
    })
    .await;
    let result = match asked {
        Ok((tenant, delete)) => {
            blocking(&served, move |authority| {
                authority.delete_identity(&actor, tenant, &name, delete)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `GET …/tenants/{tenant}/identities:export`.
async fn export_identities(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
) -> Response {
    let body_bytes = served.body_bytes;
    let result = blocking(&served, move |authority| {
        let tenant = authority.tenant(&tenant)?;
        identities_apply_back(authority.export_identities(&actor, tenant)?, body_bytes)
    })
    .await;
    answer(&served, StatusCode::OK, result)
}

/// `POST …/tenants/{tenant}/identities:apply`.
async fn apply_identities(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(tenant): Path<String>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match (
        tenant_of(&served, &tenant).await,
        body::<ApplyIdentities>(&bytes),
    ) {
        (Ok(tenant), Ok(mut apply)) => {
            apply.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.apply_identities(&actor, tenant, apply)
            })
            .await
        }
        (Err(refusal), _) | (_, Err(refusal)) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `GET …/tenants/{tenant}/identities/{name}/permissions`.
async fn list_assignments(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
) -> Response {
    let result = blocking(&served, move |authority| {
        authority
            .tenant(&tenant)
            .and_then(|tenant| authority.list_assignments(&actor, tenant, &name))
    })
    .await;
    answer(&served, StatusCode::OK, result)
}

/// `POST …/tenants/{tenant}/identities/{name}/permissions`.
async fn attach_permission(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    Idempotent(idempotency): Idempotent,
    bytes: Bytes,
) -> Response {
    let result = match (
        tenant_of(&served, &tenant).await,
        body::<AttachPermission>(&bytes),
    ) {
        (Ok(tenant), Ok(mut attach)) => {
            attach.idempotency = idempotency;
            blocking(&served, move |authority| {
                authority.attach_permission(&actor, tenant, &name, attach)
            })
            .await
        }
        (Err(refusal), _) | (_, Err(refusal)) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `DELETE …/tenants/{tenant}/identities/{name}/permissions/{id}`, `?expected_revision=…` and
/// `&allow_widen=true` optional: one assignment.
async fn detach_assignment(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name, id)): Path<(String, String, String)>,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
) -> Response {
    detach(served, actor, (tenant, name), Some(id), query, idempotency).await
}

/// `DELETE …/tenants/{tenant}/identities/{name}/permissions?resource=…`, `&expected_revision=…`
/// and `&allow_widen=true` optional: every assignment toward that destination, in one change.
async fn detach_destination(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    RawQuery(query): RawQuery,
    Idempotent(idempotency): Idempotent,
) -> Response {
    detach(served, actor, (tenant, name), None, query, idempotency).await
}

async fn detach(
    served: Served,
    actor: Arc<permguard_core::authz::Actor>,
    (tenant, name): (String, String),
    id: Option<String>,
    query: Option<String>,
    idempotency: Idempotency,
) -> Response {
    let found = query_members(
        query.as_deref(),
        &["resource", "expected_revision", "allow_widen"],
    );
    let asked = blocking(&served, move |authority| {
        authority.tenant(&tenant).and_then(|tenant| {
            Ok((
                tenant,
                DetachPermission {
                    idempotency,
                    resource: if id.is_some() { None } else { found[0].clone() },
                    id,
                    expected_revision: number(found[1].as_deref(), "expected_revision")?,
                    allow_widen: flag(found[2].as_deref(), "allow_widen")?,
                },
            ))
        })
    })
    .await;
    let result = match asked {
        Ok((tenant, detach)) => {
            blocking(&served, move |authority| {
                authority.detach_permission(&actor, tenant, &name, detach)
            })
            .await
        }
        Err(refusal) => Err(refusal),
    };
    answer(&served, StatusCode::OK, result)
}

/// `GET …/tenants/{tenant}/identities/{name}/tokens[?status=…&page_size=…&page_token=…]`.
async fn list_identity_tokens(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path((tenant, name)): Path<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["status", "page_size", "page_token"]);
    let result = blocking(&served, move |authority| {
        authority.tenant(&tenant).and_then(|tenant| {
            authority.list_tokens(
                &actor,
                Some((tenant, &name)),
                found[0].as_deref(),
                page_size(found[1].as_deref())?,
                found[2].as_deref(),
            )
        })
    })
    .await;
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/permissions[?page_size=…&page_token=…]`.
async fn list_permissions(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["page_size", "page_token"]);
    let result = blocking(&served, move |authority| {
        page_size(found[0].as_deref())
            .and_then(|size| authority.list_permissions(&actor, size, found[1].as_deref()))
    })
    .await;
    answer(&served, StatusCode::OK, result)
}

/// `GET /authority/v1/permissions/{name}`.
async fn get_permission(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(name): Path<String>,
) -> Response {
    answer(
        &served,
        StatusCode::OK,
        blocking(&served, move |authority| {
            authority.get_permission(&actor, &name)
        })
        .await,
    )
}

/// `GET /authority/v1/permissions/{name}/holders[?tenant=…&page_size=…&page_token=…]`.
async fn list_holders(
    State(served): State<Served>,
    ActorOf(actor): ActorOf,
    Path(name): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let found = query_members(query.as_deref(), &["tenant", "page_size", "page_token"]);
    let result = blocking(&served, move |authority| {
        found[0]
            .as_deref()
            .filter(|tenant| !tenant.is_empty())
            .map(|tenant| authority.tenant(tenant))
            .transpose()
            .and_then(|tenant| {
                authority.list_holders(
                    &actor,
                    &name,
                    tenant,
                    page_size(found[1].as_deref())?,
                    found[2].as_deref(),
                )
            })
    })
    .await;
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
        blocking(&served, move |authority| authority.get_plan(&actor, &id)).await,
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
        return WIRE.http_refusal(&invalid_argument("POST `{id}:approve`"), served.disclosure);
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
pub(crate) mod tests {
    #![allow(clippy::expect_used)]

    use permguard_authority_contract::management::IdentitySource;
    use permguard_authority_plane::identity_sources::settings::{MAX_CRL_BYTES, MAX_CRLS};

    use super::*;

    /// SEC-059: a form reads each member once; a client secret, `client_secret_post`, is
    /// `invalid_client`, as an `Authorization` header is, `client_secret_basic`: Permguard holds no
    /// secret of any identity, and proves a client by its certificate alone.
    #[test]
    fn a_form_reads_once_and_a_client_secret_is_refused() {
        let pairs = |items: &[(&str, &str)]| {
            items
                .iter()
                .map(|(name, value)| ((*name).to_owned(), Zeroizing::new((*value).to_owned())))
                .collect::<Vec<_>>()
        };
        let certified = token_request(pairs(&[
            ("grant_type", "client_credentials"),
            (
                "client_id",
                "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
            ),
            (
                "resource",
                "permguard://acme.com/global/eu-west-1/platform/control-plane/billing",
            ),
            ("scope", "decision.evaluate"),
        ]))
        .unwrap_or_else(|_| unreachable!("read"));
        assert_eq!(
            certified.client_id,
            "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"
        );
        assert_eq!(certified.scope.as_deref(), Some("decision.evaluate"));
        assert_eq!(
            certified.resource.as_deref(),
            Some("permguard://acme.com/global/eu-west-1/platform/control-plane/billing")
        );
        assert!(token_request(pairs(&[("scope", "a"), ("scope", "b")])).is_err());
        for secret in [
            pairs(&[("grant_type", "client_credentials"), ("client_secret", "x")]),
            pairs(&[
                (
                    "client_id",
                    "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01",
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
            dpop_proof(none.into_iter(), Some(&listener), TOKEN),
            Ok(None)
        ));
        let one = dpop_proof([Ok::<_, ()>(" a.b.c ")].into_iter(), Some(&listener), TOKEN)
            .unwrap_or_else(|_| unreachable!("read"))
            .unwrap_or_else(|| unreachable!("a proof"));
        assert_eq!(one.proof, "a.b.c");
        assert_eq!(one.url, "https://ap.acme.com:8443/authority/v1/token");
        for refused in [
            dpop_proof(
                [Ok::<_, ()>("a.b.c"), Ok("d.e.f")].into_iter(),
                Some(&listener),
                TOKEN,
            ),
            dpop_proof([Err::<&str, ()>(())].into_iter(), Some(&listener), TOKEN),
            dpop_proof([Ok::<_, ()>("a.b.c")].into_iter(), None, TOKEN),
        ] {
            assert!(
                matches!(refused, Err(TokenRefusal::Dpop(Proof::Invalid(_)))),
                "{refused:?}"
            );
        }
    }

    /// A list names a tenant, or `-` for every tenant the caller manages; an empty tenant names
    /// nothing and is refused `invalid_argument`, never read as every tenant.
    #[test]
    fn a_list_names_a_tenant_or_every_one_with_a_dash() {
        assert_eq!(listed("platform").ok(), Some(Some("platform")));
        assert_eq!(listed("-").ok(), Some(None));
        for empty in ["", "  ", " -", "platform ", " platform"] {
            let Err(Refusal::Api(refused)) = listed(empty) else {
                panic!("`{empty}` is refused");
            };
            assert_eq!(refused.code(), codes::common::INVALID_ARGUMENT);
            assert!(
                refused.message().contains("`-` every tenant"),
                "{refused:?}"
            );
        }
    }

    /// The last segment of a resource's path carries its `:verb`; a name holds no `:`.
    #[test]
    fn a_verb_follows_the_name_on_the_last_segment() {
        assert_eq!(action_of("billing"), ("billing", None));
        assert_eq!(action_of("billing:explain"), ("billing", Some("explain")));
        assert_eq!(action_of("acme-ca:retire"), ("acme-ca", Some("retire")));
        assert_eq!(number(Some("7"), "expected_revision").ok(), Some(Some(7)));
        assert_eq!(number(None, "expected_revision").ok(), Some(None));
        assert!(number(Some("seven"), "expected_revision").is_err());
        assert_eq!(flag(Some("true"), "allow_widen").ok(), Some(true));
        assert_eq!(flag(None, "allow_widen").ok(), Some(false));
        assert!(flag(Some("yes"), "allow_widen").is_err());
    }

    /// A source of `platform` with every CRL it may hold, each of the most bytes it may have: the
    /// heaviest document one source is.
    pub(crate) fn heaviest_source() -> IdentitySourcesDocument {
        let der = vec![0xa5_u8; MAX_CRL_BYTES];
        let crl = pem_text("X509 CRL", &der);
        let settings =
            serde_json::json!({ "crl": vec![serde_json::json!({ "pem": crl }); MAX_CRLS] });
        IdentitySourcesDocument {
            version: 1,
            tenant: "platform".to_owned(),
            r#type: Some("application".to_owned()),
            revision: Some(7),
            identity_sources: vec![IdentitySource {
                name: "workloads-ca".to_owned(),
                kind: "x509".to_owned(),
                r#type: Some("application".to_owned()),
                state: Some("active".to_owned()),
                settings: settings.as_object().expect("an object").clone(),
            }],
        }
    }

    /// The PEM of `der`, in lines of 64 characters as RFC 7468 writes it.
    fn pem_text(label: &str, der: &[u8]) -> String {
        use base64::Engine as _;
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let lines: Vec<_> = body
            .as_bytes()
            .chunks(64)
            .map(String::from_utf8_lossy)
            .collect();
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            lines.join("\n")
        )
    }

    /// D-050: an export is given where the body that applies it is one the surface reads, under a
    /// plan or none, and refused one byte past that, with the value of `limits.body_bytes` that
    /// takes it. The body is the one `permguard-client` writes.
    #[test]
    fn an_export_is_given_where_the_body_that_applies_it_is_read() {
        let document = heaviest_source();
        let body = serde_json::to_vec(&serde_json::json!({
            "document": document,
            "prune": false,
            "dry_run": false,
            "plan": WIDEST_PLAN,
        }))
        .expect("the body")
        .len();
        // `website/authority-plane/refusals.md` says 6 MiB takes it.
        assert_eq!(body, 5_768_465);
        let given = sources_apply_back(document.clone(), body).expect("a body of the bound");
        assert_eq!(given, document);
        let refused = sources_apply_back(document, body - 1).expect_err("past the bound");
        assert_eq!(refused.code(), codes::iam::EXPORT_TOO_LARGE);
        assert!(refused.message().contains(&body.to_string()), "{refused}");
    }

    /// The same of a tenant's identities.
    #[test]
    fn an_export_of_identities_is_given_where_the_body_that_applies_it_is_read() {
        let document = heavy_identities();
        let body = serde_json::to_vec(&serde_json::json!({
            "document": document,
            "prune": false,
            "dry_run": false,
            "allow_widen": false,
        }))
        .expect("the body")
        .len();
        let given = identities_apply_back(document.clone(), body).expect("a body of the bound");
        assert_eq!(given, document);
        let refused = identities_apply_back(document, body - 1).expect_err("past the bound");
        assert_eq!(refused.code(), codes::iam::EXPORT_TOO_LARGE);
        assert!(refused.message().contains(&body.to_string()), "{refused}");
    }

    /// Identities enough to pass a small bound.
    pub(crate) fn heavy_identities() -> IdentitiesDocument {
        let identities: Vec<_> = (0..64)
            .map(|at| {
                serde_json::json!({
                    "name": format!("service-{at}"),
                    "identifier": format!("acme.com/global/eu-west-1/platform/workload/service-{at}"),
                    "sources": ["workloads-ca"],
                })
            })
            .collect();
        serde_json::from_value(serde_json::json!({
            "version": 1,
            "tenant": "platform",
            "revision": 7,
            "identities": identities,
        }))
        .expect("a document")
    }
}
