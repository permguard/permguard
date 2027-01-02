// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The gRPC binding of the Authority Plane: `permguard.authority.v1`, each rpc one call into the
//! same facade the REST routes call, its messages the REST bodies field by field.
//!
//! | Service                 | What it serves                                                    |
//! | ----------------------- | ----------------------------------------------------------------- |
//! | `TokenService`          | the token, the keys, the status lists, the tokens                 |
//! | `IdentitySourceService` | the Identity Sources, their actions, export, apply, the published |
//! | `IdentityService`       | the identities, their actions, assignments, tokens, explain       |
//! | `PermissionService`     | the catalogue: list, get, holders                                 |
//! | `PlanService`           | the plans of dual control                                         |
//! | `RevocationService`     | the Hosts revoked and the keys denied                             |

use std::sync::Arc;

use prost::Message as _;
use tonic::{Request, Response, Status};

use permguard_core::idempotency::MAX_KEY_BYTES;
use permguard_core::{Disclosure, Refusal};

use permguard_authority_contract::management::{
    Assignment, Destination, DestinationDocument, Explained, IdentitiesAnswer, Identity,
    IdentityAnswer, IdentityChange, IdentitySource, IdentitySourceAnswer, Jwks, ManagementAnswer,
    Permission, Plan, Token,
};

use crate::WIRE;
use crate::authority::{
    ApplyIdentities, ApplyIdentitySources, ApprovePlan, AttachPermission, Authority,
    ChangeIdentity, CreateIdentity, DetachPermission, Exported, IdentitiesDocument,
    IdentityDocument, IdentitySourceAction, IdentitySourcesDocument, ReportKeys, RevokeHost,
    RevokeToken, TokenRefusal, UpdateIdentity, WriteIdentitySource, fits_apply,
};
use crate::v1;
use permguard_authority_contract::claims;
use permguard_authority_contract::revocations::RevocationView;
use permguard_authority_plane::identities::IdentityState;
use permguard_host::registration::report::ReportedRegistration;

/// The gRPC path of the token endpoint, which a caller asks without being authenticated first.
pub(crate) const ISSUE_TOKEN_PATH: &str = "/permguard.authority.v1.TokenService/IssueToken";
/// The gRPC paths of the key set and the status lists, which every verifier reads (BUG-0487).
pub(crate) const GET_KEYS_PATH: &str = "/permguard.authority.v1.TokenService/GetKeys";
/// The gRPC path of the published Identity Sources, which every Host reads.
pub(crate) const GET_PUBLISHED_PATH: &str =
    "/permguard.authority.v1.IdentitySourceService/GetPublished";
pub(crate) const LIST_STATUS_LISTS_PATH: &str =
    "/permguard.authority.v1.TokenService/ListStatusLists";
pub(crate) const GET_STATUS_LIST_PATH: &str = "/permguard.authority.v1.TokenService/GetStatusList";
/// The gRPC path of the authorization server metadata, `/.well-known/oauth-authorization-server`.
pub(crate) const GET_METADATA_PATH: &str = "/permguard.authority.v1.TokenService/GetMetadata";

/// The metadata a DPoP nonce travels in, the `DPoP-Nonce` header of an HTTP/2 answer.
const DPOP_NONCE: &str = "dpop-nonce";

type Answer<T> = Result<Response<T>, Status>;

/// What every rpc reaches.
#[derive(Clone)]
pub(crate) struct Served {
    pub(crate) authority: Arc<Authority>,
    pub(crate) disclosure: Disclosure,
    pub(crate) plane: Arc<crate::module::PlaneInfo>,
    /// The Authority Plane's store pool, its changes and token issuance run in (req5 P8).
    pub(crate) pool: permguard_host::blocking::Blocking,
    /// The composition, whose trust fetcher reads an `oidc` source's JWKS after its create or
    /// its update.
    pub(crate) composition: Arc<permguard_authority_plane::plane::Composition>,
    /// The most bytes a request's body takes, `limits.body_bytes`: an export past it is refused.
    pub(crate) body_bytes: usize,
}

impl Served {
    fn refuse(&self, refusal: &Refusal) -> Status {
        WIRE.grpc_refusal(refusal, self.disclosure)
    }

    /// The token endpoint's current `DPoP-Nonce`, as `dpop-nonce` metadata.
    fn nonce(&self) -> Option<tonic::metadata::MetadataValue<tonic::metadata::Ascii>> {
        self.authority
            .dpop_nonce()
            .and_then(|nonce| nonce.parse().ok())
    }

    /// `status` with the token endpoint's current nonce.
    fn with_nonce(&self, mut status: Status) -> Status {
        if let Some(nonce) = self.nonce() {
            status.metadata_mut().insert(DPOP_NONCE, nonce);
        }
        status
    }

    async fn blocking<T: Send + 'static>(
        &self,
        call: impl FnOnce(&Authority) -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Status> {
        self.pool
            .call(crate::COMPONENT, &self.authority, call)
            .await
            .map_err(|refusal| self.refuse(&refusal))
    }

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

    /// A read, answered as the facade answers it.
    fn read<T, U>(&self, read: Result<T, Refusal>, out: impl FnOnce(T) -> U) -> Answer<U> {
        read.map(|value| Response::new(out(value)))
            .map_err(|refusal| self.refuse(&refusal))
    }

    /// The tenant `name` names, read as the facade reads one, in the plane's store pool.
    async fn tenant(&self, name: &str) -> Result<permguard_core::identifier::Tenant, Status> {
        let name = name.to_owned();
        self.blocking(move |authority| authority.tenant(&name))
            .await
    }

    /// `call` in the plane's store pool (req5 P8), answered as the facade answers it, a full pool
    /// as `overloaded` (503): every read of the plane's stores, off the async workers.
    async fn pooled<T: Send + 'static>(
        &self,
        call: impl FnOnce(&Authority) -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Refusal> {
        self.pool
            .call(crate::COMPONENT, &self.authority, call)
            .await
    }
}

/// The idempotency key of `request`, bound to what it asks, and the caller.
fn change_of<T>(
    request: &Request<T>,
    key: &str,
) -> (
    Arc<permguard_core::authz::Actor>,
    permguard_core::idempotency::Idempotency,
) {
    (
        permguard_transport::actor_of(request.extensions()),
        permguard_transport::idempotency_in(request.extensions(), key),
    )
}

/// An explanation as `ExplainIdentity` and `Whoami` answer it.
fn explained_out(explained: Explained) -> v1::ExplainIdentityResponse {
    v1::ExplainIdentityResponse {
        identity: explained.identity,
        r#type: explained.r#type,
        identifier: explained.identifier,
        destination: explained.destination,
        permissions: explained.permissions,
        authorization_details: explained
            .authorization_details
            .into_iter()
            .map(detail_out)
            .collect(),
        equivalents: explained
            .equivalents
            .into_iter()
            .map(|equivalent| v1::Equivalent {
                operation: equivalent.operation,
                permissions: equivalent.permissions,
            })
            .collect(),
    }
}

fn detail_out(detail: claims::AuthorizationDetail) -> v1::AuthorizationDetail {
    v1::AuthorizationDetail {
        r#type: detail.detail_type,
        selector: detail.selector,
        actions: detail.actions,
    }
}

fn token_out(token: Token) -> v1::TokenSummary {
    v1::TokenSummary {
        jti: token.jti,
        subject: token.subject,
        tenant: token.tenant.unwrap_or_default(),
        audience: token.audience,
        authorization_details: token
            .authorization_details
            .into_iter()
            .map(detail_out)
            .collect(),
        identity_source: token.identity_source.unwrap_or_default(),
        issued_at: token.issued_at,
        expires_at: token.expires_at,
        status: token.status,
        status_list: token.status_list,
        index: token.index,
    }
}

fn answer_out(answer: ManagementAnswer) -> v1::ManagementAnswer {
    v1::ManagementAnswer {
        operation_id: answer.operation_id,
        state: answer.state,
        revision: answer.revision,
        tokens_revoked: answer.tokens_revoked,
        propagation: answer.propagation,
        bounded_at: answer.bounded_at,
        witnessed: answer.witnessed,
    }
}

/// The settings of a source as the service carries them: a JSON object.
fn settings_out(settings: &permguard_authority_plane::identity_sources::Settings) -> String {
    serde_json::Value::Object(settings.clone()).to_string()
}

/// `source` as the service carries it: its name, kind, state and the members of its kind's
/// settings, the same the REST body flattens beside them.
fn source_out(source: IdentitySource) -> v1::IdentitySource {
    v1::IdentitySource {
        settings_json: settings_out(&source.settings),
        name: source.name,
        kind: source.kind,
        state: source.state.unwrap_or_default(),
        r#type: source.r#type,
    }
}

/// The source a request carries, read as the REST body is: its settings a JSON object.
fn source_in(source: Option<v1::IdentitySource>) -> Result<IdentitySource, Status> {
    let source = source.ok_or_else(|| Status::invalid_argument("the request names no source"))?;
    let settings = if source.settings_json.trim().is_empty() {
        permguard_authority_plane::identity_sources::Settings::new()
    } else {
        match serde_json::from_str(&source.settings_json) {
            Ok(serde_json::Value::Object(settings)) => settings,
            _ => {
                return Err(Status::invalid_argument(format!(
                    "the settings of `{}` are a JSON object",
                    source.name
                )));
            }
        }
    };
    Ok(IdentitySource {
        name: source.name,
        kind: source.kind,
        r#type: source.r#type,
        state: (!source.state.is_empty()).then_some(source.state),
        settings,
    })
}

fn source_answer(answer: IdentitySourceAnswer) -> v1::IdentitySourceResponse {
    v1::IdentitySourceResponse {
        answer: Some(answer_out(answer.answer)),
        identity_source: Some(source_out(answer.identity_source)),
        jwks: answer.jwks.map(jwks_out),
    }
}

fn jwks_out(jwks: Jwks) -> v1::Jwks {
    v1::Jwks {
        url: jwks.url,
        from_discovery: jwks.from_discovery,
        keys: jwks
            .keys
            .into_iter()
            .map(|key| v1::JwksKey {
                kid: key.kid,
                kty: key.kty,
                crv: key.crv,
                thumbprint: key.thumbprint,
            })
            .collect(),
        fetched_at: jwks.fetched_at,
        serves_until: jwks.serves_until,
        fresh: jwks.fresh,
        not_fetched: jwks.not_fetched,
    }
}

fn sources_document_out(document: IdentitySourcesDocument) -> v1::IdentitySourcesDocument {
    v1::IdentitySourcesDocument {
        version: document.version,
        tenant: document.tenant,
        r#type: document.r#type,
        revision: document.revision,
        identity_sources: document
            .identity_sources
            .into_iter()
            .map(source_out)
            .collect(),
    }
}

/// The bytes gRPC writes before each message: whether it is compressed, and its length.
const MESSAGE_PREFIX: usize = 5;

/// `document`, where the message that applies it back is one this surface reads.
fn sources_apply_back(
    document: v1::IdentitySourcesDocument,
    body_bytes: usize,
) -> Result<v1::IdentitySourcesDocument, Refusal> {
    let tenant = document.tenant.clone();
    let apply = v1::ApplyIdentitySourcesRequest {
        tenant: tenant.clone(),
        document: Some(document),
        prune: true,
        dry_run: true,
        plan: crate::http::WIDEST_PLAN.to_owned(),
        idempotency_key: "-".repeat(MAX_KEY_BYTES),
    };
    fits_apply(
        Exported::IdentitySources,
        &tenant,
        apply.encoded_len() + MESSAGE_PREFIX,
        body_bytes,
    )?;
    Ok(apply.document.unwrap_or_default())
}

/// The same, of a tenant's identities.
fn identities_apply_back(
    document: v1::IdentitiesDocument,
    body_bytes: usize,
) -> Result<v1::IdentitiesDocument, Refusal> {
    let tenant = document.tenant.clone();
    let apply = v1::ApplyIdentitiesRequest {
        tenant: tenant.clone(),
        document: Some(document),
        prune: true,
        dry_run: true,
        allow_widen: true,
        idempotency_key: "-".repeat(MAX_KEY_BYTES),
    };
    fits_apply(
        Exported::Identities,
        &tenant,
        apply.encoded_len() + MESSAGE_PREFIX,
        body_bytes,
    )?;
    Ok(apply.document.unwrap_or_default())
}

fn sources_document_in(
    document: Option<v1::IdentitySourcesDocument>,
) -> Result<IdentitySourcesDocument, Status> {
    let document =
        document.ok_or_else(|| Status::invalid_argument("the request carries no document"))?;
    Ok(IdentitySourcesDocument {
        version: document.version,
        tenant: document.tenant,
        r#type: document.r#type,
        revision: document.revision,
        identity_sources: document
            .identity_sources
            .into_iter()
            .map(|source| source_in(Some(source)))
            .collect::<Result<_, _>>()?,
    })
}

fn assignment_out(assignment: Assignment) -> v1::Assignment {
    v1::Assignment {
        id: assignment.id,
        assignment: assignment.assignment,
    }
}

fn destination_out(destination: Destination) -> v1::Destination {
    v1::Destination {
        resource: destination.resource,
        assignments: destination
            .assignments
            .into_iter()
            .map(assignment_out)
            .collect(),
    }
}

fn identity_out(identity: Identity) -> v1::Identity {
    v1::Identity {
        tenant: identity.tenant,
        name: identity.name,
        r#type: identity.r#type,
        identifier: identity.identifier,
        subject: identity.subject,
        sources: identity.sources,
        state: identity.state,
        description: identity.description,
        permissions: identity
            .permissions
            .into_iter()
            .map(destination_out)
            .collect(),
        created_at: identity.created_at,
        updated_at: identity.updated_at,
        revision: identity.revision,
    }
}

fn identity_answer(answer: IdentityAnswer) -> v1::IdentityResponse {
    v1::IdentityResponse {
        answer: Some(answer_out(answer.answer)),
        identity: Some(identity_out(answer.identity)),
    }
}

fn change_out(change: IdentityChange) -> v1::DestinationChange {
    v1::DestinationChange {
        action: change.action,
        identity: change.identity,
        identifier: change.identifier,
        resource: change.resource,
        before: change.before,
        after: change.after,
        replaced_by: change.replaced_by,
    }
}

fn identities_answer(answer: IdentitiesAnswer) -> v1::IdentitiesChangeResponse {
    v1::IdentitiesChangeResponse {
        answer: Some(answer_out(answer.answer)),
        changes: answer.changes.into_iter().map(change_out).collect(),
    }
}

fn identities_document_out(document: IdentitiesDocument) -> v1::IdentitiesDocument {
    v1::IdentitiesDocument {
        version: u64::from(document.version),
        tenant: document.tenant,
        revision: document.revision,
        identities: document
            .identities
            .into_iter()
            .map(|identity| v1::IdentityDocument {
                name: identity.name,
                r#type: identity.r#type,
                identifier: identity.identifier,
                subject: identity.subject,
                sources: identity.sources,
                state: identity.state.map(|state| state.as_str().to_owned()),
                description: identity.description,
                permissions: identity
                    .permissions
                    .into_iter()
                    .map(|destination| v1::DestinationDocument {
                        resource: destination.resource,
                        assignments: destination.assignments,
                    })
                    .collect(),
            })
            .collect(),
    }
}

/// The state a file names, read as the REST body reads it.
fn identity_state_in(name: &str, state: Option<String>) -> Result<Option<IdentityState>, Status> {
    state
        .map(|state| {
            serde_json::from_value(serde_json::Value::String(state.clone())).map_err(|_| {
                Status::invalid_argument(format!(
                    "the state of `{name}` is `active` or `suspended`, not `{state}`"
                ))
            })
        })
        .transpose()
}

fn identities_document_in(
    document: Option<v1::IdentitiesDocument>,
) -> Result<IdentitiesDocument, Status> {
    let document =
        document.ok_or_else(|| Status::invalid_argument("the request carries no document"))?;
    Ok(IdentitiesDocument {
        version: u32::try_from(document.version)
            .map_err(|_| Status::invalid_argument("the file is version 1"))?,
        tenant: document.tenant,
        revision: document.revision,
        identities: document
            .identities
            .into_iter()
            .map(|identity| {
                Ok(IdentityDocument {
                    state: identity_state_in(&identity.name, identity.state)?,
                    name: identity.name,
                    r#type: identity.r#type,
                    identifier: identity.identifier,
                    subject: identity.subject,
                    sources: identity.sources,
                    description: identity.description,
                    permissions: identity
                        .permissions
                        .into_iter()
                        .map(|destination| DestinationDocument {
                            resource: destination.resource,
                            assignments: destination.assignments,
                        })
                        .collect(),
                })
            })
            .collect::<Result<_, Status>>()?,
    })
}

fn permission_out(permission: Permission) -> v1::Permission {
    v1::Permission {
        name: permission.name,
        class: permission.class,
        operations: permission.operations,
        description: permission.description,
    }
}

/// The plan a request names, when it names one.
fn plan_of(plan: String) -> Option<String> {
    Some(plan).filter(|plan| !plan.is_empty())
}

/// What a list asks of its page: 100 when no size is given.
fn page_size_of(size: u32) -> Option<usize> {
    (size > 0).then_some(size as usize)
}

/// What a page token says: none on the first page.
fn page_token_of(token: &str) -> Option<&str> {
    Some(token).filter(|token| !token.is_empty())
}

/// What a request names when it names one: an empty field names nothing.
fn given(text: String) -> Option<String> {
    Some(text).filter(|text| !text.is_empty())
}

fn plan_out(plan: Plan) -> v1::Plan {
    v1::Plan {
        plan_id: plan.plan_id,
        operation: plan.operation,
        approved_with: plan.approved_with,
        resource: plan.resource,
        target: plan.target,
        request: plan.request.to_string(),
        principal: plan.principal,
        expires: plan.expires,
        approvals_required: plan.approvals_required,
        approvals: plan
            .approvals
            .into_iter()
            .map(|approval| v1::PlanApproval {
                principal: approval.principal,
                approved_at: approval.approved_at,
                lapsed: approval.lapsed,
            })
            .collect(),
        status: plan.status,
    }
}

/// A token endpoint refusal over gRPC: the same `error` in the message, the class of its status.
fn token_status(refusal: &TokenRefusal) -> Status {
    let message = format!("{}: {}", refusal.error(), refusal.description());
    let mut status = match refusal {
        TokenRefusal::InvalidClient | TokenRefusal::Assertion(_) => {
            Status::unauthenticated(message)
        }
        TokenRefusal::TenantForbidden(_)
        | TokenRefusal::TenantFenced
        | TokenRefusal::Admission(_) => Status::permission_denied(message),
        TokenRefusal::SlowDown(_) | TokenRefusal::RateLimited(_) => {
            Status::resource_exhausted(message)
        }
        TokenRefusal::Unavailable(_) => Status::unavailable(message),
        _ => Status::invalid_argument(message),
    };
    // A refused proof names its stable code as every Plane's DPoP refusal does (D-156), so a
    // client signs again on `use_dpop_nonce` with the nonce beside it, once.
    if let TokenRefusal::Dpop(dpop) = refusal
        && let Ok(code) = tonic::metadata::MetadataValue::try_from(dpop.code())
    {
        status
            .metadata_mut()
            .insert(permguard_core::GRPC_ERROR_CODE, code);
    }
    status
}

#[tonic::async_trait]
impl v1::authority_plane_server::AuthorityPlane for Served {
    async fn get_info(&self, _request: Request<v1::GetInfoRequest>) -> Answer<v1::GetInfoResponse> {
        Ok(Response::new(v1::GetInfoResponse {
            plane: crate::PLANE.to_owned(),
            product: self.plane.product.clone(),
            version: self.plane.version.clone(),
            commit: self.plane.commit.clone(),
            edition: crate::authority::EDITION.to_owned(),
        }))
    }

    async fn get_health(
        &self,
        _request: Request<v1::GetHealthRequest>,
    ) -> Answer<v1::GetHealthResponse> {
        let report = self.plane.health.report();
        Ok(Response::new(v1::GetHealthResponse {
            live: self.plane.health.is_live(),
            ready: self.plane.health.is_ready(),
            state: report.state.to_owned(),
            degraded: report
                .degraded
                .into_iter()
                .map(|item| v1::Degraded {
                    capability: item.capability,
                    reason: item.reason,
                })
                .collect(),
            components: report
                .components
                .into_iter()
                .map(|component| v1::Component {
                    component: component.component,
                    kind: component.kind.to_owned(),
                    state: component.state.to_owned(),
                    required: component.required,
                    stalled_since: component.stalled_since,
                    last_success: component.last_success,
                    next_attempt: component.next_attempt,
                    reason: component.reason,
                })
                .collect(),
        }))
    }

    async fn get_server_configuration(
        &self,
        _request: Request<v1::GetServerConfigurationRequest>,
    ) -> Answer<v1::GetServerConfigurationResponse> {
        Ok(Response::new(v1::GetServerConfigurationResponse {
            document_json: serde_json::to_string(&self.plane.document())
                .map_err(|error| Status::internal(error.to_string()))?,
        }))
    }
}

#[tonic::async_trait]
impl v1::token_service_server::TokenService for Served {
    async fn get_metadata(
        &self,
        _request: Request<v1::GetMetadataRequest>,
    ) -> Answer<v1::GetMetadataResponse> {
        Ok(Response::new(v1::GetMetadataResponse {
            document_json: serde_json::to_string(&self.authority.metadata())
                .map_err(|error| Status::internal(error.to_string()))?,
        }))
    }

    async fn issue_token(
        &self,
        request: Request<v1::IssueTokenRequest>,
    ) -> Answer<v1::IssueTokenResponse> {
        let source = request
            .extensions()
            .get::<Arc<permguard_transport::PeerAddress>>()
            .map_or_else(|| "unknown".to_owned(), |address| address.0.to_string());
        let chain = crate::http::presented(
            request
                .extensions()
                .get::<Arc<permguard_core::PeerIdentity>>(),
        );
        // The proof as `dpop` metadata, its `htu` the listener's public URL and this method's
        // path, Permguard's gRPC profile of RFC 9449.
        let dpop = crate::http::dpop_proof(
            request
                .metadata()
                .get_all("dpop")
                .iter()
                .map(tonic::metadata::MetadataValue::to_str),
            request
                .extensions()
                .get::<permguard_transport::ListenerUrl>(),
            ISSUE_TOKEN_PATH,
        );
        let asked = request.into_inner();
        let dpop = match dpop {
            Ok(dpop) => dpop,
            Err(refusal) => {
                crate::http::record_refused(&self.authority, &self.pool, &source, &refusal).await;
                return Err(self.with_nonce(token_status(&refusal)));
            }
        };
        let proved = dpop.is_some();
        let given = |text: String| (!text.trim().is_empty()).then_some(text);
        let parsed = crate::authority::TokenRequest {
            grant_type: asked.grant_type,
            client_id: asked.client_id,
            scope: given(asked.scope),
            authorization_details: given(asked.authorization_details),
            resource: given(asked.resource),
            requested_lifetime: asked.requested_lifetime,
            chain,
            client_assertion_type: given(asked.client_assertion_type),
            client_assertion: zeroize::Zeroizing::new(asked.client_assertion),
            dpop,
        };
        let answered = crate::http::issue(&self.authority, &self.pool, parsed, source).await;
        // Every answer to a request with a proof carries the nonce the next proof signs.
        match answered {
            Ok(answer) => {
                let mut response = Response::new(v1::IssueTokenResponse {
                    access_token: answer.access_token,
                    token_type: answer.token_type,
                    expires_in: answer.expires_in,
                    scope: answer.scope,
                    authorization_details: answer
                        .authorization_details
                        .into_iter()
                        .map(detail_out)
                        .collect(),
                });
                if proved && let Some(nonce) = self.nonce() {
                    response.metadata_mut().insert(DPOP_NONCE, nonce);
                }
                Ok(response)
            }
            Err(refusal) if proved => Err(self.with_nonce(token_status(&refusal))),
            Err(refusal) => Err(token_status(&refusal)),
        }
    }

    async fn get_keys(&self, _request: Request<v1::GetKeysRequest>) -> Answer<v1::GetKeysResponse> {
        self.pooled(move |authority| authority.keys_document())
            .await
            .map(|document| {
                Response::new(v1::GetKeysResponse {
                    jwks_json: document.to_string(),
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn list_status_lists(
        &self,
        _request: Request<v1::ListStatusListsRequest>,
    ) -> Answer<v1::ListStatusListsResponse> {
        self.pooled(move |authority| authority.list_ids())
            .await
            .map(|lists| Response::new(v1::ListStatusListsResponse { lists }))
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn get_status_list(
        &self,
        request: Request<v1::GetStatusListRequest>,
    ) -> Answer<v1::GetStatusListResponse> {
        self.pooled(move |authority| authority.list_token(&request.into_inner().id))
            .await
            .map(|token| Response::new(v1::GetStatusListResponse { token }))
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn list_tokens(
        &self,
        request: Request<v1::ListTokensRequest>,
    ) -> Answer<v1::ListTokensResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        self.read(
            self.pooled(move |authority| {
                authority.list_tokens(
                    &actor,
                    None,
                    Some(&asked.status),
                    page_size_of(asked.page_size),
                    page_token_of(&asked.page_token),
                )
            })
            .await,
            |listed| v1::ListTokensResponse {
                tokens: listed.tokens.into_iter().map(token_out).collect(),
                next_page_token: listed.next_page_token,
            },
        )
    }

    async fn revoke_token(
        &self,
        request: Request<v1::RevokeTokenRequest>,
    ) -> Answer<v1::RevokeTokenResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let revoked = self
            .blocking(move |authority| {
                authority.revoke_token(&actor, &asked.jti, RevokeToken { idempotency })
            })
            .await?;
        Ok(Response::new(v1::RevokeTokenResponse {
            token: Some(token_out(revoked.token)),
            answer: Some(answer_out(revoked.answer)),
        }))
    }
}

#[tonic::async_trait]
impl v1::plan_service_server::PlanService for Served {
    async fn get_plan(&self, request: Request<v1::GetPlanRequest>) -> Answer<v1::PlanResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        self.pooled(move |authority| authority.get_plan(&actor, &request.into_inner().plan_id))
            .await
            .map(|plan| {
                Response::new(v1::PlanResponse {
                    plan: Some(plan_out(plan)),
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn approve_plan(
        &self,
        request: Request<v1::ApprovePlanRequest>,
    ) -> Answer<v1::PlanApproved> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let plan_id = request.into_inner().plan_id;
        let approved = self
            .blocking(move |authority| {
                authority.approve_plan(&actor, &plan_id, ApprovePlan { idempotency })
            })
            .await?;
        Ok(Response::new(v1::PlanApproved {
            plan: Some(plan_out(approved.plan)),
            answer: Some(answer_out(approved.answer)),
        }))
    }
}

#[tonic::async_trait]
impl v1::identity_source_service_server::IdentitySourceService for Served {
    async fn list_identity_sources(
        &self,
        request: Request<v1::ListIdentitySourcesRequest>,
    ) -> Answer<v1::ListIdentitySourcesResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let tenant = crate::http::listed(&asked.tenant)
            .map_err(|refusal| self.refuse(&refusal))?
            .map(str::to_owned);
        self.read(
            self.pooled(move |authority| {
                authority.list_identity_sources(
                    &actor,
                    tenant.as_deref(),
                    given(asked.r#type).as_deref(),
                    page_size_of(asked.page_size),
                    page_token_of(&asked.page_token),
                )
            })
            .await,
            |listed| v1::ListIdentitySourcesResponse {
                identity_sources: listed
                    .identity_sources
                    .into_iter()
                    .map(|listed| {
                        let source = source_out(listed.identity_source);
                        v1::TenantIdentitySource {
                            tenant: listed.tenant,
                            identities: listed.identities,
                            name: source.name,
                            kind: source.kind,
                            state: source.state,
                            settings_json: source.settings_json,
                            r#type: source.r#type,
                        }
                    })
                    .collect(),
                revision: listed.revision,
                next_page_token: listed.next_page_token,
                overlaps: listed
                    .overlaps
                    .into_iter()
                    .map(|overlap| v1::IdentitySourceOverlap {
                        sources: overlap.sources,
                        shared: overlap.shared,
                    })
                    .collect(),
            },
        )
    }

    async fn get_identity_source(
        &self,
        request: Request<v1::GetIdentitySourceRequest>,
    ) -> Answer<v1::GetIdentitySourceResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        self.read(
            self.pooled(move |authority| {
                authority.get_identity_source(&actor, &asked.tenant, &asked.name)
            })
            .await,
            |got| v1::GetIdentitySourceResponse {
                identity_source: Some(source_out(got.identity_source)),
                revision: got.revision,
                jwks: got.jwks.map(jwks_out),
                identities: got.identities,
                refused_material: got.refused_material.map(|refused| v1::RefusedMaterial {
                    at: refused.at,
                    reason: refused.reason,
                }),
                fetch_failed: got
                    .fetch_failed
                    .into_iter()
                    .map(|failed| v1::FetchFailed {
                        url: failed.url,
                        at: failed.at,
                        reason: failed.reason,
                    })
                    .collect(),
            },
        )
    }

    async fn create_identity_source(
        &self,
        request: Request<v1::CreateIdentitySourceRequest>,
    ) -> Answer<v1::IdentitySourceResponse> {
        let (actor, idempotency) = change_of(&request, &request.get_ref().idempotency_key);
        let asked = request.into_inner();
        let write = WriteIdentitySource {
            identity_source: source_in(asked.identity_source)?,
            expected_revision: asked.expected_revision,
            plan: plan_of(asked.plan),
            idempotency,
        };
        let tenant = asked.tenant;
        let of = tenant.clone();
        let created = self
            .blocking(move |authority| authority.create_identity_source(&actor, &of, write))
            .await?;
        Ok(Response::new(source_answer(
            self.with_jwks(tenant, created).await,
        )))
    }

    async fn update_identity_source(
        &self,
        request: Request<v1::UpdateIdentitySourceRequest>,
    ) -> Answer<v1::IdentitySourceResponse> {
        let (actor, idempotency) = change_of(&request, &request.get_ref().idempotency_key);
        let asked = request.into_inner();
        let write = WriteIdentitySource {
            identity_source: source_in(asked.identity_source)?,
            expected_revision: asked.expected_revision,
            plan: plan_of(asked.plan),
            idempotency,
        };
        let (tenant, name) = (asked.tenant, asked.name);
        let of = tenant.clone();
        let updated = self
            .blocking(move |authority| authority.update_identity_source(&actor, &of, &name, write))
            .await?;
        Ok(Response::new(source_answer(
            self.with_jwks(tenant, updated).await,
        )))
    }

    async fn delete_identity_source(
        &self,
        request: Request<v1::IdentitySourceActionRequest>,
    ) -> Answer<v1::DeleteIdentitySourceResponse> {
        let (actor, tenant, name, delete) = source_action(request);
        self.blocking(move |authority| {
            authority.delete_identity_source(&actor, &tenant, &name, delete)
        })
        .await
        .map(|deleted| {
            Response::new(v1::DeleteIdentitySourceResponse {
                answer: Some(answer_out(deleted.answer)),
                name: deleted.name,
            })
        })
    }

    async fn disable_identity_source(
        &self,
        request: Request<v1::IdentitySourceActionRequest>,
    ) -> Answer<v1::IdentitySourceResponse> {
        self.source_state(request, false).await
    }

    async fn enable_identity_source(
        &self,
        request: Request<v1::IdentitySourceActionRequest>,
    ) -> Answer<v1::IdentitySourceResponse> {
        self.source_state(request, true).await
    }

    async fn retire_identity_source(
        &self,
        request: Request<v1::IdentitySourceActionRequest>,
    ) -> Answer<v1::IdentitySourceResponse> {
        let (actor, tenant, name, retire) = source_action(request);
        self.blocking(move |authority| {
            authority.retire_identity_source(&actor, &tenant, &name, retire)
        })
        .await
        .map(|answer| Response::new(source_answer(answer)))
    }

    async fn export_identity_sources(
        &self,
        request: Request<v1::ExportIdentitySourcesRequest>,
    ) -> Answer<v1::IdentitySourcesDocument> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let body_bytes = self.body_bytes;
        self.read(
            self.pooled(move |authority| {
                let document = authority.export_identity_sources(
                    &actor,
                    &asked.tenant,
                    given(asked.r#type).as_deref(),
                )?;
                sources_apply_back(sources_document_out(document), body_bytes)
            })
            .await,
            |document| document,
        )
    }

    async fn apply_identity_sources(
        &self,
        request: Request<v1::ApplyIdentitySourcesRequest>,
    ) -> Answer<v1::ApplyIdentitySourcesResponse> {
        let (actor, idempotency) = change_of(&request, &request.get_ref().idempotency_key);
        let asked = request.into_inner();
        let apply = ApplyIdentitySources {
            document: sources_document_in(asked.document)?,
            prune: asked.prune,
            dry_run: asked.dry_run,
            plan: plan_of(asked.plan),
            idempotency,
        };
        let tenant = asked.tenant;
        let applied = self
            .blocking(move |authority| authority.apply_identity_sources(&actor, &tenant, apply))
            .await?;
        Ok(Response::new(v1::ApplyIdentitySourcesResponse {
            answer: Some(answer_out(applied.answer)),
            changes: applied
                .changes
                .into_iter()
                .map(|change| v1::IdentitySourceChange {
                    name: change.name,
                    action: change.action,
                })
                .collect(),
        }))
    }

    async fn get_published(
        &self,
        _request: Request<v1::GetPublishedRequest>,
    ) -> Answer<v1::GetPublishedResponse> {
        // A new document reads the sources and signs: off the async workers.
        self.blocking(Authority::identity_sources_document)
            .await
            .map(|document| Response::new(v1::GetPublishedResponse { document }))
    }
}

/// The caller, the tenant, the name and the change an action on one source carries.
fn source_action(
    request: Request<v1::IdentitySourceActionRequest>,
) -> (
    Arc<permguard_core::authz::Actor>,
    String,
    String,
    IdentitySourceAction,
) {
    let (actor, idempotency) = change_of(&request, &request.get_ref().idempotency_key);
    let asked = request.into_inner();
    let change = IdentitySourceAction {
        expected_revision: asked.expected_revision,
        plan: plan_of(asked.plan),
        idempotency,
    };
    (actor, asked.tenant, asked.name, change)
}

impl Served {
    async fn source_state(
        &self,
        request: Request<v1::IdentitySourceActionRequest>,
        enable: bool,
    ) -> Answer<v1::IdentitySourceResponse> {
        let (actor, tenant, name, change) = source_action(request);
        self.blocking(move |authority| {
            authority.set_identity_source_state(&actor, &tenant, &name, enable, change)
        })
        .await
        .map(|answer| Response::new(source_answer(answer)))
    }

    async fn identity_state(
        &self,
        request: Request<v1::IdentityStateRequest>,
        state: IdentityState,
    ) -> Answer<v1::IdentityResponse> {
        let (actor, idempotency) = change_of(&request, &request.get_ref().idempotency_key);
        let asked = request.into_inner();
        let tenant = self.tenant(&asked.tenant).await?;
        let change = ChangeIdentity {
            idempotency,
            expected_revision: asked.expected_revision,
            allow_widen: false,
        };
        self.blocking(move |authority| {
            authority.set_identity_state(&actor, tenant, &asked.name, state, change)
        })
        .await
        .map(|answer| Response::new(identity_answer(answer)))
    }
}

#[tonic::async_trait]
impl v1::identity_service_server::IdentityService for Served {
    async fn list_identities(
        &self,
        request: Request<v1::ListIdentitiesRequest>,
    ) -> Answer<v1::ListIdentitiesResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let tenant = match crate::http::listed(&asked.tenant) {
            Ok(Some(tenant)) => Some(self.tenant(tenant).await?),
            Ok(None) => None,
            Err(refusal) => return Err(self.refuse(&refusal)),
        };
        let identifier = given(asked.identifier);
        let source = given(asked.source);
        self.read(
            self.pooled(move |authority| {
                authority.list_identities(
                    &actor,
                    tenant,
                    identifier.as_deref(),
                    source.as_deref(),
                    page_size_of(asked.page_size),
                    page_token_of(&asked.page_token),
                )
            })
            .await,
            |listed| v1::ListIdentitiesResponse {
                tenants: listed
                    .tenants
                    .into_iter()
                    .map(|tenant| v1::TenantIdentities {
                        tenant: tenant.tenant,
                        revision: tenant.revision,
                        identities: tenant
                            .identities
                            .into_iter()
                            .map(|identity| v1::IdentitySummary {
                                name: identity.name,
                                r#type: identity.r#type,
                                identifier: identity.identifier,
                                sources: identity.sources,
                                state: identity.state,
                                assignments: identity.assignments as u64,
                                longest_match: identity.longest_match,
                            })
                            .collect(),
                    })
                    .collect(),
                next_page_token: listed.next_page_token,
            },
        )
    }

    async fn get_identity(
        &self,
        request: Request<v1::GetIdentityRequest>,
    ) -> Answer<v1::GetIdentityResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let tenant = self.tenant(&asked.tenant).await?;
        self.read(
            self.pooled(move |authority| authority.get_identity(&actor, tenant, &asked.name))
                .await,
            |identity| v1::GetIdentityResponse {
                identity: Some(identity_out(identity)),
            },
        )
    }

    async fn create_identity(
        &self,
        request: Request<v1::CreateIdentityRequest>,
    ) -> Answer<v1::IdentityResponse> {
        let (actor, idempotency) = change_of(&request, &request.get_ref().idempotency_key);
        let asked = request.into_inner();
        let tenant = self.tenant(&asked.tenant).await?;
        let create = CreateIdentity {
            idempotency,
            name: asked.name,
            r#type: asked.r#type,
            description: asked.description,
            sources: asked.sources,
            subject: asked.subject,
            identifier: asked.identifier,
        };
        self.blocking(move |authority| authority.create_identity(&actor, tenant, create))
            .await
            .map(|answer| Response::new(identity_answer(answer)))
    }

    async fn update_identity(
        &self,
        request: Request<v1::UpdateIdentityRequest>,
    ) -> Answer<v1::IdentityResponse> {
        let (actor, idempotency) = change_of(&request, &request.get_ref().idempotency_key);
        let asked = request.into_inner();
        let tenant = self.tenant(&asked.tenant).await?;
        let update = UpdateIdentity {
            idempotency,
            description: asked.description,
            sources: (!asked.sources.is_empty()).then_some(asked.sources),
            expected_revision: asked.expected_revision,
        };
        self.blocking(move |authority| {
            authority.update_identity(&actor, tenant, &asked.name, update)
        })
        .await
        .map(|answer| Response::new(identity_answer(answer)))
    }

    async fn suspend_identity(
        &self,
        request: Request<v1::IdentityStateRequest>,
    ) -> Answer<v1::IdentityResponse> {
        self.identity_state(request, IdentityState::Suspended).await
    }

    async fn resume_identity(
        &self,
        request: Request<v1::IdentityStateRequest>,
    ) -> Answer<v1::IdentityResponse> {
        self.identity_state(request, IdentityState::Active).await
    }

    async fn delete_identity(
        &self,
        request: Request<v1::DeleteIdentityRequest>,
    ) -> Answer<v1::IdentitiesChangeResponse> {
        let (actor, idempotency) = change_of(&request, &request.get_ref().idempotency_key);
        let asked = request.into_inner();
        let tenant = self.tenant(&asked.tenant).await?;
        let delete = ChangeIdentity {
            idempotency,
            expected_revision: asked.expected_revision,
            allow_widen: asked.allow_widen,
        };
        self.blocking(move |authority| {
            authority.delete_identity(&actor, tenant, &asked.name, delete)
        })
        .await
        .map(|answer| Response::new(identities_answer(answer)))
    }

    async fn explain_identity(
        &self,
        request: Request<v1::ExplainIdentityRequest>,
    ) -> Answer<v1::ExplainIdentityResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let tenant = self.tenant(&asked.tenant).await?;
        self.read(
            self.pooled(move |authority| {
                authority.explain_identity(&actor, tenant, &asked.name, &asked.resource)
            })
            .await,
            explained_out,
        )
    }

    async fn whoami(
        &self,
        request: Request<v1::WhoamiRequest>,
    ) -> Answer<v1::ExplainIdentityResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let tenant = self.tenant(&asked.tenant).await?;
        self.read(
            self.pooled(move |authority| {
                authority.whoami(&actor, tenant, Some(asked.resource.as_str()))
            })
            .await,
            explained_out,
        )
    }

    async fn list_assignments(
        &self,
        request: Request<v1::ListAssignmentsRequest>,
    ) -> Answer<v1::ListAssignmentsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let tenant = self.tenant(&asked.tenant).await?;
        self.read(
            self.pooled(move |authority| authority.list_assignments(&actor, tenant, &asked.name))
                .await,
            |listed| v1::ListAssignmentsResponse {
                identity: listed.identity,
                identifier: listed.identifier,
                permissions: listed
                    .permissions
                    .into_iter()
                    .map(destination_out)
                    .collect(),
                revision: listed.revision,
            },
        )
    }

    async fn attach_permission(
        &self,
        request: Request<v1::AttachPermissionRequest>,
    ) -> Answer<v1::AttachPermissionResponse> {
        let (actor, idempotency) = change_of(&request, &request.get_ref().idempotency_key);
        let asked = request.into_inner();
        let tenant = self.tenant(&asked.tenant).await?;
        let attach = AttachPermission {
            idempotency,
            resource: asked.resource,
            assignments: asked.assignments,
            expected_revision: asked.expected_revision,
            barrier: asked.barrier,
            expire_after: asked.expire_after,
            max_session: asked.max_session,
            plan: plan_of(asked.plan),
        };
        let attached = self
            .blocking(move |authority| {
                authority.attach_permission(&actor, tenant, &asked.name, attach)
            })
            .await?;
        Ok(Response::new(v1::AttachPermissionResponse {
            answer: Some(answer_out(attached.answer)),
            identity: attached.identity,
            identifier: attached.identifier,
            resource: attached.resource,
            assignments: attached
                .assignments
                .into_iter()
                .map(assignment_out)
                .collect(),
            operations: attached.operations,
        }))
    }

    async fn detach_permission(
        &self,
        request: Request<v1::DetachPermissionRequest>,
    ) -> Answer<v1::IdentitiesChangeResponse> {
        let (actor, idempotency) = change_of(&request, &request.get_ref().idempotency_key);
        let asked = request.into_inner();
        let tenant = self.tenant(&asked.tenant).await?;
        let detach = DetachPermission {
            idempotency,
            id: asked.id,
            resource: asked.resource,
            expected_revision: asked.expected_revision,
            allow_widen: asked.allow_widen,
        };
        self.blocking(move |authority| {
            authority.detach_permission(&actor, tenant, &asked.name, detach)
        })
        .await
        .map(|answer| Response::new(identities_answer(answer)))
    }

    async fn list_identity_tokens(
        &self,
        request: Request<v1::ListIdentityTokensRequest>,
    ) -> Answer<v1::ListTokensResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let tenant = self.tenant(&asked.tenant).await?;
        self.read(
            self.pooled(move |authority| {
                authority.list_tokens(
                    &actor,
                    Some((tenant, &asked.name)),
                    Some(&asked.status),
                    page_size_of(asked.page_size),
                    page_token_of(&asked.page_token),
                )
            })
            .await,
            |listed| v1::ListTokensResponse {
                tokens: listed.tokens.into_iter().map(token_out).collect(),
                next_page_token: listed.next_page_token,
            },
        )
    }

    async fn export_identities(
        &self,
        request: Request<v1::ExportIdentitiesRequest>,
    ) -> Answer<v1::IdentitiesDocument> {
        let actor = permguard_transport::actor_of(request.extensions());
        let tenant = self.tenant(&request.into_inner().tenant).await?;
        let body_bytes = self.body_bytes;
        self.read(
            self.pooled(move |authority| {
                let document = authority.export_identities(&actor, tenant)?;
                identities_apply_back(identities_document_out(document), body_bytes)
            })
            .await,
            |document| document,
        )
    }

    async fn apply_identities(
        &self,
        request: Request<v1::ApplyIdentitiesRequest>,
    ) -> Answer<v1::IdentitiesChangeResponse> {
        let (actor, idempotency) = change_of(&request, &request.get_ref().idempotency_key);
        let asked = request.into_inner();
        let tenant = self.tenant(&asked.tenant).await?;
        let apply = ApplyIdentities {
            idempotency,
            document: identities_document_in(asked.document)?,
            prune: asked.prune,
            dry_run: asked.dry_run,
            allow_widen: asked.allow_widen,
        };
        self.blocking(move |authority| authority.apply_identities(&actor, tenant, apply))
            .await
            .map(|answer| Response::new(identities_answer(answer)))
    }
}

#[tonic::async_trait]
impl v1::permission_service_server::PermissionService for Served {
    async fn list_permissions(
        &self,
        request: Request<v1::ListPermissionsRequest>,
    ) -> Answer<v1::ListPermissionsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        self.read(
            self.pooled(move |authority| {
                authority.list_permissions(
                    &actor,
                    page_size_of(asked.page_size),
                    page_token_of(&asked.page_token),
                )
            })
            .await,
            |listed| v1::ListPermissionsResponse {
                version: listed.version,
                permissions: listed.permissions.into_iter().map(permission_out).collect(),
                next_page_token: listed.next_page_token,
            },
        )
    }

    async fn get_permission(
        &self,
        request: Request<v1::GetPermissionRequest>,
    ) -> Answer<v1::GetPermissionResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let name = request.into_inner().name;
        self.read(
            self.pooled(move |authority| authority.get_permission(&actor, &name))
                .await,
            |permission| v1::GetPermissionResponse {
                permission: Some(permission_out(permission)),
            },
        )
    }

    async fn list_holders(
        &self,
        request: Request<v1::ListHoldersRequest>,
    ) -> Answer<v1::ListHoldersResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let tenant = match given(asked.tenant) {
            Some(tenant) => Some(self.tenant(&tenant).await?),
            None => None,
        };
        self.read(
            self.pooled(move |authority| {
                authority.list_holders(
                    &actor,
                    &asked.name,
                    tenant,
                    page_size_of(asked.page_size),
                    page_token_of(&asked.page_token),
                )
            })
            .await,
            |listed| v1::ListHoldersResponse {
                permission: listed.permission,
                holders: listed
                    .holders
                    .into_iter()
                    .map(|holder| v1::Holder {
                        tenant: holder.tenant,
                        name: holder.name,
                        identifier: holder.identifier,
                        resource: holder.resource,
                        assignment: holder.assignment,
                    })
                    .collect(),
                next_page_token: listed.next_page_token,
            },
        )
    }
}

fn revocation_out(revocation: RevocationView) -> v1::Revocation {
    v1::Revocation {
        revoked: revocation.revoked,
        identifier: revocation.identifier,
        thumbprint: revocation.thumbprint,
        identity_source: revocation.identity_source,
        serial: revocation.serial,
        revoked_at: revocation.revoked_at,
    }
}

#[tonic::async_trait]
impl v1::revocation_service_server::RevocationService for Served {
    async fn list_revocations(
        &self,
        request: Request<v1::ListRevocationsRequest>,
    ) -> Answer<v1::ListRevocationsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let size = (asked.page_size > 0).then_some(asked.page_size as usize);
        self.pooled(move |authority| {
            authority.list_revocations(&actor, size, Some(&asked.page_token))
        })
        .await
        .map(|listed| {
            Response::new(v1::ListRevocationsResponse {
                revision: listed.revision,
                revocations: listed.revocations.into_iter().map(revocation_out).collect(),
                next_page_token: listed.next_page_token,
            })
        })
        .map_err(|refusal| self.refuse(&refusal))
    }

    async fn revoke_host(
        &self,
        request: Request<v1::RevokeHostRequest>,
    ) -> Answer<v1::RevokeHostResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let revoked = self
            .blocking(move |authority| {
                authority.revoke_host(
                    &actor,
                    RevokeHost {
                        idempotency,
                        identifier: asked.identifier,
                    },
                )
            })
            .await?;
        Ok(Response::new(v1::RevokeHostResponse {
            answer: Some(answer_out(revoked.answer)),
            revocation: Some(revocation_out(revoked.revocation)),
        }))
    }

    async fn report_keys(
        &self,
        request: Request<v1::ReportKeysRequest>,
    ) -> Answer<v1::ReportKeysResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let registrations = asked
            .registrations
            .into_iter()
            .map(|reported| {
                serde_json::from_str(&reported.credential)
                    .map(|credential| ReportedRegistration {
                        registration: reported.registration,
                        credential,
                    })
                    .map_err(|_| Status::invalid_argument("a reported credential key is not a JWK"))
            })
            .collect::<Result<Vec<_>, Status>>()?;
        let reported = self
            .blocking(move |authority| {
                authority.report_keys(
                    &actor,
                    ReportKeys {
                        idempotency,
                        host: asked.host,
                        enrollment: asked.enrollment,
                        registrations,
                    },
                )
            })
            .await?;
        Ok(Response::new(v1::ReportKeysResponse {
            answer: Some(answer_out(reported.answer)),
            denied: reported.denied.into_iter().map(revocation_out).collect(),
        }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::codes;

    use super::*;
    use crate::http::tests::{heaviest_source, heavy_identities};

    /// What the bound counts of a unary message: the message and the prefix gRPC writes before it.
    fn framed(message: &impl prost::Message) -> usize {
        message.encode_to_vec().len() + 5
    }

    /// D-050: an export is given where the message that applies it is one the surface reads, with
    /// a plan and the longest idempotency key or neither, and refused one byte past that, with the
    /// value of `limits.body_bytes` that takes it.
    #[test]
    fn an_export_is_given_where_the_message_that_applies_it_is_read() {
        let document = sources_document_out(heaviest_source());
        let message = framed(&v1::ApplyIdentitySourcesRequest {
            tenant: "platform".to_owned(),
            document: Some(document.clone()),
            prune: true,
            dry_run: true,
            plan: "d258de98a80f45aacc81a37bffd391a4".to_owned(),
            idempotency_key: "k".repeat(MAX_KEY_BYTES),
        });
        // `website/authority-plane/refusals.md` says 6 MiB takes it.
        assert_eq!(message, 5_768_484);
        let given = sources_apply_back(document.clone(), message).expect("a message of the bound");
        assert_eq!(given, document);
        let refused = sources_apply_back(document, message - 1).expect_err("past the bound");
        assert_eq!(refused.code(), codes::iam::EXPORT_TOO_LARGE);
        assert!(
            refused.message().contains(&message.to_string()),
            "{refused}"
        );
    }

    /// The same of a tenant's identities.
    #[test]
    fn an_export_of_identities_is_given_where_the_message_that_applies_it_is_read() {
        let document = identities_document_out(heavy_identities());
        let message = framed(&v1::ApplyIdentitiesRequest {
            tenant: "platform".to_owned(),
            document: Some(document.clone()),
            prune: true,
            dry_run: true,
            allow_widen: true,
            idempotency_key: "k".repeat(MAX_KEY_BYTES),
        });
        let given =
            identities_apply_back(document.clone(), message).expect("a message of the bound");
        assert_eq!(given, document);
        let refused = identities_apply_back(document, message - 1).expect_err("past the bound");
        assert_eq!(refused.code(), codes::iam::EXPORT_TOO_LARGE);
        assert!(
            refused.message().contains(&message.to_string()),
            "{refused}"
        );
    }
}
