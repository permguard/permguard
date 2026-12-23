// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The gRPC binding of the Authority Plane: `permguard.authority.v1`, each rpc one call into the
//! same facade the REST routes call.

use std::sync::Arc;

use tonic::{Request, Response, Status};

use permguard_core::Disclosure;

use crate::authority::{
    ApplySources, ApprovePlan, Authority, Refusal, ReportKeys, RevokeHost, RevokeToken,
    SourceAction, SourceAnswer, SourceBody, SourcesDocument, TokenRefusal, TokenView, WriteSource,
};
use crate::v1;
use crate::wire;
use permguard_authority_contract::claims;
use permguard_authority_contract::revocations::RevocationView;
use permguard_authority_plane::authority::PlanView;
use permguard_core::authz::AuthorizationDetail;
use permguard_host::membership::registration::report::ReportedRegistration;

/// The gRPC path of the token endpoint, which a caller asks without being authenticated first.
pub(crate) const ISSUE_TOKEN_PATH: &str = "/permguard.authority.v1.TokenService/IssueToken";
/// The gRPC paths of the key set and the status lists, which every verifier reads (BUG-0487).
pub(crate) const GET_KEYS_PATH: &str = "/permguard.authority.v1.TokenService/GetKeys";
/// The gRPC path of the published Identity Sources, which every Host reads.
pub(crate) const GET_AUTHORITIES_PATH: &str = "/permguard.authority.v1.TokenService/GetAuthorities";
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
}

impl Served {
    fn refuse(&self, refusal: &Refusal) -> Status {
        wire::grpc_refusal(refusal, self.disclosure)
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
        let authority = Arc::clone(&self.authority);
        match tokio::task::spawn_blocking(move || call(&authority)).await {
            Ok(answered) => answered.map_err(|refusal| self.refuse(&refusal)),
            Err(error) => Err(Status::internal(format!(
                "the call did not finish: {error}"
            ))),
        }
    }
}

fn detail_out(detail: AuthorizationDetail) -> v1::AuthorizationDetail {
    written_out(detail.written())
}

fn written_out(detail: claims::AuthorizationDetail) -> v1::AuthorizationDetail {
    v1::AuthorizationDetail {
        r#type: detail.detail_type,
        selector: detail.selector,
        actions: detail.actions,
    }
}

fn token_out(token: TokenView) -> v1::TokenSummary {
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
        authority: token.identity_source.unwrap_or_default(),
        issued_at: token.issued_at,
        expires_at: token.expires_at,
        status: token.status,
        status_list: token.status_list,
        index: token.index,
    }
}

/// `source` as the service carries it: its name, kind and state, an `x509` source's anchor and
/// its first CRL, a `spiffe` source's trust domain, bundle or fixed root and SPIFFE rules, of
/// `tenant`.
fn authority_out(tenant: &str, source: SourceBody) -> v1::Authority {
    let member = |name: &str| source.settings.get(name).cloned();
    let text = |value: Option<serde_json::Value>, name: &str| {
        value
            .as_ref()
            .and_then(|value| value.get(name))
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
    };
    let bundle = member("bundle");
    v1::Authority {
        id: source.name,
        owner: tenant.to_owned(),
        state: source.state.unwrap_or_default(),
        format: source.kind,
        anchor: text(member("anchor"), "pem").map(|pem| v1::AuthorityAnchor { pem }),
        crl: member("crl")
            .and_then(|crl| crl.as_array().and_then(|crls| crls.first().cloned()))
            .map(|crl| v1::AuthorityCrl {
                url: text(Some(crl.clone()), "url"),
                pem: text(Some(crl), "pem"),
            }),
        trust_domain: member("trust_domain").and_then(|value| value.as_str().map(str::to_owned)),
        bundle: bundle.clone().and_then(|bundle| {
            Some(v1::AuthorityBundle {
                url: text(Some(bundle.clone()), "url")?,
                profile: text(Some(bundle.clone()), "profile").unwrap_or_default(),
                endpoint_spiffe_id: text(Some(bundle.clone()), "endpoint_spiffe_id"),
                initial: None,
                max_age: bundle.get("max_age").and_then(serde_json::Value::as_u64),
            })
        }),
        prefixes: Vec::new(),
        mappings: member("map")
            .and_then(|map| map.as_array().cloned())
            .unwrap_or_default()
            .into_iter()
            .filter_map(|rule| {
                Some(v1::SpiffeMapping {
                    spiffe: text(Some(rule.clone()), "spiffe")?,
                    permguard: text(Some(rule), "permguard")?,
                })
            })
            .collect(),
    }
}

/// The source a request carries: an `x509` source's certificates and CRL, or a SPIFFE trust
/// domain's bundle endpoint or fixed root and its rules. A source holds no prefix: the identities
/// that admit it say what it proves.
fn authority_in(authority: Option<v1::Authority>) -> Result<SourceBody, Status> {
    let authority =
        authority.ok_or_else(|| Status::invalid_argument("the request names no source"))?;
    if !authority.prefixes.is_empty() {
        return Err(Status::invalid_argument(
            "an Identity Source holds no prefixes: the identities that admit it say what it proves",
        ));
    }
    let mut settings = permguard_authority_plane::identity_sources::Settings::new();
    if let Some(anchor) = authority.anchor {
        settings.insert(
            "anchor".to_owned(),
            serde_json::json!({ "pem": anchor.pem }),
        );
    }
    if let Some(crl) = authority.crl {
        let mut entry = serde_json::Map::new();
        if let Some(url) = crl.url {
            entry.insert("url".to_owned(), url.into());
        }
        if let Some(pem) = crl.pem {
            entry.insert("pem".to_owned(), pem.into());
        }
        settings.insert("crl".to_owned(), serde_json::json!([entry]));
    }
    if let Some(trust_domain) = authority.trust_domain {
        settings.insert("trust_domain".to_owned(), trust_domain.into());
    }
    if let Some(bundle) = authority.bundle {
        let mut endpoint = serde_json::Map::new();
        endpoint.insert("url".to_owned(), bundle.url.into());
        if !bundle.profile.is_empty() {
            endpoint.insert("profile".to_owned(), bundle.profile.into());
        }
        if let Some(id) = bundle.endpoint_spiffe_id {
            endpoint.insert("endpoint_spiffe_id".to_owned(), id.into());
        }
        if let Some(initial) = bundle.initial {
            endpoint.insert("initial".to_owned(), initial.into());
        }
        if let Some(max_age) = bundle.max_age {
            endpoint.insert("max_age".to_owned(), max_age.into());
        }
        settings.insert("bundle".to_owned(), serde_json::Value::Object(endpoint));
    }
    if !authority.mappings.is_empty() {
        let rules: Vec<serde_json::Value> = authority
            .mappings
            .into_iter()
            .map(|rule| serde_json::json!({ "spiffe": rule.spiffe, "permguard": rule.permguard }))
            .collect();
        settings.insert("map".to_owned(), serde_json::Value::Array(rules));
    }
    Ok(SourceBody {
        name: authority.id,
        kind: authority.format,
        state: (!authority.state.is_empty()).then_some(authority.state),
        settings,
    })
}

fn answer_out(answer: crate::authority::ManagementAnswer) -> v1::ManagementAnswer {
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

fn authority_answer(tenant: &str, answer: SourceAnswer) -> Response<v1::AuthorityResponse> {
    Response::new(v1::AuthorityResponse {
        answer: Some(answer_out(answer.answer)),
        authority: Some(authority_out(tenant, answer.identity_source)),
        prefixes: Vec::new(),
    })
}

fn document_out(document: SourcesDocument) -> v1::AuthoritiesDocument {
    let tenant = document.tenant;
    v1::AuthoritiesDocument {
        version: document.version,
        owner: tenant.clone(),
        revision: document.revision.unwrap_or_default(),
        authorities: document
            .identity_sources
            .into_iter()
            .map(|source| authority_out(&tenant, source))
            .collect(),
    }
}

/// The tenant a request names: empty is none.
fn tenant_of(tenant: String) -> Option<String> {
    (!tenant.trim().is_empty()).then_some(tenant)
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

fn plan_out(plan: PlanView) -> v1::Plan {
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
        TokenRefusal::SlowDown(_) | TokenRefusal::RateLimited => {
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
                self.authority.record_refused("", &source, &refusal).await;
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
        let answered = crate::http::issue(&self.authority, parsed, source).await;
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
                        .map(written_out)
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
        self.authority
            .keys_document()
            .map(|document| {
                Response::new(v1::GetKeysResponse {
                    jwks_json: document.to_string(),
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn get_authorities(
        &self,
        _request: Request<v1::GetAuthoritiesRequest>,
    ) -> Answer<v1::GetAuthoritiesResponse> {
        let authority = Arc::clone(&self.authority);
        tokio::task::spawn_blocking(move || authority.identity_sources_document())
            .await
            .map_err(|error| Status::internal(format!("the call did not finish: {error}")))?
            .map(|document| Response::new(v1::GetAuthoritiesResponse { document }))
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn list_status_lists(
        &self,
        _request: Request<v1::ListStatusListsRequest>,
    ) -> Answer<v1::ListStatusListsResponse> {
        self.authority
            .list_ids()
            .map(|lists| Response::new(v1::ListStatusListsResponse { lists }))
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn get_status_list(
        &self,
        request: Request<v1::GetStatusListRequest>,
    ) -> Answer<v1::GetStatusListResponse> {
        self.authority
            .list_token(&request.into_inner().id)
            .map(|token| Response::new(v1::GetStatusListResponse { token }))
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn list_tokens(
        &self,
        request: Request<v1::ListTokensRequest>,
    ) -> Answer<v1::ListTokensResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let account = match tenant_of(asked.tenant) {
            Some(tenant) => Some((
                self.authority
                    .tenant(&tenant)
                    .map_err(|refusal| self.refuse(&refusal))?,
                asked.account,
            )),
            None => None,
        };
        self.authority
            .list_tokens(
                &actor,
                account
                    .as_ref()
                    .map(|(tenant, name)| (*tenant, name.as_str())),
                Some(&asked.status),
                page_size_of(asked.page_size),
                page_token_of(&asked.page_token),
            )
            .map(|listed| {
                Response::new(v1::ListTokensResponse {
                    tokens: listed.tokens.into_iter().map(token_out).collect(),
                    next_page_token: listed.next_page_token,
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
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
        self.authority
            .get_plan(&actor, &request.into_inner().plan_id)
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
impl v1::attestation_service_server::AttestationService for Served {
    async fn list_authorities(
        &self,
        request: Request<v1::ListAuthoritiesRequest>,
    ) -> Answer<v1::ListAuthoritiesResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let size = (asked.page_size > 0).then_some(asked.page_size as usize);
        self.authority
            .list_identity_sources(
                &actor,
                tenant_of(asked.tenant).as_deref(),
                size,
                Some(&asked.page_token),
            )
            .map(|listed| {
                Response::new(v1::ListAuthoritiesResponse {
                    authorities: listed
                        .identity_sources
                        .into_iter()
                        .map(|listed| authority_out(&listed.tenant, listed.identity_source))
                        .collect(),
                    revision: listed.revision,
                    next_page_token: listed.next_page_token,
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn get_authority(
        &self,
        request: Request<v1::GetAuthorityRequest>,
    ) -> Answer<v1::GetAuthorityResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        self.authority
            .get_identity_source(&actor, &asked.tenant, &asked.id)
            .map(|got| {
                Response::new(v1::GetAuthorityResponse {
                    authority: Some(authority_out(&asked.tenant, got.identity_source)),
                    revision: got.revision,
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
    }

    /// A source of the tenant named, new, or replaced when the tenant holds it.
    async fn set_authority(
        &self,
        request: Request<v1::SetAuthorityRequest>,
    ) -> Answer<v1::AuthorityResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let (name, tenant) = (asked.id, asked.tenant);
        let write = WriteSource {
            identity_source: authority_in(asked.authority)?,
            expected_revision: asked.expected_revision,
            idempotency,
            plan: plan_of(asked.plan),
        };
        let answered_tenant = tenant.clone();
        self.blocking(move |authority| {
            match authority.get_identity_source(&actor, &tenant, &name) {
                Ok(_) => authority.update_identity_source(&actor, &tenant, &name, write),
                Err(_) => authority.create_identity_source(&actor, &tenant, write),
            }
        })
        .await
        .map(|answer| authority_answer(&answered_tenant, answer))
    }

    async fn disable_authority(
        &self,
        request: Request<v1::AuthorityStateRequest>,
    ) -> Answer<v1::AuthorityResponse> {
        self.authority_state(request, false).await
    }

    async fn enable_authority(
        &self,
        request: Request<v1::AuthorityStateRequest>,
    ) -> Answer<v1::AuthorityResponse> {
        self.authority_state(request, true).await
    }

    async fn retire_authority(
        &self,
        request: Request<v1::RetireAuthorityRequest>,
    ) -> Answer<v1::AuthorityResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        if asked.release || asked.allow_widen {
            return Err(Status::invalid_argument(
                "an Identity Source holds no prefixes to release: retiring it moves no identifier \
                 to another source",
            ));
        }
        let (name, tenant) = (asked.id, asked.tenant);
        let retire = SourceAction {
            expected_revision: asked.expected_revision,
            idempotency,
            plan: plan_of(asked.plan),
        };
        let answered_tenant = tenant.clone();
        self.blocking(move |authority| {
            authority.retire_identity_source(&actor, &tenant, &name, retire)
        })
        .await
        .map(|answer| authority_answer(&answered_tenant, answer))
    }

    async fn export_authorities(
        &self,
        request: Request<v1::ExportAuthoritiesRequest>,
    ) -> Answer<v1::AuthoritiesDocument> {
        let actor = permguard_transport::actor_of(request.extensions());
        let tenant = request.into_inner().tenant;
        self.authority
            .export_identity_sources(&actor, &tenant)
            .map(|document| Response::new(document_out(document)))
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn apply_authorities(
        &self,
        request: Request<v1::ApplyAuthoritiesRequest>,
    ) -> Answer<v1::ApplyAuthoritiesResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let document = asked
            .document
            .ok_or_else(|| Status::invalid_argument("the request carries no document"))?;
        let tenant = asked.tenant;
        let apply = ApplySources {
            document: SourcesDocument {
                version: document.version,
                tenant: document.owner,
                revision: (document.revision > 0).then_some(document.revision),
                identity_sources: document
                    .authorities
                    .into_iter()
                    .map(|authority| authority_in(Some(authority)))
                    .collect::<Result<_, _>>()?,
            },
            prune: asked.prune,
            dry_run: asked.dry_run,
            idempotency,
            plan: plan_of(asked.plan),
        };
        let applied = self
            .blocking(move |authority| authority.apply_identity_sources(&actor, &tenant, apply))
            .await?;
        Ok(Response::new(v1::ApplyAuthoritiesResponse {
            answer: Some(answer_out(applied.answer)),
            changes: applied
                .changes
                .into_iter()
                .map(|change| v1::AuthorityChange {
                    id: change.name,
                    action: change.action,
                })
                .collect(),
            prefixes: Vec::new(),
        }))
    }
}

impl Served {
    async fn authority_state(
        &self,
        request: Request<v1::AuthorityStateRequest>,
        enable: bool,
    ) -> Answer<v1::AuthorityResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let (name, tenant) = (asked.id, asked.tenant);
        let change = SourceAction {
            expected_revision: asked.expected_revision,
            idempotency,
            plan: plan_of(asked.plan),
        };
        let answered_tenant = tenant.clone();
        self.blocking(move |authority| {
            authority.set_identity_source_state(&actor, &tenant, &name, enable, change)
        })
        .await
        .map(|answer| authority_answer(&answered_tenant, answer))
    }
}

fn revocation_out(revocation: RevocationView) -> v1::Revocation {
    v1::Revocation {
        revoked: revocation.revoked,
        identifier: revocation.identifier,
        thumbprint: revocation.thumbprint,
        authority: revocation.authority,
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
        self.authority
            .list_revocations(&actor, size, Some(&asked.page_token))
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
