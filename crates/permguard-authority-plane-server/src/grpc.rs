// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The gRPC binding of the Authority Plane: `permguard.authority.v1`, each rpc one call into the
//! same facade the REST routes call.

use std::sync::Arc;

use tonic::{Request, Response, Status};

use permguard_core::Disclosure;

use crate::authority::{
    AccountAnswer, AccountView, AnchorBody, ApplyAuthorities, ApplyRights, ApprovePlan,
    AuthoritiesDocument, Authority, AuthorityAnswer, AuthorityBody, BundleBody, Change,
    CreateAccount, CreateKey, DeleteGrant, EntryBody, GrantBody, KeyView, Refusal, ReportKeys,
    RetireAuthority, RevokeHost, RevokeToken, RightsChange, RightsDocument, RoleView, SetAuthority,
    SetGrant, StateChange, TokenRefusal, TokenView, UpdateAccount,
};
use crate::v1;
use crate::wire;
use permguard_authority_contract::claims;
use permguard_authority_contract::revocations::RevocationView;
use permguard_authority_plane::authorities::Crl;
use permguard_authority_plane::authority::PlanView;
use permguard_core::authz::AuthorizationDetail;
use permguard_host::membership::registration::report::ReportedRegistration;

/// The gRPC path of the token endpoint, which a caller asks without being authenticated first.
pub(crate) const ISSUE_TOKEN_PATH: &str = "/permguard.authority.v1.TokenService/IssueToken";
/// The gRPC paths of the key set and the status lists, which every verifier reads (BUG-0487).
pub(crate) const GET_KEYS_PATH: &str = "/permguard.authority.v1.TokenService/GetKeys";
/// The gRPC path of the published authorities, which every Plane reads.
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

fn key_out(key: KeyView) -> v1::AccessKey {
    v1::AccessKey {
        access_key: key.access_key,
        created_at: key.created_at,
        expires_at: key.expires_at,
        last_used_at: key.last_used_at,
        status: key.status,
    }
}

fn account_out(account: AccountView) -> v1::ServiceAccount {
    v1::ServiceAccount {
        tenant: account.tenant,
        name: account.name,
        identifier: account.identifier,
        description: account.description,
        status: account.status,
        keys: account.keys.into_iter().map(key_out).collect(),
        administrator: account.administrator,
        created_at: account.created_at,
        updated_at: account.updated_at,
        revision: account.revision,
    }
}

fn token_out(token: TokenView) -> v1::TokenSummary {
    v1::TokenSummary {
        jti: token.jti,
        subject: token.subject,
        tenant: token.tenant.unwrap_or_default(),
        access_key: token.access_key,
        audience: token.audience,
        authorization_details: token
            .authorization_details
            .into_iter()
            .map(detail_out)
            .collect(),
        authority: token.authority.unwrap_or_default(),
        issued_at: token.issued_at,
        expires_at: token.expires_at,
        status: token.status,
        status_list: token.status_list,
        index: token.index,
    }
}

fn authority_out(authority: AuthorityBody) -> v1::Authority {
    v1::Authority {
        id: authority.id,
        owner: authority.owner.unwrap_or_default(),
        state: authority.state.unwrap_or_default(),
        format: authority.format,
        anchor: authority
            .anchor
            .map(|anchor| v1::AuthorityAnchor { pem: anchor.pem }),
        crl: authority.crl.map(|crl| v1::AuthorityCrl {
            url: crl.url,
            pem: crl.pem,
        }),
        trust_domain: authority.trust_domain,
        bundle: authority.bundle.map(|bundle| v1::AuthorityBundle {
            url: bundle.url,
            profile: bundle.profile.unwrap_or_default(),
            endpoint_spiffe_id: bundle.endpoint_spiffe_id,
            initial: bundle.initial,
            max_age: bundle.max_age,
        }),
        prefixes: authority.prefixes,
        mappings: authority
            .map
            .into_iter()
            .map(|rule| v1::SpiffeMapping {
                spiffe: rule.spiffe,
                permguard: rule.permguard,
            })
            .collect(),
    }
}

/// The authority a request carries: an `x509` authority's certificates and CRL, or a SPIFFE trust
/// domain's bundle endpoint or fixed root and its rules.
fn authority_in(authority: Option<v1::Authority>) -> Result<AuthorityBody, Status> {
    let authority =
        authority.ok_or_else(|| Status::invalid_argument("the request names no authority"))?;
    Ok(AuthorityBody {
        id: authority.id,
        owner: None,
        state: (!authority.state.is_empty()).then_some(authority.state),
        format: authority.format,
        anchor: authority
            .anchor
            .map(|anchor| AnchorBody { pem: anchor.pem }),
        crl: authority.crl.map(|crl| Crl {
            url: crl.url,
            pem: crl.pem,
        }),
        prefixes: authority.prefixes,
        trust_domain: authority.trust_domain,
        bundle: authority.bundle.map(|bundle| BundleBody {
            url: bundle.url,
            profile: (!bundle.profile.is_empty()).then_some(bundle.profile),
            endpoint_spiffe_id: bundle.endpoint_spiffe_id,
            initial: bundle.initial,
            max_age: bundle.max_age,
        }),
        map: authority
            .mappings
            .into_iter()
            .map(|rule| permguard_authority_contract::published::MapRule {
                spiffe: rule.spiffe,
                permguard: rule.permguard,
            })
            .collect(),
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

fn prefix_out(change: crate::authority::PrefixChange) -> v1::PrefixChange {
    v1::PrefixChange {
        prefix: change.prefix,
        before: change.before,
        after: change.after,
    }
}

fn authority_answer(answer: AuthorityAnswer) -> Response<v1::AuthorityResponse> {
    Response::new(v1::AuthorityResponse {
        answer: Some(answer_out(answer.answer)),
        authority: Some(authority_out(answer.authority)),
        prefixes: answer.prefixes.into_iter().map(prefix_out).collect(),
    })
}

fn document_out(document: AuthoritiesDocument) -> v1::AuthoritiesDocument {
    v1::AuthoritiesDocument {
        version: document.version,
        owner: document.owner,
        revision: document.revision,
        authorities: document
            .authorities
            .into_iter()
            .map(authority_out)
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

fn entry_out(entry: EntryBody) -> v1::RightsEntry {
    v1::RightsEntry {
        identifier: entry.identifier,
        grants: entry
            .grants
            .into_iter()
            .map(|grant| v1::RightsGrant {
                resource: grant.resource,
                scopes: grant.scopes,
            })
            .collect(),
    }
}

fn entry_in(entry: v1::RightsEntry) -> EntryBody {
    EntryBody {
        identifier: entry.identifier,
        grants: entry
            .grants
            .into_iter()
            .map(|grant| GrantBody {
                resource: grant.resource,
                scopes: grant.scopes,
            })
            .collect(),
    }
}

fn change_out(change: RightsChange) -> v1::RightsChange {
    v1::RightsChange {
        action: change.action,
        identifier: change.identifier,
        resource: change.resource,
        before: change.before,
        after: change.after,
        replaced_by: change.replaced_by,
    }
}

fn rights_document_out(document: RightsDocument) -> v1::RightsDocument {
    v1::RightsDocument {
        version: document.version,
        revision: document.revision,
        rights: document.rights.into_iter().map(entry_out).collect(),
    }
}

fn role_out(role: RoleView) -> v1::Role {
    v1::Role {
        name: role.name,
        operations: role.operations,
        class: role.class,
    }
}

/// A token endpoint refusal over gRPC: the same `error` in the message, the class of its status.
fn token_status(refusal: &TokenRefusal) -> Status {
    let message = format!("{}: {}", refusal.error(), refusal.description());
    let mut status = match refusal {
        TokenRefusal::InvalidClient => Status::unauthenticated(message),
        TokenRefusal::TenantForbidden(_)
        | TokenRefusal::TenantFenced
        | TokenRefusal::Admission(_) => Status::permission_denied(message),
        TokenRefusal::SlowDown(_) => Status::resource_exhausted(message),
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
            client_secret: zeroize::Zeroizing::new(asked.client_secret),
            basic: false,
            scope: given(asked.scope),
            authorization_details: given(asked.authorization_details),
            resource: given(asked.resource),
            requested_lifetime: asked.requested_lifetime,
            chain,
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
        tokio::task::spawn_blocking(move || authority.authorities_document())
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

fn account_response(changed: AccountAnswer) -> Response<v1::ServiceAccountResponse> {
    Response::new(v1::ServiceAccountResponse {
        account: Some(account_out(changed.account)),
        answer: Some(answer_out(changed.answer)),
    })
}

#[tonic::async_trait]
impl v1::service_account_service_server::ServiceAccountService for Served {
    async fn list_service_accounts(
        &self,
        request: Request<v1::ListServiceAccountsRequest>,
    ) -> Answer<v1::ListServiceAccountsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let (size, token) = (
            page_size_of(asked.page_size),
            page_token_of(&asked.page_token),
        );
        let listed = match tenant_of(asked.tenant.clone()) {
            Some(tenant) => self.authority.tenant(&tenant).and_then(|tenant| {
                self.authority
                    .list_tenant_accounts(&actor, tenant, size, token)
            }),
            None => self.authority.list_accounts(&actor, size, token),
        };
        listed
            .map(|listed| {
                Response::new(v1::ListServiceAccountsResponse {
                    accounts: listed.accounts.into_iter().map(account_out).collect(),
                    next_page_token: listed.next_page_token,
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn get_service_account(
        &self,
        request: Request<v1::GetServiceAccountRequest>,
    ) -> Answer<v1::ServiceAccountResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        self.authority
            .tenant(&asked.tenant)
            .and_then(|tenant| self.authority.get_account(&actor, tenant, &asked.name))
            .map(|account| {
                Response::new(v1::ServiceAccountResponse {
                    account: Some(account_out(account)),
                    answer: None,
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn create_service_account(
        &self,
        request: Request<v1::CreateServiceAccountRequest>,
    ) -> Answer<v1::ServiceAccountResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let tenant = asked.tenant;
        let create = CreateAccount {
            idempotency,
            name: asked.name,
            description: asked.description,
        };
        self.blocking(move |authority| {
            let tenant = authority.tenant(&tenant)?;
            authority.create_account(&actor, tenant, create)
        })
        .await
        .map(account_response)
    }

    async fn update_service_account(
        &self,
        request: Request<v1::UpdateServiceAccountRequest>,
    ) -> Answer<v1::ServiceAccountResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let (tenant, name) = (asked.tenant, asked.name);
        let update = UpdateAccount {
            idempotency,
            description: asked.description,
            expected_revision: asked.expected_revision,
        };
        self.blocking(move |authority| {
            let tenant = authority.tenant(&tenant)?;
            authority.update_account(&actor, tenant, &name, update)
        })
        .await
        .map(account_response)
    }

    async fn delete_service_account(
        &self,
        request: Request<v1::DeleteServiceAccountRequest>,
    ) -> Answer<v1::DeleteServiceAccountResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let (tenant, name) = (asked.tenant, asked.name);
        let change = Change {
            idempotency,
            expected_revision: asked.expected_revision,
        };
        let deleted = self
            .blocking(move |authority| {
                let tenant = authority.tenant(&tenant)?;
                authority.delete_account(&actor, tenant, &name, change)
            })
            .await?;
        Ok(Response::new(v1::DeleteServiceAccountResponse {
            name: deleted.name,
            answer: Some(answer_out(deleted.answer)),
        }))
    }

    async fn suspend_service_account(
        &self,
        request: Request<v1::ServiceAccountStatusRequest>,
    ) -> Answer<v1::ServiceAccountResponse> {
        self.status_change(request, true).await
    }

    async fn resume_service_account(
        &self,
        request: Request<v1::ServiceAccountStatusRequest>,
    ) -> Answer<v1::ServiceAccountResponse> {
        self.status_change(request, false).await
    }

    async fn list_access_keys(
        &self,
        request: Request<v1::ListAccessKeysRequest>,
    ) -> Answer<v1::ListAccessKeysResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        self.authority
            .tenant(&asked.tenant)
            .and_then(|tenant| {
                self.authority.list_keys(
                    &actor,
                    tenant,
                    &asked.name,
                    page_size_of(asked.page_size),
                    page_token_of(&asked.page_token),
                )
            })
            .map(|listed| {
                Response::new(v1::ListAccessKeysResponse {
                    keys: listed.keys.into_iter().map(key_out).collect(),
                    next_page_token: listed.next_page_token,
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn create_access_key(
        &self,
        request: Request<v1::CreateAccessKeyRequest>,
    ) -> Answer<v1::CreateAccessKeyResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let (tenant, name) = (asked.tenant, asked.name);
        let create = CreateKey {
            idempotency,
            expires_at: asked.expires_at,
        };
        let created = self
            .blocking(move |authority| {
                let tenant = authority.tenant(&tenant)?;
                authority.create_key(&actor, tenant, &name, create)
            })
            .await?;
        Ok(Response::new(v1::CreateAccessKeyResponse {
            key: Some(key_out(created.key.clone())),
            secret_key: created.secret_key.clone(),
            answer: Some(answer_out(created.answer.clone())),
        }))
    }

    async fn delete_access_key(
        &self,
        request: Request<v1::DeleteAccessKeyRequest>,
    ) -> Answer<v1::DeleteAccessKeyResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let (tenant, name, access_key) = (asked.tenant, asked.name, asked.access_key);
        let change = Change {
            idempotency,
            expected_revision: asked.expected_revision,
        };
        let deleted = self
            .blocking(move |authority| {
                let tenant = authority.tenant(&tenant)?;
                authority.delete_key(&actor, tenant, &name, &access_key, change)
            })
            .await?;
        Ok(Response::new(v1::DeleteAccessKeyResponse {
            access_key: deleted.access_key,
            answer: Some(answer_out(deleted.answer)),
        }))
    }
}

impl Served {
    async fn status_change(
        &self,
        request: Request<v1::ServiceAccountStatusRequest>,
        suspended: bool,
    ) -> Answer<v1::ServiceAccountResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let (tenant, name) = (asked.tenant, asked.name);
        let change = Change {
            idempotency,
            expected_revision: asked.expected_revision,
        };
        self.blocking(move |authority| {
            let tenant = authority.tenant(&tenant)?;
            authority.set_account_status(&actor, tenant, &name, suspended, change)
        })
        .await
        .map(account_response)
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
            .list_authorities(
                &actor,
                tenant_of(asked.tenant).as_deref(),
                size,
                Some(&asked.page_token),
            )
            .map(|listed| {
                Response::new(v1::ListAuthoritiesResponse {
                    authorities: listed.authorities.into_iter().map(authority_out).collect(),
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
            .get_authority(&actor, &asked.id, tenant_of(asked.tenant).as_deref())
            .map(|got| {
                Response::new(v1::GetAuthorityResponse {
                    authority: Some(authority_out(got.authority)),
                    revision: got.revision,
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
    }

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
        let id = asked.id;
        let set = SetAuthority {
            authority: authority_in(asked.authority)?,
            tenant: tenant_of(asked.tenant),
            expected_revision: asked.expected_revision,
            allow_widen: asked.allow_widen,
            idempotency,
            plan: plan_of(asked.plan),
        };
        self.blocking(move |authority| authority.set_authority(&actor, &id, set))
            .await
            .map(authority_answer)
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
        let id = asked.id;
        let retire = RetireAuthority {
            tenant: tenant_of(asked.tenant),
            release: asked.release,
            allow_widen: asked.allow_widen,
            expected_revision: asked.expected_revision,
            idempotency,
            plan: plan_of(asked.plan),
        };
        self.blocking(move |authority| authority.retire_authority(&actor, &id, retire))
            .await
            .map(authority_answer)
    }

    async fn export_authorities(
        &self,
        request: Request<v1::ExportAuthoritiesRequest>,
    ) -> Answer<v1::AuthoritiesDocument> {
        let actor = permguard_transport::actor_of(request.extensions());
        let tenant = tenant_of(request.into_inner().tenant);
        self.authority
            .export_authorities(&actor, tenant.as_deref())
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
        let apply = ApplyAuthorities {
            document: AuthoritiesDocument {
                version: document.version,
                owner: document.owner,
                revision: document.revision,
                authorities: document
                    .authorities
                    .into_iter()
                    .map(|authority| authority_in(Some(authority)))
                    .collect::<Result<_, _>>()?,
            },
            tenant: tenant_of(asked.tenant),
            prune: asked.prune,
            dry_run: asked.dry_run,
            allow_widen: asked.allow_widen,
            idempotency,
            plan: plan_of(asked.plan),
        };
        let applied = self
            .blocking(move |authority| authority.apply_authorities(&actor, apply))
            .await?;
        Ok(Response::new(v1::ApplyAuthoritiesResponse {
            answer: Some(answer_out(applied.answer)),
            changes: applied
                .changes
                .into_iter()
                .map(|change| v1::AuthorityChange {
                    id: change.id,
                    action: change.action,
                })
                .collect(),
            prefixes: applied.prefixes.into_iter().map(prefix_out).collect(),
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
        let id = asked.id;
        let change = StateChange {
            tenant: tenant_of(asked.tenant),
            expected_revision: asked.expected_revision,
            idempotency,
            plan: plan_of(asked.plan),
        };
        self.blocking(move |authority| authority.set_authority_state(&actor, &id, enable, change))
            .await
            .map(authority_answer)
    }
}

#[tonic::async_trait]
impl v1::rights_service_server::RightsService for Served {
    async fn list_rights(
        &self,
        request: Request<v1::ListRightsRequest>,
    ) -> Answer<v1::ListRightsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let size = (asked.page_size > 0).then_some(asked.page_size as usize);
        self.authority
            .list_rights(
                &actor,
                Some(&asked.identifier),
                size,
                Some(&asked.page_token),
            )
            .map(|listed| {
                Response::new(v1::ListRightsResponse {
                    entries: listed.entries.into_iter().map(entry_out).collect(),
                    revision: listed.revision,
                    next_page_token: listed.next_page_token,
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn get_rights(
        &self,
        request: Request<v1::GetRightsRequest>,
    ) -> Answer<v1::GetRightsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        self.authority
            .get_rights(&actor, &asked.identifier)
            .map(|got| {
                Response::new(v1::GetRightsResponse {
                    entry: Some(entry_out(got.entry)),
                    revision: got.revision,
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn set_grant(
        &self,
        request: Request<v1::SetGrantRequest>,
    ) -> Answer<v1::SetGrantResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let set = SetGrant {
            identifier: asked.identifier,
            resource: asked.resource,
            scopes: asked.scopes,
            expected_revision: asked.expected_revision,
            barrier: asked.barrier,
            expire_after: asked.expire_after,
            max_session: asked.max_session,
            plan: plan_of(asked.plan),
            idempotency,
        };
        let answered = self
            .blocking(move |authority| authority.set_grant(&actor, set))
            .await?;
        Ok(Response::new(v1::SetGrantResponse {
            answer: Some(answer_out(answered.answer)),
            entry: Some(entry_out(answered.entry)),
        }))
    }

    async fn delete_grant(
        &self,
        request: Request<v1::DeleteGrantRequest>,
    ) -> Answer<v1::DeleteGrantResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let delete = DeleteGrant {
            identifier: asked.identifier,
            resource: asked.resource,
            expected_revision: asked.expected_revision,
            allow_widen: asked.allow_widen,
            idempotency,
        };
        let answered = self
            .blocking(move |authority| authority.delete_grant(&actor, delete))
            .await?;
        Ok(Response::new(v1::DeleteGrantResponse {
            answer: Some(answer_out(answered.answer)),
            changes: answered.changes.into_iter().map(change_out).collect(),
        }))
    }

    async fn explain_right(
        &self,
        request: Request<v1::ExplainRightRequest>,
    ) -> Answer<v1::ExplainRightResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        self.authority
            .explain_right(&actor, &asked.identifier, &asked.resource)
            .map(|explained| {
                Response::new(v1::ExplainRightResponse {
                    entry: explained.entry,
                    destination: explained.destination,
                    scopes: explained.scopes,
                    authorization_details: explained
                        .authorization_details
                        .into_iter()
                        .map(detail_out)
                        .collect(),
                    alternatives: explained
                        .alternatives
                        .into_iter()
                        .map(|alternative| v1::OperationRoles {
                            operation: alternative.operation,
                            roles: alternative.roles,
                        })
                        .collect(),
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn export_rights(
        &self,
        request: Request<v1::ExportRightsRequest>,
    ) -> Answer<v1::RightsDocument> {
        let actor = permguard_transport::actor_of(request.extensions());
        self.authority
            .export_rights(&actor)
            .map(|document| Response::new(rights_document_out(document)))
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn apply_rights(
        &self,
        request: Request<v1::ApplyRightsRequest>,
    ) -> Answer<v1::ApplyRightsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let document = asked
            .document
            .ok_or_else(|| Status::invalid_argument("the request carries no document"))?;
        let apply = ApplyRights {
            document: RightsDocument {
                version: document.version,
                revision: document.revision,
                rights: document.rights.into_iter().map(entry_in).collect(),
            },
            prune: asked.prune,
            dry_run: asked.dry_run,
            allow_widen: asked.allow_widen,
            idempotency,
        };
        let applied = self
            .blocking(move |authority| authority.apply_rights(&actor, apply))
            .await?;
        Ok(Response::new(v1::ApplyRightsResponse {
            answer: Some(answer_out(applied.answer)),
            changes: applied.changes.into_iter().map(change_out).collect(),
        }))
    }
}

#[tonic::async_trait]
impl v1::roles_service_server::RolesService for Served {
    async fn list_roles(
        &self,
        request: Request<v1::ListRolesRequest>,
    ) -> Answer<v1::ListRolesResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let size = (asked.page_size > 0).then_some(asked.page_size as usize);
        self.authority
            .list_roles(&actor, size, Some(&asked.page_token))
            .map(|listed| {
                Response::new(v1::ListRolesResponse {
                    roles: listed.roles.into_iter().map(role_out).collect(),
                    next_page_token: listed.next_page_token,
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
    }

    async fn get_role(&self, request: Request<v1::GetRoleRequest>) -> Answer<v1::GetRoleResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        self.authority
            .get_role(&actor, &asked.role)
            .map(|role| {
                Response::new(v1::GetRoleResponse {
                    role: Some(role_out(role)),
                })
            })
            .map_err(|refusal| self.refuse(&refusal))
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
                serde_json::from_str(&reported.attestation)
                    .map(|attestation| ReportedRegistration {
                        registration: reported.registration,
                        attestation,
                    })
                    .map_err(|_| {
                        Status::invalid_argument("a reported attestation key is not a JWK")
                    })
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
