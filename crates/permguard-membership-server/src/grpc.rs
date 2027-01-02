// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! `permguard.membership.v1`: `MembershipService` (WP-4.1) and `GrantService`, the memberships, the
//! peer identity verified under their trust, and the grants, each rpc one call into the facade the
//! REST routes call; and `PeerSessionService`, the channel between two Hosts. Bytes the facade
//! answers base64url travel raw; an empty string is an absent member, as it is everywhere on gRPC.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::HostId;
use tonic::{Request, Response, Status};

use permguard_host::membership::grants::GrantChange;
use permguard_host_core::operations::membership::{
    AppraiseMember, ApprovalView, ApproveMember, AssuranceOffer, AssuranceView, ChangeGrant,
    ChangeMember, ChangeMemberRecord, ControlEnded, CreateGrant, EvidenceView, GrantChanged,
    GrantView, LeasePolicyView, LimitsView, ManagementAnswer, MemberChanged, MemberView,
    NarrowView, PlanMemberRevoke, ReleaseControl, ReplaceControl, RevokeBinding, RunMemberRevoke,
    SyncMembership, TaskView, VerifyMember,
};

use permguard_contracts::membership::v1 as membership_v1;
use permguard_contracts::membership::v1::grant_service_server::{GrantService, GrantServiceServer};
use permguard_contracts::membership::v1::membership_service_server::{
    MembershipService, MembershipServiceServer,
};
use permguard_contracts::membership::v1::peer_session_service_server::{
    PeerSessionService, PeerSessionServiceServer,
};
use permguard_server::host_api::grpc::{b64, blank, raw, receipt, space_out};
use permguard_server::plane::GrpcServices;

use crate::{ServedMemberships, peer};

type Answer<T> = Result<Response<T>, Status>;

/// The services of the Operations API. The channel between two Hosts is among them only to say
/// where it is served.
pub(crate) fn services(served: &ServedMemberships) -> GrpcServices {
    let mut services = GrpcServices::default();
    services.add_service(MembershipServiceServer::new(served.clone()));
    services.add_service(GrantServiceServer::new(served.clone()));
    services.add_service(sessions(served));
    services
}

/// The service of the PeerChannel, each message within a peer session's frame.
pub(crate) fn sessions(served: &ServedMemberships) -> PeerSessionServiceServer<ServedMemberships> {
    PeerSessionServiceServer::new(served.clone())
        .max_decoding_message_size(permguard_membership::channel::MAX_MESSAGE_BYTES)
}

fn task_in(task: membership_v1::MembershipTask) -> TaskView {
    let limits = task.limits.unwrap_or_default();
    TaskView {
        task_id: task.task_id,
        task_type: task.r#type,
        provider_role: blank(task.provider_role),
        consumer_role: blank(task.consumer_role),
        selector: task.selector,
        resource_types: task.resource_types,
        required: task.required,
        limits: LimitsView {
            max_body_bytes: limits.max_body_bytes,
            max_concurrency: limits.max_concurrency,
            max_rate_per_minute: limits.max_rate_per_minute,
            max_batch_records: limits.max_batch_records,
            retention_seconds: limits.retention_seconds,
        },
        assurance_requirements: task.assurance_requirements,
        version: (task.version != 0).then_some(task.version),
    }
}

fn task_out(task: TaskView) -> membership_v1::MembershipTask {
    membership_v1::MembershipTask {
        task_id: task.task_id,
        r#type: task.task_type,
        provider_role: task.provider_role.unwrap_or_default(),
        consumer_role: task.consumer_role.unwrap_or_default(),
        selector: task.selector,
        resource_types: task.resource_types,
        required: task.required,
        limits: Some(membership_v1::TaskLimits {
            max_body_bytes: task.limits.max_body_bytes,
            max_concurrency: task.limits.max_concurrency,
            max_rate_per_minute: task.limits.max_rate_per_minute,
            max_batch_records: task.limits.max_batch_records,
            retention_seconds: task.limits.retention_seconds,
        }),
        assurance_requirements: task.assurance_requirements,
        version: task.version.unwrap_or(1),
    }
}

fn scope_in(scope: membership_v1::MembershipScope) -> NarrowView {
    NarrowView {
        selector: scope.selector,
        tasks: scope.tasks.into_iter().map(task_in).collect(),
    }
}

fn lease_in(policy: membership_v1::LeasePolicy) -> LeasePolicyView {
    LeasePolicyView {
        max_session_seconds: policy.max_session_seconds,
        offline_grace_seconds: policy.offline_grace_seconds,
        clock_skew_seconds: policy.clock_skew_seconds,
        dormant_after_seconds: policy.dormant_after_seconds,
        revoke_after_seconds: policy.revoke_after_seconds,
    }
}

fn lease_out(policy: LeasePolicyView) -> membership_v1::LeasePolicy {
    membership_v1::LeasePolicy {
        max_session_seconds: policy.max_session_seconds,
        offline_grace_seconds: policy.offline_grace_seconds,
        clock_skew_seconds: policy.clock_skew_seconds,
        dormant_after_seconds: policy.dormant_after_seconds,
        revoke_after_seconds: policy.revoke_after_seconds,
    }
}

fn approvals_in(approvals: Vec<membership_v1::OperatorApproval>) -> Vec<ApprovalView> {
    approvals
        .into_iter()
        .map(|approval| ApprovalView {
            control: approval.control,
            reason: approval.reason,
            expires_at: approval.expires_at,
        })
        .collect()
}

/// The evidence travels raw on gRPC and base64url to the facade, as every byte member does.
fn evidence_in(evidence: Vec<membership_v1::AttestationEvidence>) -> Vec<EvidenceView> {
    evidence
        .into_iter()
        .map(|item| EvidenceView {
            verifier: item.verifier,
            evidence: URL_SAFE_NO_PAD.encode(item.evidence),
        })
        .collect()
}

fn assurance_out(view: AssuranceView) -> membership_v1::AssuranceBinding {
    membership_v1::AssuranceBinding {
        verdict: view.verdict,
        current: view.current,
        policy_revision: view.policy_revision,
        task_ids: view.task_ids,
        claims: view
            .claims
            .into_iter()
            .map(|claim| membership_v1::AssuranceClaim {
                control: claim.control,
                class: claim.class,
                by: claim.by,
            })
            .collect(),
        appraised_by: view.appraised_by,
        issued_at: view.issued_at,
        expires_at: view.expires_at,
        binding_digest: view.binding_digest,
    }
}

fn member_out(view: MemberView) -> Result<membership_v1::Member, Status> {
    Ok(membership_v1::Member {
        membership_id: view.membership_id,
        grant_id: view.grant_id,
        role: view.role,
        status: view.status,
        epoch: view.epoch,
        revision: view.revision,
        coordinator: Some(space_out(view.coordinator)),
        member: Some(space_out(view.member)),
        selector: view.selector,
        tasks: view.tasks.into_iter().map(task_out).collect(),
        member_assurance: view.member_assurance,
        lease_policy: view.lease_policy.map(lease_out),
        manifest: view.manifest.as_deref().map(raw).transpose()?,
        updated_at: view.updated_at,
        last_session_at: view.last_session_at,
        assurance: view.assurance.map(assurance_out),
        held_epoch: view.held_epoch,
        member_id: view.member_id.map(HostId::hyphenated),
        name: view.name,
        groups: view.groups,
        kind: view.kind,
        control_state: view.control_state,
        coordinator_address: view.coordinator_address,
        authority: view
            .authority
            .map(|authority| membership_v1::MembershipAuthority {
                issuer: authority.issuer,
            }),
        authority_mismatch: view.authority_mismatch,
        member_endpoints: view
            .member_endpoints
            .map(|endpoints| membership_v1::MemberEndpoints {
                admin: endpoints.admin,
                telemetry: endpoints.telemetry,
                reported_at: endpoints.reported_at,
            }),
        task_leases: view
            .task_leases
            .into_iter()
            .map(|lease| membership_v1::TaskLease {
                task_id: lease.task_id,
                state: lease.state,
                lease_expires_at: lease.lease_expires_at,
                grace_until: lease.grace_until,
            })
            .collect(),
        task_progress: view
            .task_progress
            .into_iter()
            .map(|task| membership_v1::TaskObserved {
                zone_receipts: task
                    .zone_receipts
                    .into_iter()
                    .map(|receipt| membership_v1::ZoneReceipt {
                        behind: receipt.behind,
                        resource: receipt.resource,
                        manifest_epoch: receipt.manifest_epoch,
                        confirmed_at: receipt.confirmed_at,
                        transcript_digest: receipt.transcript_digest,
                        keys: receipt
                            .keys
                            .into_iter()
                            .map(|key| membership_v1::ZoneKeyTuple {
                                purpose: key.purpose,
                                zone_id: key.zone_id.to_string(),
                                scope: key.scope.to_string(),
                                version: key.version,
                            })
                            .collect(),
                    })
                    .collect(),
                task_id: task.task_id,
                last_session_at: task.last_session_at,
                member_reported: task
                    .member_reported
                    .map(|report| membership_v1::MemberReported {
                        report_seq: report.report_seq,
                        manifest_epoch: report.manifest_epoch,
                        member_boot_id: report.member_boot_id,
                        reported_at: report.reported_at,
                        received_at: report.received_at,
                        resources: report
                            .resources
                            .into_iter()
                            .map(|resource| membership_v1::ProgressResource {
                                resource: resource.resource,
                                state: resource.state,
                                frontier: resource.frontier,
                                checkpoint_digest: resource.checkpoint_digest,
                                verified_at: resource.verified_at,
                                reason: resource.reason,
                            })
                            .collect(),
                    }),
                stale: task.stale,
            })
            .collect(),
        appraisal: view
            .appraisal
            .map(|appraisal| {
                Ok::<_, Status>(membership_v1::AppraisalState {
                    policy_revision: appraisal.policy_revision,
                    nonce: raw(&appraisal.nonce)?,
                    requirements: appraisal
                        .requirements
                        .into_iter()
                        .map(|requirement| membership_v1::AssuranceRequirement {
                            control: requirement.control,
                            wants: requirement.wants,
                            declared: requirement.declared,
                        })
                        .collect(),
                })
            })
            .transpose()?,
    })
}

fn change_in(
    membership_id: &str,
    idempotency: Idempotency,
    expected_revision: u64,
    reason: Option<String>,
) -> (String, ChangeMember) {
    (
        membership_id.to_owned(),
        ChangeMember {
            idempotency,
            expected_revision,
            reason,
        },
    )
}

/// The members every transition answers: how far it went, status, epoch and the manifest's bytes.
struct Changed {
    answer: Option<membership_v1::ManagementAnswer>,
    status: String,
    epoch: u64,
    manifest: Vec<u8>,
}

fn ended_out(ended: ControlEnded) -> membership_v1::ControlEnded {
    membership_v1::ControlEnded {
        membership_id: ended.membership_id,
        coordinator: ended.coordinator.hyphenated(),
        status: ended.status,
        answer: Some(management_answer(ended.answer)),
    }
}

fn changed(changed: MemberChanged) -> Result<Changed, Status> {
    Ok(Changed {
        answer: Some(management_answer(changed.answer)),
        status: changed.status,
        epoch: changed.epoch,
        manifest: raw(&changed.manifest)?,
    })
}

#[tonic::async_trait]
impl PeerSessionService for ServedMemberships {
    type PeerChannelStream = tonic::codegen::BoxStream<membership_v1::PeerFrame>;

    /// A membership session (`req1-iam-community.md` Memberships, Transport): the stream's
    /// `authorization`, verified by the listener on its mutual TLS connection into the actor, is
    /// the token of the space it acts for; its `aud` picks the Control Plane space that answers,
    /// before any frame is read.
    async fn peer_channel(
        &self,
        request: Request<tonic::Streaming<membership_v1::PeerFrame>>,
    ) -> Answer<Self::PeerChannelStream> {
        // Membership requests, joins, key registration and task sessions are the Peer API's,
        // `peer` on its own listener; the Operations API is for operators only.
        if !self.host.is_the_peer_api() {
            return Err(Status::unimplemented(
                "the PeerChannel is served by the Peer API listener, `peer.addr`, not by the \
                 Operations API",
            ));
        }
        let peer = request
            .extensions()
            .get::<Arc<permguard_core::PeerIdentity>>()
            .cloned();
        let binding = request
            .extensions()
            .get::<Arc<permguard_core::ChannelBinding>>()
            .cloned();
        let actor = permguard_transport::actor_of(request.extensions());
        let responder = self
            .host
            .blocking_on(&self.memberships, move |api| {
                api.peer_responder(&actor, peer.as_deref(), binding.as_deref())
            })
            .await?;
        Ok(Response::new(peer::respond(
            responder,
            request.into_inner(),
            self.host.pool().clone(),
        )))
    }
}

#[tonic::async_trait]
impl MembershipService for ServedMemberships {
    async fn list_members(
        &self,
        request: Request<membership_v1::ListMembersRequest>,
    ) -> Answer<membership_v1::ListMembersResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let listed = self
            .host
            .blocking_on(&self.memberships, move |api| {
                api.members(
                    &actor,
                    blank(asked.status).as_deref(),
                    (asked.page_size != 0).then_some(asked.page_size as usize),
                    blank(asked.page_token).as_deref(),
                )
            })
            .await?;
        Ok(Response::new(membership_v1::ListMembersResponse {
            members: listed
                .members
                .into_iter()
                .map(member_out)
                .collect::<Result<_, _>>()?,
            next_page_token: listed.next_page_token,
        }))
    }

    async fn get_member(
        &self,
        request: Request<membership_v1::GetMemberRequest>,
    ) -> Answer<membership_v1::GetMemberResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let view = self
            .host
            .blocking_on(&self.memberships, move |api| {
                api.member(&actor, &asked.membership_id)
            })
            .await?;
        Ok(Response::new(membership_v1::GetMemberResponse {
            member: Some(member_out(view)?),
        }))
    }

    async fn verify_identity(
        &self,
        request: Request<membership_v1::VerifyIdentityRequest>,
    ) -> Answer<membership_v1::VerifyIdentityResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let proved = self
            .host
            .awaited(move |api| async move {
                api.verify_identity(
                    &actor,
                    permguard_host_core::operations::host::VerifyIdentity {
                        address: asked.address,
                        identifier: asked.identifier,
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(membership_v1::VerifyIdentityResponse {
            identifier: proved.identifier,
            host_id: proved.host_id.hyphenated(),
            epoch: proved.epoch,
            fingerprint: proved.fingerprint,
            first_fingerprint: proved.first_fingerprint,
            verified: proved.verified,
        }))
    }

    async fn approve_member(
        &self,
        request: Request<membership_v1::ApproveMemberRequest>,
    ) -> Answer<membership_v1::ApproveMemberResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let answer = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.approve_member(
                    &actor,
                    &asked.membership_id,
                    ApproveMember {
                        idempotency,
                        expected_revision: asked.expected_revision,
                        narrow: asked.narrow.map(scope_in),
                        lease_policy: asked.lease_policy.map(lease_in),
                        assurance: asked.assurance.map(|offer| AssuranceOffer {
                            approvals: approvals_in(offer.approvals),
                            evidence: evidence_in(offer.evidence),
                        }),
                        name: asked.name,
                        groups: asked.groups.map(|groups| groups.names),
                    },
                )
                .await
            })
            .await?;
        let Changed {
            answer,
            status,
            epoch,
            manifest,
        } = changed(answer)?;
        Ok(Response::new(membership_v1::ApproveMemberResponse {
            answer,
            status,
            epoch,
            manifest,
        }))
    }

    async fn reject_member(
        &self,
        request: Request<membership_v1::RejectMemberRequest>,
    ) -> Answer<membership_v1::RejectMemberResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let (id, change) = change_in(
            &asked.membership_id,
            idempotency,
            asked.expected_revision,
            asked.reason,
        );
        let answer = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.reject_member(&actor, &id, change).await
            })
            .await?;
        let Changed {
            answer,
            status,
            epoch,
            manifest,
        } = changed(answer)?;
        Ok(Response::new(membership_v1::RejectMemberResponse {
            answer,
            status,
            epoch,
            manifest,
        }))
    }

    async fn suspend_member(
        &self,
        request: Request<membership_v1::SuspendMemberRequest>,
    ) -> Answer<membership_v1::SuspendMemberResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let (id, change) = change_in(
            &asked.membership_id,
            idempotency,
            asked.expected_revision,
            asked.reason,
        );
        let answer = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.suspend_member(&actor, &id, change).await
            })
            .await?;
        let Changed {
            answer,
            status,
            epoch,
            manifest,
        } = changed(answer)?;
        Ok(Response::new(membership_v1::SuspendMemberResponse {
            answer,
            status,
            epoch,
            manifest,
        }))
    }

    async fn resume_member(
        &self,
        request: Request<membership_v1::ResumeMemberRequest>,
    ) -> Answer<membership_v1::ResumeMemberResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let (id, change) = change_in(
            &asked.membership_id,
            idempotency,
            asked.expected_revision,
            asked.reason,
        );
        let answer = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.resume_member(&actor, &id, change).await
            })
            .await?;
        let Changed {
            answer,
            status,
            epoch,
            manifest,
        } = changed(answer)?;
        Ok(Response::new(membership_v1::ResumeMemberResponse {
            answer,
            status,
            epoch,
            manifest,
        }))
    }

    async fn fence_member(
        &self,
        request: Request<membership_v1::FenceMemberRequest>,
    ) -> Answer<membership_v1::FenceMemberResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let (id, change) = change_in(
            &asked.membership_id,
            idempotency,
            asked.expected_revision,
            asked.reason,
        );
        let answer = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.fence_member(&actor, &id, change).await
            })
            .await?;
        let Changed {
            answer,
            status,
            epoch,
            manifest,
        } = changed(answer)?;
        Ok(Response::new(membership_v1::FenceMemberResponse {
            answer,
            status,
            epoch,
            manifest,
        }))
    }

    async fn accept_import_gaps(
        &self,
        request: Request<membership_v1::AcceptImportGapsRequest>,
    ) -> Answer<membership_v1::AcceptImportGapsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let answer = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.accept_import_gaps(
                    &actor,
                    permguard_host_core::operations::membership::AcceptImportGaps {
                        idempotency,
                        resource: asked.resource,
                        origin: asked.origin,
                        run: asked.run,
                        reason: asked.reason,
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(membership_v1::AcceptImportGapsResponse {
            receipt: Some(receipt(answer.receipt)),
            accepted: answer.accepted,
        }))
    }

    async fn change_member_record(
        &self,
        request: Request<membership_v1::ChangeMemberRecordRequest>,
    ) -> Answer<membership_v1::ChangeMemberRecordResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let answer = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.change_member_record(
                    &actor,
                    &asked.membership_id,
                    ChangeMemberRecord {
                        idempotency,
                        expected_revision: asked.expected_revision,
                        name: asked.name,
                        groups: asked.groups.map(|groups| groups.names),
                    },
                )
                .await
            })
            .await?;
        let Changed {
            answer,
            status,
            epoch,
            manifest,
        } = changed(answer)?;
        Ok(Response::new(membership_v1::ChangeMemberRecordResponse {
            answer,
            status,
            epoch,
            manifest,
        }))
    }

    async fn appraise_member(
        &self,
        request: Request<membership_v1::AppraiseMemberRequest>,
    ) -> Answer<membership_v1::AppraiseMemberResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let answer = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.appraise_member(
                    &actor,
                    &asked.membership_id,
                    AppraiseMember {
                        idempotency,
                        expected_revision: asked.expected_revision,
                        approvals: approvals_in(asked.approvals),
                        evidence: evidence_in(asked.evidence),
                        revoke: asked.revoke.map(|revoke| RevokeBinding {
                            reason: revoke.reason,
                        }),
                    },
                )
                .await
            })
            .await?;
        let Changed {
            answer,
            status,
            epoch,
            manifest,
        } = changed(answer)?;
        Ok(Response::new(membership_v1::AppraiseMemberResponse {
            answer,
            status,
            epoch,
            manifest,
        }))
    }

    async fn plan_member_revoke(
        &self,
        request: Request<membership_v1::PlanMemberRevokeRequest>,
    ) -> Answer<membership_v1::PlanMemberRevokeResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let planned = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.plan_member_revoke(
                    &actor,
                    &asked.membership_id,
                    PlanMemberRevoke {
                        idempotency,
                        reason: asked.reason,
                        expected_revision: asked.expected_revision,
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(membership_v1::PlanMemberRevokeResponse {
            plan_id: planned.plan_id,
            plan_digest: planned.plan_digest,
            expires: planned.expires,
            revision: planned.revision,
            receipt: raw(&planned.receipt)?,
            approvals_required: planned.approvals_required,
        }))
    }

    async fn run_member_revoke(
        &self,
        request: Request<membership_v1::RunMemberRevokeRequest>,
    ) -> Answer<membership_v1::RunMemberRevokeResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let answer = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.run_member_revoke(
                    &actor,
                    &asked.membership_id,
                    RunMemberRevoke {
                        idempotency,
                        receipt: b64(&asked.receipt),
                    },
                )
                .await
            })
            .await?;
        let Changed {
            answer,
            status,
            epoch,
            manifest,
        } = changed(answer)?;
        Ok(Response::new(membership_v1::RunMemberRevokeResponse {
            answer,
            status,
            epoch,
            manifest,
        }))
    }

    async fn list_member_sessions(
        &self,
        request: Request<membership_v1::ListMemberSessionsRequest>,
    ) -> Answer<membership_v1::ListMemberSessionsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let listed = self
            .host
            .blocking_on(&self.memberships, move |api| {
                api.member_sessions(&actor, &asked.membership_id)
            })
            .await?;
        Ok(Response::new(membership_v1::ListMemberSessionsResponse {
            sessions: listed
                .sessions
                .into_iter()
                .map(|session| membership_v1::MemberSession {
                    task_id: session.task_id,
                    epoch: session.epoch,
                    member_boot_id: session.member_boot_id,
                    coordinator_boot_id: session.coordinator_boot_id,
                    opened_at: session.opened_at,
                    expires_at: session.expires_at,
                })
                .collect(),
        }))
    }

    async fn replace_control(
        &self,
        request: Request<membership_v1::ReplaceControlRequest>,
    ) -> Answer<membership_v1::ReplaceControlResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let replaced = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.replace_control(
                    &actor,
                    ReplaceControl {
                        idempotency,
                        reason: asked.reason,
                        drain_timeout_seconds: asked.drain_timeout_seconds,
                        abandon_unshipped: asked.abandon_unshipped,
                        space: asked.space,
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(membership_v1::ReplaceControlResponse {
            ended: replaced.ended.into_iter().map(ended_out).collect(),
            abandoned: replaced
                .abandoned
                .into_iter()
                .map(|stream| membership_v1::StreamAbandoned {
                    stream: stream.stream,
                    resource: stream.resource,
                    tail: stream.tail,
                    acknowledged_through: stream.acknowledged_through,
                })
                .collect(),
            joined: replaced
                .joined
                .into_iter()
                .map(member_out)
                .collect::<Result<_, _>>()?,
        }))
    }

    async fn release_control(
        &self,
        request: Request<membership_v1::ReleaseControlRequest>,
    ) -> Answer<membership_v1::ReleaseControlResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let released = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.release_control(
                    &actor,
                    ReleaseControl {
                        idempotency,
                        reason: asked.reason,
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(membership_v1::ReleaseControlResponse {
            ended: released.ended.into_iter().map(ended_out).collect(),
        }))
    }

    async fn sync_membership(
        &self,
        request: Request<membership_v1::SyncMembershipRequest>,
    ) -> Answer<membership_v1::SyncMembershipResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let view = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.sync_membership(&actor, &asked.membership_id, SyncMembership { idempotency })
                    .await
            })
            .await?;
        Ok(Response::new(membership_v1::SyncMembershipResponse {
            member: Some(member_out(view)?),
        }))
    }

    async fn verify_member(
        &self,
        request: Request<membership_v1::VerifyMemberRequest>,
    ) -> Answer<membership_v1::VerifyMemberResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let verified = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.verify_member(&actor, &asked.membership_id, VerifyMember { idempotency })
                    .await
            })
            .await?;
        Ok(Response::new(membership_v1::VerifyMemberResponse {
            membership_id: verified.membership_id,
            status: verified.status,
            scheduled_at: verified.scheduled_at,
            member: Some(member_out(verified.member)?),
            receipt: Some(receipt(verified.receipt)),
        }))
    }
}

fn grant_out(grant: GrantView) -> membership_v1::Grant {
    membership_v1::Grant {
        grant_id: grant.grant_id,
        parent: grant.parent,
        prefix: grant.prefix,
        selector: grant.selector,
        tasks: grant.tasks.into_iter().map(task_out).collect(),
        approval: grant.approval,
        auto_approve_limit: grant.auto_approve_limit,
        max_instances: grant.max_instances,
        max_depth: grant.max_depth,
        expires: grant.expires,
        min_assurance: grant.min_assurance,
        status: grant.status,
        revision: grant.revision,
        created_at: grant.created_at,
        created_by: grant.created_by,
        issuer: grant.issuer,
    }
}

/// How far a change went, as every management change answers it.
fn management_answer(answer: ManagementAnswer) -> membership_v1::ManagementAnswer {
    membership_v1::ManagementAnswer {
        operation_id: answer.operation_id,
        state: answer.state,
        revision: answer.revision,
        tokens_revoked: answer.tokens_revoked,
        propagation: answer.propagation,
        bounded_at: answer.bounded_at,
        witnessed: answer.witnessed,
    }
}

fn grant_changed(changed: GrantChanged) -> membership_v1::GrantResponse {
    membership_v1::GrantResponse {
        answer: Some(management_answer(changed.answer)),
        grant: Some(grant_out(changed.grant)),
        grants_affected: changed.grants_affected,
        memberships_affected: changed.memberships_affected,
    }
}

impl ServedMemberships {
    async fn change_grant(
        &self,
        request: Request<membership_v1::GrantChangeRequest>,
        change: GrantChange,
    ) -> Answer<membership_v1::GrantResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let changed = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.change_grant(
                    &actor,
                    &asked.grant_id,
                    change,
                    ChangeGrant {
                        idempotency,
                        expected_revision: asked.expected_revision,
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(grant_changed(changed)))
    }
}

/// `permguard.membership.v1.GrantService` (Grants and delegation): each rpc one call into the facade
/// the REST routes call.
#[tonic::async_trait]
impl GrantService for ServedMemberships {
    async fn create_grant(
        &self,
        request: Request<membership_v1::CreateGrantRequest>,
    ) -> Answer<membership_v1::GrantResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let asked = request.into_inner();
        let created = self
            .host
            .awaited_on(&self.memberships, move |api| async move {
                api.create_grant(
                    &actor,
                    CreateGrant {
                        idempotency,
                        parent: asked.parent,
                        prefix: asked.prefix,
                        selector: asked.selector,
                        tasks: asked.tasks.into_iter().map(task_in).collect(),
                        approval: asked.approval,
                        auto_approve_limit: asked.auto_approve_limit,
                        max_instances: asked.max_instances,
                        max_depth: asked.max_depth,
                        expires: asked.expires,
                        min_assurance: asked.min_assurance,
                    },
                )
                .await
            })
            .await?;
        Ok(Response::new(grant_changed(created)))
    }

    async fn list_grants(
        &self,
        request: Request<membership_v1::ListGrantsRequest>,
    ) -> Answer<membership_v1::ListGrantsResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let listed = self
            .host
            .blocking_on(&self.memberships, move |api| {
                api.grants(
                    &actor,
                    blank(asked.status).as_deref(),
                    (asked.page_size != 0).then_some(asked.page_size as usize),
                    blank(asked.page_token).as_deref(),
                )
            })
            .await?;
        Ok(Response::new(membership_v1::ListGrantsResponse {
            grants: listed.grants.into_iter().map(grant_out).collect(),
            next_page_token: listed.next_page_token,
        }))
    }

    async fn get_grant(
        &self,
        request: Request<membership_v1::GetGrantRequest>,
    ) -> Answer<membership_v1::GetGrantResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let grant = self
            .host
            .blocking_on(&self.memberships, move |api| {
                api.grant(&actor, &request.get_ref().grant_id)
            })
            .await?;
        Ok(Response::new(membership_v1::GetGrantResponse {
            grant: Some(grant_out(grant)),
        }))
    }

    async fn suspend_grant(
        &self,
        request: Request<membership_v1::GrantChangeRequest>,
    ) -> Answer<membership_v1::GrantResponse> {
        self.change_grant(request, GrantChange::Suspend).await
    }

    async fn resume_grant(
        &self,
        request: Request<membership_v1::GrantChangeRequest>,
    ) -> Answer<membership_v1::GrantResponse> {
        self.change_grant(request, GrantChange::Resume).await
    }

    async fn revoke_grant(
        &self,
        request: Request<membership_v1::GrantChangeRequest>,
    ) -> Answer<membership_v1::GrantResponse> {
        self.change_grant(request, GrantChange::Revoke).await
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_host_core::operations::membership::{
        AppraisalView, ClaimView, RequirementView, SpaceView,
    };

    use super::*;
    use permguard_core::identifier::HostId;

    /// WP-4.2: evidence travels raw on gRPC and reaches the facade as base64url; the binding and
    /// the appraisal state come back field for field, the nonce as raw bytes.
    #[test]
    fn the_assurance_members_map_field_for_field_and_bytes_raw() {
        let evidence = evidence_in(vec![membership_v1::AttestationEvidence {
            verifier: "tpm-quote".to_owned(),
            evidence: vec![0xEE, 0x00, 0xFF],
        }]);
        assert_eq!(evidence[0].verifier, "tpm-quote");
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(&evidence[0].evidence)
                .expect("base64url"),
            [0xEE, 0x00, 0xFF]
        );
        let approvals = approvals_in(vec![membership_v1::OperatorApproval {
            control: permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL.to_owned(),
            reason: "witnessed".to_owned(),
            expires_at: "2099-01-01T00:00:00Z".to_owned(),
        }]);
        assert_eq!(
            approvals,
            [ApprovalView {
                control: permguard_core::domains::assurance::OPERATIONS_DUAL_CONTROL.to_owned(),
                reason: "witnessed".to_owned(),
                expires_at: "2099-01-01T00:00:00Z".to_owned(),
            }]
        );
        let host = SpaceView {
            identifier: "permguard://cluster.local/global/local-region/platform/data-plane/local"
                .to_owned(),
            plane_id: "0190a5c3-0000-7000-8000-000000000012".to_owned(),
            host_id: HostId::parse_hyphenated("0190a5c3-0000-7000-8000-000000000011")
                .expect("a host's id"),
            epoch: 1,
            fingerprint: format!("sha256:{}", "ab".repeat(32)),
        };
        let nonce = [0xA7_u8; 32];
        let view = MemberView {
            grant_id: "0190a5c3-0000-7000-8000-000000000033".to_owned(),
            task_progress: Vec::new(),
            member_id: None,
            name: None,
            groups: Vec::new(),
            kind: None,
            control_state: None,
            coordinator_address: None,
            authority: None,
            authority_mismatch: None,
            member_endpoints: None,
            task_leases: vec![
                permguard_host_core::operations::membership::TaskLeaseView {
                    task_id: "policy-mirror".to_owned(),
                    state: "grace".to_owned(),
                    lease_expires_at: Some("2027-01-01T00:00:30Z".to_owned()),
                    grace_until: Some("2027-01-01T00:01:00Z".to_owned()),
                },
                permguard_host_core::operations::membership::TaskLeaseView {
                    task_id: "decisions".to_owned(),
                    state: "unleased".to_owned(),
                    lease_expires_at: None,
                    grace_until: None,
                },
            ],
            membership_id: "0190a5c3-0000-7000-8000-000000000044".to_owned(),
            role: "coordinator".to_owned(),
            status: "active".to_owned(),
            epoch: 2,
            revision: 3,
            coordinator: host.clone(),
            member: host,
            selector: "plane/data/*".to_owned(),
            tasks: Vec::new(),
            member_assurance: "production".to_owned(),
            lease_policy: None,
            manifest: None,
            updated_at: "2027-01-01T00:00:00Z".to_owned(),
            last_session_at: None,
            assurance: Some(AssuranceView {
                verdict: "accepted".to_owned(),
                current: true,
                policy_revision: format!("sha256:{}", "01".repeat(32)),
                task_ids: vec!["decisions".to_owned()],
                claims: vec![ClaimView {
                    control: permguard_core::domains::assurance::CUSTODY_HSM.to_owned(),
                    class: "attested".to_owned(),
                    by: "tpm-quote".to_owned(),
                }],
                appraised_by: "spiffe://acme/operators/root".to_owned(),
                issued_at: "2027-01-01T00:00:00Z".to_owned(),
                expires_at: "2027-01-31T00:00:00Z".to_owned(),
                binding_digest: format!("sha256:{}", "02".repeat(32)),
            }),
            appraisal: Some(AppraisalView {
                policy_revision: format!("sha256:{}", "01".repeat(32)),
                nonce: URL_SAFE_NO_PAD.encode(nonce),
                requirements: vec![RequirementView {
                    control: permguard_core::domains::assurance::CUSTODY_HSM.to_owned(),
                    wants: Some("attested".to_owned()),
                    declared: false,
                }],
            }),
            held_epoch: Some(7),
        };
        let member = member_out(view).expect("maps");
        let assurance = member.assurance.expect("a binding");
        assert_eq!(assurance.verdict, "accepted");
        assert!(assurance.current);
        assert_eq!(assurance.task_ids, ["decisions"]);
        assert_eq!(assurance.claims[0].class, "attested");
        assert_eq!(assurance.claims[0].by, "tpm-quote");
        assert_eq!(assurance.expires_at, "2027-01-31T00:00:00Z");
        assert_eq!(
            assurance.binding_digest,
            format!("sha256:{}", "02".repeat(32))
        );
        let appraisal = member.appraisal.expect("an appraisal state");
        assert_eq!(appraisal.nonce, nonce);
        assert_eq!(appraisal.requirements[0].wants.as_deref(), Some("attested"));
        assert!(!appraisal.requirements[0].declared);
        assert_eq!(member.held_epoch, Some(7));
        // Each task's standing crosses the binding as the view states it (BUG-0437).
        assert_eq!(
            member.task_leases,
            [
                membership_v1::TaskLease {
                    task_id: "policy-mirror".to_owned(),
                    state: "grace".to_owned(),
                    lease_expires_at: Some("2027-01-01T00:00:30Z".to_owned()),
                    grace_until: Some("2027-01-01T00:01:00Z".to_owned()),
                },
                membership_v1::TaskLease {
                    task_id: "decisions".to_owned(),
                    state: "unleased".to_owned(),
                    lease_expires_at: None,
                    grace_until: None,
                },
            ]
        );
    }
}
