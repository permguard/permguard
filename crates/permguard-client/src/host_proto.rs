// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Operations API's views from and to `permguard.host.v1` and
//! `permguard.membership.v1`, field for field (WP-4.8): what the
//! server's gRPC binding maps one way, mapped back, so a command reads the same view over gRPC as
//! over REST. Bytes the views spell base64url travel raw on gRPC; an empty string is an absent
//! member, as everywhere on gRPC.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use permguard_core::identifier::{HostId, Uuid, ZoneId};
use permguard_host_core::operations::host::{AuditReference, Planned, Receipt};
use permguard_host_core::operations::membership::{
    AppraisalView, AssuranceView, ClaimView, LeasePolicyView, LimitsView, ManagementAnswer,
    MemberChanged, MemberReportedView, MemberView, NarrowView, ProgressResourceView,
    RequirementView, SessionView, SpaceView, TaskObservedView, TaskView, ZoneReceiptView,
    ZoneTupleView,
};

use crate::grpc::id_of;
use crate::host_v1 as proto;
use crate::membership_v1 as membership_proto;
use permguard_peer_client::failure::Failure;

/// Bytes as the views spell them.
pub(crate) fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The raw bytes a view spells base64url, for a request; a member that does not decode is the
/// caller's mistake, refused before anything is sent.
pub(crate) fn raw(text: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| "a member that should be base64url is not".to_owned())
}

fn blank(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}

pub(crate) fn receipt(receipt: Option<proto::Receipt>) -> Receipt {
    let receipt = receipt.unwrap_or_default();
    let audit = receipt.audit.unwrap_or_default();
    Receipt {
        operation_id: receipt.operation_id,
        revision: receipt.revision,
        audit: AuditReference {
            trail: audit.trail,
            seq: audit.seq,
            digest: audit.digest,
        },
    }
}

pub(crate) fn task_out(task: &TaskView) -> membership_proto::MembershipTask {
    membership_proto::MembershipTask {
        task_id: task.task_id.clone(),
        r#type: task.task_type.clone(),
        provider_role: task.provider_role.clone().unwrap_or_default(),
        consumer_role: task.consumer_role.clone().unwrap_or_default(),
        selector: task.selector.clone(),
        resource_types: task.resource_types.clone(),
        required: task.required,
        limits: Some(membership_proto::TaskLimits {
            max_body_bytes: task.limits.max_body_bytes,
            max_concurrency: task.limits.max_concurrency,
            max_rate_per_minute: task.limits.max_rate_per_minute,
            max_batch_records: task.limits.max_batch_records,
            retention_seconds: task.limits.retention_seconds,
        }),
        assurance_requirements: task.assurance_requirements.clone(),
        version: task.version.unwrap_or(1),
    }
}

pub(crate) fn task_in(task: membership_proto::MembershipTask) -> TaskView {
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

pub(crate) fn scope_out(scope: &NarrowView) -> membership_proto::MembershipScope {
    membership_proto::MembershipScope {
        selector: scope.selector.clone(),
        tasks: scope.tasks.iter().map(task_out).collect(),
    }
}

fn space_in(space: Option<proto::MembershipSpace>) -> Result<SpaceView, Failure> {
    let space = space.unwrap_or_default();
    Ok(SpaceView {
        identifier: space.identifier,
        plane_id: space.plane_id,
        host_id: id_of("a space's Host", &space.host_id, HostId::parse_hyphenated)?,
        epoch: space.epoch,
        fingerprint: space.fingerprint,
    })
}

pub(crate) fn lease_out(policy: &LeasePolicyView) -> membership_proto::LeasePolicy {
    membership_proto::LeasePolicy {
        max_session_seconds: policy.max_session_seconds,
        offline_grace_seconds: policy.offline_grace_seconds,
        clock_skew_seconds: policy.clock_skew_seconds,
        dormant_after_seconds: policy.dormant_after_seconds,
        revoke_after_seconds: policy.revoke_after_seconds,
    }
}

fn lease_in(policy: membership_proto::LeasePolicy) -> LeasePolicyView {
    LeasePolicyView {
        max_session_seconds: policy.max_session_seconds,
        offline_grace_seconds: policy.offline_grace_seconds,
        clock_skew_seconds: policy.clock_skew_seconds,
        dormant_after_seconds: policy.dormant_after_seconds,
        revoke_after_seconds: policy.revoke_after_seconds,
    }
}

fn assurance_in(binding: membership_proto::AssuranceBinding) -> AssuranceView {
    AssuranceView {
        verdict: binding.verdict,
        current: binding.current,
        policy_revision: binding.policy_revision,
        task_ids: binding.task_ids,
        claims: binding
            .claims
            .into_iter()
            .map(|claim| ClaimView {
                control: claim.control,
                class: claim.class,
                by: claim.by,
            })
            .collect(),
        appraised_by: binding.appraised_by,
        issued_at: binding.issued_at,
        expires_at: binding.expires_at,
        binding_digest: binding.binding_digest,
    }
}

pub(crate) fn member_in(member: membership_proto::Member) -> Result<MemberView, Failure> {
    Ok(MemberView {
        membership_id: member.membership_id,
        grant_id: member.grant_id,
        role: member.role,
        status: member.status,
        epoch: member.epoch,
        revision: member.revision,
        coordinator: space_in(member.coordinator)?,
        member: space_in(member.member)?,
        selector: member.selector,
        tasks: member.tasks.into_iter().map(task_in).collect(),
        member_assurance: member.member_assurance,
        lease_policy: member.lease_policy.map(lease_in),
        manifest: member.manifest.as_deref().map(b64),
        updated_at: member.updated_at,
        last_session_at: member.last_session_at,
        assurance: member.assurance.map(assurance_in),
        appraisal: member.appraisal.map(|appraisal| AppraisalView {
            policy_revision: appraisal.policy_revision,
            nonce: b64(&appraisal.nonce),
            requirements: appraisal
                .requirements
                .into_iter()
                .map(|requirement| RequirementView {
                    control: requirement.control,
                    wants: requirement.wants,
                    declared: requirement.declared,
                })
                .collect(),
        }),
        held_epoch: member.held_epoch,
        member_id: member
            .member_id
            .as_deref()
            .map(|id| id_of("a member", id, HostId::parse_hyphenated))
            .transpose()?,
        name: member.name,
        groups: member.groups,
        kind: member.kind,
        control_state: member.control_state,
        coordinator_address: member.coordinator_address,
        authority: member.authority.map(|authority| {
            permguard_host_core::operations::membership::AuthorityView {
                issuer: authority.issuer,
            }
        }),
        authority_mismatch: member.authority_mismatch,
        member_endpoints: member.member_endpoints.map(|endpoints| {
            permguard_host_core::operations::membership::MemberEndpointsView {
                admin: endpoints.admin,
                telemetry: endpoints.telemetry,
                reported_at: endpoints.reported_at,
            }
        }),
        task_leases: member
            .task_leases
            .into_iter()
            .map(
                |lease| permguard_host_core::operations::membership::TaskLeaseView {
                    task_id: lease.task_id,
                    state: lease.state,
                    lease_expires_at: lease.lease_expires_at,
                    grace_until: lease.grace_until,
                },
            )
            .collect(),
        task_progress: member
            .task_progress
            .into_iter()
            .map(|task| {
                Ok(TaskObservedView {
                    task_id: task.task_id,
                    last_session_at: task.last_session_at,
                    member_reported: task.member_reported.map(|report| MemberReportedView {
                        report_seq: report.report_seq,
                        manifest_epoch: report.manifest_epoch,
                        member_boot_id: report.member_boot_id,
                        reported_at: report.reported_at,
                        received_at: report.received_at,
                        resources: report
                            .resources
                            .into_iter()
                            .map(|resource| ProgressResourceView {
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
                    zone_receipts: task
                        .zone_receipts
                        .into_iter()
                        .map(|receipt| {
                            Ok(ZoneReceiptView {
                                behind: receipt.behind,
                                resource: receipt.resource,
                                manifest_epoch: receipt.manifest_epoch,
                                confirmed_at: receipt.confirmed_at,
                                transcript_digest: receipt.transcript_digest,
                                keys: receipt
                                    .keys
                                    .into_iter()
                                    .map(|key| {
                                        Ok(ZoneTupleView {
                                            purpose: key.purpose,
                                            zone_id: id_of(
                                                "a zone key's zone",
                                                &key.zone_id,
                                                ZoneId::parse,
                                            )?,
                                            scope: id_of(
                                                "a zone key's scope",
                                                &key.scope,
                                                Uuid::parse,
                                            )?,
                                            version: key.version,
                                        })
                                    })
                                    .collect::<Result<_, Failure>>()?,
                            })
                        })
                        .collect::<Result<_, Failure>>()?,
                })
            })
            .collect::<Result<_, Failure>>()?,
    })
}

/// What every transition answers.
/// A `control` membership a replace or a release ended, as the facade answers it.
pub(crate) fn ended_in(
    ended: membership_proto::ControlEnded,
) -> Result<permguard_host_core::operations::membership::ControlEnded, Failure> {
    Ok(permguard_host_core::operations::membership::ControlEnded {
        membership_id: ended.membership_id,
        coordinator: id_of(
            "a coordinator",
            &ended.coordinator,
            HostId::parse_hyphenated,
        )?,
        status: ended.status,
        answer: answer_in(ended.answer),
    })
}

/// How far a change went, as every management change answers it.
pub(crate) fn answer_in(answer: Option<membership_proto::ManagementAnswer>) -> ManagementAnswer {
    let answer = answer.unwrap_or_default();
    ManagementAnswer {
        operation_id: answer.operation_id,
        state: answer.state,
        revision: answer.revision,
        tokens_revoked: answer.tokens_revoked,
        propagation: answer.propagation,
        bounded_at: answer.bounded_at,
        witnessed: answer.witnessed,
    }
}

pub(crate) fn changed(
    answer: Option<membership_proto::ManagementAnswer>,
    status: String,
    epoch: u64,
    manifest: &[u8],
) -> MemberChanged {
    MemberChanged {
        answer: answer_in(answer),
        status,
        epoch,
        manifest: b64(manifest),
    }
}

pub(crate) fn session_in(session: membership_proto::MemberSession) -> SessionView {
    SessionView {
        task_id: session.task_id,
        epoch: session.epoch,
        member_boot_id: session.member_boot_id,
        coordinator_boot_id: session.coordinator_boot_id,
        opened_at: session.opened_at,
        expires_at: session.expires_at,
    }
}

/// A plan, from the members every plan answer carries.
pub(crate) fn planned(
    plan_id: String,
    plan_digest: String,
    expires: String,
    revision: u64,
    receipt: &[u8],
    approvals_required: u64,
) -> Planned {
    Planned {
        plan_id,
        plan_digest,
        expires,
        revision,
        receipt: b64(receipt),
        approvals_required,
    }
}
