// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Operations API's key rings, audit trails, configuration and plans, as a client sees them
//! (TC-2): what the `host keys`, `host audit`, `host config` and `host plans` commands reach,
//! over REST and gRPC alike. The answers are the Operations API's own views; bytes the views spell
//! base64url travel raw on gRPC and are spelled back here.

use permguard_host::api::Planned;
use permguard_host::api::audit::{
    AuditAnchorView, AuditCheckpointQuery, AuditCheckpointRequest, AuditCheckpointTaken,
    AuditCheckpointView, AuditCheckpoints, AuditExportPage, AuditExportQuery, AuditGapView,
    AuditQuery, AuditRecordPage, AuditRecordView,
};
use permguard_host::api::backups::{
    AbortBackup, BackupEnded, BackupList, BackupPrepared, BackupView, FinalizeBackup, PrepareBackup,
};
use permguard_host::api::config::{Effective, PublicGrant, Setting};
use permguard_host::api::gc::{GcPlanned, GcRan, PlanGc, RunGc};
use permguard_host::api::keys::{
    KeyBundlePage, KeyBundleQuery, KeyRevoked, KeyStateView, KeyView, PlanKeyRevoke, RingKeyStates,
    RingRotated, RingSummary, RingView, Rings, RotateRing, RunKeyRevoke,
};
use permguard_host::api::plans::{ApprovalView, ApprovePlan, PlanApproved, PlanList, PlanView};
use permguard_host::gc::{Entry, Kept, Report};

#[cfg(feature = "grpc")]
use super::GrpcHost;
#[cfg(feature = "http")]
use super::RestHost;
use super::segment;
#[cfg(feature = "http")]
use super::{json, query_value};
#[cfg(feature = "grpc")]
use crate::host_proto as map;
#[cfg(feature = "grpc")]
use crate::host_v1 as proto;
use permguard_peer_client::failure::Failure;

/// The Host's key rings, audit trails, configuration and plans (TC-2).
pub trait Operations {
    /// `GET /host/v1/keys`, `KeyService.ListKeyRings`.
    fn rings(&self) -> Result<Rings, Failure>;
    /// `GET /host/v1/keys/{ring}`, `KeyService.GetKeyRing`.
    fn ring(&self, ring: &str) -> Result<RingView, Failure>;
    /// `GET /host/v1/keys/{ring}/states`, `KeyService.GetKeyRingStates` (BUG-0439).
    fn ring_key_states(&self, ring: &str) -> Result<RingKeyStates, Failure>;
    /// `POST /host/v1/keys/{ring}/rotate`, `KeyService.RotateKeyRing`.
    fn rotate_ring(&self, ring: &str, request: &RotateRing) -> Result<RingRotated, Failure>;
    /// `POST /host/v1/keys/{ring}/revoke/plan`, `KeyService.PlanKeyRevoke`.
    fn plan_key_revoke(&self, ring: &str, request: &PlanKeyRevoke) -> Result<Planned, Failure>;
    /// `POST /host/v1/keys/{ring}/revoke/run`, `KeyService.RunKeyRevoke`.
    fn run_key_revoke(&self, ring: &str, request: &RunKeyRevoke) -> Result<KeyRevoked, Failure>;
    /// `GET /host/v1/keys/bundle`, `KeyService.GetKeyBundle`: one page.
    fn key_bundle(&self, query: &KeyBundleQuery) -> Result<KeyBundlePage, Failure>;
    /// `GET /host/v1/audit/{class}/records`, `EvidenceService.ListAuditRecords`.
    fn audit_records(&self, class: &str, query: &AuditQuery) -> Result<AuditRecordPage, Failure>;
    /// `GET /host/v1/audit/{class}/checkpoints`, `EvidenceService.ListAuditCheckpoints`.
    fn audit_checkpoints(
        &self,
        class: &str,
        query: &AuditCheckpointQuery,
    ) -> Result<AuditCheckpoints, Failure>;
    /// `POST /host/v1/audit/{class}/checkpoints`, `EvidenceService.CheckpointAudit`.
    fn audit_checkpoint(
        &self,
        class: &str,
        request: &AuditCheckpointRequest,
    ) -> Result<AuditCheckpointTaken, Failure>;
    /// `GET /host/v1/audit/{class}/export`, `EvidenceService.ExportAudit`: one page.
    fn audit_export(
        &self,
        class: &str,
        query: &AuditExportQuery,
    ) -> Result<AuditExportPage, Failure>;
    /// `GET /host/v1/config/effective`, `OperationsService.GetEffectiveConfig`.
    fn effective_config(&self) -> Result<Effective, Failure>;
    /// `GET /host/v1/plans?status`, `OperationsService.ListPlans`.
    fn plans(&self, status: Option<&str>) -> Result<PlanList, Failure>;
    /// `POST /host/v1/plans/{id}/approve`, `OperationsService.ApprovePlan`.
    fn approve_plan(&self, plan_id: &str, request: &ApprovePlan) -> Result<PlanApproved, Failure>;

    /// `POST /host/v1/backup/prepare`, `OperationsService.PrepareBackup` (TC-3).
    fn prepare_backup(&self) -> Result<BackupPrepared, Failure>;
    /// `POST /host/v1/backup/finalize`, `OperationsService.FinalizeBackup`.
    fn finalize_backup(&self, request: &FinalizeBackup) -> Result<BackupEnded, Failure>;
    /// `POST /host/v1/backup/abort`, `OperationsService.AbortBackup`.
    fn abort_backup(&self, request: &AbortBackup) -> Result<BackupEnded, Failure>;
    /// `GET /host/v1/backups`, `OperationsService.ListBackups`.
    fn backups(&self) -> Result<BackupList, Failure>;
    /// `POST /host/v1/gc/{job}/plan`, `OperationsService.PlanGc` (TC-4).
    fn plan_gc(&self, job: &str, request: &PlanGc) -> Result<GcPlanned, Failure>;
    /// `POST /host/v1/gc/{job}/run`, `OperationsService.RunGc`.
    fn run_gc(&self, job: &str, request: &RunGc) -> Result<GcRan, Failure>;
}

#[cfg(feature = "http")]
/// `?name=value&…` of the members given, percent-encoded; empty when none is.
fn query(members: &[(&str, Option<String>)]) -> String {
    let given: Vec<String> = members
        .iter()
        .filter_map(|(name, value)| {
            value
                .as_ref()
                .map(|value| format!("{name}={}", query_value(value)))
        })
        .collect();
    if given.is_empty() {
        String::new()
    } else {
        format!("?{}", given.join("&"))
    }
}

#[cfg(feature = "http")]
impl Operations for RestHost {
    fn rings(&self) -> Result<Rings, Failure> {
        self.get("/host/v1/keys")
    }

    fn ring(&self, ring: &str) -> Result<RingView, Failure> {
        self.get(&format!("/host/v1/keys/{}", segment(ring)?))
    }

    fn ring_key_states(&self, ring: &str) -> Result<RingKeyStates, Failure> {
        self.get(&format!("/host/v1/keys/{}/states", segment(ring)?))
    }

    fn rotate_ring(&self, ring: &str, request: &RotateRing) -> Result<RingRotated, Failure> {
        self.post_keyed(
            &format!("/host/v1/keys/{}/rotate", segment(ring)?),
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn plan_key_revoke(&self, ring: &str, request: &PlanKeyRevoke) -> Result<Planned, Failure> {
        self.post_keyed(
            &format!("/host/v1/keys/{}/revoke/plan", segment(ring)?),
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn run_key_revoke(&self, ring: &str, request: &RunKeyRevoke) -> Result<KeyRevoked, Failure> {
        self.post_keyed(
            &format!("/host/v1/keys/{}/revoke/run", segment(ring)?),
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn key_bundle(&self, asked: &KeyBundleQuery) -> Result<KeyBundlePage, Failure> {
        self.get(&format!(
            "/host/v1/keys/bundle{}",
            query(&[
                ("resource", Some(asked.resource.clone())),
                ("frontier", asked.frontier.clone()),
                ("cursor", asked.cursor.clone()),
                ("limit", asked.limit.map(|limit| limit.to_string())),
            ])
        ))
    }

    fn audit_records(&self, class: &str, asked: &AuditQuery) -> Result<AuditRecordPage, Failure> {
        self.get(&format!(
            "/host/v1/audit/{}/records{}",
            segment(class)?,
            query(&[
                ("resource", Some(asked.resource.clone())),
                ("from", asked.from.map(|from| from.to_string())),
                ("to", asked.to.map(|to| to.to_string())),
                ("cursor", asked.cursor.clone()),
                ("limit", asked.limit.map(|limit| limit.to_string())),
            ])
        ))
    }

    fn audit_checkpoints(
        &self,
        class: &str,
        asked: &AuditCheckpointQuery,
    ) -> Result<AuditCheckpoints, Failure> {
        self.get(&format!(
            "/host/v1/audit/{}/checkpoints{}",
            segment(class)?,
            query(&[
                ("resource", Some(asked.resource.clone())),
                ("period", asked.period.clone()),
            ])
        ))
    }

    fn audit_checkpoint(
        &self,
        class: &str,
        request: &AuditCheckpointRequest,
    ) -> Result<AuditCheckpointTaken, Failure> {
        self.post(
            &format!("/host/v1/audit/{}/checkpoints", segment(class)?),
            &json(request)?,
        )
    }

    fn audit_export(
        &self,
        class: &str,
        asked: &AuditExportQuery,
    ) -> Result<AuditExportPage, Failure> {
        self.get(&format!(
            "/host/v1/audit/{}/export{}",
            segment(class)?,
            query(&[
                ("resource", Some(asked.resource.clone())),
                (
                    "frontier",
                    asked.frontier.map(|frontier| frontier.to_string())
                ),
                ("cursor", asked.cursor.clone()),
                ("limit", asked.limit.map(|limit| limit.to_string())),
            ])
        ))
    }

    fn effective_config(&self) -> Result<Effective, Failure> {
        self.get("/host/v1/config/effective")
    }

    fn plans(&self, status: Option<&str>) -> Result<PlanList, Failure> {
        self.get(&format!(
            "/host/v1/plans{}",
            query(&[("status", status.map(str::to_owned))])
        ))
    }

    fn approve_plan(&self, plan_id: &str, request: &ApprovePlan) -> Result<PlanApproved, Failure> {
        self.post_keyed(
            &format!("/host/v1/plans/{}/approve", segment(plan_id)?),
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn prepare_backup(&self) -> Result<BackupPrepared, Failure> {
        self.post("/host/v1/backup/prepare", &json(&PrepareBackup {})?)
    }

    fn finalize_backup(&self, request: &FinalizeBackup) -> Result<BackupEnded, Failure> {
        self.post("/host/v1/backup/finalize", &json(request)?)
    }

    fn abort_backup(&self, request: &AbortBackup) -> Result<BackupEnded, Failure> {
        self.post("/host/v1/backup/abort", &json(request)?)
    }

    fn backups(&self) -> Result<BackupList, Failure> {
        self.get("/host/v1/backups")
    }

    fn plan_gc(&self, job: &str, request: &PlanGc) -> Result<GcPlanned, Failure> {
        self.post_keyed(
            &format!("/host/v1/gc/{}/plan", segment(job)?),
            &json(request)?,
            request.idempotency.given(),
        )
    }

    fn run_gc(&self, job: &str, request: &RunGc) -> Result<GcRan, Failure> {
        self.post_keyed(
            &format!("/host/v1/gc/{}/run", segment(job)?),
            &json(request)?,
            request.idempotency.given(),
        )
    }
}

#[cfg(feature = "grpc")]
/// An empty string is no value on gRPC.
fn blank(text: Option<&String>) -> String {
    text.cloned().unwrap_or_default()
}

#[cfg(feature = "grpc")]
fn ring_in(answer: proto::GetKeyRingResponse) -> RingView {
    RingView {
        ring: answer.ring,
        epoch: answer.epoch,
        digest: answer.digest,
        binding: answer.binding.as_deref().map(map::b64),
        cache_max_age: answer.cache_max_age,
        keys: answer
            .keys
            .into_iter()
            .map(|key| KeyView {
                kid: key.kid,
                kty: key.kty,
                crv: key.crv,
                x: key.x,
                y: key.y,
                alg: key.alg,
                usage: key.r#use,
            })
            .collect(),
    }
}

/// Where each key of a ring stands, as gRPC carries it (BUG-0439).
#[cfg(feature = "grpc")]
fn key_states_in(answer: proto::GetKeyRingStatesResponse) -> RingKeyStates {
    RingKeyStates {
        ring: answer.ring,
        epoch: answer.epoch,
        keys: answer
            .keys
            .into_iter()
            .map(|key| KeyStateView {
                kid: key.kid,
                state: key.state,
                prepublished_at: key.prepublished_at,
                due_at: key.due_at,
                activated_at: key.activated_at,
                retired_at: key.retired_at,
                revoked_at: key.revoked_at,
            })
            .collect(),
        archived: answer.archived,
    }
}

#[cfg(feature = "grpc")]
fn records_in(records: Vec<proto::AuditRecord>) -> Vec<AuditRecordView> {
    records
        .into_iter()
        .map(|record| AuditRecordView {
            seq: record.seq,
            at: record.at,
            action: record.action,
            outcome: record.outcome,
            digest: record.digest,
            record: map::b64(&record.record),
        })
        .collect()
}

#[cfg(feature = "grpc")]
fn gaps_in(gaps: Vec<proto::AuditGap>) -> Vec<AuditGapView> {
    gaps.into_iter()
        .map(|gap| AuditGapView {
            kind: gap.kind,
            from_seq: gap.from_seq,
            to_seq: gap.to_seq,
            count: gap.count,
            through: gap.through,
        })
        .collect()
}

#[cfg(feature = "grpc")]
fn anchor_in(anchor: Option<proto::AuditAnchor>) -> Option<AuditAnchorView> {
    anchor.map(|anchor| AuditAnchorView {
        low_watermark: anchor.low_watermark,
        through: anchor.through,
        checkpoint: anchor.checkpoint,
    })
}

#[cfg(feature = "grpc")]
fn checkpoints_in(checkpoints: Vec<proto::AuditCheckpoint>) -> Vec<AuditCheckpointView> {
    checkpoints
        .into_iter()
        .map(|checkpoint| AuditCheckpointView {
            name: checkpoint.name,
            envelope: map::b64(&checkpoint.envelope),
            witness: checkpoint.witness.as_deref().map(map::b64),
        })
        .collect()
}

#[cfg(feature = "grpc")]
fn plan_in(plan: proto::OperationPlan) -> PlanView {
    PlanView {
        plan_id: plan.plan_id,
        operation: plan.operation,
        target: plan.target,
        revision: plan.revision,
        principal: plan.principal,
        plan_digest: plan.plan_digest,
        expires: plan.expires,
        approvals_required: plan.approvals_required,
        approvals: plan
            .approvals
            .into_iter()
            .map(|approval| ApprovalView {
                principal: approval.principal,
                approved_at: approval.approved_at,
                approval: map::b64(&approval.approval),
                lapsed: approval.lapsed,
            })
            .collect(),
        status: plan.status,
        receipt: map::b64(&plan.receipt),
    }
}

#[cfg(feature = "grpc")]
impl GrpcHost {
    fn keys_client(
        &self,
    ) -> proto::key_service_client::KeyServiceClient<permguard_peer_client::grpc::AuthChannel> {
        proto::key_service_client::KeyServiceClient::new(self.0.channel())
    }

    pub(super) fn operations_client(
        &self,
    ) -> proto::operations_service_client::OperationsServiceClient<
        permguard_peer_client::grpc::AuthChannel,
    > {
        proto::operations_service_client::OperationsServiceClient::new(self.0.channel())
    }
}

#[cfg(feature = "grpc")]
impl Operations for GrpcHost {
    fn rings(&self) -> Result<Rings, Failure> {
        let answer = self
            .0
            .run(
                "ListKeyRings",
                self.keys_client()
                    .list_key_rings(proto::ListKeyRingsRequest {}),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(Rings {
            rings: answer
                .rings
                .into_iter()
                .map(|ring| RingSummary {
                    ring: ring.ring,
                    keys: ring.keys,
                    digest: ring.digest,
                    epoch: ring.epoch,
                })
                .collect(),
        })
    }

    fn ring(&self, ring: &str) -> Result<RingView, Failure> {
        segment(ring)?;
        let answer = self
            .0
            .run(
                "GetKeyRing",
                self.keys_client().get_key_ring(proto::GetKeyRingRequest {
                    ring: ring.to_owned(),
                }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(ring_in(answer))
    }

    fn ring_key_states(&self, ring: &str) -> Result<RingKeyStates, Failure> {
        segment(ring)?;
        let answer = self
            .0
            .run(
                "GetKeyRingStates",
                self.keys_client()
                    .get_key_ring_states(proto::GetKeyRingStatesRequest {
                        ring: ring.to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(key_states_in(answer))
    }

    fn rotate_ring(&self, ring: &str, request: &RotateRing) -> Result<RingRotated, Failure> {
        segment(ring)?;
        let answer = self
            .0
            .run(
                "RotateKeyRing",
                self.keys_client()
                    .rotate_key_ring(proto::RotateKeyRingRequest {
                        ring: ring.to_owned(),
                        idempotency_key: request.idempotency.given().to_owned(),
                        expected_epoch: request.expected_epoch,
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(RingRotated {
            receipt: map::receipt(answer.receipt),
            kid: answer.kid,
        })
    }

    fn plan_key_revoke(&self, ring: &str, request: &PlanKeyRevoke) -> Result<Planned, Failure> {
        segment(ring)?;
        let answer = self
            .0
            .run(
                "PlanKeyRevoke",
                self.keys_client()
                    .plan_key_revoke(proto::PlanKeyRevokeRequest {
                        ring: ring.to_owned(),
                        idempotency_key: request.idempotency.given().to_owned(),
                        kid: request.kid.clone(),
                        reason: request.reason.clone(),
                        compromised_at: request.compromised_at.clone(),
                        expected_epoch: request.expected_epoch,
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(Planned {
            plan_id: answer.plan_id,
            plan_digest: answer.plan_digest,
            expires: answer.expires,
            revision: answer.revision,
            receipt: map::b64(&answer.receipt),
            approvals_required: answer.approvals_required,
        })
    }

    fn run_key_revoke(&self, ring: &str, request: &RunKeyRevoke) -> Result<KeyRevoked, Failure> {
        segment(ring)?;
        let receipt = map::raw(&request.receipt).map_err(Failure::usage)?;
        let answer = self
            .0
            .run(
                "RunKeyRevoke",
                self.keys_client()
                    .run_key_revoke(proto::RunKeyRevokeRequest {
                        ring: ring.to_owned(),
                        idempotency_key: request.idempotency.given().to_owned(),
                        receipt,
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(KeyRevoked {
            receipt: map::receipt(answer.receipt),
            kid: answer.kid,
        })
    }

    fn key_bundle(&self, asked: &KeyBundleQuery) -> Result<KeyBundlePage, Failure> {
        let answer = self
            .0
            .run(
                "GetKeyBundle",
                self.keys_client()
                    .get_key_bundle(proto::GetKeyBundleRequest {
                        resource: asked.resource.clone(),
                        frontier: blank(asked.frontier.as_ref()),
                        cursor: blank(asked.cursor.as_ref()),
                        limit: asked.limit,
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(KeyBundlePage {
            resource: answer.resource,
            manifest: map::b64(&answer.manifest),
            bundle_digest: answer.bundle_digest,
            total: answer.total,
            items: answer.items.iter().map(|item| map::b64(item)).collect(),
            next_cursor: answer.next_cursor,
        })
    }

    fn audit_records(&self, class: &str, asked: &AuditQuery) -> Result<AuditRecordPage, Failure> {
        segment(class)?;
        let answer = self
            .0
            .run(
                "ListAuditRecords",
                self.evidence_client()
                    .list_audit_records(proto::ListAuditRecordsRequest {
                        class: class.to_owned(),
                        resource: asked.resource.clone(),
                        from: asked.from,
                        to: asked.to,
                        cursor: blank(asked.cursor.as_ref()),
                        limit: asked.limit,
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(AuditRecordPage {
            class: answer.class,
            resource: answer.resource,
            records: records_in(answer.records),
            gaps: gaps_in(answer.gaps),
            frontier: answer.frontier,
            next_cursor: answer.next_cursor,
            anchor: anchor_in(answer.anchor),
        })
    }

    fn audit_checkpoints(
        &self,
        class: &str,
        asked: &AuditCheckpointQuery,
    ) -> Result<AuditCheckpoints, Failure> {
        segment(class)?;
        let answer = self
            .0
            .run(
                "ListAuditCheckpoints",
                self.evidence_client()
                    .list_audit_checkpoints(proto::ListAuditCheckpointsRequest {
                        class: class.to_owned(),
                        resource: asked.resource.clone(),
                        period: blank(asked.period.as_ref()),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(AuditCheckpoints {
            class: answer.class,
            resource: answer.resource,
            checkpoints: checkpoints_in(answer.checkpoints),
            omitted: answer.omitted,
            keys: answer.keys.map(ring_in),
            verification_keys: answer.verification_keys,
        })
    }

    fn audit_checkpoint(
        &self,
        class: &str,
        request: &AuditCheckpointRequest,
    ) -> Result<AuditCheckpointTaken, Failure> {
        segment(class)?;
        let answer = self
            .0
            .run(
                "CheckpointAudit",
                self.evidence_client()
                    .checkpoint_audit(proto::CheckpointAuditRequest {
                        class: class.to_owned(),
                        resource: request.resource.clone(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(AuditCheckpointTaken {
            class: answer.class,
            resource: answer.resource,
            checkpoint: checkpoints_in(answer.checkpoint.into_iter().collect()).pop(),
            verification_keys: answer.verification_keys,
        })
    }

    fn audit_export(
        &self,
        class: &str,
        asked: &AuditExportQuery,
    ) -> Result<AuditExportPage, Failure> {
        segment(class)?;
        let answer = self
            .0
            .run(
                "ExportAudit",
                self.evidence_client()
                    .export_audit(proto::ExportAuditRequest {
                        class: class.to_owned(),
                        resource: asked.resource.clone(),
                        frontier: asked.frontier,
                        cursor: blank(asked.cursor.as_ref()),
                        limit: asked.limit,
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(AuditExportPage {
            class: answer.class,
            resource: answer.resource,
            records: records_in(answer.records),
            gaps: gaps_in(answer.gaps),
            frontier: answer.frontier,
            next_cursor: answer.next_cursor,
            anchor: anchor_in(answer.anchor),
            checkpoints: checkpoints_in(answer.checkpoints),
            omitted: answer.omitted,
            keys: answer.keys.map(ring_in),
            verification_keys: answer.verification_keys,
        })
    }

    fn effective_config(&self) -> Result<Effective, Failure> {
        let answer = self
            .0
            .run(
                "GetEffectiveConfig",
                self.operations_client()
                    .get_effective_config(proto::GetEffectiveConfigRequest {}),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(Effective {
            revision: answer.revision,
            settings: answer
                .settings
                .into_iter()
                .map(|setting| Setting {
                    key: setting.key,
                    value: setting.value,
                    masked: setting.masked,
                    origin: setting.origin,
                    class: setting.class,
                    note: setting.note,
                })
                .collect(),
            public_grants: answer
                .public_grants
                .into_iter()
                .map(|grant| PublicGrant {
                    operations: grant.operations,
                    selector: grant.selector,
                    resource_types: grant.resource_types,
                })
                .collect(),
        })
    }

    fn plans(&self, status: Option<&str>) -> Result<PlanList, Failure> {
        let answer = self
            .0
            .run(
                "ListPlans",
                self.operations_client()
                    .list_plans(proto::ListPlansRequest {
                        status: status.unwrap_or_default().to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(PlanList {
            plans: answer.plans.into_iter().map(plan_in).collect(),
        })
    }

    fn approve_plan(&self, plan_id: &str, request: &ApprovePlan) -> Result<PlanApproved, Failure> {
        segment(plan_id)?;
        let answer = self
            .0
            .run(
                "ApprovePlan",
                self.operations_client()
                    .approve_plan(proto::ApprovePlanRequest {
                        plan_id: plan_id.to_owned(),
                        idempotency_key: request.idempotency.given().to_owned(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(PlanApproved {
            receipt: map::receipt(answer.receipt),
            plan: plan_in(answer.plan.unwrap_or_default()),
        })
    }

    fn prepare_backup(&self) -> Result<BackupPrepared, Failure> {
        let answer = self
            .0
            .run(
                "PrepareBackup",
                self.operations_client()
                    .prepare_backup(proto::PrepareBackupRequest {}),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(BackupPrepared {
            operation_id: answer.operation_id,
            manifest: answer.manifest,
            token: answer.token,
            expires_at: answer.expires_at,
            receipt: map::receipt(answer.receipt),
        })
    }

    fn finalize_backup(&self, request: &FinalizeBackup) -> Result<BackupEnded, Failure> {
        let answer = self
            .0
            .run(
                "FinalizeBackup",
                self.operations_client()
                    .finalize_backup(proto::FinalizeBackupRequest {
                        token: request.token.clone(),
                        snapshot_id: request.snapshot_id.clone(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(ended(
            answer.backup,
            answer.state,
            answer.snapshot_id,
            answer.receipt,
        ))
    }

    fn abort_backup(&self, request: &AbortBackup) -> Result<BackupEnded, Failure> {
        let answer = self
            .0
            .run(
                "AbortBackup",
                self.operations_client()
                    .abort_backup(proto::AbortBackupRequest {
                        token: request.token.clone(),
                    }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(ended(
            answer.backup,
            answer.state,
            answer.snapshot_id,
            answer.receipt,
        ))
    }

    fn backups(&self) -> Result<BackupList, Failure> {
        let answer = self
            .0
            .run(
                "ListBackups",
                self.operations_client()
                    .list_backups(proto::ListBackupsRequest {}),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(BackupList {
            backups: answer
                .backups
                .into_iter()
                .map(|backup| BackupView {
                    operation_id: backup.operation_id,
                    at: backup.at,
                    state: backup.state,
                    snapshot_id: backup.snapshot_id,
                    ended_at: backup.ended_at,
                    manifest: backup.manifest,
                })
                .collect(),
        })
    }

    fn plan_gc(&self, job: &str, request: &PlanGc) -> Result<GcPlanned, Failure> {
        segment(job)?;
        let answer = self
            .0
            .run(
                "PlanGc",
                self.operations_client().plan_gc(proto::PlanGcRequest {
                    job: job.to_owned(),
                    idempotency_key: request.idempotency.given().to_owned(),
                    resource: request.resource.clone().unwrap_or_default(),
                }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(GcPlanned {
            receipt: map::b64(&answer.receipt),
            job: answer.job,
            resource: answer.resource,
            plan_id: answer.plan_id,
            plan_digest: answer.plan_digest,
            expires: answer.expires,
            approvals_required: answer.approvals_required,
            report: report_in(answer.report.unwrap_or_default()),
        })
    }

    fn run_gc(&self, job: &str, request: &RunGc) -> Result<GcRan, Failure> {
        segment(job)?;
        let receipt = map::raw(&request.receipt).map_err(Failure::usage)?;
        let answer = self
            .0
            .run(
                "RunGc",
                self.operations_client().run_gc(proto::RunGcRequest {
                    job: job.to_owned(),
                    idempotency_key: request.idempotency.given().to_owned(),
                    receipt,
                }),
            )
            .map_err(permguard_peer_client::grpc::failure_of)?;
        Ok(GcRan {
            receipt: map::receipt(answer.receipt),
            job: answer.job,
            resource: answer.resource,
            plan_id: answer.plan_id,
            report: report_in(answer.report.unwrap_or_default()),
        })
    }
}

#[cfg(feature = "grpc")]
/// A garbage-collection report as gRPC carries it.
fn report_in(report: proto::GcReport) -> Report {
    Report {
        entries: report
            .entries
            .into_iter()
            .map(|entry| Entry {
                resource: entry.resource,
                candidates: entry.candidates,
                candidate_bytes: entry.candidate_bytes,
                removed: entry.removed,
                removed_bytes: entry.removed_bytes,
                kept: entry
                    .kept
                    .into_iter()
                    .map(|kept| Kept {
                        reason: kept.reason,
                        count: kept.count,
                    })
                    .collect(),
            })
            .collect(),
        resumes_at: report.resumes_at,
        skipped: report.skipped,
        omitted: report.omitted,
    }
}

#[cfg(feature = "grpc")]
/// How a finalize or an abort ended, as gRPC carries it.
fn ended(
    backup: String,
    state: String,
    snapshot_id: Option<String>,
    receipt: Option<proto::Receipt>,
) -> BackupEnded {
    BackupEnded {
        backup,
        state,
        snapshot_id,
        receipt: map::receipt(receipt),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// TC-2: a query keeps each value inside its member, whatever it holds, and names only the
    /// members given.
    #[test]
    fn a_query_names_the_given_members_escaped() {
        assert_eq!(query(&[("status", None)]), "");
        assert_eq!(
            query(&[
                (
                    "resource",
                    Some("plane/control/tenant/platform/profile/native/zone/z&1".to_owned())
                ),
                ("from", None),
                ("limit", Some("5".to_owned())),
            ]),
            "?resource=plane%2Fcontrol%2Ftenant%2Fplatform%2Fprofile%2Fnative%2Fzone%2Fz%261&limit=5"
        );
    }
}
