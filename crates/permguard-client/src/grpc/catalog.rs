// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The zone catalog over gRPC.

use permguard_core::catalog::{DEFAULT_REF, FIRST_REVISION, Ledger, LedgerState, Zone};
use permguard_core::identifier::{HostId, LedgerId, Tenant, ZoneId};

use super::{GrpcChannel, id_of, provenance_of, source_host_of, source_zone_of, undecoded};
use crate::catalog::ServedLedger;
use crate::v1 as proto;
use permguard_peer_client::failure::Failure as CatalogFailure;
use permguard_peer_client::grpc::{AuthChannel, failure_of};

/// A fence as gRPC answers it.
fn fence_of(fence: Option<proto::Fence>) -> Result<crate::catalog::Fence, CatalogFailure> {
    let fence = fence.ok_or_else(|| CatalogFailure {
        class: "internal".to_owned(),
        reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
        detail: "the answer carries no fence".to_owned(),
        usage: false,
    })?;
    Ok(crate::catalog::Fence {
        tenant: fence.tenant,
        state: fence.state,
        generation: fence.generation,
        in_force: fence.in_force,
        deletion: fence.deletion,
        participants: fence
            .participants
            .into_iter()
            .map(|participant| {
                Ok(crate::catalog::FenceParticipant {
                    data_plane: participant.data_plane,
                    host_id: id_of(
                        "a fence's participant",
                        &participant.host_id,
                        HostId::parse_hyphenated,
                    )?,
                    plane_id: participant.plane_id,
                    acknowledged_generation: participant.acknowledged_generation,
                    cleanup: participant.cleanup,
                    exclusion: participant.exclusion.map(|exclusion| {
                        crate::catalog::FenceExclusion {
                            barrier: exclusion.barrier,
                            stated_by: exclusion.stated_by,
                            at: exclusion.at,
                            approval: exclusion.approval.map(|approval| {
                                crate::catalog::FenceExclusionApproval {
                                    plan_id: approval.plan_id,
                                    planned_by: approval.planned_by,
                                    approved_by: approval.approved_by,
                                    approved_at: approval.approved_at,
                                }
                            }),
                        }
                    }),
                })
            })
            .collect::<Result<_, _>>()?,
        plans: fence
            .plans
            .into_iter()
            .map(|plan| {
                Ok(crate::catalog::FencePlan {
                    plan_id: plan.plan_id,
                    data_plane: plan.data_plane,
                    host_id: plan
                        .host_id
                        .map(|id| id_of("a fence plan's Host", &id, HostId::parse_hyphenated))
                        .transpose()?,
                    barrier: plan.barrier,
                    planned_by: plan.planned_by,
                    expires: plan.expires,
                    approvals_required: plan.approvals_required,
                    approvals: plan
                        .approvals
                        .into_iter()
                        .map(|approval| crate::catalog::FencePlanApproval {
                            principal: approval.principal,
                            approved_at: approval.approved_at,
                        })
                        .collect(),
                })
            })
            .collect::<Result<_, _>>()?,
    })
}

/// A fence change as gRPC answers it.
fn fence_answer_of(
    answer: proto::FenceResponse,
) -> Result<crate::catalog::FenceAnswer, CatalogFailure> {
    let management = answer.answer.ok_or_else(|| CatalogFailure {
        class: "internal".to_owned(),
        reason: permguard_core::codes::client::DECODE_FAILED.to_owned(),
        detail: "the answer carries no management answer".to_owned(),
        usage: false,
    })?;
    Ok(crate::catalog::FenceAnswer {
        answer: permguard_authority_contract::management::ManagementAnswer {
            operation_id: management.operation_id,
            state: management.state,
            revision: management.revision,
            tokens_revoked: management.tokens_revoked,
            propagation: management.propagation,
            bounded_at: management.bounded_at,
            witnessed: management.witnessed,
        },
        fence: fence_of(answer.fence)?,
    })
}

/// Zones and ledgers over gRPC: the same verbs `zones.rs` speaks over HTTP.
///
/// The second field is the tenant every call names, empty for `application`: the call's
/// resource is built from it on the Control Plane, and a zone of another tenant answers as one
/// that does not exist.
pub struct GrpcAdmin(pub GrpcChannel, pub String);

impl crate::catalog::Catalog for GrpcAdmin {
    fn list_zones(
        &self,
        page_size: Option<u32>,
        page_token: Option<&str>,
    ) -> Result<crate::catalog::ZonePage, CatalogFailure> {
        GrpcAdmin::list_zones(self, page_size, page_token)
    }

    fn get_zone(&self, zone: &str) -> Result<Zone, CatalogFailure> {
        GrpcAdmin::get_zone(self, zone)
    }

    fn list_ledgers(
        &self,
        zone: &str,
        page: Option<u32>,
        size: Option<u32>,
    ) -> Result<Vec<Ledger>, CatalogFailure> {
        GrpcAdmin::list_ledgers(self, zone, page, size)
    }

    fn get_ledger(&self, zone: &str, ledger: &str) -> Result<ServedLedger, CatalogFailure> {
        GrpcAdmin::get_ledger(self, zone, ledger)
    }

    fn create_zone(&self, name: &str) -> Result<Zone, CatalogFailure> {
        GrpcAdmin::create_zone(self, name)
    }

    fn rename_zone(
        &self,
        zone: &str,
        name: &str,
        expected_revision: u64,
    ) -> Result<Zone, CatalogFailure> {
        GrpcAdmin::rename_zone(self, zone, name, expected_revision)
    }

    fn delete_zone(&self, zone: &str, expected_revision: u64) -> Result<Zone, CatalogFailure> {
        GrpcAdmin::delete_zone(self, zone, expected_revision)
    }

    fn create_ledger(&self, zone: &str, name: &str) -> Result<Ledger, CatalogFailure> {
        GrpcAdmin::create_ledger(self, zone, name)
    }

    fn rename_ledger(
        &self,
        zone: &str,
        ledger: &str,
        name: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        GrpcAdmin::rename_ledger(self, zone, ledger, name, expected_revision)
    }

    fn delete_ledger(
        &self,
        zone: &str,
        ledger: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        GrpcAdmin::delete_ledger(self, zone, ledger, expected_revision)
    }

    fn archive_ledger(
        &self,
        zone: &str,
        ledger: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        GrpcAdmin::archive_ledger(self, zone, ledger, expected_revision)
    }

    fn restore_ledger(
        &self,
        zone: &str,
        ledger: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        GrpcAdmin::restore_ledger(self, zone, ledger, expected_revision)
    }

    fn export_ledger(
        &self,
        zone: &str,
        ledger: &str,
    ) -> Result<crate::catalog::Export, CatalogFailure> {
        let mut client = self.catalog();
        let answer = self
            .0
            .run(
                "ExportLedger",
                client.export_ledger(proto::ExportLedgerRequest {
                    tenant: self.1.clone(),
                    zone: zone.to_owned(),
                    ledger: ledger.to_owned(),
                }),
            )
            .map_err(Self::failure)?;
        Self::export(answer)
    }

    fn get_fence(&self, tenant: &str) -> Result<crate::catalog::Fence, CatalogFailure> {
        let mut client = self.fences();
        let answer = self
            .0
            .run(
                "GetFence",
                client.get_fence(proto::GetFenceRequest {
                    tenant: tenant.to_owned(),
                }),
            )
            .map_err(Self::failure)?;
        fence_of(answer.fence)
    }

    fn set_fence(
        &self,
        tenant: &str,
        state: &str,
        expected_revision: Option<u64>,
    ) -> Result<crate::catalog::FenceAnswer, CatalogFailure> {
        let mut client = self.fences();
        let answer = self
            .0
            .run(
                "SetFence",
                client.set_fence(proto::SetFenceRequest {
                    tenant: tenant.to_owned(),
                    state: state.to_owned(),
                    expected_revision,
                    idempotency_key: crate::catalog::idempotency_key()?,
                }),
            )
            .map_err(Self::failure)?;
        fence_answer_of(answer)
    }

    fn exclude(
        &self,
        tenant: &str,
        exclusion: &crate::catalog::Exclusion,
    ) -> Result<crate::catalog::FenceAnswer, CatalogFailure> {
        let mut client = self.fences();
        let answer = self
            .0
            .run(
                "ExcludeDataPlane",
                client.exclude_data_plane(proto::ExcludeDataPlaneRequest {
                    tenant: tenant.to_owned(),
                    data_plane: exclusion.data_plane.clone(),
                    host_id: exclusion.host_id.clone(),
                    barrier: exclusion.barrier.clone(),
                    idempotency_key: crate::catalog::idempotency_key()?,
                    plan: exclusion.plan.clone(),
                }),
            )
            .map_err(Self::failure)?;
        fence_answer_of(answer)
    }

    fn approve_fence_plan(
        &self,
        tenant: &str,
        plan: &str,
    ) -> Result<crate::catalog::FenceAnswer, CatalogFailure> {
        let mut client = self.fences();
        let answer = self
            .0
            .run(
                "ApprovePlan",
                client.approve_plan(proto::ApproveFencePlanRequest {
                    tenant: tenant.to_owned(),
                    plan_id: plan.to_owned(),
                    idempotency_key: crate::catalog::idempotency_key()?,
                }),
            )
            .map_err(Self::failure)?;
        fence_answer_of(answer)
    }

    fn import(
        &self,
        zone: &str,
        request: &crate::catalog::ImportRequest,
    ) -> Result<crate::catalog::Imported, CatalogFailure> {
        let mut client = self.catalog();
        let answer = self
            .0
            .run(
                "Import",
                client.import(proto::ImportRequest {
                    tenant: self.1.clone(),
                    zone: zone.to_owned(),
                    idempotency_key: crate::catalog::idempotency_key()?,
                    mode: request.mode.clone(),
                    name: request.name.clone().unwrap_or_default(),
                    archive: request.archive.clone(),
                    bundle_manifest: request.bundle_manifest.clone(),
                    bundle_items: request.bundle_items.clone(),
                    pin: request.pin.clone(),
                }),
            )
            .map_err(Self::failure)?;
        Ok(crate::catalog::Imported {
            mode: answer.mode,
            manifest_digest: answer.manifest_digest,
            source_host_id: source_host_of(&answer.source_host_id)?,
            source_zone_id: source_zone_of(&answer.source_zone_id)?,
            archive: answer.archive.map(archive_of).transpose()?,
            ledgers: answer
                .ledgers
                .into_iter()
                .map(ledger_of)
                .collect::<Result<_, _>>()?,
        })
    }

    fn export_zone(&self, zone: &str) -> Result<crate::catalog::Export, CatalogFailure> {
        let mut client = self.catalog();
        let answer = self
            .0
            .run(
                "ExportZone",
                client.export_zone(proto::ExportZoneRequest {
                    tenant: self.1.clone(),
                    zone: zone.to_owned(),
                }),
            )
            .map_err(Self::failure)?;
        Self::export(answer)
    }
}

impl GrpcAdmin {
    fn fences(&self) -> proto::tenant_fence_service_client::TenantFenceServiceClient<AuthChannel> {
        proto::tenant_fence_service_client::TenantFenceServiceClient::new(self.0.channel())
    }

    fn catalog(&self) -> proto::zone_catalog_client::ZoneCatalogClient<AuthChannel> {
        proto::zone_catalog_client::ZoneCatalogClient::new(self.0.channel())
            // An export's archive is as large as the server lets one message be (WP-7.10): the
            // same ceiling REST reads under.
            .max_decoding_message_size(permguard_peer_client::MAX_RESPONSE_BYTES as usize)
    }

    fn failure(status: tonic::Status) -> CatalogFailure {
        failure_of(status)
    }

    fn export(answer: proto::ExportResponse) -> Result<crate::catalog::Export, CatalogFailure> {
        Ok(crate::catalog::Export {
            archive: answer.archive,
            zone_id: id_of("the exported zone", &answer.zone_id, ZoneId::parse)?,
            bundle_digest: answer.bundle_digest,
            bundle_bytes: answer.bundle_bytes,
            exported_at: answer.exported_at,
            ledgers: answer
                .ledgers
                .into_iter()
                .map(exported_ledger_of)
                .collect::<Result<_, _>>()?,
        })
    }

    fn zone(answer: proto::ZoneResponse) -> Result<Zone, CatalogFailure> {
        Self::found_zone(proto::GetZoneResponse { zone: answer.zone })
    }

    fn found_zone(answer: proto::GetZoneResponse) -> Result<Zone, CatalogFailure> {
        zone_of(
            answer
                .zone
                .ok_or_else(|| undecoded("the answer carries no zone"))?,
        )
    }

    fn ledger(answer: proto::LedgerResponse) -> Result<Ledger, CatalogFailure> {
        ledger_of(
            answer
                .ledger
                .ok_or_else(|| undecoded("the answer carries no ledger"))?,
        )
    }

    pub fn create_zone(&self, name: &str) -> Result<Zone, CatalogFailure> {
        let mut client = self.catalog();
        let name = name.to_owned();
        Self::zone(
            self.0
                .run(
                    "CreateZone",
                    client.create_zone(proto::CreateZoneRequest {
                        tenant: self.1.clone(),
                        name,
                        idempotency_key: crate::catalog::idempotency_key()?,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    pub fn list_zones(
        &self,
        page_size: Option<u32>,
        page_token: Option<&str>,
    ) -> Result<crate::catalog::ZonePage, CatalogFailure> {
        let mut client = self.catalog();
        let answer = self
            .0
            .run(
                "ListZones",
                client.list_zones(proto::ListZonesRequest {
                    tenant: self.1.clone(),
                    page_size: page_size.unwrap_or_default(),
                    page_token: page_token.unwrap_or_default().to_owned(),
                }),
            )
            .map_err(Self::failure)?;
        Ok(crate::catalog::ZonePage {
            zones: answer
                .zones
                .into_iter()
                .map(zone_of)
                .collect::<Result<_, _>>()?,
            next_page_token: answer.next_page_token,
        })
    }

    pub fn get_zone(&self, zone: &str) -> Result<Zone, CatalogFailure> {
        let mut client = self.catalog();
        let zone = zone.to_owned();
        Self::found_zone(
            self.0
                .run(
                    "GetZone",
                    client.get_zone(proto::GetZoneRequest {
                        tenant: self.1.clone(),
                        zone,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    pub fn rename_zone(
        &self,
        zone: &str,
        name: &str,
        expected_revision: u64,
    ) -> Result<Zone, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, name) = (zone.to_owned(), name.to_owned());
        Self::zone(
            self.0
                .run(
                    "RenameZone",
                    client.rename_zone(proto::RenameZoneRequest {
                        tenant: self.1.clone(),
                        zone,
                        name,
                        idempotency_key: crate::catalog::idempotency_key()?,
                        expected_revision,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    pub fn delete_zone(&self, zone: &str, expected_revision: u64) -> Result<Zone, CatalogFailure> {
        let mut client = self.catalog();
        let zone = zone.to_owned();
        Self::zone(
            self.0
                .run(
                    "DeleteZone",
                    client.delete_zone(proto::DeleteZoneRequest {
                        tenant: self.1.clone(),
                        zone,
                        idempotency_key: crate::catalog::idempotency_key()?,
                        expected_revision,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    pub fn create_ledger(&self, zone: &str, name: &str) -> Result<Ledger, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, name) = (zone.to_owned(), name.to_owned());
        Self::ledger(
            self.0
                .run(
                    "CreateLedger",
                    client.create_ledger(proto::CreateLedgerRequest {
                        tenant: self.1.clone(),
                        zone,
                        name,
                        idempotency_key: crate::catalog::idempotency_key()?,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    pub fn list_ledgers(
        &self,
        zone: &str,
        page: Option<u32>,
        size: Option<u32>,
    ) -> Result<Vec<Ledger>, CatalogFailure> {
        let mut client = self.catalog();
        let zone = zone.to_owned();
        let answer = self
            .0
            .run(
                "ListLedgers",
                client.list_ledgers(proto::ListLedgersRequest {
                    tenant: self.1.clone(),
                    zone,
                    page,
                    size,
                }),
            )
            .map_err(Self::failure)?;
        answer.ledgers.into_iter().map(ledger_of).collect()
    }

    pub fn get_ledger(&self, zone: &str, ledger: &str) -> Result<ServedLedger, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, ledger) = (zone.to_owned(), ledger.to_owned());
        let mut answer = self
            .0
            .run(
                "GetLedger",
                client.get_ledger(proto::GetLedgerRequest {
                    tenant: self.1.clone(),
                    zone,
                    ledger,
                }),
            )
            .map_err(Self::failure)?;
        let serving_members = answer
            .ledger
            .as_mut()
            .map(|ledger| std::mem::take(&mut ledger.serving_members))
            .unwrap_or_default()
            .into_iter()
            .map(serving_member_of)
            .collect::<Result<_, _>>()?;
        Ok(ServedLedger {
            ledger: Self::ledger(answer)?,
            serving_members,
        })
    }

    pub fn rename_ledger(
        &self,
        zone: &str,
        ledger: &str,
        name: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, ledger, name) = (zone.to_owned(), ledger.to_owned(), name.to_owned());
        Self::ledger(
            self.0
                .run(
                    "RenameLedger",
                    client.rename_ledger(proto::RenameLedgerRequest {
                        tenant: self.1.clone(),
                        zone,
                        ledger,
                        name,
                        idempotency_key: crate::catalog::idempotency_key()?,
                        expected_revision,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    pub fn delete_ledger(
        &self,
        zone: &str,
        ledger: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, ledger) = (zone.to_owned(), ledger.to_owned());
        Self::ledger(
            self.0
                .run(
                    "DeleteLedger",
                    client.delete_ledger(proto::DeleteLedgerRequest {
                        tenant: self.1.clone(),
                        zone,
                        ledger,
                        idempotency_key: crate::catalog::idempotency_key()?,
                        expected_revision,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    /// Archives a ledger (WP-7.3b).
    pub fn archive_ledger(
        &self,
        zone: &str,
        ledger: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, ledger) = (zone.to_owned(), ledger.to_owned());
        Self::ledger(
            self.0
                .run(
                    "ArchiveLedger",
                    client.archive_ledger(proto::ArchiveLedgerRequest {
                        tenant: self.1.clone(),
                        zone,
                        ledger,
                        idempotency_key: crate::catalog::idempotency_key()?,
                        expected_revision,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }

    /// Restores an archived ledger (WP-7.3b).
    pub fn restore_ledger(
        &self,
        zone: &str,
        ledger: &str,
        expected_revision: u64,
    ) -> Result<Ledger, CatalogFailure> {
        let mut client = self.catalog();
        let (zone, ledger) = (zone.to_owned(), ledger.to_owned());
        Self::ledger(
            self.0
                .run(
                    "RestoreLedger",
                    client.restore_ledger(proto::RestoreLedgerRequest {
                        tenant: self.1.clone(),
                        zone,
                        ledger,
                        idempotency_key: crate::catalog::idempotency_key()?,
                        expected_revision,
                    }),
                )
                .map_err(Self::failure)?,
        )
    }
}

/// The revision a record carries: none, which gRPC carries as 0, is a server older than
/// revisions, and reads as over REST.
fn revision_of(revision: u64) -> u64 {
    if revision == 0 {
        FIRST_REVISION
    } else {
        revision
    }
}

/// A zone as gRPC carries it.
fn zone_of(zone: proto::Zone) -> Result<Zone, CatalogFailure> {
    Ok(Zone {
        tenant: Tenant::parse(&zone.tenant).ok_or_else(|| {
            undecoded(format!(
                "the zone `{}` is of `{}`, which is not a tenant: {}",
                zone.id,
                zone.tenant,
                Tenant::form()
            ))
        })?,
        id: id_of("a zone", &zone.id, ZoneId::parse)?,
        name: zone.name,
        created_at: zone.created_at,
        updated_at: zone.updated_at,
        revision: revision_of(zone.revision),
        operation: None,
    })
}

/// A ledger as gRPC carries it, the members that serve it aside: a member a server older than it
/// leaves out reads as over REST (WP-7.3b).
fn ledger_of(ledger: proto::Ledger) -> Result<Ledger, CatalogFailure> {
    Ok(Ledger {
        state: match ledger.state.as_str() {
            "" | "active" => LedgerState::Active,
            "archived" => LedgerState::Archived,
            other => {
                return Err(undecoded(format!(
                    "the ledger `{}` is in a state this client does not know: `{other}`",
                    ledger.id
                )));
            }
        },
        default_ref: if ledger.default_ref.is_empty() {
            DEFAULT_REF.to_owned()
        } else {
            ledger.default_ref
        },
        id: id_of("a ledger", &ledger.id, LedgerId::parse)?,
        zone_id: id_of("a ledger's zone", &ledger.zone_id, ZoneId::parse)?,
        name: ledger.name,
        created_at: ledger.created_at,
        updated_at: ledger.updated_at,
        revision: revision_of(ledger.revision),
        operation: None,
        provenance: ledger.provenance.map(provenance_of).transpose()?,
        import_incomplete: ledger.import_incomplete,
    })
}

/// A serving member as `GetLedger` carries it on gRPC (TC-5).
fn serving_member_of(
    member: proto::ServingMember,
) -> Result<crate::catalog::ServingMember, CatalogFailure> {
    Ok(crate::catalog::ServingMember {
        host_id: id_of(
            "a serving member",
            &member.host_id,
            HostId::parse_hyphenated,
        )?,
        membership_id: member.membership_id,
        task_id: member.task_id,
        declared_assurance: member.declared_assurance,
        assurance: member.assurance_binding_status.map(|assurance| {
            crate::catalog::ServingAssurance {
                verdict: assurance.verdict,
                current: assurance.current,
                policy_revision: assurance.policy_revision,
                claims: assurance
                    .claims
                    .into_iter()
                    .map(|claim| crate::catalog::ServingClaim {
                        control: claim.control,
                        class: claim.class,
                        by: claim.by,
                    })
                    .collect(),
                expires_at: assurance.expires_at,
            }
        }),
        lease_state: member.lease_state,
        last_session_at: member.last_session_at,
        progress: member
            .progress
            .map(|progress| crate::catalog::ServingProgress {
                report_seq: progress.report_seq,
                reported_at: progress.reported_at,
                received_at: progress.received_at,
                state: progress.state,
                checkpoint_digest: progress.checkpoint_digest,
                stale: progress.stale,
            }),
    })
}

/// An archive kept as foreign evidence, as gRPC carries it.
fn archive_of(
    record: proto::ArchiveRecord,
) -> Result<crate::catalog::ArchiveRecord, CatalogFailure> {
    Ok(crate::catalog::ArchiveRecord {
        id: record.id,
        name: record.name,
        imported_at: record.imported_at,
        manifest_digest: record.manifest_digest,
        source_host_id: source_host_of(&record.source_host_id)?,
        source_zone_id: source_zone_of(&record.source_zone_id)?,
        source_zone_name: record.source_zone_name,
        ledgers: record
            .ledgers
            .into_iter()
            .map(exported_ledger_of)
            .collect::<Result<_, _>>()?,
    })
}

/// One ledger an export holds, as gRPC carries it.
fn exported_ledger_of(
    ledger: proto::ExportedLedger,
) -> Result<crate::catalog::ExportedLedger, CatalogFailure> {
    Ok(crate::catalog::ExportedLedger {
        id: id_of("an exported ledger", &ledger.id, LedgerId::parse)?,
        name: ledger.name,
        refs: ledger.refs,
        objects: ledger.objects,
        statements: ledger.statements,
    })
}
