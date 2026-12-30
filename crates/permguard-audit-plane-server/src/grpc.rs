// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The gRPC binding of the Audit Plane's reads, `permguard.audit.v1.AuditService`: the same calls
//! into the facade as REST, the same answers and refusals; and of its own documents,
//! `permguard.audit.v1.AuditPlane`, the answers of `/`, `/health` and
//! `/.well-known/server-configuration`.

use std::sync::Arc;

use tonic::{Request, Response, Status};

use permguard_audit_plane::AuditPlane;
use permguard_audit_plane::reads::{
    BehindView, ForkView, GapView, HostView, QueryArgs, RecordPage as Page, RecordView,
    RecordsArgs, RollbackView, TrailView,
};
use permguard_contracts::audit::v1 as pb;
use permguard_core::{Disclosure, Refusal};
use permguard_host::blocking::Blocking;

use crate::WIRE;

/// The Plane's own documents, as REST answers them.
pub(crate) struct Documents(pub(crate) Arc<crate::module::Info>);

#[tonic::async_trait]
impl pb::audit_plane_server::AuditPlane for Documents {
    async fn get_info(
        &self,
        _request: Request<pb::GetInfoRequest>,
    ) -> Result<Response<pb::GetInfoResponse>, Status> {
        Ok(Response::new(pb::GetInfoResponse {
            plane: permguard_audit_plane::COMPONENT.to_owned(),
            product: self.0.product.clone(),
            version: self.0.version.clone(),
            commit: self.0.commit.clone(),
        }))
    }

    async fn get_health(
        &self,
        _request: Request<pb::GetHealthRequest>,
    ) -> Result<Response<pb::GetHealthResponse>, Status> {
        let health = &self.0.health;
        let report = health.report();
        Ok(Response::new(pb::GetHealthResponse {
            live: health.is_live(),
            ready: health.is_ready(),
            state: report.state.to_owned(),
            degraded: report
                .degraded
                .into_iter()
                .map(|item| pb::Degraded {
                    capability: item.capability,
                    reason: item.reason,
                })
                .collect(),
            components: report
                .components
                .into_iter()
                .map(|component| pb::Component {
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
        _request: Request<pb::GetServerConfigurationRequest>,
    ) -> Result<Response<pb::GetServerConfigurationResponse>, Status> {
        Ok(Response::new(pb::GetServerConfigurationResponse {
            document_json: self.0.document(),
        }))
    }
}

#[derive(Clone)]
pub(crate) struct Served {
    pub(crate) plane: Arc<AuditPlane>,
    pub(crate) disclosure: Disclosure,
    /// The Audit Plane's store pool, its reads run in (req5 P8).
    pub(crate) pool: Blocking,
}

fn trail(view: TrailView) -> pb::Trail {
    pb::Trail {
        digest: view.digest,
        host_id: view.host_id,
        plane_id: view.plane_id,
        class: view.class,
        resource: view.resource,
        last_seq: view.last_seq,
        last_checkpoint: view.last_checkpoint,
    }
}

fn record(view: RecordView) -> pb::AuditRecord {
    pb::AuditRecord {
        trail: view.trail,
        seq: view.seq,
        host_id: view.host_id,
        plane_id: view.plane_id,
        tenant: view.tenant,
        zone: view.zone,
        at: view.at,
        record: view.record,
        digest: view.digest,
        security_seq: view.security_seq.map(|seq| pb::SecuritySeq {
            epoch: seq.epoch,
            number: seq.number,
        }),
        handover: view.handover.map(|handover| pb::Handover {
            audit_plane: handover.audit_plane,
            checkpoint: handover.checkpoint,
        }),
    }
}

fn page(view: Page) -> pb::RecordPage {
    pb::RecordPage {
        records: view.records.into_iter().map(record).collect(),
        next_cursor: view.next_cursor,
    }
}

fn host(view: HostView) -> pb::AuditHost {
    pb::AuditHost {
        host_id: view.host_id,
        state: view.state,
        last_contact: view.last_contact,
        trails: view.trails.into_iter().map(trail).collect(),
        gaps: view.gaps.into_iter().map(gap).collect(),
        forks: view.forks.into_iter().map(fork).collect(),
        behind: view.behind.into_iter().map(behind).collect(),
        audit_rollback: view.audit_rollback.into_iter().map(rolled_back).collect(),
        stated: view
            .stated
            .into_iter()
            .map(|stated| pb::SpaceStated {
                plane_id: stated.plane_id,
                stated_at: stated.stated_at,
            })
            .collect(),
    }
}

fn gap(gap: GapView) -> pb::TrailGap {
    pb::TrailGap {
        trail: gap.trail,
        from_seq: gap.from_seq,
        to_seq: gap.to_seq,
        to_record: gap.to_record,
        through_seq: gap.through_seq,
        through_record: gap.through_record,
    }
}

fn fork(fork: ForkView) -> pb::TrailFork {
    pb::TrailFork {
        trail: fork.trail,
        at_seq: fork.at_seq,
        batch: fork.batch,
    }
}

fn behind(behind: BehindView) -> pb::TrailBehind {
    pb::TrailBehind {
        trail: behind.trail,
        plane_id: behind.plane_id,
        class: behind.class,
        resource: behind.resource,
        host_last_seq: behind.host_last_seq,
        host_last_record: behind.host_last_record,
        host_checkpoint: behind.host_checkpoint,
        kept_last_seq: behind.kept_last_seq,
        stated_at: behind.stated_at,
        unreadable: behind.unreadable,
    }
}

fn rolled_back(rolled: RollbackView) -> pb::TrailRollback {
    pb::TrailRollback {
        trail: rolled.trail,
        plane_id: rolled.plane_id,
        class: rolled.class,
        resource: rolled.resource,
        acknowledged: rolled.acknowledged,
        kept: rolled.kept,
        stated_at: rolled.stated_at,
    }
}

/// An absent or zero size: the default page.
fn size(asked: u32) -> Option<usize> {
    (asked > 0).then_some(asked as usize)
}

fn text(asked: String) -> Option<String> {
    (!asked.is_empty()).then_some(asked)
}

impl Served {
    /// Runs `call` off the async workers, in the plane's store pool: a store may wait on its
    /// database. A full pool sheds it, `overloaded` (503).
    async fn read<T: Send + 'static>(
        &self,
        call: impl FnOnce(&AuditPlane) -> Result<T, Refusal> + Send + 'static,
    ) -> Result<T, Refusal> {
        self.pool
            .call(permguard_audit_plane::COMPONENT, &self.plane, call)
            .await
    }

    fn answer<T, U>(
        &self,
        answered: Result<T, Refusal>,
        map: impl FnOnce(T) -> U,
    ) -> Result<Response<U>, Status> {
        answered
            .map(|body| Response::new(map(body)))
            .map_err(|refusal| WIRE.grpc_refusal(&refusal, self.disclosure))
    }
}

#[tonic::async_trait]
impl pb::audit_service_server::AuditService for Served {
    async fn list_trails(
        &self,
        request: Request<pb::ListTrailsRequest>,
    ) -> Result<Response<pb::ListTrailsResponse>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let token = text(asked.page_token);
        let answered = self
            .read(move |plane| {
                plane.trails(
                    &actor,
                    &asked.tenant,
                    size(asked.page_size),
                    token.as_deref(),
                )
            })
            .await;
        self.answer(answered, |page| pb::ListTrailsResponse {
            trails: page.trails.into_iter().map(trail).collect(),
            next_page_token: page.next_page_token,
        })
    }

    async fn list_trail_records(
        &self,
        request: Request<pb::ListTrailRecordsRequest>,
    ) -> Result<Response<pb::RecordPage>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let args = RecordsArgs {
            zone: asked.zone,
            from: asked.from,
            to: asked.to,
            cursor: text(asked.cursor),
            limit: size(asked.limit),
        };
        let answered = self
            .read(move |plane| plane.trail_records(&actor, &asked.tenant, &asked.trail, &args))
            .await;
        self.answer(answered, page)
    }

    async fn export_trail(
        &self,
        request: Request<pb::ExportTrailRequest>,
    ) -> Result<Response<pb::TrailExport>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let answered = self
            .read(move |plane| plane.export(&actor, &asked.tenant, &asked.trail))
            .await;
        self.answer(answered, trail_export)
    }

    async fn query_records(
        &self,
        request: Request<pb::QueryRecordsRequest>,
    ) -> Result<Response<pb::RecordPage>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let args = QueryArgs {
            host_id: asked.host_id,
            space: asked.space,
            zone: asked.zone,
            class: asked.class,
            from: asked.from,
            to: asked.to,
            cursor: text(asked.cursor),
            limit: size(asked.limit),
        };
        let answered = self
            .read(move |plane| plane.query(&actor, &asked.tenant, &args))
            .await;
        self.answer(answered, page)
    }

    async fn list_hosts(
        &self,
        request: Request<pb::ListHostsRequest>,
    ) -> Result<Response<pb::ListHostsResponse>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let token = text(asked.page_token);
        let answered = self
            .read(move |plane| plane.hosts(&actor, size(asked.page_size), token.as_deref()))
            .await;
        self.answer(answered, |page| pb::ListHostsResponse {
            hosts: page.hosts.into_iter().map(host).collect(),
            next_page_token: page.next_page_token,
        })
    }

    async fn get_host(
        &self,
        request: Request<pb::GetHostRequest>,
    ) -> Result<Response<pb::AuditHost>, Status> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let answered = self
            .read(move |plane| plane.host(&actor, &asked.host_id))
            .await;
        self.answer(answered, host)
    }

    async fn export_recovery(
        &self,
        request: Request<pb::ExportRecoveryRequest>,
    ) -> Result<Response<pb::RecoveryExport>, Status> {
        let shown = request
            .extensions()
            .get::<Arc<permguard_core::PeerIdentity>>()
            .map(|peer| peer.fingerprint().to_owned());
        let asked = request.into_inner();
        let read = self
            .read(move |plane| {
                let recovering = plane.recovering(shown.as_deref(), &asked.host_id)?;
                let export = plane.recovery_export(&recovering)?;
                Ok((recovering, export))
            })
            .await;
        let answered = match read {
            Ok((recovering, export)) => {
                // The record is a store write: in the plane's store pool (req5 P8).
                self.pool
                    .call_to_end(
                        permguard_audit_plane::COMPONENT,
                        &self.plane,
                        move |plane| async move {
                            plane
                                .record_recovery(&recovering, &export)
                                .await
                                .map(|()| export)
                        },
                    )
                    .await
            }
            Err(refusal) => Err(refusal),
        };
        self.answer(answered, |export| pb::RecoveryExport {
            host_id: export.host_id,
            plane_id: export.plane_id,
            identifier: export.identifier.to_string(),
            trails: export.trails.into_iter().map(trail_export).collect(),
            completeness: Some(pb::Completeness {
                gaps: export.completeness.gaps.into_iter().map(gap).collect(),
                behind: export.completeness.behind.into_iter().map(behind).collect(),
                audit_rollback: export
                    .completeness
                    .audit_rollback
                    .into_iter()
                    .map(rolled_back)
                    .collect(),
                stated_at: export.completeness.stated_at,
                forks: export.completeness.forks.into_iter().map(fork).collect(),
            }),
        })
    }
}

fn trail_export(export: permguard_audit_plane::reads::TrailExport) -> pb::TrailExport {
    pb::TrailExport {
        trail: Some(trail(export.trail)),
        records: export.records.into_iter().map(record).collect(),
        checkpoints: export
            .checkpoints
            .into_iter()
            .map(|checkpoint| pb::AuditCheckpoint {
                envelope: checkpoint.envelope,
            })
            .collect(),
    }
}
