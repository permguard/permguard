// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The catalog's gRPC shape: the [`ZoneCatalog`] service, delegating everything.
//!
//! Each method converts the request's fields, calls the same domain function HTTP calls, and shapes
//! the answer through [`crate::wire`]. The only knowledge of its own is the protobuf field layout.

use permguard_core::identifier::Tenant;
use permguard_core::{ApiError, ErrorClass, Refusal, codes};
use tonic::{Request, Response, Status};

use crate::WIRE;
use crate::v1;
use crate::v1::zone_catalog_server::ZoneCatalog;

use super::{CatalogFacade, ZoneRef, exports, imports, ledgers, zones};

fn wire_zone(zone: permguard_core::Zone) -> v1::Zone {
    v1::Zone {
        id: zone.id.to_string(),
        name: zone.name,
        tenant: zone.tenant.to_string(),
        created_at: zone.created_at,
        updated_at: zone.updated_at,
        revision: zone.revision,
    }
}

/// A change of a zone, on the wire: how far it went, and the zone.
fn wire_changed(changed: zones::ZoneChanged) -> v1::ZoneResponse {
    v1::ZoneResponse {
        zone: Some(wire_zone(changed.zone)),
        answer: Some(super::fences::wire_management(changed.answer)),
    }
}

/// The tenant a request names: `application` when empty (Tenants).
fn tenant_named(facade: &CatalogFacade, tenant: &str) -> Result<Tenant, Status> {
    super::tenant_of(Some(tenant)).map_err(|error| facade.refuse(error))
}

/// A change's expected revision over gRPC, where 0 is none: required (WP-7.3a).
fn expected(revision: u64) -> Result<u64, Refusal> {
    if revision == 0 {
        return Err(permguard_core::ApiError::new(
            permguard_core::ErrorClass::Validation,
            permguard_core::codes::common::INVALID_ARGUMENT,
            "a change of a record names its `expected_revision`, the revision it was read at",
        )
        .into());
    }
    Ok(revision)
}

fn wire_ledger(ledger: permguard_core::Ledger) -> v1::Ledger {
    v1::Ledger {
        id: ledger.id.to_string(),
        zone_id: ledger.zone_id.to_string(),
        name: ledger.name,
        default_ref: ledger.default_ref,
        created_at: ledger.created_at,
        updated_at: ledger.updated_at,
        serving_members: Vec::new(),
        revision: ledger.revision,
        state: ledger.state.as_str().to_owned(),
        provenance: ledger.provenance.map(|provenance| v1::LedgerProvenance {
            manifest_digest: provenance.manifest_digest,
            source_host_id: provenance.source_host_id.hex(),
            source_zone_id: provenance.source_zone_id.to_string(),
            source_ledger_id: provenance.source_ledger_id.to_string(),
            exported_at: provenance.exported_at,
            heads: provenance
                .heads
                .into_iter()
                .map(|named| v1::LedgerImportedHead {
                    r#ref: named.r#ref,
                    head: named.head,
                })
                .collect(),
        }),
        import_incomplete: ledger.import_incomplete,
    }
}

type Answer<T> = Result<Response<T>, Status>;

/// An export as gRPC answers it: what REST answers, the archive as bytes.
fn wire_export(exported: exports::Exported) -> v1::ExportResponse {
    let manifest = exported.manifest;
    v1::ExportResponse {
        archive: exported.archive,
        zone_id: manifest.zone_id.to_string(),
        bundle_digest: manifest.bundle_digest.to_string(),
        bundle_bytes: manifest.bundle_bytes,
        exported_at: manifest.exported_at,
        ledgers: manifest
            .ledgers
            .into_iter()
            .map(|ledger| v1::ExportedLedger {
                refs: ledger.refs.len() as u64,
                id: ledger.id.to_string(),
                name: ledger.name,
                objects: ledger.objects,
                statements: ledger.statements,
            })
            .collect(),
    }
}

/// How a catalog rpc answers a domain refusal, the one way every rpc does.
trait Refuses {
    fn refuse(&self, refusal: Refusal) -> Status;
}

impl Refuses for CatalogFacade {
    fn refuse(&self, refusal: Refusal) -> Status {
        WIRE.grpc_refusal(&refusal, self.disclosure)
    }
}

#[tonic::async_trait]
impl ZoneCatalog for crate::served::Served<CatalogFacade> {
    async fn create_zone(
        &self,
        request: Request<v1::CreateZoneRequest>,
    ) -> Answer<v1::ZoneResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let request = request.into_inner();
        let tenant = tenant_named(&self.0, &request.tenant)?;
        let changed = self
            .0
            .pooled(move |facade| async move {
                zones::create(&facade, &actor, &request.name, tenant, &idempotency).await
            })
            .await
            .map_err(|error| self.0.refuse(error))?;

        Ok(Response::new(wire_changed(changed)))
    }

    async fn list_zones(
        &self,
        request: Request<v1::ListZonesRequest>,
    ) -> Answer<v1::ListZonesResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let tenant = match asked.tenant.as_str() {
            "" => None,
            named => Some(super::tenant_of(Some(named)).map_err(|error| self.0.refuse(error))?),
        };
        let page = self
            .0
            .pooled(move |facade| async move {
                zones::list(
                    &facade,
                    &actor,
                    tenant,
                    super::Page {
                        page_size: (asked.page_size > 0).then_some(asked.page_size),
                        page_token: Some(asked.page_token.as_str()),
                    },
                )
            })
            .await
            .map_err(|error| self.0.refuse(error))?;

        Ok(Response::new(v1::ListZonesResponse {
            zones: page.zones.into_iter().map(wire_zone).collect(),
            next_page_token: page.next_page_token,
        }))
    }

    async fn get_zone(&self, request: Request<v1::GetZoneRequest>) -> Answer<v1::GetZoneResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let request = request.into_inner();
        let tenant = tenant_named(&self.0, &request.tenant)?;
        let zone = self
            .0
            .pooled(move |facade| async move {
                zones::get(&facade, &actor, ZoneRef::new(tenant, &request.zone))
            })
            .await
            .map_err(|error| self.0.refuse(error))?;

        Ok(Response::new(v1::GetZoneResponse {
            zone: Some(wire_zone(zone)),
        }))
    }

    async fn rename_zone(
        &self,
        request: Request<v1::RenameZoneRequest>,
    ) -> Answer<v1::ZoneResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let request = request.into_inner();
        let revision = expected(request.expected_revision).map_err(|error| self.0.refuse(error))?;
        let tenant = tenant_named(&self.0, &request.tenant)?;
        let changed = self
            .0
            .pooled(move |facade| async move {
                zones::rename(
                    &facade,
                    &actor,
                    ZoneRef::new(tenant, &request.zone),
                    &request.name,
                    revision,
                    &idempotency,
                )
                .await
            })
            .await
            .map_err(|error| self.0.refuse(error))?;

        Ok(Response::new(wire_changed(changed)))
    }

    async fn delete_zone(
        &self,
        request: Request<v1::DeleteZoneRequest>,
    ) -> Answer<v1::ZoneResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let request = request.into_inner();
        let revision = expected(request.expected_revision).map_err(|error| self.0.refuse(error))?;
        let tenant = tenant_named(&self.0, &request.tenant)?;
        let changed = self
            .0
            .pooled(move |facade| async move {
                zones::delete(
                    &facade,
                    &actor,
                    ZoneRef::new(tenant, &request.zone),
                    revision,
                    &idempotency,
                )
                .await
            })
            .await
            .map_err(|error| self.0.refuse(error))?;

        Ok(Response::new(wire_changed(changed)))
    }

    async fn create_ledger(
        &self,
        request: Request<v1::CreateLedgerRequest>,
    ) -> Answer<v1::LedgerResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let request = request.into_inner();
        let tenant = tenant_named(&self.0, &request.tenant)?;
        let ledger = self
            .0
            .pooled(move |facade| async move {
                ledgers::create(
                    &facade,
                    &actor,
                    ZoneRef::new(tenant, &request.zone),
                    &request.name,
                    &idempotency,
                )
                .await
            })
            .await
            .map_err(|error| self.0.refuse(error))?;

        Ok(Response::new(v1::LedgerResponse {
            ledger: Some(wire_ledger(ledger)),
        }))
    }

    async fn list_ledgers(
        &self,
        request: Request<v1::ListLedgersRequest>,
    ) -> Answer<v1::ListLedgersResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let asked = request.into_inner();
        let tenant = tenant_named(&self.0, &asked.tenant)?;
        let ledgers = self
            .0
            .pooled(move |facade| async move {
                ledgers::list(
                    &facade,
                    &actor,
                    ZoneRef::new(tenant, &asked.zone),
                    super::ListWindow::of(asked.page, asked.size),
                )
            })
            .await
            .map_err(|error| self.0.refuse(error))?;

        Ok(Response::new(v1::ListLedgersResponse {
            ledgers: ledgers.into_iter().map(wire_ledger).collect(),
        }))
    }

    async fn get_ledger(
        &self,
        request: Request<v1::GetLedgerRequest>,
    ) -> Answer<v1::LedgerResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let request = request.into_inner();
        let tenant = tenant_named(&self.0, &request.tenant)?;
        let served = self
            .0
            .pooled(move |facade| async move {
                ledgers::get_served(
                    &facade,
                    &actor,
                    ZoneRef::new(tenant, &request.zone),
                    &request.ledger,
                )
            })
            .await
            .map_err(|error| self.0.refuse(error))?;
        let mut ledger = wire_ledger(served.ledger);
        ledger.serving_members = served
            .serving_members
            .into_iter()
            .map(super::serving::wire)
            .collect();

        Ok(Response::new(v1::LedgerResponse {
            ledger: Some(ledger),
        }))
    }

    async fn rename_ledger(
        &self,
        request: Request<v1::RenameLedgerRequest>,
    ) -> Answer<v1::LedgerResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let request = request.into_inner();
        let revision = expected(request.expected_revision).map_err(|error| self.0.refuse(error))?;
        let tenant = tenant_named(&self.0, &request.tenant)?;
        let ledger = self
            .0
            .pooled(move |facade| async move {
                ledgers::rename(
                    &facade,
                    &actor,
                    ZoneRef::new(tenant, &request.zone),
                    &request.ledger,
                    &request.name,
                    revision,
                    &idempotency,
                )
                .await
            })
            .await
            .map_err(|error| self.0.refuse(error))?;

        Ok(Response::new(v1::LedgerResponse {
            ledger: Some(wire_ledger(ledger)),
        }))
    }

    async fn delete_ledger(
        &self,
        request: Request<v1::DeleteLedgerRequest>,
    ) -> Answer<v1::LedgerResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let request = request.into_inner();
        let revision = expected(request.expected_revision).map_err(|error| self.0.refuse(error))?;
        let tenant = tenant_named(&self.0, &request.tenant)?;
        let ledger = self
            .0
            .pooled(move |facade| async move {
                ledgers::delete(
                    &facade,
                    &actor,
                    ZoneRef::new(tenant, &request.zone),
                    &request.ledger,
                    revision,
                    &idempotency,
                )
                .await
            })
            .await
            .map_err(|error| self.0.refuse(error))?;

        Ok(Response::new(v1::LedgerResponse {
            ledger: Some(wire_ledger(ledger)),
        }))
    }

    async fn export_ledger(
        &self,
        request: Request<v1::ExportLedgerRequest>,
    ) -> Answer<v1::ExportResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let request = request.into_inner();
        let tenant = tenant_named(&self.0, &request.tenant)?;
        let exported = self
            .0
            .pooled(move |facade| async move {
                exports::ledger(
                    &facade,
                    &actor,
                    ZoneRef::new(tenant, &request.zone),
                    &request.ledger,
                )
                .await
            })
            .await
            .map_err(|error| self.0.refuse(error))?;
        Ok(Response::new(wire_export(exported)))
    }

    async fn import(&self, request: Request<v1::ImportRequest>) -> Answer<v1::ImportResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let request = request.into_inner();
        let mode = imports::Mode::parse(&request.mode).ok_or_else(|| {
            self.0.refuse(
                ApiError::new(
                    ErrorClass::Validation,
                    codes::common::INVALID_ARGUMENT,
                    "`mode` is `archive` or `re-home`",
                )
                .into(),
            )
        })?;
        let tenant = tenant_named(&self.0, &request.tenant)?;
        let imported = self
            .0
            .pooled(move |facade| async move {
                imports::import(
                    &facade,
                    &actor,
                    ZoneRef::new(tenant, &request.zone),
                    imports::Request {
                        mode,
                        name: (!request.name.is_empty()).then_some(request.name.as_str()),
                        idempotency: &idempotency,
                        archive: &request.archive,
                        bundle_manifest: &request.bundle_manifest,
                        bundle_items: &request.bundle_items,
                        pin: &request.pin,
                    },
                )
                .await
            })
            .await
            .map_err(|error| self.0.refuse(error))?;
        Ok(Response::new(v1::ImportResponse {
            mode: imported.mode.to_owned(),
            manifest_digest: imported.manifest_digest,
            source_host_id: imported.source_host_id.hex(),
            source_zone_id: imported.source_zone_id.to_string(),
            archive: imported.archive.map(|record| v1::ArchiveRecord {
                id: record.id,
                name: record.name,
                imported_at: record.imported_at,
                manifest_digest: record.manifest_digest,
                source_host_id: record.source_host_id.hex(),
                source_zone_id: record.source_zone_id.to_string(),
                source_zone_name: record.source_zone_name,
                ledgers: record
                    .ledgers
                    .into_iter()
                    .map(|ledger| v1::ExportedLedger {
                        id: ledger.id.to_string(),
                        name: ledger.name,
                        refs: ledger.refs,
                        objects: ledger.objects,
                        statements: ledger.statements,
                    })
                    .collect(),
            }),
            ledgers: imported.ledgers.into_iter().map(wire_ledger).collect(),
        }))
    }

    async fn export_zone(
        &self,
        request: Request<v1::ExportZoneRequest>,
    ) -> Answer<v1::ExportResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let request = request.into_inner();
        let tenant = tenant_named(&self.0, &request.tenant)?;
        let exported = self
            .0
            .pooled(move |facade| async move {
                exports::zone(&facade, &actor, ZoneRef::new(tenant, &request.zone)).await
            })
            .await
            .map_err(|error| self.0.refuse(error))?;
        Ok(Response::new(wire_export(exported)))
    }

    async fn archive_ledger(
        &self,
        request: Request<v1::ArchiveLedgerRequest>,
    ) -> Answer<v1::LedgerResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let request = request.into_inner();
        let revision = expected(request.expected_revision).map_err(|error| self.0.refuse(error))?;
        let tenant = tenant_named(&self.0, &request.tenant)?;
        let ledger = self
            .0
            .pooled(move |facade| async move {
                ledgers::archive(
                    &facade,
                    &actor,
                    ZoneRef::new(tenant, &request.zone),
                    &request.ledger,
                    revision,
                    &idempotency,
                )
                .await
            })
            .await
            .map_err(|error| self.0.refuse(error))?;

        Ok(Response::new(v1::LedgerResponse {
            ledger: Some(wire_ledger(ledger)),
        }))
    }

    async fn restore_ledger(
        &self,
        request: Request<v1::RestoreLedgerRequest>,
    ) -> Answer<v1::LedgerResponse> {
        let actor = permguard_transport::actor_of(request.extensions());
        let idempotency = permguard_transport::idempotency_in(
            request.extensions(),
            &request.get_ref().idempotency_key,
        );
        let request = request.into_inner();
        let revision = expected(request.expected_revision).map_err(|error| self.0.refuse(error))?;
        let tenant = tenant_named(&self.0, &request.tenant)?;
        let ledger = self
            .0
            .pooled(move |facade| async move {
                ledgers::restore(
                    &facade,
                    &actor,
                    ZoneRef::new(tenant, &request.zone),
                    &request.ledger,
                    revision,
                    &idempotency,
                )
                .await
            })
            .await
            .map_err(|error| self.0.refuse(error))?;

        Ok(Response::new(v1::LedgerResponse {
            ledger: Some(wire_ledger(ledger)),
        }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use permguard_control_plane::catalog::Catalog as _;
    use permguard_control_plane::catalog::files::FileCatalog;
    use permguard_core::Disclosure;
    use permguard_core::authz::{
        Actor, ActorContext, Authentication, AuthorizationDetail, Principal, Selector, TokenGrant,
        operations,
    };
    use permguard_host::composition::Authorization;
    use tonic::Request;

    use super::*;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!(
            "permguard-catalog-grpc-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("the scratch directory is created");
        root
    }

    fn actor(principal: &str) -> Arc<Actor> {
        Arc::new(Actor::Authenticated(ActorContext::new(
            Principal::of_subject(
                "https://authority.test",
                &format!(
                    "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/{}",
                    principal.strip_prefix("sa:").unwrap_or(principal)
                ),
            )
            .expect("a principal"),
            Authentication::Certificate,
            None,
        )))
    }

    /// The bearer of a token holding `operations` on `selector`.
    fn bearer(principal: &str, operations: &[&str], selector: &str) -> Arc<Actor> {
        Arc::new(Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject(
                "https://authority.test",
                &format!(
                    "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/{}",
                    principal.strip_prefix("sa:").unwrap_or(principal)
                ),
            )
            .expect("a principal"),
            TokenGrant {
                tenant: None,
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard".to_owned(),
                confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
                details: vec![AuthorizationDetail {
                    actions: operations.iter().map(|op| (*op).to_owned()).collect(),
                    selector: Selector::parse(selector).expect("a selector"),
                }],
                jti: "j".to_owned(),
                list_uri: "u".to_owned(),
                list_iat: 1,
                list_digest: [0; 32],
                list_index: 0,
            },
        )))
    }

    /// WP-7.3a over gRPC: a change whose idempotency key is out of bounds, or naming revision 0,
    /// the field's default that names none, is `invalid_argument`; a stale revision is `revision_conflict`,
    /// `FAILED_PRECONDITION` as every catalog conflict but `name_taken`; the record answers its
    /// revision.
    #[tokio::test]
    async fn over_grpc_a_change_bounds_its_idempotency_key_and_names_a_revision() {
        let root = scratch("revision");
        let facade = CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            authorization: Arc::new(Authorization::permissive()),
            mutations: Some(crate::testing::catalog_mutations_for_tests(
                &root.join("host"),
            )),
            catalog: Arc::new(FileCatalog::new(root.join("zones"))),
            recorder: None,
            disclosure: Disclosure::Minimal,
            audit_refusals: false,
            metrics: permguard_core::Metrics::none(),
            exports: None,
            ledgers: None,
            witness: None,
        };
        fn request<T>(inner: T) -> Request<T> {
            let mut request = Request::new(inner);
            request.extensions_mut().insert(Arc::new(Actor::Anonymous));
            request
        }
        let code = |status: tonic::Status| {
            status
                .metadata()
                .get(permguard_core::GRPC_ERROR_CODE)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned()
        };

        let refused = crate::served::Served(facade.clone())
            .create_zone(request(v1::CreateZoneRequest {
                tenant: String::new(),
                name: "billing".to_owned(),
                idempotency_key: "a\u{7}b".to_owned(),
            }))
            .await
            .expect_err("a key that is not printable");
        assert_eq!(refused.code(), tonic::Code::InvalidArgument);
        let created = crate::served::Served(facade.clone())
            .create_zone(request(v1::CreateZoneRequest {
                tenant: String::new(),
                name: "billing".to_owned(),
                idempotency_key: "r-1".to_owned(),
            }))
            .await
            .expect("created")
            .into_inner()
            .zone
            .expect("a zone");
        assert_eq!(created.revision, 1);

        let rename = |expected_revision, request_id: &str| v1::RenameZoneRequest {
            tenant: String::new(),
            zone: "billing".to_owned(),
            name: "finance".to_owned(),
            idempotency_key: request_id.to_owned(),
            expected_revision,
        };
        let refused = crate::served::Served(facade.clone())
            .rename_zone(request(rename(0, "r-2")))
            .await
            .expect_err("revision 0 names none");
        assert_eq!(refused.code(), tonic::Code::InvalidArgument);
        assert_eq!(code(refused), "invalid_argument");
        let refused = crate::served::Served(facade.clone())
            .rename_zone(request(rename(2, "r-3")))
            .await
            .expect_err("stale");
        assert_eq!(refused.code(), tonic::Code::FailedPrecondition);
        assert_eq!(code(refused), "revision_conflict");
        let renamed = crate::served::Served(facade.clone())
            .rename_zone(request(rename(1, "r-4")))
            .await
            .expect("renamed")
            .into_inner()
            .zone
            .expect("a zone");
        assert_eq!((renamed.name.as_str(), renamed.revision), ("finance", 2));

        let refused = crate::served::Served(facade.clone())
            .delete_zone(request(v1::DeleteZoneRequest {
                tenant: String::new(),
                zone: "finance".to_owned(),
                idempotency_key: "r-5".to_owned(),
                expected_revision: 1,
            }))
            .await
            .expect_err("stale");
        assert_eq!(code(refused), "revision_conflict");
    }

    /// BUG-0187: over gRPC an `Import` without an `idempotency_key`, or with one out of bounds,
    /// is `INVALID_ARGUMENT` in both modes, before the archive is read.
    #[tokio::test]
    async fn over_grpc_an_import_names_its_idempotency_key_in_both_modes() {
        let fixture = crate::testing::exports::fixture("grpc-import-request-id", 1 << 20);
        let facade = CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            authorization: Arc::new(Authorization::permissive()),
            mutations: None,
            catalog: Arc::clone(&fixture.catalog)
                as Arc<dyn permguard_control_plane::catalog::Catalog>,
            recorder: None,
            disclosure: Disclosure::Minimal,
            audit_refusals: false,
            metrics: permguard_core::Metrics::none(),
            exports: Some(Arc::new(fixture.exports)),
            ledgers: None,
            witness: None,
        };
        for mode in ["archive", "re-home"] {
            for request_id in ["", "a\u{7}b"] {
                let mut request = Request::new(v1::ImportRequest {
                    tenant: String::new(),
                    zone: fixture.zone.id.clone().to_string(),
                    idempotency_key: request_id.to_owned(),
                    mode: mode.to_owned(),
                    name: "evidence".to_owned(),
                    archive: vec![0xa0],
                    bundle_manifest: vec![0xa0],
                    bundle_items: Vec::new(),
                    pin: "p".to_owned(),
                });
                request.extensions_mut().insert(actor("operator"));
                let refused = crate::served::Served(facade.clone())
                    .import(request)
                    .await
                    .expect_err("no usable key");
                assert_eq!(
                    refused.code(),
                    tonic::Code::InvalidArgument,
                    "{mode} {request_id:?}: {refused:?}"
                );
                assert!(
                    refused.message().to_lowercase().contains("idempotency"),
                    "{mode} {request_id:?}: {refused:?}"
                );
            }
        }
    }

    /// WP-7.3a, after the review: a change is authorized before anything about it is looked at,
    /// its replay window included; nobody is `UNAUTHENTICATED` whatever the request carries.
    #[tokio::test]
    async fn a_change_is_authorized_before_its_request_is_looked_at() {
        let root = scratch("closed");
        let facade = CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            authorization: Arc::new(Authorization::closed()),
            mutations: Some(crate::testing::catalog_mutations_for_tests(
                &root.join("host"),
            )),
            catalog: Arc::new(FileCatalog::new(root.join("zones"))),
            recorder: None,
            disclosure: Disclosure::Minimal,
            audit_refusals: false,
            metrics: permguard_core::Metrics::none(),
            exports: None,
            ledgers: None,
            witness: None,
        };
        fn anonymous<T>(inner: T) -> Request<T> {
            let mut request = Request::new(inner);
            request.extensions_mut().insert(Arc::new(Actor::Anonymous));
            request
        }
        let codes = [
            crate::served::Served(facade.clone())
                .delete_zone(anonymous(v1::DeleteZoneRequest {
                    tenant: String::new(),
                    zone: "billing".to_owned(),
                    idempotency_key: String::new(),
                    expected_revision: 1,
                }))
                .await
                .expect_err("closed")
                .code(),
            crate::served::Served(facade.clone())
                .rename_zone(anonymous(v1::RenameZoneRequest {
                    tenant: String::new(),
                    zone: "billing".to_owned(),
                    name: "finance".to_owned(),
                    idempotency_key: String::new(),
                    expected_revision: 1,
                }))
                .await
                .expect_err("closed")
                .code(),
            crate::served::Served(facade.clone())
                .delete_ledger(anonymous(v1::DeleteLedgerRequest {
                    tenant: String::new(),
                    zone: "billing".to_owned(),
                    ledger: "invoices".to_owned(),
                    idempotency_key: String::new(),
                    expected_revision: 1,
                }))
                .await
                .expect_err("closed")
                .code(),
        ];
        assert_eq!(codes, [tonic::Code::Unauthenticated; 3]);
    }

    /// Management APIs (Retry): a key never crosses callers, so two callers that chose the same
    /// idempotency key make two changes, and neither learns the other's answer.
    #[tokio::test]
    async fn the_same_idempotency_key_from_two_principals_is_two_changes() {
        let root = scratch("principals");
        let facade = CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            authorization: Arc::new(Authorization::permissive()),
            mutations: Some(crate::testing::catalog_mutations_for_tests(
                &root.join("host"),
            )),
            catalog: Arc::new(FileCatalog::new(root.join("zones"))),
            recorder: None,
            disclosure: Disclosure::Minimal,
            audit_refusals: false,
            metrics: permguard_core::Metrics::none(),
            exports: None,
            ledgers: None,
            witness: None,
        };
        let create = |principal: &str, name: &str| {
            let mut request = Request::new(v1::CreateZoneRequest {
                tenant: String::new(),
                name: name.to_owned(),
                idempotency_key: "r-shared".to_owned(),
            });
            request.extensions_mut().insert(actor(principal));
            request
        };

        let billing = crate::served::Served(facade.clone())
            .create_zone(create("billing", "billing"))
            .await
            .expect("billing's change")
            .into_inner()
            .zone
            .expect("a zone");
        let people = crate::served::Served(facade.clone())
            .create_zone(create("people", "people"))
            .await
            .expect("people's change, not a reused id")
            .into_inner()
            .zone
            .expect("a zone");
        assert_ne!(billing.id, people.id);
        assert_eq!(people.name, "people");
        let again = crate::served::Served(facade.clone())
            .create_zone(create("billing", "billing"))
            .await
            .expect("billing's retry")
            .into_inner()
            .zone
            .expect("a zone");
        assert_eq!(again.id, billing.id, "billing's own first answer");
    }

    /// F-21 and F-22 over gRPC: the actor the transport attached rides the request's
    /// extensions, and the facade decides exactly as it does over REST.
    #[tokio::test]
    async fn f21_f22_over_grpc_the_actor_rides_the_request_extensions() {
        let root = scratch("f22");
        let catalog = Arc::new(FileCatalog::new(root.join("zones")));
        let billing = catalog
            .create_zone("billing", permguard_core::identifier::Tenant::Platform)
            .expect("billing");
        let people = catalog
            .create_zone("people", permguard_core::identifier::Tenant::Platform)
            .expect("people");
        let billing_reader = bearer(
            "sa:billing",
            &[operations::CATALOG_READ],
            &format!(
                "plane/control/tenant/platform/profile/native/zone/{}/*",
                billing.id
            ),
        );
        let facade = CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: permguard_control_plane::fences::Fences::open_for_tests(),
            host: None,
            catalog,
            mutations: Some(crate::testing::catalog_mutations_for_tests(
                &root.join("host"),
            )),
            recorder: None,
            disclosure: Disclosure::Minimal,
            audit_refusals: false,
            metrics: permguard_core::Metrics::none(),
            authorization: Arc::new(Authorization::closed()),
            exports: None,
            ledgers: None,
            witness: None,
        };

        // Nobody: UNAUTHENTICATED, with the code as metadata and no class.
        let refused = crate::served::Served(facade.clone())
            .get_zone(Request::new(v1::GetZoneRequest {
                tenant: String::new(),
                zone: billing.id.clone().to_string(),
            }))
            .await
            .expect_err("F-21");
        assert_eq!(refused.code(), tonic::Code::Unauthenticated);
        assert_eq!(
            refused
                .metadata()
                .get(permguard_core::GRPC_ERROR_CODE)
                .and_then(|v| v.to_str().ok()),
            Some("unauthenticated")
        );
        assert!(
            refused
                .metadata()
                .get(permguard_core::GRPC_ERROR_CLASS)
                .is_none()
        );

        // Billing reads billing.
        let mut request = Request::new(v1::GetZoneRequest {
            tenant: String::new(),
            zone: "billing".to_owned(),
        });
        request.extensions_mut().insert(Arc::clone(&billing_reader));
        assert!(
            crate::served::Served(facade.clone())
                .get_zone(request)
                .await
                .is_ok()
        );

        // And cannot read people, nor tell it from a zone that is not there.
        let mut request = Request::new(v1::GetZoneRequest {
            tenant: String::new(),
            zone: people.id.clone().to_string(),
        });
        request.extensions_mut().insert(Arc::clone(&billing_reader));
        let foreign = crate::served::Served(facade.clone())
            .get_zone(request)
            .await
            .expect_err("F-22");
        assert_eq!(foreign.code(), tonic::Code::PermissionDenied);
        let mut request = Request::new(v1::GetZoneRequest {
            tenant: String::new(),
            zone: "nowhere".to_owned(),
        });
        request.extensions_mut().insert(Arc::clone(&billing_reader));
        let unknown = crate::served::Served(facade.clone())
            .get_zone(request)
            .await
            .expect_err("not disclosed");
        assert_eq!(unknown.code(), tonic::Code::PermissionDenied);
        assert_eq!(unknown.message(), foreign.message());
    }
}
