// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Zones by tenant on the catalog's gate (SEC-022, SEC-038, SEC-048, ARCH-005): a zone belongs to
//! the tenant it is created under, a call names its tenant, and the tenant's fence is read on the
//! call's resource.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use crate::catalog::Catalog;
use crate::catalog::files::FileCatalog;
use permguard_core::authz::{
    Actor, ActorContext, AuthorizationDetail, Confirmation, Principal, Selector as Granted,
    TenantClaim, TokenGrant, operations,
};
use permguard_core::catalog::Selector;
use permguard_core::fence::FenceState;
use permguard_core::idempotency::Idempotency;
use permguard_core::identifier::{HostId, Tenant, TenantType};
use permguard_core::{Refusal, codes};
use permguard_host::composition::Authorization;

use super::{CatalogFacade, ZoneRef, zone_resource, zones};

fn other() -> Tenant {
    Tenant::parse("2000000000000170").expect("a tenant")
}

/// A principal of `tenant`, of type `kind`, holding `operations` on `selector`.
fn holding(tenant: Tenant, kind: TenantType, ops: &[&str], selector: &str) -> Actor {
    Actor::Authenticated(ActorContext::of_token(
        Principal::of_subject(
            "https://authority.test",
            &format!(
                "permguard://cluster.local/global/local-region/{tenant}/identity-pool/default/identity/x"
            ),
        )
        .expect("a principal"),
        TokenGrant {
            tenant: Some(TenantClaim {
                id: tenant,
                r#type: kind,
            }),
            expires_at: u64::MAX,
            degraded: false,
            audience: "permguard".to_owned(),
            confirmation: Confirmation::Key("jkt".to_owned()),
            details: vec![AuthorizationDetail {
                actions: ops.iter().map(|op| (*op).to_owned()).collect(),
                selector: Granted::parse(selector).expect("a selector"),
            }],
            jti: "j".to_owned(),
            list_uri: "u".to_owned(),
            list_iat: 1,
            list_digest: [0; 32],
            list_index: 0,
        },
    ))
}

fn administrator() -> Actor {
    holding(
        Tenant::Platform,
        TenantType::Administration,
        &[
            operations::ZONES_WRITE,
            operations::CATALOG_READ,
            operations::CATALOG_WRITE,
            operations::TENANTS_FENCE,
        ],
        "plane/control/*",
    )
}

fn code(refusal: Refusal) -> (&'static str, u16) {
    match refusal {
        Refusal::Api(error) | Refusal::Conflict { error, .. } => {
            (error.code(), error.http_status())
        }
        Refusal::Denied(denial) => (denial.code(), denial.http_status()),
    }
}

/// A facade over a fresh volume, its catalog changed through a mutation transaction of its own.
fn facade(tag: &str) -> CatalogFacade {
    let root = std::env::temp_dir().join(format!(
        "permguard-catalog-tenants-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("created");
    facade_at(&root)
}

/// A facade over the volume at `root`, as a process composes it at start: nothing of it but what
/// `root` holds.
fn facade_at(root: &std::path::Path) -> CatalogFacade {
    let catalog: Arc<dyn Catalog> = Arc::new(FileCatalog::new(root.join("zones")));
    let authorization = Arc::new(Authorization::closed());
    let volume = permguard_host_core::storage::volume::Volume::claim(
        &root.join("fence-volume"),
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("a volume");
    let engine = permguard_host::operations::mutation::Mutations::open_offline(
        &volume,
        permguard_host::audit::REGISTRY,
        "test",
    )
    .expect("a transaction");
    CatalogFacade {
        pool: permguard_host::blocking::for_tests(permguard_host::blocking::Store::ControlPlane),
        fences: crate::fences::Fences::testing(
            root.join("fences"),
            Arc::clone(&authorization),
            Some(permguard_host::composition::MutationHandle::new(
                Arc::new(engine),
                crate::fences::DOMAIN,
            )),
        ),
        mutations: super::recovered(
            crate::handles::catalog_mutations_for_tests(&root.join("volume")),
            &catalog,
        ),
        catalog,
        recorder: None,
        disclosure: permguard_core::Disclosure::Full,
        audit_refusals: false,
        metrics: permguard_core::metrics::Metrics::none(),
        authorization,
        host: None,
        exports: None,
        ledgers: None,
        witness: None,
    }
}

/// A zone is created under its tenant, `platform` when none is named, an Account ID otherwise,
/// and keeps it; a listing is by tenant.
#[tokio::test]
async fn sec_022_a_zone_belongs_to_the_tenant_it_is_created_under() {
    let facade = facade("create");
    let admin = administrator();
    let billing = zones::create(
        &facade,
        &admin,
        "billing",
        permguard_core::identifier::named_tenant(None).expect("the default tenant"),
        &Idempotency::keyed("2"),
    )
    .await
    .expect("created")
    .zone;
    let payroll = zones::create(
        &facade,
        &admin,
        "payroll",
        other(),
        &Idempotency::keyed("3"),
    )
    .await
    .expect("created under an Account ID")
    .zone;
    assert_eq!(
        (billing.tenant, payroll.tenant),
        (Tenant::Platform, other())
    );
    let listed = |tenant| {
        zones::list(&facade, &admin, tenant, super::Page::default())
            .expect("listed")
            .zones
            .into_iter()
            .map(|zone| zone.name)
            .collect::<Vec<_>>()
    };
    assert_eq!(listed(None), vec!["billing", "payroll"]);
    assert_eq!(listed(Some(other())), vec!["payroll"]);
    // A principal of type `application` sees its own tenant's zones only, whatever it names.
    let lucia = holding(
        Tenant::Platform,
        TenantType::Application,
        &[operations::CATALOG_READ],
        "plane/control/tenant/platform/profile/native/*",
    );
    let seen: Vec<String> = zones::list(&facade, &lucia, None, super::Page::default())
        .expect("listed")
        .zones
        .into_iter()
        .map(|zone| zone.name)
        .collect();
    assert_eq!(seen, vec!["billing"]);
    // A creation under a tenant the caller does not reach is refused.
    let refused = zones::create(
        &facade,
        &lucia,
        "mine",
        Tenant::Platform,
        &Idempotency::keyed("4"),
    )
    .await
    .expect_err("zones.write is a platform operation");
    assert_eq!(code(refused).1, 403);
}

/// ARCH-003 (`req1-iam-community.md` Extension points for Enterprise: "an Enterprise Authority
/// Plane or Control Plane runs on the state a Community one left"): the Control Plane's zones,
/// ledgers and fences are state, never the process's. A Control Plane composed again over the same
/// volume, once the first one has stopped, answers the same zones, ledgers, revisions and fence,
/// refuses the same calls under it, and goes on changing them from where the first one left.
#[tokio::test]
async fn arch_003_zones_ledgers_and_fences_are_state_another_composition_reads_the_same() {
    let root = std::env::temp_dir().join(format!(
        "permguard-catalog-tenants-arch-003-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("created");
    let admin = administrator();
    let tenant = other();
    let (zone, ledger, fence) = {
        let first = facade_at(&root);
        let zone = zones::create(&first, &admin, "payroll", tenant, &Idempotency::keyed("1"))
            .await
            .expect("created")
            .zone;
        let ledger = super::ledgers::create(
            &first,
            &admin,
            ZoneRef::new(tenant, &zone.id.to_string()),
            "policies",
            &Idempotency::keyed("2"),
        )
        .await
        .expect("created");
        first
            .fences
            .set(
                &admin,
                tenant,
                FenceState::Suspended,
                None,
                &Idempotency::keyed("f1"),
            )
            .expect("suspended");
        let fence = first.fences.record(tenant).expect("read");
        (zone, ledger, fence)
    };

    let second = facade_at(&root);
    let read =
        zones::get(&second, &admin, ZoneRef::new(tenant, &zone.id.to_string())).expect("the zone");
    assert_eq!(
        (&read.id, &read.name, read.tenant, read.revision),
        (&zone.id, &zone.name, zone.tenant, zone.revision)
    );
    let ledgers = super::ledgers::list(
        &second,
        &admin,
        ZoneRef::new(tenant, &zone.id.to_string()),
        super::ListWindow::default(),
    )
    .expect("listed");
    assert_eq!(
        ledgers
            .iter()
            .map(|held| (&held.id, &held.name))
            .collect::<Vec<_>>(),
        vec![(&ledger.id, &ledger.name)]
    );
    assert_eq!(second.fences.record(tenant).expect("read"), fence);
    let refused = zones::create(&second, &admin, "more", tenant, &Idempotency::keyed("3"))
        .await
        .expect_err("the fence is in the state");
    assert_eq!(code(refused).0, codes::iam::TENANT_FENCED);
    second
        .fences
        .set(
            &admin,
            tenant,
            FenceState::Open,
            None,
            &Idempotency::keyed("f2"),
        )
        .expect("opened");
    let renamed = zones::rename(
        &second,
        &admin,
        ZoneRef::new(tenant, &zone.id.to_string()),
        "payroll-eu",
        zone.revision,
        &Idempotency::keyed("4"),
    )
    .await
    .expect("changed from the revision the first one left");
    assert!(renamed.zone.revision > zone.revision);
}

/// SEC-022, SEC-048: a call names its tenant, and the zone's resource is built under it before
/// the zone is read; a zone of another tenant answers as one that does not exist, by name and by
/// id, so a grant on one tenant never reaches another's zone.
#[tokio::test]
async fn sec_022_sec_048_a_zone_of_another_tenant_answers_as_one_that_does_not_exist() {
    let facade = facade("calls");
    let admin = administrator();
    let payroll = zones::create(
        &facade,
        &admin,
        "payroll",
        other(),
        &Idempotency::keyed("1"),
    )
    .await
    .expect("created")
    .zone;
    assert_eq!(
        zone_resource(other(), payroll.id).to_string(),
        format!(
            "plane/control/tenant/{}/profile/native/zone/{}",
            other(),
            payroll.id
        )
    );
    // Named under its tenant: found, by name and by id.
    for named in ["payroll", &payroll.id.to_string()] {
        let found = zones::get(&facade, &admin, ZoneRef::new(other(), named)).expect("found");
        assert_eq!(found.id, payroll.id);
    }
    // Named under `platform`, the default: not found, by name and by id.
    for named in ["payroll", &payroll.id.to_string()] {
        let refused =
            zones::get(&facade, &admin, ZoneRef::from(named)).expect_err("another tenant's zone");
        assert_eq!(code(refused), (codes::common::NOT_FOUND, 404), "{named}");
    }
    // A principal of type `application` with every native right of its tenant: forbidden either way.
    let lucia = holding(
        Tenant::Platform,
        TenantType::Application,
        &[operations::CATALOG_READ],
        "plane/control/tenant/platform/profile/native/*",
    );
    for zone in [
        ZoneRef::new(other(), &payroll.id.to_string()),
        ZoneRef::new(Tenant::Platform, &payroll.id.to_string()),
    ] {
        let refused = zones::get(&facade, &lucia, zone).expect_err("outside its tenant");
        assert_eq!(
            code(refused).1,
            if zone.tenant == other() { 403 } else { 404 }
        );
    }
}

/// SEC-038, ARCH-005: a tenant fenced through the API is refused at the next call on its zones,
/// with no restart: under `suspended` a change is `tenant_fenced` and an administrator's read is
/// served; under `deleting` only the deletion sequence is served, the listing of the tenant's
/// zones and ledgers and their deletion, and every other read is `tenant_fenced`, an
/// administrator's included.
#[tokio::test]
async fn sec_038_arch_005_a_fence_takes_effect_at_the_next_call_on_its_zones() {
    let facade = facade("fenced");
    let admin = administrator();
    let tenant = other();
    let zone = zones::create(&facade, &admin, "payroll", tenant, &Idempotency::keyed("1"))
        .await
        .expect("created")
        .zone;
    facade
        .fences
        .set(
            &admin,
            tenant,
            FenceState::Suspended,
            None,
            &Idempotency::keyed("f1"),
        )
        .expect("suspended");
    let refused = zones::rename(
        &facade,
        &admin,
        ZoneRef::new(tenant, &zone.id.to_string()),
        "payroll-eu",
        zone.revision,
        &Idempotency::keyed("2"),
    )
    .await
    .expect_err("fenced");
    assert_eq!(code(refused), (codes::iam::TENANT_FENCED, 403));
    assert!(zones::get(&facade, &admin, ZoneRef::new(tenant, &zone.id.to_string())).is_ok());
    let refused = zones::create(&facade, &admin, "more", tenant, &Idempotency::keyed("3"))
        .await
        .expect_err("fenced");
    assert_eq!(code(refused).0, codes::iam::TENANT_FENCED);
    // Another tenant is not fenced by this fence.
    zones::create(
        &facade,
        &admin,
        "billing",
        Tenant::Platform,
        &Idempotency::keyed("4"),
    )
    .await
    .expect("open");

    facade
        .fences
        .set(
            &admin,
            tenant,
            FenceState::Deleting,
            None,
            &Idempotency::keyed("f2"),
        )
        .expect("deleting");
    // The deletion sequence lists what it deletes, by name and id.
    assert!(zones::get(&facade, &admin, ZoneRef::new(tenant, &zone.id.to_string())).is_ok());
    let listed = zones::list(&facade, &admin, Some(tenant), super::Page::default())
        .expect("listed")
        .zones;
    assert_eq!(
        listed.len(),
        1,
        "the zones of a tenant being deleted are listed"
    );
    assert!(
        super::ledgers::list(
            &facade,
            &admin,
            ZoneRef::new(tenant, &zone.id.to_string()),
            super::ListWindow::default()
        )
        .is_ok(),
        "and its ledgers"
    );
    // Any other read of the tenant is not part of it: a ledger's policies, its decisions,
    // events and evidence are refused, to an administrator too.
    for operation in [operations::CATALOG_READ, operations::EVIDENCE_READ] {
        let refused = facade
            .fences
            .serves(&admin, operation, tenant)
            .expect_err("a read beyond the deletion sequence");
        assert_eq!(
            code(refused),
            (codes::iam::TENANT_FENCED, 403),
            "{operation}"
        );
    }
    let refused = zones::rename(
        &facade,
        &admin,
        ZoneRef::new(tenant, &zone.id.to_string()),
        "payroll-eu",
        zone.revision,
        &Idempotency::keyed("6"),
    )
    .await
    .expect_err("a change beyond the deletion sequence");
    assert_eq!(code(refused).0, codes::iam::TENANT_FENCED);
    let deleted = zones::delete(
        &facade,
        &admin,
        ZoneRef::new(tenant, &zone.id.to_string()),
        zone.revision,
        &Idempotency::keyed("5"),
    )
    .await
    .expect("deleting serves the deletion");
    assert_eq!(deleted.answer.propagation, "complete");
    assert!(
        facade
            .catalog
            .get_zone(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(deleted.zone.id)
            )
            .is_err()
    );
}

/// One record's action and its facts, each rendered as text.
type Facts = (String, Vec<(String, String)>);

/// The facts of every record that carries any, by action, rendered as text.
#[derive(Default)]
struct Numbers(std::sync::Mutex<Vec<Facts>>);

impl permguard_host::operations::mutation::Projection for Numbers {
    fn registry(&self) -> &[permguard_host::audit::ActionSchema] {
        permguard_host::audit::REGISTRY
    }

    fn project(&self, event: &permguard_core::AuditEvent<'_>) -> Result<(), String> {
        if !event.facts().is_empty() {
            let facts = event
                .facts()
                .iter()
                .map(|(name, fact)| {
                    let value = match fact {
                        permguard_core::Fact::Text(text) => (*text).to_owned(),
                        permguard_core::Fact::Uint(value) => value.to_string(),
                        permguard_core::Fact::Bool(value) => value.to_string(),
                    };
                    ((*name).to_owned(), value)
                })
                .collect();
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((event.action().to_owned(), facts));
        }
        Ok(())
    }
}

/// SEC-027 (`req1-iam-community.md` Restore and clone): a change under `zones.write` and a fence
/// set are security mutations of the Control Plane's space, each taking the next number of its
/// `security_seq` in its own transaction, in the order they commit, and recorded whole in a record
/// of its own that carries the number; a write the fence refused takes none. The records replay
/// into a stopped Control Plane restored from before them: the zone created, renamed and deleted,
/// the fence at its last generation, and replayed again, nothing changes.
#[tokio::test]
async fn sec_027_zone_changes_and_fence_sets_are_recorded_whole_in_order_and_replay() {
    let root = std::env::temp_dir().join(format!(
        "permguard-catalog-numbered-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("created");
    let volume = permguard_host_core::storage::volume::Volume::claim(
        &root.join("volume"),
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("a volume");
    let numbers = Arc::new(Numbers::default());
    let engine = Arc::new(
        permguard_host::operations::mutation::Mutations::open(
            &volume,
            Arc::clone(&numbers) as Arc<_>,
            Arc::new(permguard_host::time::TimeGuard::system(
                std::time::Duration::from_secs(30),
            )),
        )
        .expect("a transaction"),
    );
    let space = permguard_host_core::ids::PlaneId::from_bytes([7; 16]);
    let handle = |domain| {
        permguard_host::composition::MutationHandle::new(Arc::clone(&engine), domain).numbered_by(
            permguard_host::spaces::SecurityCounter::new(Arc::clone(&engine) as Arc<_>, space),
        )
    };
    let catalog: Arc<dyn Catalog> = Arc::new(FileCatalog::new(root.join("zones")));
    let authorization = Arc::new(Authorization::closed());
    let facade = CatalogFacade {
        pool: permguard_host::blocking::for_tests(permguard_host::blocking::Store::ControlPlane),
        fences: crate::fences::Fences::testing(
            root.join("fences"),
            Arc::clone(&authorization),
            Some(handle(crate::fences::DOMAIN)),
        ),
        mutations: super::recovered(handle(super::CATALOG_DOMAIN), &catalog),
        catalog,
        recorder: None,
        disclosure: permguard_core::Disclosure::Full,
        audit_refusals: false,
        metrics: permguard_core::metrics::Metrics::none(),
        authorization,
        host: None,
        exports: None,
        ledgers: None,
        witness: None,
    };
    let admin = administrator();
    let tenant = other();

    let zone = zones::create(&facade, &admin, "payroll", tenant, &Idempotency::keyed("1"))
        .await
        .expect("created")
        .zone;
    facade
        .fences
        .set(
            &admin,
            tenant,
            FenceState::Suspended,
            None,
            &Idempotency::keyed("f1"),
        )
        .expect("suspended");
    zones::rename(
        &facade,
        &admin,
        ZoneRef::new(tenant, &zone.id.to_string()),
        "payroll-eu",
        zone.revision,
        &Idempotency::keyed("2"),
    )
    .await
    .expect_err("fenced: no number");
    facade
        .fences
        .set(
            &admin,
            tenant,
            FenceState::Open,
            None,
            &Idempotency::keyed("f2"),
        )
        .expect("open again");
    let renamed = zones::rename(
        &facade,
        &admin,
        ZoneRef::new(tenant, &zone.id.to_string()),
        "payroll-eu",
        zone.revision,
        &Idempotency::keyed("3"),
    )
    .await
    .expect("renamed")
    .zone;
    zones::delete(
        &facade,
        &admin,
        ZoneRef::new(tenant, &renamed.id.to_string()),
        renamed.revision,
        &Idempotency::keyed("4"),
    )
    .await
    .expect("deleted");

    let numbered: Vec<(String, String, String, String, String)> = numbers
        .0
        .lock()
        .expect("the records")
        .iter()
        .filter_map(|(action, facts)| {
            let fact = |name: &str| {
                facts
                    .iter()
                    .find(|(held, _)| held == name)
                    .map(|(_, value)| value.clone())
            };
            Some((
                action.clone(),
                fact("change")?,
                fact("security_epoch")?,
                fact("security_number")?,
                fact("after")?,
            ))
        })
        .collect();
    let summary: Vec<(&str, &str, &str, &str)> = numbered
        .iter()
        .map(|(action, change, epoch, number, _)| {
            (
                action.as_str(),
                change.as_str(),
                epoch.as_str(),
                number.as_str(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("catalog.zone.recorded", "created", "0", "1"),
            ("tenants.fence.recorded", "set", "0", "2"),
            ("tenants.fence.recorded", "set", "0", "3"),
            ("catalog.zone.recorded", "renamed", "0", "4"),
            ("catalog.zone.recorded", "deleted", "0", "5"),
        ]
    );

    // A stopped Control Plane restored from before them: each record decoded by its registered
    // type, from its facts as reconcile hands them, and written back.
    let mut registry = permguard_core::security::MutationRegistry::default();
    crate::security::register(&mut registry).expect("registered");
    let mutations: Vec<crate::security::Mutation> = numbered
        .iter()
        .map(|(action, change, _, _, after)| {
            let facts = serde_json::json!({ "change": change, "after": after }).to_string();
            registry
                .decode(action, 1, facts.as_bytes())
                .expect("a registered type decodes it")
        })
        .collect();
    let restored = root.join("restored");
    let state = crate::security::State {
        catalog: Arc::new(FileCatalog::new(restored.join("zones"))),
        fences: Arc::new(crate::fences::FileFences::new(restored.join("fences"))),
    };
    for round in 0..2 {
        for mutation in &mutations {
            crate::security::apply(&state, mutation, "reconcile").expect("replayed");
        }
        assert!(
            state.catalog.list_zones(tenant).expect("listed").is_empty(),
            "round {round}: the zone created then deleted is gone"
        );
        let buried = state
            .catalog
            .zone_tombstone(tenant, zone.id)
            .expect("read")
            .expect("its tombstone");
        assert_eq!(
            (buried.name.as_str(), buried.tenant),
            ("payroll-eu", tenant),
            "round {round}: deleted under the name its rename gave it"
        );
        let fence = state.fences.get(tenant).expect("read").expect("the fence");
        assert_eq!(
            (fence.state, fence.generation),
            (FenceState::Open, 2),
            "round {round}"
        );
    }
}

/// SEC-024 and the three ends of a deletion (Tenants on the volume): once `gc tenant run` left a
/// tenant's tombstone, `zones create` under it answers `tenant_deleted`, never the `tenant_fenced`
/// of its fence, still `deleting`; `GetFence` keeps answering for it, its participants listed, and
/// says it is deleted, where it said `out_of_service` before; another tenant is not touched.
#[tokio::test]
async fn sec_024_a_deleted_tenant_answers_tenant_deleted_and_its_fence_says_so() {
    let mut facade = facade("deleted");
    facade.fences = Arc::new(crate::fences::Fences {
        catalog: Some(Arc::clone(&facade.catalog)),
        ..(*facade.fences).clone()
    });
    let admin = administrator();
    let tenant = other();
    let zone = zones::create(&facade, &admin, "payroll", tenant, &Idempotency::keyed("1"))
        .await
        .expect("created")
        .zone;
    facade
        .fences
        .set(
            &admin,
            tenant,
            FenceState::Deleting,
            None,
            &Idempotency::keyed("f1"),
        )
        .expect("deleting");
    zones::delete(
        &facade,
        &admin,
        ZoneRef::new(tenant, &zone.id.to_string()),
        zone.revision,
        &Idempotency::keyed("2"),
    )
    .await
    .expect("deleted, a step of the deletion");
    let status = facade.fences.status(&admin, tenant).await.expect("status");
    assert_eq!(status.deletion(), Some("out_of_service"));
    // Under `deleting` and before the tombstone, a new zone is the fence's to refuse.
    let refused = zones::create(&facade, &admin, "again", tenant, &Idempotency::keyed("3"))
        .await
        .expect_err("fenced");
    assert_eq!(code(refused), (codes::iam::TENANT_FENCED, 403));

    // `gc tenant run` leaves the tenant's tombstone in the catalog.
    let fence = facade.fences.record(tenant).expect("the fence");
    facade
        .catalog
        .delete_tenant_with(
            &crate::catalog::TenantTombstone {
                tenant,
                deleted_at: permguard_core::time::unix_now(),
                generation: fence.generation,
                participants: "[]".to_owned(),
                operation: None,
            },
            &crate::catalog::Write::default(),
        )
        .expect("the tombstone");
    let refused = zones::create(&facade, &admin, "again", tenant, &Idempotency::keyed("4"))
        .await
        .expect_err("deleted");
    assert_eq!(code(refused), (codes::iam::TENANT_DELETED, 409));
    let status = facade.fences.status(&admin, tenant).await.expect("status");
    assert_eq!(status.deletion(), Some("deleted"));
    assert_eq!(status.record.state, FenceState::Deleting);
    assert_eq!(status.record.generation, fence.generation);
    // Another tenant is open, and is never answered deleted.
    zones::create(
        &facade,
        &admin,
        "billing",
        Tenant::Platform,
        &Idempotency::keyed("5"),
    )
    .await
    .expect("open");
    let status = facade
        .fences
        .status(&admin, Tenant::Platform)
        .await
        .expect("status");
    assert_eq!(status.deletion(), None);
}

/// A zone's change under `regulated` (`req1-iam-community.md` Restore and clone; Management APIs
/// `witnessed`): applied at once, answered witnessed only once the Audit Plane, on another Host,
/// acknowledged its record, the shipper nudged meanwhile; not witnessed when it does not within
/// the bound.
#[tokio::test(flavor = "multi_thread")]
async fn under_regulated_a_zone_change_is_witnessed_once_the_audit_plane_acknowledged_it() {
    for acknowledging in [true, false] {
        let root = std::env::temp_dir().join(format!(
            "permguard-catalog-witnessed-{acknowledging}-{}",
            std::process::id(),
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("created");
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root.join("volume"),
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("a volume");
        let time = Arc::new(permguard_host::time::TimeGuard::system(
            std::time::Duration::from_secs(30),
        ));
        let trail = Arc::new(
            permguard_host::audit::Engine::open(
                &volume,
                permguard_host::audit::REGISTRY,
                permguard_host::audit::Stamp::draw(
                    HostId::from_bytes(volume.id()),
                    "witnessed",
                    permguard_host::audit::config_revision(std::iter::empty()),
                )
                .expect("a stamp"),
                Arc::clone(&time),
                None,
            )
            .expect("the trails"),
        );
        let engine = Arc::new(
            permguard_host::operations::mutation::Mutations::open(
                &volume,
                Arc::clone(&trail) as Arc<_>,
                Arc::clone(&time),
            )
            .expect("a transaction"),
        );
        let space = permguard_host_core::ids::PlaneId::from_bytes([7; 16]);
        let handle = |domain| {
            permguard_host::composition::MutationHandle::new(Arc::clone(&engine), domain)
                .numbered_by(permguard_host::spaces::SecurityCounter::new(
                    Arc::clone(&engine) as Arc<_>,
                    space,
                ))
        };
        let (witness, nudges) = permguard_host::audit::witness::testing::witness(
            Arc::clone(&trail),
            {
                std::fs::create_dir_all(root.join("shipped").join("host")).expect("a directory");
                Arc::new(permguard_host::audit::ship::VolumeShipped::new(
                    &root.join("shipped"),
                ))
            },
            permguard_host::platform::testing::record("https://localhost:8443").expect("a record"),
            true,
            Vec::new(),
            acknowledging,
            std::time::Duration::from_millis(300),
        );
        let catalog: Arc<dyn Catalog> = Arc::new(FileCatalog::new(root.join("zones")));
        let authorization = Arc::new(Authorization::closed());
        let facade = CatalogFacade {
            pool: permguard_host::blocking::for_tests(
                permguard_host::blocking::Store::ControlPlane,
            ),
            fences: crate::fences::Fences::testing(
                root.join("fences"),
                Arc::clone(&authorization),
                Some(handle(crate::fences::DOMAIN)),
            ),
            mutations: super::recovered(handle(super::CATALOG_DOMAIN), &catalog),
            catalog,
            recorder: None,
            disclosure: permguard_core::Disclosure::Full,
            audit_refusals: false,
            metrics: permguard_core::metrics::Metrics::none(),
            authorization,
            host: None,
            exports: None,
            ledgers: None,
            witness: Some(permguard_host::audit::witness::SpaceWitness {
                witness,
                shipper: permguard_host::audit::ship::Shipper::Host,
            }),
        };
        let created = zones::create(
            &facade,
            &administrator(),
            "payroll",
            other(),
            &Idempotency::keyed("1"),
        )
        .await
        .expect("created");
        assert_eq!(created.answer.witnessed, acknowledging);
        assert!(nudges.load(std::sync::atomic::Ordering::SeqCst) > 0);
        let _ = std::fs::remove_dir_all(&root);
    }
}
