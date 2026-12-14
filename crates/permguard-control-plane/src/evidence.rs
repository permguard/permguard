// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The `evidence.read` gate (WP-6.3c, owner decisions of 2026-10-20).
//!
//! `1-control-plane.md` grants decision and event evidence reads as `evidence.read` on the exact
//! resource: the ledger in this plane's tree, `plane/control/tenant/{tenant}/profile/native/zone/{zone_id}/ledger/{ledger_id}`,
//! the resource `catalog.read` takes, by the ids the scope resolves to. The checks run in the
//! catalog's order (WP-2.4), so authorization precedes any lookup that could say whether another
//! tenant's ledger exists:
//!
//! | Step                  | Check                                    | Refused as                     |
//! | --------------------- | ---------------------------------------- | ------------------------------ |
//! | before any lookup     | anything granted under the plane         | `401` or `403`, the denial     |
//! | the scope is unknown  | a grant covering the whole plane         | the same denial as a foreign   |
//! |                       |                                          | ledger; `not_found` otherwise  |
//! | the scope is resolved | the ledger exactly, or the whole plane   | `403`                          |
//! |                       | for a run the consumer does not hold     |                                |
//!
//! The discovery documents are not evidence reads and stay as they are. The
//! signers stay open by ids, which name no ledger to whoever does not hold them already; asked by
//! a name, they go through this gate, so a name is never looked up for a caller who may not learn
//! whether it exists (BUG-0149). A tenant named by ids nothing ever held, in the catalog or the
//! Host's consumer, is unknown, not an empty page (BUG-0150).

use permguard_core::AccessDenial;
use permguard_core::authz::{Actor, Resource, operations};
use permguard_host::composition::Authorization;

/// What a gated read is refused with: an access denial, in its closed body, or the read's own
/// refusal.
#[derive(Debug)]
pub enum Gated<E> {
    Denied(AccessDenial),
    Refused(E),
}

/// A refusal of the read itself, once the gate let the caller through.
impl<E> From<E> for Gated<E> {
    fn from(refused: E) -> Self {
        Self::Refused(refused)
    }
}

/// The plane's resource, what nothing-granted is checked under.
pub fn plane() -> Resource {
    crate::catalog::plane_resource()
}

/// Refuses a caller granted nothing for `evidence.read` under the plane, before any lookup.
pub fn admitted(authorization: &Authorization, actor: &Actor) -> Result<(), AccessDenial> {
    // A tail that waits is admitted again at every reading: its token may have ended meanwhile.
    authorization.token_stands(actor)?;
    authorization.may_act_under(actor, operations::EVIDENCE_READ, &plane())
}

/// What a scope that resolved to nothing is answered with: `Ok(())`, that is its own `not_found`,
/// only to a caller whose grants cover the whole plane; the denial a foreign ledger gets to anyone
/// else.
pub fn unknown(authorization: &Authorization, actor: &Actor) -> Result<(), AccessDenial> {
    authorization.not_found_or_forbidden(actor, operations::EVIDENCE_READ, &plane())
}

/// The tenant the zone `zone_id` is of, which its evidence is filed under: the zone's, while the
/// catalog holds it; the tenant its tombstone names, once it is deleted, so its evidence stays
/// readable by its ids; `application` when no catalog is composed or neither names one, as a zone
/// created under no tenant is (`req1-iam-community.md`, Tenants). A catalog that fails to answer
/// is an error, never read as another tenant.
pub(crate) fn zone_tenant(
    catalog: Option<&dyn permguard_core::catalog::Catalog>,
    zone_id: &str,
    reaches: &dyn Fn(permguard_core::identifier::Tenant) -> bool,
) -> Result<permguard_core::identifier::Tenant, permguard_core::catalog::CatalogError> {
    use permguard_core::catalog::{CatalogError, Selector};
    use permguard_core::identifier::Tenant;

    let Some(catalog) = catalog else {
        return Ok(Tenant::Application);
    };
    match crate::catalog::gate::zone_in_its_tenant(
        catalog,
        &Selector::Id(zone_id.to_owned()),
        reaches,
    ) {
        Ok(zone) => return Ok(zone.tenant),
        Err(CatalogError::NotFound { .. }) => {}
        Err(error) => return Err(error),
    }
    for tenant in catalog
        .tenants()?
        .into_iter()
        .filter(|tenant| reaches(*tenant))
    {
        if catalog.zone_tombstone(tenant, zone_id)?.is_some() {
            return Ok(tenant);
        }
    }
    Ok(Tenant::Application)
}

/// Authorizes a read of the ledger `zone_id`/`ledger_id`, exactly, under its zone's tenant
/// ([`zone_tenant`]), and as that tenant's fence serves the read. A catalog that fails to answer
/// refuses the read, never reads it under another tenant. Without a catalog composed there are no
/// fences either.
pub(crate) fn on_ledger(
    authorization: &Authorization,
    catalog: Option<&dyn permguard_core::catalog::Catalog>,
    fences: Option<&crate::fences::Fences>,
    actor: &Actor,
    zone_id: &str,
    ledger_id: &str,
) -> Result<(), AccessDenial> {
    let reaches = crate::catalog::gate::reached_by(authorization, actor, operations::EVIDENCE_READ);
    let tenant = zone_tenant(catalog, zone_id, &reaches).map_err(|error| {
        tracing::warn!(
            event.name = "evidence.zone_unread",
            component = "control-plane",
            error = %error,
            "the catalog did not answer which tenant a zone is of: the evidence read is refused"
        );
        AccessDenial::Unavailable {
            code: permguard_core::codes::common::UNAVAILABLE,
            message: "the catalog did not answer which tenant the zone is of: the read is \
                      refused rather than made under another tenant"
                .to_owned(),
        }
    })?;
    authorization.authorize(
        actor,
        operations::EVIDENCE_READ,
        &crate::catalog::ledger_resource(tenant, zone_id, ledger_id),
    )?;
    match fences {
        Some(fences) => fences
            .serves(actor, operations::EVIDENCE_READ, tenant)
            .map_err(|refusal| match refusal {
                crate::refusal::Refusal::Denied(denial) => denial,
                crate::refusal::Refusal::Api(error) => AccessDenial::pending(error.to_string()),
            }),
        None => Ok(()),
    }
}

/// Authorizes a read only a grant covering the whole plane may make: a decision stream that names
/// no run the Host's consumer holds, and so no ledger, is `not_found` to such a caller alone. A
/// grant on the plane's own node alone is not one (after the review).
pub(crate) fn on_plane(authorization: &Authorization, actor: &Actor) -> Result<(), AccessDenial> {
    authorization.not_found_or_forbidden(actor, operations::EVIDENCE_READ, &plane())
}

/// Every operation public, for a test about something other than authorization.
#[cfg(test)]
pub fn permissive() -> std::sync::Arc<Authorization> {
    std::sync::Arc::new(Authorization::permissive())
}

/// A catalog no gate may consult before it admitted the caller: every lookup panics (after the
/// review).
#[cfg(test)]
pub struct Untouchable;

#[cfg(test)]
impl permguard_core::catalog::Catalog for Untouchable {
    fn name(&self) -> &'static str {
        "untouchable"
    }

    fn create_zone_with(
        &self,
        _: &str,
        _: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Write<'_>,
    ) -> Result<permguard_core::catalog::Zone, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn list_zones(
        &self,
        _tenant: permguard_core::identifier::Tenant,
    ) -> Result<Vec<permguard_core::catalog::Zone>, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn get_zone(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector,
    ) -> Result<permguard_core::catalog::Zone, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn rename_zone_with(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector,
        _: &str,
        _: &permguard_core::catalog::Write<'_>,
    ) -> Result<permguard_core::catalog::Zone, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn delete_zone_with(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector,
        _: &permguard_core::catalog::Write<'_>,
    ) -> Result<permguard_core::catalog::Zone, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn create_ledger_with(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector,
        _: &str,
        _: &permguard_core::catalog::Write<'_>,
    ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn list_ledgers(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector,
    ) -> Result<Vec<permguard_core::catalog::Ledger>, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn get_ledger(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector,
        _: &permguard_core::catalog::Selector,
    ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn rename_ledger_with(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector,
        _: &permguard_core::catalog::Selector,
        _: &str,
        _: &permguard_core::catalog::Write<'_>,
    ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn delete_ledger_with(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector,
        _: &permguard_core::catalog::Selector,
        _: &permguard_core::catalog::Write<'_>,
    ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn set_ledger_state_with(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector,
        _: &permguard_core::catalog::Selector,
        _: permguard_core::catalog::LedgerState,
        _: &permguard_core::catalog::Write<'_>,
    ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn tenants(
        &self,
    ) -> Result<Vec<permguard_core::identifier::Tenant>, permguard_core::catalog::CatalogError>
    {
        panic!("looked up before the gate")
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::authz::{ActorContext, Credential, Principal, Selector};
    use permguard_host::authz::PublicGrant;

    use super::*;

    fn actor() -> Actor {
        Actor::Authenticated(ActorContext::new(
            Principal::of_subject(
                "https://authority.test",
                "permguard://localhost/global/local/authority-plane/tenants/administration/service-account/auditor",
            )
            .expect("a principal"),
            Credential::Certificate,
            None,
        ))
    }

    /// Everybody granted `evidence.read` on `selector`, and nothing else.
    fn granted(selector: &str) -> Authorization {
        Authorization::public_only(&[PublicGrant::new(
            &[operations::EVIDENCE_READ],
            Selector::parse(selector).expect("a selector"),
        )])
    }

    /// WP-6.3c: nothing granted under the plane is refused before any lookup, `401` for nobody and
    /// `403` for somebody; another operation's grant admits nothing.
    #[test]
    fn nothing_granted_under_the_plane_is_refused_before_any_lookup() {
        let closed = Authorization::closed();
        assert_eq!(
            admitted(&closed, &Actor::Anonymous)
                .expect_err("closed")
                .http_status(),
            401
        );
        assert_eq!(
            admitted(&closed, &actor())
                .expect_err("closed")
                .http_status(),
            403
        );
        let catalog_only = Authorization::public_only(&[PublicGrant::new(
            &[operations::CATALOG_READ],
            Selector::parse("plane/control/*").expect("a selector"),
        )]);
        assert!(admitted(&catalog_only, &actor()).is_err());
        // On the Data Plane's tree, not this one's (owner decision of 2026-10-20).
        assert!(admitted(&granted("plane/data/*"), &actor()).is_err());
    }

    /// A catalog holding the zones `z1` and `z2` of `application`, each with the ledgers `l1` and
    /// `l2`, and its ids by name.
    fn held() -> (
        std::sync::Arc<dyn permguard_core::catalog::Catalog>,
        std::collections::BTreeMap<String, String>,
    ) {
        use permguard_core::catalog::Selector as Named;
        let root = std::env::temp_dir().join(format!(
            "permguard-evidence-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let catalog: std::sync::Arc<dyn permguard_core::catalog::Catalog> =
            std::sync::Arc::new(permguard_std::catalog::FileCatalog::new(root));
        let mut ids = std::collections::BTreeMap::new();
        for zone in ["zone-z1", "zone-z2"] {
            let created = catalog
                .create_zone(zone, permguard_core::identifier::Tenant::Application)
                .expect("a zone");
            ids.insert(zone.to_owned(), created.id.clone());
            for ledger in ["ledger-l1", "ledger-l2"] {
                let made = catalog
                    .create_ledger(
                        permguard_core::identifier::Tenant::Application,
                        &Named::Id(created.id.clone()),
                        ledger,
                    )
                    .expect("a ledger");
                ids.insert(format!("{zone}/{ledger}"), made.id);
            }
        }
        (catalog, ids)
    }

    /// WP-6.3c, owner decision of 2026-10-20: a ledger grant reads that ledger exactly, nothing else
    /// and no legacy stream; an unknown scope answers the same denial as a foreign ledger.
    #[test]
    fn a_ledger_grant_reads_its_ledger_and_nothing_else() {
        let (catalog, ids) = held();
        let fences = crate::fences::Fences::open_for_tests();
        let (z1, z2) = (&ids["zone-z1"], &ids["zone-z2"]);
        let (l1, l2) = (&ids["zone-z1/ledger-l1"], &ids["zone-z1/ledger-l2"]);
        let ledger = granted(&format!(
            "plane/control/tenant/application/profile/native/zone/{z1}/ledger/{l1}"
        ));
        let read = |zone: &str, ledger_id: &str, authorization: &Authorization| {
            on_ledger(
                authorization,
                Some(catalog.as_ref()),
                Some(&fences),
                &actor(),
                zone,
                ledger_id,
            )
        };
        assert!(
            admitted(&ledger, &actor()).is_ok(),
            "something under the plane"
        );
        assert!(read(z1, l1, &ledger).is_ok());
        assert!(read(z1, l2, &ledger).is_err());
        assert!(read(z2, l1, &ledger).is_err());
        assert!(on_plane(&ledger, &actor()).is_err(), "a legacy stream");
        // The plane's own node alone covers no ledger and no legacy stream (after the review).
        let node = granted("plane/control");
        assert!(on_plane(&node, &actor()).is_err());
        assert!(unknown(&node, &actor()).is_err());
        assert_eq!(
            unknown(&ledger, &actor())
                .expect_err("indistinguishable from a foreign ledger")
                .http_status(),
            read(z1, l2, &ledger).expect_err("foreign").http_status()
        );
        // A zone the catalog does not hold is read under the tenant its evidence is kept under.
        assert!(read("0198f2aa-0000-7000-8000-0000000000ff", l1, &ledger).is_err());
        let kept = granted(
            "plane/control/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-0000000000ff/*",
        );
        assert!(read("0198f2aa-0000-7000-8000-0000000000ff", l1, &kept).is_ok());
    }

    /// A catalog that holds every zone and fails to answer: its errors are its own.
    struct Failing;

    impl permguard_core::catalog::Catalog for Failing {
        fn name(&self) -> &'static str {
            "failing"
        }

        fn create_zone_with(
            &self,
            _: &str,
            _: permguard_core::identifier::Tenant,
            _: &permguard_core::catalog::Write<'_>,
        ) -> Result<permguard_core::catalog::Zone, permguard_core::catalog::CatalogError> {
            Err(unanswered())
        }

        fn list_zones(
            &self,
            _tenant: permguard_core::identifier::Tenant,
        ) -> Result<Vec<permguard_core::catalog::Zone>, permguard_core::catalog::CatalogError>
        {
            Err(unanswered())
        }

        fn get_zone(
            &self,
            _tenant: permguard_core::identifier::Tenant,
            _: &permguard_core::catalog::Selector,
        ) -> Result<permguard_core::catalog::Zone, permguard_core::catalog::CatalogError> {
            Err(unanswered())
        }

        fn rename_zone_with(
            &self,
            _tenant: permguard_core::identifier::Tenant,
            _: &permguard_core::catalog::Selector,
            _: &str,
            _: &permguard_core::catalog::Write<'_>,
        ) -> Result<permguard_core::catalog::Zone, permguard_core::catalog::CatalogError> {
            Err(unanswered())
        }

        fn delete_zone_with(
            &self,
            _tenant: permguard_core::identifier::Tenant,
            _: &permguard_core::catalog::Selector,
            _: &permguard_core::catalog::Write<'_>,
        ) -> Result<permguard_core::catalog::Zone, permguard_core::catalog::CatalogError> {
            Err(unanswered())
        }

        fn create_ledger_with(
            &self,
            _tenant: permguard_core::identifier::Tenant,
            _: &permguard_core::catalog::Selector,
            _: &str,
            _: &permguard_core::catalog::Write<'_>,
        ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError>
        {
            Err(unanswered())
        }

        fn list_ledgers(
            &self,
            _tenant: permguard_core::identifier::Tenant,
            _: &permguard_core::catalog::Selector,
        ) -> Result<Vec<permguard_core::catalog::Ledger>, permguard_core::catalog::CatalogError>
        {
            Err(unanswered())
        }

        fn get_ledger(
            &self,
            _tenant: permguard_core::identifier::Tenant,
            _: &permguard_core::catalog::Selector,
            _: &permguard_core::catalog::Selector,
        ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError>
        {
            Err(unanswered())
        }

        fn rename_ledger_with(
            &self,
            _tenant: permguard_core::identifier::Tenant,
            _: &permguard_core::catalog::Selector,
            _: &permguard_core::catalog::Selector,
            _: &str,
            _: &permguard_core::catalog::Write<'_>,
        ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError>
        {
            Err(unanswered())
        }

        fn delete_ledger_with(
            &self,
            _tenant: permguard_core::identifier::Tenant,
            _: &permguard_core::catalog::Selector,
            _: &permguard_core::catalog::Selector,
            _: &permguard_core::catalog::Write<'_>,
        ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError>
        {
            Err(unanswered())
        }

        fn set_ledger_state_with(
            &self,
            _tenant: permguard_core::identifier::Tenant,
            _: &permguard_core::catalog::Selector,
            _: &permguard_core::catalog::Selector,
            _: permguard_core::catalog::LedgerState,
            _: &permguard_core::catalog::Write<'_>,
        ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError>
        {
            Err(unanswered())
        }

        fn tenants(
            &self,
        ) -> Result<Vec<permguard_core::identifier::Tenant>, permguard_core::catalog::CatalogError>
        {
            Ok(vec![permguard_core::identifier::Tenant::Application])
        }
    }

    fn unanswered() -> permguard_core::catalog::CatalogError {
        permguard_core::catalog::CatalogError::Unavailable {
            detail: "the database did not answer".to_owned(),
        }
    }

    /// D-252, fail closed: a zone's evidence falls back to the tenant its runs are kept under only
    /// when the catalog answers it holds no such zone; a catalog that fails to answer refuses the
    /// read `503`, even to a caller whose grant `application`'s resource would pass.
    #[test]
    fn evidence_of_a_zone_falls_back_to_its_kept_tenant_only_when_the_catalog_holds_none() {
        const ZONE: &str = "0198f2aa-0000-7000-8000-0000000000ff";
        let kept = granted(&format!(
            "plane/control/tenant/application/profile/native/zone/{ZONE}/*"
        ));
        let fences = crate::fences::Fences::open_for_tests();
        let refused = on_ledger(&kept, Some(&Failing), Some(&fences), &actor(), ZONE, "l1")
            .expect_err("the catalog did not answer");
        assert_eq!(
            (refused.code(), refused.http_status()),
            (permguard_core::codes::common::UNAVAILABLE, 503)
        );
        let (catalog, _) = held();
        assert!(
            on_ledger(
                &kept,
                Some(catalog.as_ref()),
                Some(&fences),
                &actor(),
                ZONE,
                "l1"
            )
            .is_ok(),
            "a zone the catalog does not hold is read under `application`"
        );
    }

    /// WP-6.3c: a grant covering the whole plane reads every ledger and every legacy stream, and is
    /// told a scope it names does not exist.
    #[test]
    fn a_whole_plane_grant_reads_everything_and_learns_what_does_not_exist() {
        let plane = granted("plane/control/*");
        assert!(admitted(&plane, &actor()).is_ok());
        assert!(on_ledger(&plane, None, None, &actor(), "z9", "l9").is_ok());
        assert!(on_plane(&plane, &actor()).is_ok());
        assert!(unknown(&plane, &actor()).is_ok(), "its own not_found");
    }
}
