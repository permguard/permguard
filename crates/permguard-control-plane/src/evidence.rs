// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The `evidence.read` gate (WP-6.3c, owner decisions of 2026-10-20).
//!
//! `1-control-plane.md` grants decision and event evidence reads as `evidence.read` on the exact
//! resource: the ledger in this plane's tree, `plane/control/tenant/{tenant}/profile/native/zone/{zone_id}/ledger/{ledger_id}`,
//! the resource `catalog.read` takes, by the ids the scope resolves to. The checks run in the
//! catalog's order (WP-2.4), so authorization precedes any lookup that could say whether another
//! tenant's ledger exists. Every read names its tenant, `platform` when the call names none,
//! and reads that tenant's data alone: a zone of another tenant is, to it, one nothing holds.
//!
//! | Step                  | Check                                    | Refused as                     |
//! | --------------------- | ---------------------------------------- | ------------------------------ |
//! | before any lookup     | anything granted under the plane, and in | `401` or `403`, the denial     |
//! |                       | the read's tenant                        |                                |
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

use permguard_core::authz::{Actor, Resource, operations};
#[cfg(test)]
use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_core::{AccessDenial, Refusal};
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

/// Refuses a caller granted nothing for `evidence.read` in `tenant` on the plane, before any
/// lookup: a read names its tenant, and only that tenant's data is read
/// (`req1-iam-community.md` CL CLI, `decisions` and `events`; Tenants on the volume).
pub fn admitted_in(
    authorization: &Authorization,
    actor: &Actor,
    tenant: permguard_core::identifier::Tenant,
) -> Result<(), AccessDenial> {
    admitted(authorization, actor)?;
    authorization.may_act_under(
        actor,
        operations::EVIDENCE_READ,
        &Resource::plane_tenant(crate::PLANE, tenant),
    )
}

/// Authorizes a read of the ledger `zone_id`/`ledger_id` of `tenant`, exactly, and as that
/// tenant's fence serves the read. Without a catalog composed there are no fences either.
pub(crate) fn on_ledger(
    authorization: &Authorization,
    fences: Option<&crate::fences::Fences>,
    actor: &Actor,
    tenant: permguard_core::identifier::Tenant,
    zone_id: &str,
    ledger_id: &str,
) -> Result<(), AccessDenial> {
    authorization.authorize(
        actor,
        operations::EVIDENCE_READ,
        // By the text the scope holds: with no catalog composed, a name stays one.
        &Resource::Ledger {
            plane: crate::PLANE.to_owned(),
            tenant,
            zone_id: zone_id.to_owned(),
            ledger_id: ledger_id.to_owned(),
        },
    )?;
    match fences {
        Some(fences) => fences
            .serves(actor, operations::EVIDENCE_READ, tenant)
            .map_err(|refusal| match refusal {
                Refusal::Denied(denial) => denial,
                Refusal::Api(error) | Refusal::Conflict { error, .. } => {
                    AccessDenial::pending(error.to_string())
                }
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
        _: &permguard_core::catalog::Selector<ZoneId>,
    ) -> Result<permguard_core::catalog::Zone, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn rename_zone_with(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector<ZoneId>,
        _: &str,
        _: &permguard_core::catalog::Write<'_>,
    ) -> Result<permguard_core::catalog::Zone, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn delete_zone_with(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector<ZoneId>,
        _: &permguard_core::catalog::Write<'_>,
    ) -> Result<permguard_core::catalog::Zone, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn create_ledger_with(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector<ZoneId>,
        _: &str,
        _: &permguard_core::catalog::Write<'_>,
    ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn list_ledgers(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector<ZoneId>,
    ) -> Result<Vec<permguard_core::catalog::Ledger>, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn get_ledger(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector<ZoneId>,
        _: &permguard_core::catalog::Selector<LedgerId>,
    ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn rename_ledger_with(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector<ZoneId>,
        _: &permguard_core::catalog::Selector<LedgerId>,
        _: &str,
        _: &permguard_core::catalog::Write<'_>,
    ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn delete_ledger_with(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector<ZoneId>,
        _: &permguard_core::catalog::Selector<LedgerId>,
        _: &permguard_core::catalog::Write<'_>,
    ) -> Result<permguard_core::catalog::Ledger, permguard_core::catalog::CatalogError> {
        panic!("looked up before the gate")
    }

    fn set_ledger_state_with(
        &self,
        _tenant: permguard_core::identifier::Tenant,
        _: &permguard_core::catalog::Selector<ZoneId>,
        _: &permguard_core::catalog::Selector<LedgerId>,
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

    use permguard_core::authz::{ActorContext, Authentication, Principal, Selector};
    use permguard_host::authz::PublicGrant;

    use super::*;

    fn actor() -> Actor {
        Actor::Authenticated(ActorContext::new(
            Principal::of_subject(
                "https://authority.test",
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/auditor",
            )
            .expect("a principal"),
            Authentication::Certificate,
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

    /// A catalog holding the zones `z1` and `z2` of `platform`, each with the ledgers `l1` and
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
                .create_zone(zone, permguard_core::identifier::Tenant::Platform)
                .expect("a zone");
            ids.insert(zone.to_owned(), created.id.to_string());
            for ledger in ["ledger-l1", "ledger-l2"] {
                let made = catalog
                    .create_ledger(
                        permguard_core::identifier::Tenant::Platform,
                        &Named::Id(created.id),
                        ledger,
                    )
                    .expect("a ledger");
                ids.insert(format!("{zone}/{ledger}"), made.id.to_string());
            }
        }
        (catalog, ids)
    }

    /// WP-6.3c, owner decision of 2026-10-20: a ledger grant reads that ledger exactly, nothing else
    /// and no legacy stream; an unknown scope answers the same denial as a foreign ledger.
    #[test]
    fn a_ledger_grant_reads_its_ledger_and_nothing_else() {
        let (_, ids) = held();
        let fences = crate::fences::Fences::open_for_tests();
        let (z1, z2) = (&ids["zone-z1"], &ids["zone-z2"]);
        let (l1, l2) = (&ids["zone-z1/ledger-l1"], &ids["zone-z1/ledger-l2"]);
        let ledger = granted(&format!(
            "plane/control/tenant/platform/profile/native/zone/{z1}/ledger/{l1}"
        ));
        let read = |zone: &str, ledger_id: &str, authorization: &Authorization| {
            on_ledger(
                authorization,
                Some(&fences),
                &actor(),
                permguard_core::identifier::Tenant::Platform,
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
        // A zone the catalog does not hold is read under the tenant the read names.
        assert!(read("0198f2aa-0000-7000-8000-0000000000ff", l1, &ledger).is_err());
        let kept = granted(
            "plane/control/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-0000000000ff/*",
        );
        assert!(read("0198f2aa-0000-7000-8000-0000000000ff", l1, &kept).is_ok());
    }

    /// CL CLI (`decisions`, `events`: `--tenant` beside `--zone`; only that tenant's data is
    /// read), SEC-022: a read names its tenant, and a caller holding nothing in that tenant is
    /// refused before any lookup; a ledger of another tenant is never authorized by a grant of
    /// this one, whatever its ids.
    #[test]
    fn sec_022_a_read_names_its_tenant_and_reaches_no_other() {
        const ZONE: &str = "0198f2aa-0000-7000-8000-0000000000ff";
        let theirs =
            permguard_core::identifier::Tenant::parse("2000000000000077").expect("a tenant");
        let platform = permguard_core::identifier::Tenant::Platform;
        let mine = granted(&format!(
            "plane/control/tenant/platform/profile/native/zone/{ZONE}/*"
        ));
        assert!(admitted_in(&mine, &actor(), platform).is_ok());
        assert_eq!(
            admitted_in(&mine, &actor(), theirs)
                .expect_err("nothing of theirs")
                .http_status(),
            403
        );
        let fences = crate::fences::Fences::open_for_tests();
        assert!(on_ledger(&mine, Some(&fences), &actor(), platform, ZONE, "l1").is_ok());
        assert_eq!(
            on_ledger(&mine, Some(&fences), &actor(), theirs, ZONE, "l1")
                .expect_err("the same ids, another tenant")
                .http_status(),
            403
        );
        // A whole-plane grant reaches every tenant, `platform` included.
        let plane = granted("plane/control/*");
        for tenant in [
            platform,
            theirs,
            permguard_core::identifier::Tenant::parse("2000000000000078").expect("a tenant"),
        ] {
            assert!(admitted_in(&plane, &actor(), tenant).is_ok());
        }
        // A principal of type `application` naming another tenant reaches outside its own,
        // whatever its elements say: `tenant_forbidden`.
        let lucia = principal_of_application("plane/control/*");
        let closed = Authorization::closed();
        assert!(admitted_in(&closed, &lucia, platform).is_ok());
        let refused = admitted_in(&closed, &lucia, theirs).expect_err("outside its tenant");
        assert_eq!(
            (refused.code(), refused.http_status()),
            (permguard_core::codes::iam::TENANT_FORBIDDEN, 403)
        );
    }

    /// A principal of type `application` of `platform`, its token holding `evidence.read` on
    /// `selector`.
    fn principal_of_application(selector: &str) -> Actor {
        use permguard_core::authz::{AuthorizationDetail, Confirmation, TenantClaim, TokenGrant};
        Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject(
                "https://authority.test",
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/lucia",
            )
            .expect("a principal"),
            TokenGrant {
                tenant: Some(TenantClaim {
                    id: permguard_core::identifier::Tenant::Platform,
                    r#type: permguard_core::identifier::TenantType::Application,
                }),
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard".to_owned(),
                confirmation: Confirmation::Key("jkt".to_owned()),
                details: vec![AuthorizationDetail {
                    actions: std::iter::once(operations::EVIDENCE_READ.to_owned()).collect(),
                    selector: Selector::parse(selector).expect("a selector"),
                }],
                jti: "j".to_owned(),
                list_uri: "u".to_owned(),
                list_iat: 1,
                list_digest: [0; 32],
                list_index: 0,
            },
        ))
    }

    /// WP-6.3c: a grant covering the whole plane reads every ledger and every legacy stream, and is
    /// told a scope it names does not exist.
    #[test]
    fn a_whole_plane_grant_reads_everything_and_learns_what_does_not_exist() {
        let plane = granted("plane/control/*");
        assert!(admitted(&plane, &actor()).is_ok());
        assert!(
            on_ledger(
                &plane,
                None,
                &actor(),
                permguard_core::identifier::Tenant::Platform,
                "z9",
                "l9"
            )
            .is_ok()
        );
        assert!(on_plane(&plane, &actor()).is_ok());
        assert!(unknown(&plane, &actor()).is_ok(), "its own not_found");
    }
}
