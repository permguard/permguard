// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A call's resource on the Control Plane, built in the native form and checked before the zone
//! is read (`req1-iam-community.md` Resource profile, Routes unchanged; Partitions and tenants,
//! Zones by id in scopes).
//!
//! The routes keep their paths: a call names a zone and a ledger by id or by name. A selector
//! names them by id, so a name is resolved to its id first, the only read before the check; an
//! id is never read before it. Then the call's resource,
//! `plane/control/tenant/<tenant>/profile/native/zone/<zone id>[/ledger/<ledger id>]`, is built
//! here and the token's elements are checked against it, and only then is the zone read and
//! used. Before either, a caller holding the operation nowhere under the Plane is refused, so
//! resolving a name tells nothing to whoever holds nothing here; a name that resolves to nothing
//! is answered as out of scope unless the caller covers the whole Plane, or the whole zone for a
//! ledger's name.
//!
//! Every gate of this Plane builds its resource through [`zone_resource`] and
//! [`ledger_resource`], so the tenant a call names reaches every check through one door.

use permguard_core::authz::{Actor, Resource};
use permguard_core::catalog::{Catalog, CatalogError, Selector};
use permguard_core::identifier::Tenant;
use permguard_core::{Ledger, Zone};
use permguard_host::composition::Authorization;

use crate::refusal::Refusal;

/// The tenant every zone of this Control Plane is under: `application`, as every zone of today
/// moves under it, until zones carry the tenant they are created under (WP-39, D-037), which a
/// call then names and its zone is checked against.
pub const ZONE_TENANT: Tenant = Tenant::Application;

/// This Plane, the scope of every first stage.
pub fn plane_resource() -> Resource {
    Resource::plane(crate::PLANE)
}

/// A zone of `tenant` on this Plane, in the native form.
pub fn zone_resource(tenant: Tenant, zone_id: &str) -> Resource {
    Resource::zone(crate::PLANE, tenant, zone_id)
}

/// A ledger of a zone of `tenant` on this Plane, in the native form.
pub fn ledger_resource(tenant: Tenant, zone_id: &str, ledger_id: &str) -> Resource {
    Resource::ledger(crate::PLANE, tenant, zone_id, ledger_id)
}

/// How far into a zone an operation must be held for the zone to be named: on the zone itself,
/// or on anything in it, a ledger of it included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    Zone,
    Within,
}

/// The gate of one call: the Host's authorization and the catalog it reads once it may.
pub(crate) struct Gate<'a> {
    pub authorization: &'a Authorization,
    pub catalog: &'a dyn Catalog,
}

impl Gate<'_> {
    /// The zone `zone` names, by id or by name, once `actor` is authorized for `operation` on it
    /// (`Reach::Zone`) or on something in it (`Reach::Within`).
    pub fn zone(
        &self,
        actor: &Actor,
        operation: &str,
        zone: &str,
        reach: Reach,
    ) -> Result<Zone, Refusal> {
        self.authorization
            .may_act_under(actor, operation, &plane_resource())?;
        let (zone_id, named) = self.zone_id(actor, operation, zone)?;
        let resource = zone_resource(ZONE_TENANT, &zone_id);
        match reach {
            Reach::Zone => self.authorization.authorize(actor, operation, &resource)?,
            Reach::Within => self
                .authorization
                .may_act_under(actor, operation, &resource)?,
        }
        match named {
            Some(found) => Ok(found),
            None => self
                .catalog
                .get_zone(&Selector::Id(zone_id))
                .map_err(|error| super::api_error(error).into()),
        }
    }

    /// The zone and the ledger `zone` and `ledger` name, by id or by name, once `actor` is
    /// authorized for `operation` on that ledger exactly.
    pub fn ledger(
        &self,
        actor: &Actor,
        operation: &str,
        zone: &str,
        ledger: &str,
    ) -> Result<(Zone, Ledger), Refusal> {
        self.authorization
            .may_act_under(actor, operation, &plane_resource())?;
        let (zone_id, named_zone) = self.zone_id(actor, operation, zone)?;
        let (ledger_id, named_ledger) = match Selector::parse(ledger) {
            Selector::Id(id) => (id, None),
            name @ Selector::Name(_) => {
                // A ledger's name is resolved inside its zone, asked of a caller holding the
                // operation somewhere in that zone.
                let scope = zone_resource(ZONE_TENANT, &zone_id);
                self.authorization.may_act_under(actor, operation, &scope)?;
                match self
                    .catalog
                    .get_ledger(&Selector::Id(zone_id.clone()), &name)
                {
                    Ok(found) => (found.id.clone(), Some(found)),
                    Err(error @ CatalogError::NotFound { .. }) => {
                        self.authorization
                            .not_found_or_forbidden(actor, operation, &scope)?;
                        return Err(super::api_error(error).into());
                    }
                    Err(error) => return Err(super::api_error(error).into()),
                }
            }
        };
        self.authorization.authorize(
            actor,
            operation,
            &ledger_resource(ZONE_TENANT, &zone_id, &ledger_id),
        )?;
        let unread = |error| -> Refusal { super::api_error(error).into() };
        let zone = match named_zone {
            Some(found) => found,
            None => self
                .catalog
                .get_zone(&Selector::Id(zone_id.clone()))
                .map_err(unread)?,
        };
        let ledger = match named_ledger {
            Some(found) => found,
            None => self
                .catalog
                .get_ledger(&Selector::Id(zone_id), &Selector::Id(ledger_id))
                .map_err(unread)?,
        };
        Ok((zone, ledger))
    }

    /// The id of the zone `zone` names: the id itself, read nowhere, or the id its name resolves
    /// to, with the zone that read found.
    fn zone_id(
        &self,
        actor: &Actor,
        operation: &str,
        zone: &str,
    ) -> Result<(String, Option<Zone>), Refusal> {
        match Selector::parse(zone) {
            Selector::Id(id) => Ok((id, None)),
            name @ Selector::Name(_) => match self.catalog.get_zone(&name) {
                Ok(found) => Ok((found.id.clone(), Some(found))),
                Err(error @ CatalogError::NotFound { .. }) => {
                    self.authorization.not_found_or_forbidden(
                        actor,
                        operation,
                        &plane_resource(),
                    )?;
                    Err(super::api_error(error).into())
                }
                Err(error) => Err(super::api_error(error).into()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::authz::{
        ActorContext, AuthorizationDetail, Confirmation, Principal, Selector as Granted,
        TokenGrant, operations,
    };
    use permguard_std::catalog::FileCatalog;

    use super::*;

    /// A token's bearer holding `operation` on `selector`.
    fn holding(operation: &str, selector: &str) -> Actor {
        Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject(
                "https://authority.test",
                "permguard://localhost/global/local/authority-plane/tenants/administration/service-account/billing",
            )
            .expect("a principal"),
            TokenGrant {
                tenant: None,
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard".to_owned(),
                confirmation: Confirmation::Bearer,
                details: vec![AuthorizationDetail {
                    actions: std::iter::once(operation.to_owned()).collect(),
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

    /// What a refusal answers with, as the transports map it.
    fn status(refused: Refusal) -> u16 {
        match refused {
            Refusal::Denied(denial) => denial.http_status(),
            Refusal::Api(error) => error.http_status(),
        }
    }

    const ZONE: &str = "0198f2aa-0000-7000-8000-000000000010";
    const LEDGER: &str = "0198f2aa-0000-7000-8000-000000000020";

    /// The resource a call names is the native form, its tenant and `profile/native` before the
    /// zone, one spelling for a zone and one for a ledger.
    #[test]
    fn sec_048_a_call_names_its_zone_and_ledger_in_the_native_form() {
        assert_eq!(
            zone_resource(ZONE_TENANT, ZONE).to_string(),
            format!("plane/control/tenant/application/profile/native/zone/{ZONE}")
        );
        assert_eq!(
            ledger_resource(ZONE_TENANT, ZONE, LEDGER).to_string(),
            format!("plane/control/tenant/application/profile/native/zone/{ZONE}/ledger/{LEDGER}")
        );
        assert_eq!(
            Resource::parse(&ledger_resource(ZONE_TENANT, ZONE, LEDGER).to_string()),
            Ok(ledger_resource(ZONE_TENANT, ZONE, LEDGER))
        );
    }

    /// Routes unchanged: a zone and a ledger named by id are checked as the call's resource before
    /// the catalog is read, so a caller they are not granted to is refused by a catalog that
    /// answers nothing; one with nothing under the Plane is refused before a name is resolved.
    #[test]
    fn sec_048_an_id_is_authorized_before_the_zone_is_read() {
        let authorization = Authorization::closed();
        let untouched = crate::evidence::Untouchable;
        let gate = Gate {
            authorization: &authorization,
            catalog: &untouched,
        };
        let elsewhere = holding(
            operations::CATALOG_READ,
            "plane/control/tenant/application/profile/native/zone/0198f2aa-0000-7000-8000-000000000011/*",
        );
        for reach in [Reach::Zone, Reach::Within] {
            let refused = gate
                .zone(&elsewhere, operations::CATALOG_READ, ZONE, reach)
                .expect_err("another zone's grant");
            assert_eq!(status(refused), 403, "{reach:?}");
        }
        let refused = gate
            .ledger(&elsewhere, operations::CATALOG_READ, ZONE, LEDGER)
            .expect_err("another zone's grant");
        assert_eq!(status(refused), 403);
        // Another tenant's element covers nothing of `application`'s zone.
        let other_tenant = holding(
            operations::CATALOG_READ,
            "plane/control/tenant/0198f2aa-0000-7000-8000-0000000000aa/profile/native/*",
        );
        let refused = gate
            .zone(&other_tenant, operations::CATALOG_READ, ZONE, Reach::Zone)
            .expect_err("another tenant");
        assert_eq!(status(refused), 403);
        // Nothing under the Plane: refused before a name is resolved.
        let refused = gate
            .zone(
                &holding(operations::CATALOG_READ, "plane/data/*"),
                operations::CATALOG_READ,
                "billing",
                Reach::Zone,
            )
            .expect_err("nothing here");
        assert_eq!(status(refused), 403);
    }

    /// A name is resolved to its id first, then the call's resource is checked: a grant on the
    /// zone's id reaches it by name and by id, its ledgers too; a grant on one ledger names its
    /// zone and that ledger only; a name that resolves to nothing is out of scope unless the
    /// caller covers the whole Plane.
    #[test]
    fn a_name_is_resolved_to_its_id_before_the_call_is_checked() {
        let root = std::env::temp_dir().join(format!(
            "permguard-catalog-gate-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let catalog = FileCatalog::new(&root);
        let billing = catalog.create_zone("billing").expect("a zone");
        let people = catalog.create_zone("people").expect("a zone");
        let main = catalog
            .create_ledger(&Selector::Id(billing.id.clone()), "main")
            .expect("a ledger");
        let other = catalog
            .create_ledger(&Selector::Id(billing.id.clone()), "other")
            .expect("a ledger");
        let authorization = Authorization::closed();
        let gate = Gate {
            authorization: &authorization,
            catalog: &catalog,
        };
        let read = operations::CATALOG_READ;

        let on_zone = holding(
            read,
            &format!(
                "plane/control/tenant/application/profile/native/zone/{}/*",
                billing.id
            ),
        );
        for named in ["billing", billing.id.as_str()] {
            assert_eq!(
                gate.zone(&on_zone, read, named, Reach::Zone)
                    .expect("its zone")
                    .id,
                billing.id
            );
            let (zone, ledger) = gate
                .ledger(&on_zone, read, named, "main")
                .expect("its ledger");
            assert_eq!((zone.id, ledger.id), (billing.id.clone(), main.id.clone()));
        }
        for named in ["people", people.id.as_str()] {
            let refused = gate
                .zone(&on_zone, read, named, Reach::Zone)
                .expect_err("another zone");
            assert_eq!(status(refused), 403, "{named}");
        }

        let on_ledger = holding(
            read,
            &format!(
                "plane/control/tenant/application/profile/native/zone/{}/ledger/{}",
                billing.id, main.id
            ),
        );
        assert!(
            gate.zone(&on_ledger, read, "billing", Reach::Within)
                .is_ok()
        );
        assert_eq!(
            status(
                gate.zone(&on_ledger, read, "billing", Reach::Zone)
                    .expect_err("a ledger's grant is not the zone's")
            ),
            403
        );
        assert!(gate.ledger(&on_ledger, read, "billing", &main.id).is_ok());
        assert_eq!(
            status(
                gate.ledger(&on_ledger, read, "billing", "other")
                    .expect_err("another ledger")
            ),
            403
        );
        assert_eq!(
            status(
                gate.ledger(&on_ledger, read, "billing", &other.id)
                    .expect_err("another ledger, by id")
            ),
            403
        );

        // An unknown name: forbidden to a caller of one zone, not found to one of the Plane.
        let refused = gate
            .zone(&on_zone, read, "nowhere", Reach::Zone)
            .expect_err("unknown");
        assert_eq!(status(refused), 403);
        let refused = gate
            .zone(
                &holding(read, "plane/control/*"),
                read,
                "nowhere",
                Reach::Zone,
            )
            .expect_err("unknown");
        assert_eq!(status(refused), 404);
        let _ = std::fs::remove_dir_all(&root);
    }
}
