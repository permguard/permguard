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
//! is answered as out of scope unless the caller covers everything it could have named: every
//! native resource of the call's tenant for a zone's name, the whole zone for a ledger's name.
//!
//! Every gate of this Plane builds its resource through [`zone_resource`] and
//! [`ledger_resource`], so the tenant a call names reaches every check through one door. The
//! tenant is the call's, [`ZoneRef`], `platform` when the call names none: a zone read is
//! checked to be of that tenant, and one of another answers as one that does not exist. Once the
//! call is authorized, the fence of its tenant is read and must serve it (Tenants).

use crate::catalog::Catalog;
use crate::catalog::CatalogError;
use permguard_core::authz::{Actor, Resource};
use permguard_core::catalog::Selector;
use permguard_core::fence::FencedCall;
use permguard_core::identifier::{LedgerId, Tenant, ZoneId};
use permguard_core::{Ledger, Refusal, Zone};
use permguard_host::composition::Authorization;

use crate::fences::Fences;

/// A zone as a call names it: the tenant the call names, `platform` when it names none, and
/// the zone by id or by name. A zone of another tenant is, to that call, a zone that does not
/// exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZoneRef<'a> {
    pub tenant: Tenant,
    pub zone: &'a str,
}

impl<'a> ZoneRef<'a> {
    pub fn new(tenant: Tenant, zone: &'a str) -> Self {
        Self { tenant, zone }
    }
}

/// A zone a call names with no tenant: `platform`'s, as a call that leaves the tenant out
/// names (Tenants).
impl<'a> From<&'a str> for ZoneRef<'a> {
    fn from(zone: &'a str) -> Self {
        Self::new(Tenant::Platform, zone)
    }
}

impl<'a> From<&'a String> for ZoneRef<'a> {
    fn from(zone: &'a String) -> Self {
        Self::new(Tenant::Platform, zone)
    }
}

/// This Plane, the scope of every first stage.
pub fn plane_resource() -> Resource {
    Resource::plane(crate::PLANE)
}

/// A zone of `tenant` on this Plane, in the native form.
pub fn zone_resource(tenant: Tenant, zone_id: ZoneId) -> Resource {
    Resource::zone(crate::PLANE, tenant, zone_id)
}

/// A ledger of a zone of `tenant` on this Plane, in the native form.
pub fn ledger_resource(tenant: Tenant, zone_id: ZoneId, ledger_id: LedgerId) -> Resource {
    Resource::ledger(crate::PLANE, tenant, zone_id, ledger_id)
}

/// How far into a zone an operation must be held for the zone to be named: on the zone itself,
/// or on anything in it, a ledger of it included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reach {
    Zone,
    Within,
}

/// What a call is to its tenant's fence, beside the operation it asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// Read from its operation alone ([`FencedCall::of`]).
    Ordinary,
    /// A listing or a get of the tenant's zones and ledgers, which `deleting` serves as a step of
    /// the deletion sequence ([`FencedCall::Listing`]).
    Listing,
    /// A step of a tenant's deletion, deleting a ledger or a zone, which `deleting` serves.
    Deletion,
}

/// The gate of one call: the Host's authorization, the tenants' fences, and the catalog it reads
/// once it may.
pub(crate) struct Gate<'a> {
    pub authorization: &'a Authorization,
    pub catalog: &'a dyn Catalog,
    pub fences: &'a Fences,
    pub step: Step,
}

/// The tenants a call of `actor` reaches under `operation` on this Plane: those its token holds
/// the operation in, read from the token alone, never from the catalog (Tenants on the volume,
/// At rest, by directory).
pub(crate) fn reached_by<'a>(
    authorization: &'a Authorization,
    actor: &'a Actor,
    operation: &'a str,
) -> impl Fn(Tenant) -> bool + 'a {
    move |tenant| {
        authorization
            .may_act_under(
                actor,
                operation,
                &Resource::plane_tenant(crate::PLANE, tenant),
            )
            .is_ok()
    }
}

/// The zone `zone` names in whichever tenant holds it, for a call whose route names no tenant
/// (NOTP, the evidence reads): only the tenants `reaches` admits are opened, one after another,
/// never another's (SEC-023). A tenant whose zones cannot be read fails the call only when no
/// tenant it reaches holds the zone; a name two of them hold names no zone, and the call names
/// it by id.
pub(crate) fn zone_in_its_tenant(
    catalog: &dyn Catalog,
    zone: &Selector<ZoneId>,
    reaches: &dyn Fn(Tenant) -> bool,
) -> Result<Zone, CatalogError> {
    let mut found: Option<Zone> = None;
    let mut unread = None;
    for tenant in catalog
        .tenants()?
        .into_iter()
        .filter(|tenant| reaches(*tenant))
    {
        match catalog.get_zone(tenant, zone) {
            // An id is one zone's in the whole catalog.
            Ok(held) if matches!(zone, Selector::Id(_)) => return Ok(held),
            Ok(held) => {
                if found.is_some() {
                    return Err(CatalogError::InvalidName {
                        name: zone.to_string(),
                        detail: "more than one tenant this call reaches holds a zone of this \
                                 name: name the zone by its id"
                            .to_owned(),
                    });
                }
                found = Some(held);
            }
            Err(CatalogError::NotFound { .. }) => {}
            Err(error) => {
                unread.get_or_insert(error);
            }
        }
    }
    found.ok_or_else(|| {
        unread.unwrap_or_else(|| CatalogError::NotFound {
            kind: "zone",
            selector: zone.to_string(),
        })
    })
}

impl Gate<'_> {
    /// The zone `zone` names, by id or by name, once `actor` is authorized for `operation` on it
    /// (`Reach::Zone`) or on something in it (`Reach::Within`), and the tenant's fence serves the
    /// call.
    pub fn zone<'z>(
        &self,
        actor: &Actor,
        operation: &str,
        zone: impl Into<ZoneRef<'z>>,
        reach: Reach,
    ) -> Result<Zone, Refusal> {
        let zone = zone.into();
        self.authorization
            .may_act_under(actor, operation, &plane_resource())?;
        let (zone_id, named) = self.zone_id(actor, operation, zone)?;
        let resource = zone_resource(zone.tenant, zone_id);
        match reach {
            Reach::Zone => self.authorization.authorize(actor, operation, &resource)?,
            Reach::Within => self
                .authorization
                .may_act_under(actor, operation, &resource)?,
        }
        self.fenced(actor, operation, zone.tenant)?;
        match named {
            Some(found) => Ok(found),
            None => self.read_zone(zone.tenant, zone_id),
        }
    }

    /// The zone and the ledger `zone` and `ledger` name, by id or by name, once `actor` is
    /// authorized for `operation` on that ledger exactly, and the tenant's fence serves the call.
    pub fn ledger<'z>(
        &self,
        actor: &Actor,
        operation: &str,
        zone: impl Into<ZoneRef<'z>>,
        ledger: &str,
    ) -> Result<(Zone, Ledger), Refusal> {
        let zone = zone.into();
        self.authorization
            .may_act_under(actor, operation, &plane_resource())?;
        let (zone_id, named_zone) = self.zone_id(actor, operation, zone)?;
        let (ledger_id, named_ledger) = match Selector::parse(ledger) {
            Selector::Id(id) => (id, None),
            name @ Selector::Name(_) => {
                // A ledger's name is resolved inside its zone, asked of a caller holding the
                // operation somewhere in that zone.
                let scope = zone_resource(zone.tenant, zone_id);
                self.authorization.may_act_under(actor, operation, &scope)?;
                match self
                    .catalog
                    .get_ledger(zone.tenant, &Selector::Id(zone_id), &name)
                {
                    Ok(found) => (found.id, Some(found)),
                    Err(error @ CatalogError::NotFound { .. }) => {
                        self.authorization
                            .not_found_or_forbidden(actor, operation, &scope)?;
                        return Err(super::catalog_refusal(error));
                    }
                    Err(error) => return Err(super::catalog_refusal(error)),
                }
            }
        };
        self.authorization.authorize(
            actor,
            operation,
            &ledger_resource(zone.tenant, zone_id, ledger_id),
        )?;
        self.fenced(actor, operation, zone.tenant)?;
        let unread = |error| -> Refusal { super::catalog_refusal(error) };
        let zone = match named_zone {
            Some(found) => found,
            None => self.read_zone(zone.tenant, zone_id)?,
        };
        let ledger = match named_ledger {
            Some(found) => found,
            None => self
                .catalog
                .get_ledger(
                    zone.tenant,
                    &Selector::Id(zone_id),
                    &Selector::Id(ledger_id),
                )
                .map_err(unread)?,
        };
        Ok((zone, ledger))
    }

    /// [`Self::ledger`] for a call whose route names no tenant (NOTP): the zone's own tenant, the
    /// one whose zones hold it, is the call's. To a caller without standing the answer is the same
    /// whether the zone exists or not, as for any zone it is not granted.
    pub fn ledger_in_its_tenant(
        &self,
        actor: &Actor,
        operation: &str,
        zone: &str,
        ledger: &str,
    ) -> Result<(Zone, Ledger), Refusal> {
        self.authorization
            .may_act_under(actor, operation, &plane_resource())?;
        let reaches = reached_by(self.authorization, actor, operation);
        let tenant = match zone_in_its_tenant(self.catalog, &Selector::parse(zone), &reaches) {
            Ok(found) => found.tenant,
            Err(error @ CatalogError::NotFound { .. }) => {
                self.authorization
                    .not_found_or_forbidden(actor, operation, &plane_resource())?;
                return Err(super::catalog_refusal(error));
            }
            Err(error) => return Err(super::catalog_refusal(error)),
        };
        self.ledger(actor, operation, ZoneRef::new(tenant, zone), ledger)
    }

    /// Whether the fence of `tenant`, read at this call, serves it: checked on the call's
    /// resource, never on the token's selector.
    fn fenced(&self, actor: &Actor, operation: &str, tenant: Tenant) -> Result<(), Refusal> {
        let call = match self.step {
            Step::Ordinary => FencedCall::of(operation, actor.tenant_type(), actor.object_kind()),
            Step::Listing => FencedCall::listing(actor.tenant_type(), actor.object_kind()),
            Step::Deletion => FencedCall::Deletion,
        };
        self.fences.check(tenant, call)
    }

    /// The zone of id `zone_id`, read once the call is authorized: one of another tenant than
    /// the call's is not found.
    fn read_zone(&self, tenant: Tenant, zone_id: ZoneId) -> Result<Zone, Refusal> {
        self.catalog
            .get_zone(tenant, &Selector::Id(zone_id))
            .map_err(super::catalog_refusal)
    }

    /// The id of the zone `zone` names: the id itself, read nowhere, or the id its name resolves
    /// to in the call's tenant, with the zone that read found. A name that resolves to nothing is
    /// not found to a caller holding `operation` on every native resource of that tenant, the
    /// whole Plane's holder among them, and to any other the refusal of a zone it is not granted.
    fn zone_id(
        &self,
        actor: &Actor,
        operation: &str,
        zone: ZoneRef<'_>,
    ) -> Result<(ZoneId, Option<Zone>), Refusal> {
        match Selector::parse(zone.zone) {
            Selector::Id(id) => Ok((id, None)),
            name @ Selector::Name(_) => match self.catalog.get_zone(zone.tenant, &name) {
                Ok(found) => Ok((found.id, Some(found))),
                Err(error @ CatalogError::NotFound { .. }) => {
                    self.authorization.authorize_native(
                        actor,
                        operation,
                        crate::PLANE,
                        zone.tenant,
                    )?;
                    Err(super::catalog_refusal(error))
                }
                Err(error) => Err(super::catalog_refusal(error)),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use crate::catalog::files::FileCatalog;
    use permguard_core::authz::{
        ActorContext, AuthorizationDetail, Confirmation, Principal, Selector as Granted,
        TokenGrant, operations,
    };

    use super::*;

    /// A token's bearer holding `operation` on `selector`.
    fn holding(operation: &str, selector: &str) -> Actor {
        Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject(
                "https://authority.test",
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing",
            )
            .expect("a principal"),
            TokenGrant {
                tenant: None,
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard".to_owned(),
                confirmation: Confirmation::Key("jkt".to_owned()),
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
            Refusal::Api(error) | Refusal::Conflict { error, .. } => error.http_status(),
        }
    }

    const ZONE: &str = "0198f2aa-0000-7000-8000-000000000010";
    const LEDGER: &str = "0198f2aa-0000-7000-8000-000000000020";

    /// The resource a call names is the native form, its tenant and `profile/native` before the
    /// zone, one spelling for a zone and one for a ledger.
    #[test]
    fn sec_048_a_call_names_its_zone_and_ledger_in_the_native_form() {
        let zone = ZoneId::parse(ZONE).expect("a zone's id");
        let ledger = LedgerId::parse(LEDGER).expect("a ledger's id");
        assert_eq!(
            zone_resource(Tenant::Platform, zone).to_string(),
            format!("plane/control/tenant/platform/profile/native/zone/{ZONE}")
        );
        assert_eq!(
            ledger_resource(Tenant::Platform, zone, ledger).to_string(),
            format!("plane/control/tenant/platform/profile/native/zone/{ZONE}/ledger/{LEDGER}")
        );
        assert_eq!(
            Resource::parse(&ledger_resource(Tenant::Platform, zone, ledger).to_string()),
            Ok(ledger_resource(Tenant::Platform, zone, ledger))
        );
    }

    /// Routes unchanged: a zone and a ledger named by id are checked as the call's resource before
    /// the catalog is read, so a caller they are not granted to is refused by a catalog that
    /// answers nothing; one with nothing under the Plane is refused before a name is resolved.
    #[test]
    fn sec_048_an_id_is_authorized_before_the_zone_is_read() {
        let authorization = Authorization::closed();
        let untouched = crate::evidence::Untouchable;
        let fences = Fences::open_for_tests();
        let gate = Gate {
            authorization: &authorization,
            catalog: &untouched,
            fences: &fences,
            step: Step::Ordinary,
        };
        let elsewhere = holding(
            operations::CATALOG_READ,
            "plane/control/tenant/platform/profile/native/zone/0198f2aa-0000-7000-8000-000000000011/*",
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
        // Another tenant's element covers nothing of `platform`'s zone.
        let other_tenant = holding(
            operations::CATALOG_READ,
            "plane/control/tenant/2000000000000170/profile/native/*",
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
        let billing = catalog
            .create_zone("billing", permguard_core::identifier::Tenant::Platform)
            .expect("a zone");
        let people = catalog
            .create_zone("people", permguard_core::identifier::Tenant::Platform)
            .expect("a zone");
        let main = catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(billing.id),
                "main",
            )
            .expect("a ledger");
        let other = catalog
            .create_ledger(
                permguard_core::identifier::Tenant::Platform,
                &Selector::Id(billing.id),
                "other",
            )
            .expect("a ledger");
        let authorization = Authorization::closed();
        let fences = Fences::open_for_tests();
        let gate = Gate {
            authorization: &authorization,
            catalog: &catalog,
            fences: &fences,
            step: Step::Ordinary,
        };
        let read = operations::CATALOG_READ;

        let on_zone = holding(
            read,
            &format!(
                "plane/control/tenant/platform/profile/native/zone/{}/*",
                billing.id
            ),
        );
        for named in ["billing", &billing.id.to_string()] {
            assert_eq!(
                gate.zone(&on_zone, read, named, Reach::Zone)
                    .expect("its zone")
                    .id,
                billing.id
            );
            let (zone, ledger) = gate
                .ledger(&on_zone, read, named, "main")
                .expect("its ledger");
            assert_eq!((zone.id, ledger.id), (billing.id, main.id));
        }
        for named in ["people", &people.id.to_string()] {
            let refused = gate
                .zone(&on_zone, read, named, Reach::Zone)
                .expect_err("another zone");
            assert_eq!(status(refused), 403, "{named}");
        }

        let on_ledger = holding(
            read,
            &format!(
                "plane/control/tenant/platform/profile/native/zone/{}/ledger/{}",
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
        assert!(
            gate.ledger(&on_ledger, read, "billing", &main.id.to_string())
                .is_ok()
        );
        assert_eq!(
            status(
                gate.ledger(&on_ledger, read, "billing", "other")
                    .expect_err("another ledger")
            ),
            403
        );
        assert_eq!(
            status(
                gate.ledger(&on_ledger, read, "billing", &other.id.to_string())
                    .expect_err("another ledger, by id")
            ),
            403
        );

        // An unknown name: forbidden to a caller of one zone, not found to one of every native
        // resource of the call's tenant, or of the Plane; forbidden to one of another tenant's.
        let refused = gate
            .zone(&on_zone, read, "nowhere", Reach::Zone)
            .expect_err("unknown");
        assert_eq!(status(refused), 403);
        for whole in [
            "plane/control/*",
            "plane/control/tenant/platform/profile/native/*",
        ] {
            let refused = gate
                .zone(&holding(read, whole), read, "nowhere", Reach::Zone)
                .expect_err("unknown");
            assert_eq!(status(refused), 404, "{whole}");
            let refused = gate
                .ledger(&holding(read, whole), read, "nowhere", "main")
                .expect_err("unknown");
            assert_eq!(status(refused), 404, "{whole}");
        }
        let theirs = holding(
            read,
            "plane/control/tenant/2000000000000078/profile/native/*",
        );
        let refused = gate
            .zone(&theirs, read, "nowhere", Reach::Zone)
            .expect_err("unknown");
        assert_eq!(status(refused), 403);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// SEC-023, Tenants on the volume (At rest, by directory): a call whose route names no tenant
    /// opens only the tenants its caller's token reaches, never another's: a caller of
    /// `platform` finds its zone, by name and by id, with another tenant's directory unreadable;
    /// a caller that reaches every tenant finds a zone by id whatever another tenant's directory
    /// answers; and a name two tenants it reaches hold names no zone, the call naming it by id.
    #[cfg(unix)]
    #[test]
    fn sec_023_a_call_opens_only_the_tenants_its_caller_reaches() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!(
            "permguard-catalog-gate-reach-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let catalog = FileCatalog::new(&root);
        let theirs = Tenant::parse("2000000000000170").expect("a tenant");
        let billing = catalog
            .create_zone("billing", Tenant::Platform)
            .expect("a zone");
        catalog
            .create_ledger(Tenant::Platform, &Selector::Id(billing.id), "main")
            .expect("a ledger");
        // Another tenant's zone of the same name: names are unique within a tenant only.
        let their_billing = catalog.create_zone("billing", theirs).expect("their zone");
        catalog
            .create_ledger(theirs, &Selector::Id(their_billing.id), "main")
            .expect("their ledger");
        let authorization = Authorization::closed();
        let fences = Fences::open_for_tests();
        let gate = Gate {
            authorization: &authorization,
            catalog: &catalog,
            fences: &fences,
            step: Step::Ordinary,
        };
        let mine = holding(
            operations::CATALOG_READ,
            "plane/control/tenant/platform/profile/native/*",
        );
        let everyone = holding(operations::CATALOG_READ, "plane/control/*");

        // A name two tenants the caller reaches hold names no zone: the call names it by id.
        let refused = gate
            .ledger_in_its_tenant(&everyone, operations::CATALOG_READ, "billing", "main")
            .expect_err("ambiguous");
        assert_eq!(status(refused), 400);
        let (found, _) = gate
            .ledger_in_its_tenant(
                &everyone,
                operations::CATALOG_READ,
                &their_billing.id.to_string(),
                "main",
            )
            .expect("by id, in its tenant");
        assert_eq!(found.tenant, theirs);

        // Another tenant's directory unreadable: never opened for a caller that does not reach it,
        // and never failing a call that finds its zone elsewhere.
        let directory = root.join("tenants").join(theirs.to_string());
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o000))
            .expect("made unreadable");
        let unreadable = std::fs::read_dir(&directory).is_err();
        for zone in ["billing", &billing.id.to_string()] {
            let (found, ledger) = gate
                .ledger_in_its_tenant(&mine, operations::CATALOG_READ, zone, "main")
                .expect("its own zone, another tenant's directory unread");
            assert_eq!((found.id, ledger.name.as_str()), (billing.id, "main"));
        }
        let (found, _) = gate
            .ledger_in_its_tenant(
                &everyone,
                operations::CATALOG_READ,
                &billing.id.to_string(),
                "main",
            )
            .expect("by id, the tenant that holds it answers");
        assert_eq!(found.tenant, Tenant::Platform);
        if unreadable {
            // Their zone, asked by a caller that reaches them, is not answered as absent.
            assert!(
                gate.ledger_in_its_tenant(
                    &everyone,
                    operations::CATALOG_READ,
                    &their_billing.id.to_string(),
                    "main"
                )
                .is_err()
            );
        }
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o755))
            .expect("made readable");
        let _ = std::fs::remove_dir_all(&root);
    }
}
