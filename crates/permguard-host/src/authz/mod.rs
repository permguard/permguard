// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host's authorization (`2-security/8` Authorization): the access tokens of the Authority
//! Plane, verified on the Host, the public grants of the configuration, and the handle a Plane
//! authorizes through.
//!
//! The model itself — resources, selectors, principals, scopes — is `permguard_core::authz`, so
//! every crate reads a selector the same way. This module owns what touches the volume and the
//! configuration: [`access_tokens`] and [`authority::AuthorityTrust`], what a bearer is verified
//! with; [`mapper::PrincipalMapper`], the bootstrap certificate; [`store::BootstrapStore`] over
//! `host/authz/`; and [`Authorization`], built by the composition root and handed to each Plane
//! with its registration.
//!
//! `authorize` runs before any resource lookup (P8). A route that accepts a name as well as an
//! id asks in two stages (owner decision, 2026-10-06): [`Authorization::may_act_under`] refuses a
//! caller with nothing under the Plane before anything is resolved; [`Authorization::authorize`]
//! decides on the exact resource once the id is known; and a name that resolves to nothing is
//! answered as [`Authorization::not_found_or_forbidden`] says — not found only for a caller whose
//! scopes cover the whole Plane, the same refusal as out of scope for everybody else.

pub mod access_tokens;
pub mod authority;
pub mod bootstrap;
pub mod dpop;
pub mod held;
pub mod mapper;
pub mod published;
pub mod server;
pub mod status_lists;
pub mod store;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;

use std::sync::Arc;

use permguard_core::AccessDenial;
use permguard_core::authz::{
    Actor, Allow, AllowSet, Principal, Resource, Selector, TokenGrant, TokenRefusal, per_host_reach,
};

pub use authority::AuthorityTrust;
pub use mapper::{MapperError, PrincipalMapper};
pub use store::{AuthzError, Bootstrap, BootstrapStore};

/// One `host.authz.public[]` entry: what anybody may do without a token, declared in the
/// configuration and never journaled (owner decision, 2026-10-06).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicGrant {
    pub operations: Vec<String>,
    pub selector: Selector,
    pub resource_types: Vec<String>,
}

impl PublicGrant {
    /// A public grant of `operations` on `selector`, every resource type.
    pub fn new(operations: &[&str], selector: Selector) -> Self {
        Self {
            operations: operations
                .iter()
                .map(|operation| (*operation).to_owned())
                .collect(),
            selector,
            resource_types: vec![permguard_core::authz::resource_types::ANY.to_owned()],
        }
    }

    fn allows(&self) -> Vec<Allow> {
        let mut allows = Vec::new();
        for operation in &self.operations {
            for resource_type in &self.resource_types {
                allows.push(Allow {
                    principal: Principal::Anonymous,
                    operation: operation.clone(),
                    selector: self.selector.clone(),
                    resource_type: resource_type.clone(),
                });
            }
        }
        allows
    }
}

/// Authorizes a request: the handle every registered Plane receives.
///
/// An access token's bearer acts within its token's scopes alone: public grants never widen it.
/// The bootstrap principal holds the per-Host operations on its own Host ([`per_host_reach`]).
/// Every other caller acts within the public grants, the reserved `anonymous` principal's; a
/// certificate that maps to nothing is unauthenticated whatever is public.
pub struct Authorization {
    public: AllowSet,
    /// The Host's bootstrap principal, `cert:sha256:<hex>`: the only principal that is not a
    /// token's, for break-glass on its own Host.
    bootstrap: Option<Principal>,
    /// Where a token's standing is read again after it was verified, and the clock it is read at
    /// (BUG-0396).
    standing: Option<(
        Arc<dyn access_tokens::TokenStanding>,
        Arc<crate::time::TimeGuard>,
    )>,
}

impl std::fmt::Debug for Authorization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authorization")
            .field("public", &self.public.allows().len())
            .field("bootstrap", &self.bootstrap.is_some())
            .finish()
    }
}

impl Authorization {
    /// What the configuration declares public, and nothing else.
    pub fn public_only(public: &[PublicGrant]) -> Self {
        Self {
            public: AllowSet::new(public.iter().flat_map(PublicGrant::allows).collect(), 0),
            bootstrap: None,
            standing: None,
        }
    }

    /// Everything closed: nothing public, tokens alone. The fail-closed default of a composition
    /// that built no authorization.
    pub fn closed() -> Self {
        Self::public_only(&[])
    }

    /// Every registered operation public on the Host and every Plane: what a test that is about
    /// something other than authorization composes with, and nothing a deployment should.
    pub fn permissive() -> Self {
        use permguard_core::authz::operations;

        let everything =
            |resource: Resource| PublicGrant::new(operations::ALL, Selector::under(resource));
        Self::public_only(&[
            everything(Resource::host()),
            everything(Resource::plane("authority")),
            everything(Resource::plane("control")),
            everything(Resource::plane("data")),
        ])
    }

    /// The Host's bootstrap principal: it holds the per-Host operations on its own Host and
    /// Planes ([`per_host_reach`]), presented by its certificate and nothing else.
    pub fn with_bootstrap(mut self, principal: Option<Principal>) -> Self {
        self.bootstrap = principal;
        self
    }

    /// Reads a token's standing again from `standing`, at `time`: what
    /// [`Authorization::token_stands`] asks.
    pub fn with_standing(
        mut self,
        standing: Arc<dyn access_tokens::TokenStanding>,
        time: Arc<crate::time::TimeGuard>,
    ) -> Self {
        self.standing = Some((standing, time));
        self
    }

    /// Refuses `actor` when its token has expired, was revoked or its identity suspended since it
    /// was verified, or the Plane has run degraded since: what a long session asks again at every
    /// renewal, a read that waits before each reading, which a token ended meanwhile must not get
    /// (BUG-0396, `req1-iam-community.md` Revocation, Long sessions). A list not held now answers
    /// nothing and refuses nothing: the token was verified when the request came.
    pub fn token_stands(&self, actor: &Actor) -> Result<(), AccessDenial> {
        let (Actor::Authenticated(context), Some((standing, time))) = (actor, &self.standing)
        else {
            return Ok(());
        };
        let Some(grant) = context.token() else {
            return Ok(());
        };
        let now = time.now_secs();
        if grant.expires_at.saturating_add(access_tokens::CLOCK_SKEW) <= now
            || standing.standing(&grant.list_uri, grant.list_index, now) == Some(false)
        {
            return Err(AccessDenial::unauthenticated(
                "the access token is not valid",
            ));
        }
        if standing.degraded(&grant.list_uri, now) {
            return Err(permguard_core::authz::TokenRefusal::Degraded
                .denial(context.authorization_principal(), "a long session"));
        }
        Ok(())
    }

    /// The token's verdict for `actor`, when it bears one: refused when the token does not allow
    /// it, `Some(subject)` when it does, `None` for a caller without a token.
    fn token_decides(
        actor: &Actor,
        operation: &str,
        allowed: impl Fn(&TokenGrant) -> Result<(), TokenRefusal>,
    ) -> Result<Option<Principal>, AccessDenial> {
        let Actor::Authenticated(context) = actor else {
            return Ok(None);
        };
        let Some(grant) = context.token() else {
            return Ok(None);
        };
        match allowed(grant) {
            Ok(()) => Ok(Some(context.authorization_principal().clone())),
            Err(TokenRefusal::NotGranted) => Err(actor.without_grant_for(operation)),
            Err(refusal) => Err(refusal.denial(context.authorization_principal(), operation)),
        }
    }

    /// The bootstrap principal's standing, when `actor` is it and `reach` holds.
    fn bootstrap_reaches(&self, actor: &Actor, reach: impl Fn() -> bool) -> Option<Principal> {
        let Actor::Authenticated(context) = actor else {
            return None;
        };
        let principal = context.authorization_principal();
        // The offline certificate itself, as the mapper names it: never a principal another
        // credential could come to carry.
        (context.token().is_none()
            && context.authentication() == permguard_core::authz::Authentication::Certificate
            && self.bootstrap.as_ref() == Some(principal)
            && reach())
        .then(|| principal.clone())
    }

    /// Whether `actor` may do `operation` on exactly `resource`: deny by default.
    pub fn authorize(
        &self,
        actor: &Actor,
        operation: &str,
        resource: &Resource,
    ) -> Result<(), AccessDenial> {
        self.authorize_by(actor, operation, resource).map(|_| ())
    }

    /// [`Authorization::authorize`], answering whose standing allowed it: the token's subject, the
    /// bootstrap principal, or `anonymous` for a public grant. What the audit names.
    pub fn authorize_by(
        &self,
        actor: &Actor,
        operation: &str,
        resource: &Resource,
    ) -> Result<Principal, AccessDenial> {
        actor.principal()?;
        if let Some(decided) =
            Self::token_decides(actor, operation, |grant| grant.check(operation, resource))?
        {
            return Ok(decided);
        }
        if let Some(bootstrap) =
            self.bootstrap_reaches(actor, || per_host_reach(operation, resource))
        {
            return Ok(bootstrap);
        }
        let anonymous = Principal::Anonymous;
        if self.public.permits(&anonymous, operation, resource) {
            return Ok(anonymous);
        }
        Err(actor.without_grant_for(operation))
    }

    /// Whether `actor` may do `operation` on every native resource of `tenant` on `plane`, whole:
    /// one element of its token, or one public grant, whose selector covers
    /// `plane/<plane>/tenant/<tenant>/profile/native/*`. What creating a zone asks, whose id the
    /// Control Plane makes only then: `plane/control/*` covers it, and so does the management
    /// entry's `…/tenant/<tenant>/profile/native/*` (Extension points for Enterprise, Zone
    /// creation), while a grant on one zone of the tenant does not.
    pub fn authorize_native(
        &self,
        actor: &Actor,
        operation: &str,
        plane: &str,
        tenant: permguard_core::identifier::Tenant,
    ) -> Result<(), AccessDenial> {
        actor.principal()?;
        let native = Selector::Native {
            plane: plane.to_owned(),
            tenant,
        };
        let root = Resource::plane_tenant(plane, tenant);
        if Self::token_decides(actor, operation, |grant| {
            // The Plane serving it and the tenant containing it, then one element covering it.
            grant.check_anywhere_under(operation, &root)?;
            grant
                .details
                .iter()
                .any(|detail| detail.actions.contains(operation) && detail.selector.covers(&native))
                .then_some(())
                .ok_or(TokenRefusal::NotGranted)
        })?
        .is_some()
            || self
                .bootstrap_reaches(actor, || per_host_reach(operation, &root))
                .is_some()
            || self.public.allows().iter().any(|allow| {
                allow.principal == Principal::Anonymous
                    && allow.operation == operation
                    && allow.resource_type == permguard_core::authz::resource_types::ANY
                    && allow.selector.covers(&native)
            })
        {
            return Ok(());
        }
        Err(actor.without_grant_for(operation))
    }

    /// Whether `actor` may do `operation` on everything `selector` covers, whole: one element of
    /// its token, or one public grant, whose selector covers it. What a membership grant asks of
    /// its maker: a grant with no parent lies inside the selector of the maker's own
    /// `members.grant` (`req1-iam-community.md` Grants and delegation).
    pub fn authorize_selector(
        &self,
        actor: &Actor,
        operation: &str,
        selector: &Selector,
    ) -> Result<(), AccessDenial> {
        actor.principal()?;
        let scope = match selector {
            Selector::Exactly(resource) | Selector::Under(resource) => resource.clone(),
            Selector::Native { plane, tenant } => Resource::plane_tenant(plane, *tenant),
            Selector::EveryTenant { plane } => Resource::plane(plane),
        };
        if Self::token_decides(actor, operation, |grant| {
            grant.check_anywhere_under(operation, &scope)?;
            grant
                .details
                .iter()
                .any(|detail| {
                    detail.actions.contains(operation) && detail.selector.covers(selector)
                })
                .then_some(())
                .ok_or(TokenRefusal::NotGranted)
        })?
        .is_some()
            || self.public.allows().iter().any(|allow| {
                allow.principal == Principal::Anonymous
                    && allow.operation == operation
                    && allow.resource_type == permguard_core::authz::resource_types::ANY
                    && allow.selector.covers(selector)
            })
        {
            return Ok(());
        }
        Err(actor.without_grant_for(operation))
    }

    /// The first stage of a lookup by name: whether `actor` holds anything for `operation` at or
    /// under `scope`. A caller with nothing there is refused before any resource is resolved.
    pub fn may_act_under(
        &self,
        actor: &Actor,
        operation: &str,
        scope: &Resource,
    ) -> Result<(), AccessDenial> {
        actor.principal()?;
        if Self::token_decides(actor, operation, |grant| {
            grant.check_anywhere_under(operation, scope)
        })?
        .is_some()
            || self
                .bootstrap_reaches(actor, || per_host_reach(operation, scope))
                .is_some()
            || self
                .public
                .permits_anywhere_under(&Principal::Anonymous, operation, scope)
        {
            return Ok(());
        }
        Err(actor.without_grant_for(operation))
    }

    /// Whether `actor` may do `operation` on everything under `scope`, so a name that resolves to
    /// nothing may honestly be answered as not found.
    pub fn covers_whole(&self, actor: &Actor, operation: &str, scope: &Resource) -> bool {
        if actor.principal().is_err() {
            return false;
        }
        match Self::token_decides(actor, operation, |grant| {
            grant.check_whole(operation, scope)
        }) {
            Err(_) => return false,
            Ok(Some(_)) => return true,
            Ok(None) => {}
        }
        self.bootstrap_reaches(actor, || per_host_reach(operation, scope))
            .is_some()
            || self
                .public
                .permits_whole(&Principal::Anonymous, operation, scope)
    }

    /// What a name that resolved to nothing is answered with: `Ok(())` to say not found, when
    /// the caller covers the whole `scope`; otherwise the same denial as out of scope, so an
    /// unknown name and a foreign name are indistinguishable.
    pub fn not_found_or_forbidden(
        &self,
        actor: &Actor,
        operation: &str,
        scope: &Resource,
    ) -> Result<(), AccessDenial> {
        if self.covers_whole(actor, operation, scope) {
            Ok(())
        } else {
            Err(actor.without_grant_for(operation))
        }
    }
}

impl permguard_core::authz::Admission for Authorization {
    fn may_act_under(
        &self,
        actor: &Actor,
        operation: &str,
        scope: &Resource,
    ) -> Result<(), AccessDenial> {
        Self::may_act_under(self, actor, operation, scope)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::authz::{ActorContext, Authentication, AuthorizationDetail, operations};

    /// A caller a certificate authenticated as the bootstrap principal of `fingerprint`.
    fn certified(fingerprint: &str) -> Actor {
        Actor::Authenticated(ActorContext::new(
            Principal::bootstrap(fingerprint).expect("a principal"),
            Authentication::Certificate,
            None,
        ))
    }

    fn token(operations: &[&str], selector: &str) -> Actor {
        Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject(
                "https://authority.test",
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing",
            )
            .expect("a principal"),
            TokenGrant {
                tenant: Some(permguard_core::authz::TenantClaim {
                    id: permguard_core::identifier::Tenant::Platform,
                    r#type: permguard_core::identifier::TenantType::Administration,
                }),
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
        ))
    }

    /// `2-security/8` Authorization: a token decides alone, within its scopes, and a public grant
    /// never widens it.
    /// Every native resource of a tenant is held whole or not at all: `plane/control/*` and the
    /// tenant's `…/profile/native/*` hold it, one zone of the tenant, another tenant, another
    /// Plane and another operation do not, and a public grant decides the same way.
    #[test]
    fn a_tenants_native_resources_are_held_whole_or_not_at_all() {
        use permguard_core::identifier::Tenant;

        let closed = Authorization::closed();
        let application = Tenant::Platform;
        let creates = |selector: &str| {
            closed.authorize_native(
                &token(&[operations::ZONES_WRITE], selector),
                operations::ZONES_WRITE,
                "control",
                application,
            )
        };
        for holds in [
            "plane/control/*",
            "plane/control/tenant/platform/*",
            "plane/control/tenant/platform/profile/native/*",
        ] {
            assert!(creates(holds).is_ok(), "{holds}");
        }
        for short in [
            "plane/control/tenant/platform/profile/native/zone/z1/*",
            "plane/control/tenant/2000000000000099/profile/native/*",
            "plane/data/*",
            "plane/control/tenant/platform",
        ] {
            assert_eq!(
                creates(short).expect_err(short).http_status(),
                403,
                "{short}"
            );
        }
        assert!(
            closed
                .authorize_native(
                    &token(&[operations::CATALOG_WRITE], "plane/control/*"),
                    operations::ZONES_WRITE,
                    "control",
                    application,
                )
                .is_err(),
            "another operation"
        );
        let public = |selector: &str| {
            Authorization::public_only(&[PublicGrant::new(
                &[operations::ZONES_WRITE],
                Selector::parse(selector).expect("a selector"),
            )])
            .authorize_native(
                &Actor::Anonymous,
                operations::ZONES_WRITE,
                "control",
                application,
            )
        };
        assert!(public("plane/control/tenant/platform/profile/native/*").is_ok());
        assert_eq!(
            public("plane/control/tenant/platform/profile/native/zone/z1/*")
                .expect_err("one zone")
                .http_status(),
            401
        );
    }

    #[test]
    fn a_token_decides_alone_and_a_public_grant_never_widens_it() {
        let public = Authorization::public_only(&[PublicGrant::new(
            &[operations::EVENT_SUBMIT],
            Selector::parse("plane/data/*").expect("a selector"),
        )]);
        let ledger = Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Platform,
            "z1",
            "l1",
        );
        let bearer = token(
            &[operations::DECISION_EVALUATE],
            "plane/data/tenant/platform/profile/native/zone/z1/*",
        );
        assert_eq!(
            public
                .authorize_by(&bearer, operations::DECISION_EVALUATE, &ledger)
                .expect("its scope")
                .to_string(),
            "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing"
        );
        assert_eq!(
            public
                .authorize(&bearer, operations::EVENT_SUBMIT, &ledger)
                .expect_err("public, and not the token's")
                .http_status(),
            403
        );
        assert!(
            public
                .authorize(
                    &bearer,
                    operations::DECISION_EVALUATE,
                    &Resource::ledger(
                        "data",
                        permguard_core::identifier::Tenant::Platform,
                        "z2",
                        "l1"
                    )
                )
                .is_err()
        );
        assert!(
            public
                .may_act_under(
                    &bearer,
                    operations::DECISION_EVALUATE,
                    &Resource::plane("data")
                )
                .is_ok()
        );
        assert!(!public.covers_whole(
            &bearer,
            operations::DECISION_EVALUATE,
            &Resource::plane("data")
        ));
        assert!(public.covers_whole(
            &bearer,
            operations::DECISION_EVALUATE,
            &Resource::zone("data", permguard_core::identifier::Tenant::Platform, "z1")
        ));
        assert_eq!(
            public
                .authorize_by(&Actor::Anonymous, operations::EVENT_SUBMIT, &ledger)
                .expect("public")
                .to_string(),
            "anonymous"
        );
    }

    #[test]
    fn closed_refuses_everybody_and_public_admits_anonymous_and_authenticated_alike() {
        let closed = Authorization::closed();
        let zone = Resource::zone(
            "control",
            permguard_core::identifier::Tenant::Platform,
            "z1",
        );
        assert_eq!(
            closed
                .authorize(&Actor::Anonymous, operations::CATALOG_READ, &zone)
                .expect_err("closed")
                .http_status(),
            401
        );
        let public = Authorization::public_only(&[PublicGrant::new(
            &[operations::CATALOG_READ],
            Selector::parse("plane/control/*").expect("a selector"),
        )]);
        assert!(
            public
                .authorize(&Actor::Anonymous, operations::CATALOG_READ, &zone)
                .is_ok()
        );
        assert!(
            public
                .authorize(
                    &certified(&"ef".repeat(32)),
                    operations::CATALOG_READ,
                    &zone
                )
                .is_ok(),
            "what is public is public to everybody with a principal"
        );
        assert_eq!(
            public
                .authorize(&Actor::Anonymous, operations::CATALOG_WRITE, &zone)
                .expect_err("not public")
                .http_status(),
            401
        );
        let unmapped = Actor::Unmapped {
            reason: "stranger".to_owned(),
        };
        assert_eq!(
            public
                .authorize(&unmapped, operations::CATALOG_READ, &zone)
                .expect_err("a stranger's certificate never widens to the public grants")
                .http_status(),
            401
        );
        assert!(
            public
                .may_act_under(
                    &Actor::Anonymous,
                    operations::CATALOG_READ,
                    &Resource::plane("control")
                )
                .is_ok()
        );
        assert!(public.covers_whole(
            &Actor::Anonymous,
            operations::CATALOG_READ,
            &Resource::plane("control")
        ));
        assert!(!public.covers_whole(
            &Actor::Anonymous,
            operations::CATALOG_READ,
            &Resource::plane("data")
        ));
        assert!(
            Authorization::permissive()
                .authorize(
                    &Actor::Anonymous,
                    operations::IDENTITIES_WRITE,
                    &Resource::plane("authority")
                )
                .is_ok()
        );
    }

    /// BUG-0392: a public grant limited to `resource_types: [plane]` gives an anonymous caller
    /// nothing under a zone, so the first stage of a lookup refuses it there as `authorize` does,
    /// whether the zone exists or not; on the Plane itself it still stands.
    #[test]
    fn a_typed_public_grant_reaches_only_what_its_type_names() {
        let public = Authorization::public_only(&[PublicGrant {
            resource_types: vec![permguard_core::authz::resource_types::PLANE.to_owned()],
            ..PublicGrant::new(
                &[operations::CATALOG_READ],
                Selector::parse("plane/control/*").expect("a selector"),
            )
        }]);
        let zone = Resource::zone(
            "control",
            permguard_core::identifier::Tenant::Platform,
            "z1",
        );
        assert_eq!(
            public
                .may_act_under(&Actor::Anonymous, operations::CATALOG_READ, &zone)
                .expect_err("nothing of type plane under a zone")
                .http_status(),
            401
        );
        assert_eq!(
            public
                .authorize(&Actor::Anonymous, operations::CATALOG_READ, &zone)
                .expect_err("not a plane")
                .http_status(),
            401
        );
        assert!(
            public
                .may_act_under(
                    &Actor::Anonymous,
                    operations::CATALOG_READ,
                    &Resource::plane("control")
                )
                .is_ok()
        );
    }

    /// The bootstrap principal holds the per-Host operations on its own Host and Planes, never an
    /// evaluation, the catalog or the Authority Plane's identities; the same principal by a token, a
    /// stranger and nobody hold nothing.
    #[test]
    fn the_bootstrap_holds_its_per_host_operations_and_nothing_more() {
        let bootstrap = Principal::bootstrap(&"ab".repeat(32)).expect("p");
        let host = Authorization::closed().with_bootstrap(Some(bootstrap.clone()));
        let actor = Actor::Authenticated(ActorContext::new(
            bootstrap.clone(),
            Authentication::Certificate,
            None,
        ));
        let ledger = Resource::ledger(
            "data",
            permguard_core::identifier::Tenant::Platform,
            "z",
            "l",
        );
        for (operation, resource) in [
            (operations::MEMBERSHIP_ADMIN, Resource::host()),
            (operations::MEMBERSHIP_READ, Resource::host()),
            (operations::IDENTITY_READ, Resource::host()),
            (operations::BACKUP_MANAGE, Resource::host()),
            (operations::KEYS_READ, Resource::plane("data")),
            (operations::KEYS_READ, ledger.clone()),
            (operations::AUDIT_READ, Resource::plane("data")),
            (operations::STREAMS_READ, Resource::plane("data")),
            (operations::GC_MANAGE, Resource::plane("data")),
        ] {
            assert_eq!(
                host.authorize_by(&actor, operation, &resource).ok(),
                Some(bootstrap.clone()),
                "{operation} on {resource}"
            );
        }
        assert!(host.covers_whole(&actor, operations::GC_MANAGE, &Resource::plane("data")));
        for (operation, resource) in [
            (operations::DECISION_EVALUATE, ledger.clone()),
            (operations::EVENT_SUBMIT, ledger.clone()),
            (operations::GC_MANAGE, Resource::host()),
            (operations::CATALOG_READ, Resource::plane("control")),
            (operations::IDENTITIES_WRITE, Resource::plane("authority")),
            (operations::TOKENS_REVOKE, Resource::plane("authority")),
        ] {
            assert!(
                host.authorize(&actor, operation, &resource).is_err(),
                "{operation} on {resource}"
            );
        }
        let by_token = Actor::Authenticated(ActorContext::of_token(
            bootstrap.clone(),
            TokenGrant {
                tenant: None,
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard".to_owned(),
                confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
                details: vec![AuthorizationDetail {
                    actions: std::iter::once(operations::DECISION_EVALUATE.to_owned()).collect(),
                    selector: Selector::parse("plane/data/*").expect("a selector"),
                }],
                jti: "j".to_owned(),
                list_uri: "u".to_owned(),
                list_iat: 1,
                list_digest: [0; 32],
                list_index: 0,
            },
        ));
        for (who, other) in [
            ("by a token", by_token),
            ("a stranger", certified(&"cd".repeat(32))),
            ("nobody", Actor::Anonymous),
        ] {
            assert!(
                host.authorize(&other, operations::MEMBERSHIP_ADMIN, &Resource::host())
                    .is_err(),
                "{who}"
            );
        }
    }

    /// The standing of every token in one list: `answer` for each.
    struct OneList(Option<bool>);

    impl access_tokens::TokenStanding for OneList {
        fn standing(&self, uri: &str, index: u64, _now: u64) -> Option<bool> {
            assert_eq!((uri, index), ("u", 0), "the token's own list and index");
            self.0
        }
    }

    /// A list held valid, but older than `revocation.max_staleness`.
    struct Stale;

    impl access_tokens::TokenStanding for Stale {
        fn standing(&self, _uri: &str, _index: u64, _now: u64) -> Option<bool> {
            Some(true)
        }

        fn degraded(&self, uri: &str, _now: u64) -> bool {
            uri == "u"
        }
    }

    /// Long sessions (`req1-iam-community.md` Revocation): a session checked again at its renewal
    /// is refused once its token has expired, `401`, or once the Plane's list for it went stale
    /// past `revocation.max_staleness`, `503`, the Plane's state.
    #[test]
    fn a_long_session_is_refused_once_its_token_expired_or_the_plane_runs_degraded() {
        let time = Arc::new(crate::time::TimeGuard::fixed(1_800_000_000));
        let valid =
            Authorization::closed().with_standing(Arc::new(OneList(Some(true))), Arc::clone(&time));
        let bearer = token(&[operations::EVIDENCE_READ], "plane/control/*");
        valid.token_stands(&bearer).expect("valid");
        let Actor::Authenticated(context) = &bearer else {
            panic!("a token's bearer");
        };
        let mut grant = context.token().expect("a grant").clone();
        grant.expires_at = 1_800_000_000 - access_tokens::CLOCK_SKEW;
        let expired = Actor::Authenticated(ActorContext::of_token(
            context.authorization_principal().clone(),
            grant,
        ));
        let refused = valid.token_stands(&expired).expect_err("expired");
        assert_eq!(refused.http_status(), 401);
        let degraded = Authorization::closed()
            .with_standing(Arc::new(Stale), time)
            .token_stands(&bearer)
            .expect_err("degraded");
        assert_eq!(degraded.http_status(), 503);
    }

    /// BUG-0396: a token revoked since it was verified no longer stands; one whose
    /// list is not held now, and a caller with no token, are not refused for it.
    #[test]
    fn a_token_ended_since_it_was_verified_no_longer_stands() {
        let bearer = token(&[operations::EVIDENCE_READ], "plane/control/*");
        let time = Arc::new(crate::time::TimeGuard::system(
            std::time::Duration::from_secs(30),
        ));
        let with = |answer: Option<bool>| {
            Authorization::closed().with_standing(Arc::new(OneList(answer)), Arc::clone(&time))
        };
        let ended = with(Some(false))
            .token_stands(&bearer)
            .expect_err("revoked");
        assert!(
            matches!(&ended, AccessDenial::Unauthenticated { .. }),
            "{ended:?}"
        );
        with(Some(true)).token_stands(&bearer).expect("valid");
        with(None)
            .token_stands(&bearer)
            .expect("a list not held refuses nothing");
        with(Some(false))
            .token_stands(&certified(&"ab".repeat(32)))
            .expect("no token");
        Authorization::closed()
            .token_stands(&bearer)
            .expect("no standing to read");
    }
}
