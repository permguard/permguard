// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Authorization before evaluation (WP-2.4): `decision.evaluate` on the exact ledger, decided
//! before the request reaches a policy, on both transports the same way. A temporal submission is
//! gated the same way under `event.submit` (WP-6.2a, owner decision of 2026-10-18).
//!
//! The request names its store by zone and ledger, by name or by id (the native contract); the
//! grant names the ledger by id. So the check runs in two stages (owner decision, 2026-10-06):
//! a caller with nothing for `decision.evaluate` under this plane is refused before any mirror
//! is looked for. Then the call's resource is built in the native form ([`ledger_resource`]) and
//! checked before the mirror is read (`req1-iam-community.md` Resource profile, Routes
//! unchanged): from the ids the request names, or from the ids its names resolve to, a name being
//! resolved first (Partitions and tenants, Zones by id in scopes); names that resolve to no mirror
//! are answered as out of scope unless the caller's grants cover the whole plane, in which case
//! the decision path answers its own not-found as before.

use std::path::Path;

use permguard_core::AccessDenial;
use permguard_core::authz::{Actor, Resource, operations};
use permguard_core::catalog::Selector;
use permguard_core::identifier::Tenant;
use permguard_host::composition::Authorization;

use super::store;
use crate::PLANE;

/// Whether `actor` may ask for a decision against the store `zone`/`ledger` names. `Ok` carries
/// the ids that were authorized, the ones named or the ones the names resolved to: the decision
/// path checks the mirror it evaluates is that one, so a mirror replaced between the two never
/// widens the grant.
pub(crate) fn evaluation(
    authorization: &Authorization,
    actor: &Actor,
    root: &Path,
    zone: Option<&str>,
    ledger: Option<&str>,
) -> Result<Option<(String, String)>, AccessDenial> {
    gated(
        authorization,
        operations::DECISION_EVALUATE,
        actor,
        root,
        zone,
        ledger,
    )
}

#[cfg(feature = "event-evidence")]
/// Whether `actor` may submit an occurrence to the store `zone`/`ledger` names: [`evaluation`]'s
/// two stages under `event.submit` (WP-6.2a).
pub(crate) fn submission(
    authorization: &Authorization,
    actor: &Actor,
    root: &Path,
    zone: Option<&str>,
    ledger: Option<&str>,
) -> Result<Option<(String, String)>, AccessDenial> {
    gated(
        authorization,
        operations::EVENT_SUBMIT,
        actor,
        root,
        zone,
        ledger,
    )
}

/// The tenant every zone this Data Plane serves is under: `application`, as every zone of today
/// moves under it, until zones carry the tenant they are created under (WP-39, D-037).
pub const ZONE_TENANT: Tenant = Tenant::Application;

/// A ledger of a zone of `tenant` on this Plane, in the native form: the one resource a call, a
/// decision record and a stream run of this Plane name a ledger by.
pub fn ledger_resource(tenant: Tenant, zone_id: &str, ledger_id: &str) -> Resource {
    Resource::ledger(PLANE, tenant, zone_id, ledger_id)
}

/// The two stages under `operation`: anything under the plane, then the exact ledger the call
/// names, by its ids or by the ids its names resolve to, checked before the mirror is read.
fn gated(
    authorization: &Authorization,
    operation: &str,
    actor: &Actor,
    root: &Path,
    zone: Option<&str>,
    ledger: Option<&str>,
) -> Result<Option<(String, String)>, AccessDenial> {
    let plane = Resource::plane(PLANE);
    authorization.may_act_under(actor, operation, &plane)?;
    let (Some(zone), Some(ledger)) = (zone, ledger) else {
        // Nothing to resolve: the decision path refuses the missing store as a validation error,
        // which is not a lookup and discloses nothing.
        return Ok(None);
    };
    let ids = match (Selector::parse(zone), Selector::parse(ledger)) {
        // Ids are the resource as named: nothing is read before they are authorized, and the
        // decision path then serves only the mirror of those ids.
        (Selector::Id(zone_id), Selector::Id(ledger_id)) => (zone_id, ledger_id),
        _ => match located(root, zone, ledger) {
            Some(ids) => ids,
            None => {
                return authorization
                    .not_found_or_forbidden(actor, operation, &plane)
                    .map(|()| None);
            }
        },
    };
    authorization.authorize(
        actor,
        operation,
        &ledger_resource(ZONE_TENANT, &ids.0, &ids.1),
    )?;
    Ok(Some(ids))
}

/// How long a resolved name is remembered before the volume is asked again.
const LOCATED_FOR: std::time::Duration = std::time::Duration::from_secs(2);

/// A mirror's zone id and ledger id.
type Found = (String, String);

type Located = std::collections::HashMap<(String, String), (std::time::Instant, Option<Found>)>;

/// The ids the store names resolve to, remembered briefly: the decision path reads the volume
/// for the same names moments later, and a hot path must not walk the mirror directory twice per
/// request. Grants name ids, and the decision path refuses a mirror whose ids are not the ones
/// authorized, so a stale answer within the window costs a retry, never a widened grant. The
/// directory walk runs outside the lock.
fn located(root: &Path, zone: &str, ledger: &str) -> Option<Found> {
    static LOCATED: std::sync::OnceLock<std::sync::Mutex<Located>> = std::sync::OnceLock::new();
    let memo = LOCATED.get_or_init(|| std::sync::Mutex::new(Located::new()));
    let key = (format!("{}\0{zone}", root.display()), ledger.to_owned());
    let now = std::time::Instant::now();
    {
        let remembered = memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, found)) = remembered.get(&key)
            && now.duration_since(*at) < LOCATED_FOR
        {
            return found.clone();
        }
    }
    let found = store::find(root, zone, ledger)
        .map(|mirror| (mirror.identity.zone_id, mirror.identity.ledger_id));
    let mut remembered = memo
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if remembered.len() > 4096 {
        remembered.clear();
    }
    remembered.insert(key, (now, found.clone()));
    found
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::authz::{
        ActorContext, AuthorizationDetail, Principal, Selector, TokenGrant,
    };
    use permguard_host::authz::PublicGrant;

    fn scratch(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "pg-authz-gate-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");
        dir
    }

    fn mirror(root: &Path, zone: &str, ledger: &str) {
        // A mirror lives under its authority (WP-7.2a); one in the URL shape is never served.
        let path = root
            .join("11111111111111111111111111111111")
            .join(format!("{zone}-id"))
            .join(format!("{ledger}-id"));
        std::fs::create_dir_all(&path).expect("created");
        store::record(
            &path,
            &store::Identity {
                task: Some("00000000-0000-0000-0000-000000000000/local".to_owned()),
                authority: Some(AUTHORITY.to_owned()),
                zone_id: format!("{zone}-id"),
                zone_name: zone.to_owned(),
                ledger_id: format!("{ledger}-id"),
                ledger_name: ledger.to_owned(),
                server: "host:11111111111111111111111111111111".to_owned(),
            },
        )
        .expect("recorded");
    }

    /// An access token's bearer `sa:<account>`, holding `operation` on `selector`.
    fn token(account: &str, operation: &str, selector: &str) -> Actor {
        Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject(
                "https://authority.test",
                &format!("permguard://localhost/global/local/authority-plane/tenants/administration/service-account/{account}"),
            )
            .expect("a principal"),
            TokenGrant {
                tenant: None,
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard".to_owned(),
                confirmation: permguard_core::authz::Confirmation::Bearer,
                details: vec![AuthorizationDetail {
                    actions: std::iter::once(operation.to_owned()).collect(),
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

    /// The authority every mirror of these tests lives under.
    const AUTHORITY: &str = "11111111111111111111111111111111";

    #[test]
    fn the_memo_remembers_a_name_briefly_and_keeps_roots_apart() {
        let root = scratch("memo");
        let other = scratch("memo-other");
        mirror(&root, "acme", "main");
        assert_eq!(
            located(&root, "acme", "main"),
            Some(("acme-id".to_owned(), "main-id".to_owned()))
        );
        assert_eq!(
            located(&other, "acme", "main"),
            None,
            "another root, another answer"
        );
        // Within the window the volume is not asked again: a mirror added now is not yet seen.
        mirror(&other, "acme", "main");
        assert_eq!(located(&other, "acme", "main"), None);
        std::thread::sleep(LOCATED_FOR + std::time::Duration::from_millis(50));
        assert_eq!(
            located(&other, "acme", "main"),
            Some(("acme-id".to_owned(), "main-id".to_owned()))
        );
    }

    /// F-17 (WP-7.2d): two coordinators name a ledger alike; the gate resolves the names as the
    /// decision path does — to nothing while contested, to the aliased authority's ids once an
    /// alias names it — so a grant on one authority's ledger never admits a request the other's
    /// would answer.
    #[test]
    fn the_gate_resolves_an_alias_as_the_decision_path_does() {
        let held = |tag: &str, alias: Option<&str>| {
            let root = scratch(tag);
            for authority in ["a", "b"] {
                let hex = authority.repeat(32);
                let path = root
                    .join(&hex)
                    .join(format!("{authority}-zone"))
                    .join(format!("{authority}-ledger"));
                std::fs::create_dir_all(&path).expect("created");
                store::record(
                    &path,
                    &store::Identity {
                        task: Some(format!("m/{authority}")),
                        authority: Some(hex.clone()),
                        zone_id: format!("{authority}-zone"),
                        zone_name: "acme".to_owned(),
                        ledger_id: format!("{authority}-ledger"),
                        ledger_name: "main".to_owned(),
                        server: format!("host:{hex}"),
                    },
                )
                .expect("recorded");
            }
            store::assign_aliases(
                &root,
                alias
                    .map(|authority| store::Alias {
                        zone: "acme".to_owned(),
                        ledger: "main".to_owned(),
                        authority: authority.repeat(32),
                    })
                    .into_iter()
                    .collect(),
            );
            root
        };
        let on_b = Authorization::public_only(&[PublicGrant::new(
            &[operations::DECISION_EVALUATE],
            Selector::parse(
                "plane/data/tenant/application/profile/native/zone/b-zone/ledger/b-ledger",
            )
            .expect("a selector"),
        )]);
        let ask =
            |root: &Path| evaluation(&on_b, &Actor::Anonymous, root, Some("acme"), Some("main"));

        assert_eq!(
            located(&held("alias-none", None), "acme", "main"),
            None,
            "contested"
        );
        assert_eq!(
            ask(&held("alias-b", Some("b"))).expect("admitted"),
            Some(("b-zone".to_owned(), "b-ledger".to_owned()))
        );
        assert!(
            ask(&held("alias-a", Some("a"))).is_err(),
            "the grant on the other authority's ledger admits nothing"
        );
    }

    /// Routes unchanged: a zone and a ledger named by id are the call's resource as named, in the
    /// native form, authorized before any mirror is read: on a volume holding no mirror at all, the
    /// grant on those ids admits them and hands them to the decision path, and a grant on another
    /// ledger or of another tenant refuses them.
    #[test]
    fn sec_048_ids_are_authorized_as_the_call_names_them_before_any_mirror_is_read() {
        const ZONE: &str = "0198f2aa-0000-7000-8000-000000000010";
        const LEDGER: &str = "0198f2aa-0000-7000-8000-000000000020";
        let root = scratch("ids").join("no-mirror-here");
        let closed = Authorization::closed();
        let ask = |selector: &str| {
            evaluation(
                &closed,
                &token("billing", operations::DECISION_EVALUATE, selector),
                &root,
                Some(ZONE),
                Some(LEDGER),
            )
        };
        assert_eq!(
            ledger_resource(ZONE_TENANT, ZONE, LEDGER).to_string(),
            format!("plane/data/tenant/application/profile/native/zone/{ZONE}/ledger/{LEDGER}")
        );
        assert_eq!(
            ask(&format!(
                "plane/data/tenant/application/profile/native/zone/{ZONE}/ledger/{LEDGER}"
            ))
            .expect("the ledger named"),
            Some((ZONE.to_owned(), LEDGER.to_owned()))
        );
        for elsewhere in [
            format!(
                "plane/data/tenant/application/profile/native/zone/{ZONE}/ledger/0198f2aa-0000-7000-8000-000000000021"
            ),
            "plane/data/tenant/0198f2aa-0000-7000-8000-0000000000aa/profile/native/*".to_owned(),
        ] {
            assert_eq!(
                ask(&elsewhere).expect_err(&elsewhere).http_status(),
                403,
                "{elsewhere}"
            );
        }
        assert!(!root.exists(), "nothing was read or made");
    }

    #[test]
    fn f21_nobody_is_401_and_a_public_grant_on_the_exact_ledger_admits_anonymous() {
        let root = scratch("f21");
        mirror(&root, "acme", "main");
        let closed = Authorization::closed();
        let denied = evaluation(
            &closed,
            &Actor::Anonymous,
            &root,
            Some("acme"),
            Some("main"),
        )
        .expect_err("deny by default");
        assert_eq!(denied.http_status(), 401);
        let public = Authorization::public_only(&[PublicGrant::new(
            &[operations::DECISION_EVALUATE],
            Selector::parse(
                "plane/data/tenant/application/profile/native/zone/acme-id/ledger/main-id",
            )
            .expect("a selector"),
        )]);
        assert!(
            evaluation(
                &public,
                &Actor::Anonymous,
                &root,
                Some("acme"),
                Some("main")
            )
            .is_ok()
        );
        assert!(
            evaluation(
                &public,
                &Actor::Anonymous,
                &root,
                Some("acme-id"),
                Some("main-id")
            )
            .is_ok(),
            "by id as well as by name"
        );
    }

    #[test]
    fn a_submission_takes_event_submit_on_the_exact_ledger_and_nothing_else_admits_it() {
        let root = scratch("submission");
        mirror(&root, "acme", "main");
        mirror(&root, "acme", "other");
        let grant = |operation: &str, selector: &str| {
            Authorization::public_only(&[PublicGrant::new(
                &[operation],
                Selector::parse(selector).expect("a selector"),
            )])
        };
        let deciding = grant(
            operations::DECISION_EVALUATE,
            "plane/data/tenant/application/profile/native/zone/acme-id/ledger/main-id",
        );
        let denied = submission(
            &deciding,
            &Actor::Anonymous,
            &root,
            Some("acme"),
            Some("main"),
        )
        .expect_err("deciding is not submitting");
        assert_eq!(denied.http_status(), 401);
        let submitting = grant(
            operations::EVENT_SUBMIT,
            "plane/data/tenant/application/profile/native/zone/acme-id/ledger/main-id",
        );
        assert_eq!(
            submission(
                &submitting,
                &Actor::Anonymous,
                &root,
                Some("acme"),
                Some("main")
            )
            .expect("admitted"),
            Some(("acme-id".to_owned(), "main-id".to_owned()))
        );
        assert!(
            evaluation(
                &submitting,
                &Actor::Anonymous,
                &root,
                Some("acme"),
                Some("main")
            )
            .is_err(),
            "submitting is not deciding"
        );
        assert!(
            submission(
                &submitting,
                &Actor::Anonymous,
                &root,
                Some("acme"),
                Some("other")
            )
            .is_err(),
            "another ledger of the zone"
        );
        let request = permguard_languages::temporal::SubmitRequest {
            store: Some(permguard_languages::temporal::StoreBody {
                zone: Some("acme".to_owned()),
                ledger: Some("main".to_owned()),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (source, authorized) =
            crate::temporal::gate(&submitting, &Actor::Anonymous, &root, &request)
                .expect("admitted");
        assert_eq!(source, "anonymous");
        assert_eq!(
            authorized,
            Some(("acme-id".to_owned(), "main-id".to_owned()))
        );
        let permissive = Authorization::permissive();
        let sensor = token("sensor", operations::EVENT_SUBMIT, "plane/data/*");
        let (source, _) =
            crate::temporal::gate(&permissive, &sensor, &root, &request).expect("admitted");
        assert_eq!(
            source,
            "permguard://localhost/global/local/authority-plane/tenants/administration/service-account/sensor",
            "the principal, never the caller's word"
        );
        assert!(
            crate::temporal::gate(
                &permissive,
                &Actor::Unmapped {
                    reason: "test".to_owned()
                },
                &root,
                &request,
            )
            .is_err(),
            "a credential nobody maps has no source"
        );
    }

    #[test]
    fn f22_a_ledger_outside_the_scope_is_403_and_indistinguishable_from_one_that_does_not_exist() {
        let root = scratch("f22");
        mirror(&root, "billing", "main");
        mirror(&root, "people", "main");
        let authorization = Authorization::closed();
        let billing = token(
            "billing",
            operations::DECISION_EVALUATE,
            "plane/data/tenant/application/profile/native/zone/billing-id/*",
        );
        assert!(
            evaluation(
                &authorization,
                &billing,
                &root,
                Some("billing"),
                Some("main")
            )
            .is_ok()
        );
        let foreign = evaluation(
            &authorization,
            &billing,
            &root,
            Some("people"),
            Some("main"),
        )
        .expect_err("F-22: billing cannot read people");
        assert_eq!(foreign.http_status(), 403);
        let unknown = evaluation(
            &authorization,
            &billing,
            &root,
            Some("nobody"),
            Some("main"),
        )
        .expect_err("an unknown name is not disclosed");
        assert_eq!(unknown, foreign, "the same denial, byte for byte");
        let stranger = evaluation(
            &authorization,
            &token("other", operations::DECISION_EVALUATE, "plane/control/*"),
            &root,
            Some("billing"),
            Some("main"),
        )
        .expect_err("nothing under the plane");
        assert_eq!(stranger.http_status(), 403);
    }
}
