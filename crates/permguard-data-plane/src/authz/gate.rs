// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Authorization before evaluation (WP-2.4): `decision.evaluate` on the exact ledger, decided
//! before the request reaches a policy, on both transports the same way. A temporal submission is
//! gated the same way under `event.submit` (WP-6.2a, owner decision of 2026-10-18).
//!
//! The request names its store by zone and ledger, by name or by id (the native contract); the
//! grant names the ledger by id. So the check runs in two stages (owner decision, 2026-10-06):
//! a caller with nothing for `decision.evaluate` under this plane is refused before any mirror
//! is looked for. Then the mirror the call names is found, by its ids or by its names, and the
//! call's resource is built in the native form ([`ledger_resource`]) from those ids and the
//! tenant its coordinator listed the zone under (`req1-iam-community.md` Resource profile, Routes
//! unchanged; Partitions and tenants, Data has a tenant), and checked. Names or ids that answer to
//! no mirror are out of scope unless the caller's grants cover the whole plane or every native
//! resource of the tenant the call names, in which case the decision path answers its own
//! not-found, `ledger_not_served`, whether the caller is anonymous or bears a token.
//!
//! Once authorized, the tenant's fence is read, as this plane holds it of the mirror's
//! coordinator (Tenants): a plane back from an absence serves none of the tenant's zones until a
//! round confirms its fences again, and a fence that does not serve the call refuses it
//! `tenant_fenced`, whatever the token's selector covers.

use std::path::Path;

use permguard_core::authz::{Actor, Resource, operations};
use permguard_core::fence::FencedCall;
use permguard_core::identifier::{HostId, LedgerId, Tenant, ZoneId};
use permguard_core::{AccessDenial, ApiError, ErrorClass, codes};
use permguard_host::composition::Authorization;

use super::store;
use crate::PLANE;

/// Whether `actor` may ask for a decision against the store `zone`/`ledger` names in `tenant`.
/// `Ok` carries the ids that were authorized, the ones named or the ones the names resolved to
/// among that tenant's mirrors alone: the decision path checks the mirror it evaluates is that
/// one, so a mirror replaced between the two never widens the grant.
pub(crate) fn evaluation(
    authorization: &Authorization,
    actor: &Actor,
    root: Option<&Path>,
    ack_timeout: std::time::Duration,
    tenant: Tenant,
    zone: Option<&str>,
    ledger: Option<&str>,
) -> Result<Option<(ZoneId, LedgerId)>, AccessDenial> {
    gated(
        authorization,
        operations::DECISION_EVALUATE,
        actor,
        root,
        ack_timeout,
        tenant,
        zone,
        ledger,
    )
}

#[cfg(feature = "event-evidence")]
/// Whether `actor` may submit an occurrence to the store `zone`/`ledger` names in `tenant`:
/// [`evaluation`]'s two stages under `event.submit` (WP-6.2a).
pub(crate) fn submission(
    authorization: &Authorization,
    actor: &Actor,
    root: Option<&Path>,
    ack_timeout: std::time::Duration,
    tenant: Tenant,
    zone: Option<&str>,
    ledger: Option<&str>,
) -> Result<Option<(ZoneId, LedgerId)>, AccessDenial> {
    gated(
        authorization,
        operations::EVENT_SUBMIT,
        actor,
        root,
        ack_timeout,
        tenant,
        zone,
        ledger,
    )
}

/// A ledger of a zone of `tenant` on this Plane, in the native form: the one resource a call, a
/// decision record and a stream run of this Plane name a ledger by.
pub fn ledger_resource(tenant: Tenant, zone_id: ZoneId, ledger_id: LedgerId) -> Resource {
    Resource::ledger(PLANE, tenant, zone_id, ledger_id)
}

/// The two stages under `operation`: anything under the plane, then the exact ledger the call
/// names, by the ids of the mirror it answers to, under its zone's tenant; then the tenant's
/// fence. The call finds the mirror among the tenant's it names alone, so a zone of another
/// tenant is, to it, one this plane does not hold.
#[allow(clippy::too_many_arguments)]
fn gated(
    authorization: &Authorization,
    operation: &str,
    actor: &Actor,
    root: Option<&Path>,
    ack_timeout: std::time::Duration,
    tenant: Tenant,
    zone: Option<&str>,
    ledger: Option<&str>,
) -> Result<Option<(ZoneId, LedgerId)>, AccessDenial> {
    let plane = Resource::plane(PLANE);
    authorization.may_act_under(actor, operation, &plane)?;
    let (Some(zone), Some(ledger)) = (zone, ledger) else {
        // Nothing to resolve: the decision path refuses the missing store as a validation error,
        // which is not a lookup and discloses nothing.
        return Ok(None);
    };
    let Some((root, found)) =
        root.and_then(|root| located(root, tenant, zone, ledger).map(|found| (root, found)))
    else {
        // A caller covering every ledger the call could name, the tenant's native resources whole,
        // learns nothing from a miss it could not ask about: the decision path answers its own
        // `ledger_not_served`, as a ledger applied and not mirrored yet is. Any narrower caller
        // gets the denial of a ledger outside its scope.
        return authorization
            .authorize_native(actor, operation, PLANE, tenant)
            .or_else(|_| authorization.not_found_or_forbidden(actor, operation, &plane))
            .map(|()| None);
    };
    authorization.authorize(
        actor,
        operation,
        &ledger_resource(found.tenant, found.zone_id, found.ledger_id),
    )?;
    // A mirror its coordinator fences: served only as the fence it holds of it serves the call.
    if let Some(authority) = found.authority {
        let now = permguard_core::time::unix_now();
        let call = FencedCall::of(operation, actor.tenant_type(), actor.object_kind());
        match permguard_mirror::fences::serves(
            root,
            authority,
            found.tenant,
            call,
            ack_timeout,
            now,
        ) {
            Ok(()) => {}
            Err(permguard_mirror::fences::Unserved::Fenced(fenced)) => {
                return Err(fenced.refusal());
            }
            Err(permguard_mirror::fences::Unserved::Absent) => {
                return Err(AccessDenial::Unavailable {
                    code: codes::common::UNAVAILABLE,
                    message: "this Data Plane is back from an absence without the latest \
                              generation of its coordinator's fences: none confirmed since it \
                              started, or none for tenants.fence.ack_timeout while its \
                              coordinator answered; it serves none of the tenant's zones until a \
                              mirror round confirms them"
                        .to_owned(),
                });
            }
        }
    }
    Ok(Some((found.zone_id, found.ledger_id)))
}

/// Refuses a call on the ledger `ids` names whose mirror was last confirmed longer ago than
/// `expire_after`: every call that reads a zone's mirrors or keys, not only a decision, past
/// the bound of a partitioned Data Plane (Revocation bounds, Tenants), `ledger_expired`.
pub(crate) fn unexpired(
    root: Option<&Path>,
    tenant: Tenant,
    ids: &(ZoneId, LedgerId),
    expire_after: Option<std::time::Duration>,
) -> Result<(), ApiError> {
    let Some(bound) = expire_after else {
        return Ok(());
    };
    let Some(mirror) = root.and_then(|root| {
        store::find_in(root, Some(tenant), &ids.0.to_string(), &ids.1.to_string())
    }) else {
        return Ok(());
    };
    match expiry(&mirror, bound) {
        Some(why) => Err(ApiError::new(
            ErrorClass::Unavailable,
            codes::pdp_native::LEDGER_EXPIRED,
            format!("{why}: refusing every call on its zone until a mirror round succeeds"),
        )),
        None => Ok(()),
    }
}

/// Why `mirror` is past `bound`, when it is: last confirmed `bound` or longer ago, or with no
/// `SYNCED` marker that dates its confirmation, which is never read as fresh (Revocation bounds:
/// a mirror's freshness that cannot be dated keeps no bound, so it is taken as expired).
pub(crate) fn expiry(mirror: &store::Mirror, bound: std::time::Duration) -> Option<String> {
    match store::synced_age(&mirror.path) {
        Some(age) if age < bound => None,
        Some(age) => Some(format!(
            "`{}` was last confirmed {}s ago, which is past this deployment's expiry bound of {}s",
            mirror.display_name(),
            age.as_secs(),
            bound.as_secs()
        )),
        None => Some(format!(
            "`{}` holds no confirmation this plane can date, so it is taken as past this \
             deployment's expiry bound of {}s",
            mirror.display_name(),
            bound.as_secs()
        )),
    }
}

/// How long a mirror found is remembered before the volume is asked again.
const LOCATED_FOR: std::time::Duration = std::time::Duration::from_secs(2);

/// A mirror as the gate finds it: its zone id and ledger id, the tenant its coordinator listed
/// the zone under, and that coordinator.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    zone_id: ZoneId,
    ledger_id: LedgerId,
    tenant: Tenant,
    authority: Option<HostId>,
}

type Located = std::collections::HashMap<(String, Tenant, String), (std::time::Instant, Found)>;

/// The mirror the store names, by ids or by names, remembered briefly once found: the decision
/// path reads the volume for the same names moments later, and a hot path must not walk the mirror
/// directory twice per request. Grants name ids, and the decision path refuses a mirror whose ids
/// are not the ones authorized, so a stale answer within the window costs a retry, never a widened
/// grant. A miss is never remembered: a ledger first served is found at once, not refused for the
/// rest of a window a lookup before it opened, and names nobody holds never fill the memo. The
/// directory walk runs outside the lock.
fn located(root: &Path, tenant: Tenant, zone: &str, ledger: &str) -> Option<Found> {
    located_at(root, tenant, zone, ledger, std::time::Instant::now())
}

/// [`located`] at the monotonic instant `now`, which a test holds.
fn located_at(
    root: &Path,
    tenant: Tenant,
    zone: &str,
    ledger: &str,
    now: std::time::Instant,
) -> Option<Found> {
    static LOCATED: std::sync::OnceLock<std::sync::Mutex<Located>> = std::sync::OnceLock::new();
    let memo = LOCATED.get_or_init(|| std::sync::Mutex::new(Located::new()));
    let key = (
        format!("{}\0{zone}", root.display()),
        tenant,
        ledger.to_owned(),
    );
    {
        let remembered = memo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((at, found)) = remembered.get(&key)
            && now.duration_since(*at) < LOCATED_FOR
        {
            return Some(found.clone());
        }
    }
    let found = store::find_in(root, Some(tenant), zone, ledger).map(|mirror| Found {
        zone_id: mirror.identity.zone_id,
        ledger_id: mirror.identity.ledger_id,
        tenant: mirror.identity.tenant,
        authority: mirror.identity.authority,
    })?;
    let mut remembered = memo
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if remembered.len() > 4096 {
        remembered.clear();
    }
    remembered.insert(key, (now, found.clone()));
    Some(found)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::authz::{
        ActorContext, AuthorizationDetail, Principal, Selector, TokenGrant,
    };
    use permguard_core::identifier::{LedgerId, ZoneId};
    use permguard_host::authz::PublicGrant;
    use std::sync::Arc;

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

    /// An id made of the first bytes of `text`.
    fn bytes_of(text: &str) -> [u8; 16] {
        let mut bytes = [0; 16];
        for (byte, letter) in bytes.iter_mut().zip(text.bytes()) {
            *byte = letter;
        }
        bytes
    }

    fn zone_id(text: &str) -> ZoneId {
        ZoneId::from_bytes(bytes_of(text))
    }

    fn ledger_id(text: &str) -> LedgerId {
        LedgerId::from_bytes(bytes_of(text))
    }

    /// The coordinator Host a test calls `name`.
    fn coordinator(name: &str) -> HostId {
        HostId::from_bytes(bytes_of(name))
    }

    /// Where the mirror of `zone_id`/`ledger_id` of `tenant` lives under `root`.
    fn at(root: &Path, tenant: Tenant, zone_id: ZoneId, ledger_id: LedgerId) -> std::path::PathBuf {
        permguard_mirror::layout::Mirror {
            tenant,
            zone_id,
            ledger_id,
        }
        .path(root)
    }

    fn mirror(root: &Path, zone: &str, ledger: &str) {
        let path = at(root, Tenant::Platform, zone_id(zone), ledger_id(ledger));
        std::fs::create_dir_all(&path).expect("created");
        store::record(
            &path,
            &store::Identity {
                tenant: permguard_core::identifier::Tenant::Platform,
                task: Some("00000000-0000-0000-0000-000000000000/local".to_owned()),
                authority: Some(AUTHORITY),
                zone_id: zone_id(zone),
                zone_name: zone.to_owned(),
                ledger_id: ledger_id(ledger),
                ledger_name: ledger.to_owned(),
                server: "host:11111111111111111111111111111111".to_owned(),
            },
        )
        .expect("recorded");
        // Its coordinator confirmed its fences in a round of this boot.
        confirmed(root, Vec::new());
    }

    /// An access token of the workload `name`, holding `operation` on `selector`.
    fn token(name: &str, operation: &str, selector: &str) -> Actor {
        token_of(
            &format!(
                "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/{name}"
            ),
            None,
            operation,
            selector,
        )
    }

    /// A token of `subject`, its `permguard_tenant` `tenant`, giving `operation` on `selector`.
    fn token_of(
        subject: &str,
        tenant: Option<permguard_core::authz::TenantClaim>,
        operation: &str,
        selector: &str,
    ) -> Actor {
        Actor::Authenticated(ActorContext::of_token(
            Principal::of_subject("https://authority.test", subject).expect("a principal"),
            TokenGrant {
                tenant,
                expires_at: u64::MAX,
                degraded: false,
                audience: "permguard".to_owned(),
                confirmation: permguard_core::authz::Confirmation::Key("jkt".to_owned()),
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

    /// The coordinator every mirror of these tests comes from.
    const AUTHORITY: HostId = HostId::from_bytes([0x11; 16]);

    /// `tenants.fence.ack_timeout`, its default.
    const TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

    fn evaluation_at(
        authorization: &Authorization,
        actor: &Actor,
        root: &Path,
        zone: Option<&str>,
        ledger: Option<&str>,
    ) -> Result<Option<(ZoneId, LedgerId)>, AccessDenial> {
        evaluation(
            authorization,
            actor,
            Some(root),
            TIMEOUT,
            Tenant::Platform,
            zone,
            ledger,
        )
    }

    #[cfg(feature = "event-evidence")]
    fn submission_at(
        authorization: &Authorization,
        actor: &Actor,
        root: &Path,
        zone: Option<&str>,
        ledger: Option<&str>,
    ) -> Result<Option<(ZoneId, LedgerId)>, AccessDenial> {
        submission(
            authorization,
            actor,
            Some(root),
            TIMEOUT,
            Tenant::Platform,
            zone,
            ledger,
        )
    }

    /// What [`located_at`] answers at the held instant `at`.
    fn located_ids(
        root: &Path,
        zone: &str,
        ledger: &str,
        at: std::time::Instant,
    ) -> Option<(ZoneId, LedgerId)> {
        located_at(root, Tenant::Platform, zone, ledger, at)
            .map(|found| (found.zone_id, found.ledger_id))
    }

    #[cfg(feature = "event-evidence")]
    fn decider(root: &Path) -> crate::authz::decide::Decider {
        crate::authz::decide::Decider::new(
            root.to_path_buf(),
            Arc::new(crate::authz::cache::Cache::new(8, 1024 * 1024)),
            permguard_core::Metrics::none(),
            None,
            1,
        )
    }

    /// What the coordinator `AUTHORITY` confirmed of its fences in a round of this boot just now.
    fn confirmed(root: &Path, fences: Vec<permguard_mirror::fences::HeldFence>) {
        permguard_mirror::fences::write(
            root,
            AUTHORITY,
            &permguard_mirror::fences::Held::confirmed(fences, permguard_core::time::unix_now()),
        )
        .expect("kept");
    }

    /// A mirror of `tenant` answering to `acme`/`main`, its ids made of `<tag>-zone`/`<tag>-ledger`.
    fn mirror_of(root: &Path, tenant: Tenant, tag: &str) {
        let path = at(
            root,
            tenant,
            zone_id(&format!("{tag}-zone")),
            ledger_id(&format!("{tag}-ledger")),
        );
        std::fs::create_dir_all(&path).expect("created");
        store::record(
            &path,
            &store::Identity {
                tenant,
                task: Some("00000000-0000-0000-0000-000000000000/local".to_owned()),
                authority: Some(AUTHORITY),
                zone_id: zone_id(&format!("{tag}-zone")),
                zone_name: "acme".to_owned(),
                ledger_id: ledger_id(&format!("{tag}-ledger")),
                ledger_name: "main".to_owned(),
                server: format!("host:{}", AUTHORITY.hex()),
            },
        )
        .expect("recorded");
    }

    /// CL CLI (`check`: `--tenant` beside `--zone`; `decision.evaluate` on
    /// `plane/data/tenant/<tenant>/profile/native/zone/<zone id>/*`), SEC-022, SEC-023: a decision
    /// request finds the zone it names among the mirrors of the tenant it names alone. Two tenants
    /// holding a zone of one name are told apart by the tenant, never contested; a grant on one
    /// tenant's ledger admits no request naming the other's.
    #[test]
    fn sec_022_a_decision_request_finds_its_zone_in_the_tenant_it_names() {
        let root = scratch("tenant-named");
        let theirs = Tenant::parse("2000000000000077").expect("a tenant");
        mirror_of(&root, Tenant::Platform, "app");
        mirror_of(&root, theirs, "their");
        confirmed(&root, Vec::new());
        let everywhere = Authorization::public_only(&[PublicGrant::new(
            &[operations::DECISION_EVALUATE],
            Selector::parse("plane/data/*").expect("a selector"),
        )]);
        let ask = |authorization: &Authorization, tenant: Tenant| {
            evaluation(
                authorization,
                &Actor::Anonymous,
                Some(&root),
                TIMEOUT,
                tenant,
                Some("acme"),
                Some("main"),
            )
        };
        assert_eq!(
            ask(&everywhere, Tenant::Platform).expect("authorized"),
            Some((zone_id("app-zone"), ledger_id("app-ledger")))
        );
        assert_eq!(
            ask(&everywhere, theirs).expect("authorized"),
            Some((zone_id("their-zone"), ledger_id("their-ledger")))
        );
        assert!(
            store::find(&root, "acme", "main").is_none(),
            "a route naming no tenant finds the names contested across tenants"
        );
        let on_application = Authorization::public_only(&[PublicGrant::new(
            &[operations::DECISION_EVALUATE],
            Selector::parse("plane/data/tenant/platform/profile/native/*").expect("a selector"),
        )]);
        assert!(ask(&on_application, Tenant::Platform).is_ok());
        // Refused, as a ledger the grant does not cover is: `401` to an anonymous caller.
        assert_eq!(
            ask(&on_application, theirs)
                .expect_err("another tenant's ledger")
                .http_status(),
            401
        );
        // A tenant that holds no such zone: one this plane does not hold, to that request.
        let none = Tenant::parse("2000000000000078").expect("a tenant");
        assert_eq!(ask(&everywhere, none).expect("a whole-plane grant"), None);
        assert!(ask(&on_application, none).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// D-WP41b-5, SEC-022, SEC-023: a submission names its tenant beside its zone, as a decision
    /// request does, and finds the zone among the mirrors of that tenant alone; `event.submit` on
    /// one tenant's ledger admits no submission naming the other's.
    #[cfg(feature = "event-evidence")]
    #[test]
    fn sec_022_a_submission_finds_its_zone_in_the_tenant_it_names() {
        let root = scratch("tenant-submitted");
        let theirs = Tenant::parse("2000000000000077").expect("a tenant");
        mirror_of(&root, Tenant::Platform, "app");
        mirror_of(&root, theirs, "their");
        confirmed(&root, Vec::new());
        let everywhere = Authorization::public_only(&[PublicGrant::new(
            &[operations::EVENT_SUBMIT],
            Selector::parse("plane/data/*").expect("a selector"),
        )]);
        let ask = |authorization: &Authorization, tenant: Tenant| {
            submission(
                authorization,
                &Actor::Anonymous,
                Some(&root),
                TIMEOUT,
                tenant,
                Some("acme"),
                Some("main"),
            )
        };
        assert_eq!(
            ask(&everywhere, Tenant::Platform).expect("authorized"),
            Some((zone_id("app-zone"), ledger_id("app-ledger")))
        );
        assert_eq!(
            ask(&everywhere, theirs).expect("authorized"),
            Some((zone_id("their-zone"), ledger_id("their-ledger")))
        );
        let on_application = Authorization::public_only(&[PublicGrant::new(
            &[operations::EVENT_SUBMIT],
            Selector::parse("plane/data/tenant/platform/profile/native/*").expect("a selector"),
        )]);
        assert!(ask(&on_application, Tenant::Platform).is_ok());
        assert_eq!(
            ask(&on_application, theirs)
                .expect_err("another tenant's ledger")
                .http_status(),
            401
        );
        let none = Tenant::parse("2000000000000078").expect("a tenant");
        assert_eq!(ask(&everywhere, none).expect("a whole-plane grant"), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The tenant a decision request names is read in its canonical form, `platform` when it
    /// names none (`named_tenant`, shared with the Control Plane's reads).
    #[test]
    fn a_decision_requests_tenant_is_read_in_its_canonical_form() {
        assert_eq!(
            permguard_core::identifier::named_tenant(None).expect("absent"),
            Tenant::Platform
        );
        assert_eq!(
            permguard_core::identifier::named_tenant(Some("")).expect("empty"),
            Tenant::Platform
        );
        assert_eq!(
            permguard_core::identifier::named_tenant(Some("platform")).expect("named"),
            Tenant::Platform
        );
        assert_eq!(
            permguard_core::identifier::named_tenant(Some("2000000000000077")).expect("named"),
            Tenant::parse("2000000000000077").expect("an Account ID")
        );
        for refused in [
            "Platform",
            "administration",
            "application",
            "tenant",
            "200000000000077",
            "0200000000000077",
            "0198f2aa-0000-7000-8000-000000000077",
        ] {
            let error =
                permguard_core::identifier::named_tenant(Some(refused)).expect_err("no tenant");
            assert_eq!(
                (error.code(), error.http_status()),
                (codes::common::INVALID_ARGUMENT, 400),
                "{refused}"
            );
        }
    }

    #[test]
    fn the_memo_remembers_a_name_briefly_and_keeps_roots_apart() {
        let root = scratch("memo");
        let other = scratch("memo-other");
        // The monotonic clock is held: however slow the machine, the window is the one asserted.
        let at = std::time::Instant::now();
        mirror(&root, "acme", "main");
        assert_eq!(
            located_ids(&root, "acme", "main", at),
            Some((zone_id("acme"), ledger_id("main")))
        );
        assert_eq!(
            located_ids(&other, "acme", "main", at),
            None,
            "another root, another answer"
        );
        // Within the window the volume is not asked again for a mirror found: one gone now is
        // still answered.
        std::fs::remove_dir_all(&root).expect("removed");
        assert_eq!(
            located_ids(&root, "acme", "main", at + LOCATED_FOR / 2),
            Some((zone_id("acme"), ledger_id("main")))
        );
        // Once the window has passed, the volume is asked again.
        assert_eq!(located_ids(&root, "acme", "main", at + LOCATED_FOR), None);
    }

    /// A miss is never remembered: a mirror that appears right after a lookup found nothing is
    /// found at once, within the window, as a ledger first served is.
    #[test]
    fn a_miss_is_not_remembered_and_a_mirror_that_appears_is_found_at_once() {
        let root = scratch("memo-miss");
        let at = std::time::Instant::now();
        assert_eq!(located_ids(&root, "acme", "main", at), None);
        mirror(&root, "acme", "main");
        assert_eq!(
            located_ids(&root, "acme", "main", at + LOCATED_FOR / 4),
            Some((zone_id("acme"), ledger_id("main")))
        );
    }

    /// A ledger first served is decided at once for a caller whose grant covers it by its ledger
    /// tree: the asks before its mirror arrived leave nothing that refuses the ask after it
    /// (`forbidden` for up to the memo's window, before). Before, the caller, covering every
    /// native resource of the tenant, is passed on to the decision path's `ledger_not_served`.
    #[test]
    fn a_ledger_scoped_caller_is_admitted_as_soon_as_the_ledger_is_first_served() {
        let root = scratch("first-served");
        confirmed(&root, Vec::new());
        let caller = token(
            "billing",
            operations::DECISION_EVALUATE,
            "plane/data/tenant/platform/profile/native/*",
        );
        let closed = Authorization::closed();
        let ask = || evaluation_at(&closed, &caller, &root, Some("acme"), Some("main"));
        assert_eq!(
            ask().expect("no ledger is served yet: not found, not forbidden"),
            None
        );
        mirror(&root, "acme", "main");
        assert_eq!(
            ask().expect("decided at once"),
            Some((zone_id("acme"), ledger_id("main")))
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    /// A miss is passed on to the decision path's `ledger_not_served` only for a caller covering
    /// every native resource of the tenant the call names, token or public grant alike; a caller
    /// scoped narrower, or to another tenant, gets the denial a served ledger outside its scope
    /// gets, byte for byte, so the answer tells it nothing of what this Plane serves.
    #[test]
    fn a_miss_is_not_found_only_for_a_caller_covering_the_tenants_native_resources() {
        let root = scratch("miss-native");
        mirror(&root, "billing", "main");
        let closed = Authorization::closed();
        let anonymous = Authorization::public_only(&[PublicGrant::new(
            &[operations::DECISION_EVALUATE],
            Selector::parse("plane/data/*").expect("a selector"),
        )]);
        let native = token(
            "admin",
            operations::DECISION_EVALUATE,
            "plane/data/tenant/platform/profile/native/*",
        );
        let unserved = |authorization: &Authorization, actor: &Actor| {
            evaluation_at(authorization, actor, &root, Some("acme"), Some("new"))
        };
        assert_eq!(
            unserved(&anonymous, &Actor::Anonymous).expect("anonymous: not found"),
            None
        );
        assert_eq!(
            unserved(&closed, &native).expect("the tenant's native resources: not found"),
            None
        );

        let zone = token(
            "billing",
            operations::DECISION_EVALUATE,
            &format!(
                "plane/data/tenant/platform/profile/native/zone/{}/*",
                zone_id("billing")
            ),
        );
        let missed = unserved(&closed, &zone).expect_err("one zone does not cover the miss");
        mirror(&root, "people", "main");
        let foreign = evaluation_at(&closed, &zone, &root, Some("people"), Some("main"))
            .expect_err("a served ledger outside the scope");
        assert_eq!(missed.code(), codes::common::FORBIDDEN);
        assert_eq!(missed, foreign, "the same denial, byte for byte");

        let theirs = Tenant::parse("2000000000000077").expect("a tenant");
        mirror_of(&root, theirs, "their");
        let in_theirs = |ledger: &str| {
            evaluation(
                &closed,
                &native,
                Some(&root),
                TIMEOUT,
                theirs,
                Some("acme"),
                Some(ledger),
            )
        };
        let unserved = in_theirs("new").expect_err("another tenant's resources are not covered");
        let served = in_theirs("main").expect_err("another tenant's served ledger");
        assert_eq!(unserved.code(), codes::common::FORBIDDEN);
        assert_eq!(unserved, served, "the same denial, byte for byte");
        let _ = std::fs::remove_dir_all(&root);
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
                let host = coordinator(authority);
                let path = at(
                    &root,
                    Tenant::Platform,
                    zone_id(&format!("{authority}-zone")),
                    ledger_id(&format!("{authority}-ledger")),
                );
                std::fs::create_dir_all(&path).expect("created");
                store::record(
                    &path,
                    &store::Identity {
                        tenant: permguard_core::identifier::Tenant::Platform,
                        task: Some(format!("m/{authority}")),
                        authority: Some(host),
                        zone_id: zone_id(&format!("{authority}-zone")),
                        zone_name: "acme".to_owned(),
                        ledger_id: ledger_id(&format!("{authority}-ledger")),
                        ledger_name: "main".to_owned(),
                        server: format!("host:{}", host.hex()),
                    },
                )
                .expect("recorded");
                permguard_mirror::fences::write(
                    &root,
                    host,
                    &permguard_mirror::fences::Held::confirmed(
                        Vec::new(),
                        permguard_core::time::unix_now(),
                    ),
                )
                .expect("kept");
            }
            store::assign_aliases(
                &root,
                alias
                    .map(|authority| store::Alias {
                        zone: "acme".to_owned(),
                        ledger: "main".to_owned(),
                        authority: coordinator(authority),
                    })
                    .into_iter()
                    .collect(),
            );
            root
        };
        let on_b = Authorization::public_only(&[PublicGrant::new(
            &[operations::DECISION_EVALUATE],
            Selector::parse(&format!(
                "plane/data/tenant/platform/profile/native/zone/{}/ledger/{}",
                zone_id("b-zone"),
                ledger_id("b-ledger")
            ))
            .expect("a selector"),
        )]);
        let ask =
            |root: &Path| evaluation_at(&on_b, &Actor::Anonymous, root, Some("acme"), Some("main"));

        assert_eq!(
            located_ids(
                &held("alias-none", None),
                "acme",
                "main",
                std::time::Instant::now()
            ),
            None,
            "contested"
        );
        assert_eq!(
            ask(&held("alias-b", Some("b"))).expect("admitted"),
            Some((zone_id("b-zone"), ledger_id("b-ledger")))
        );
        assert!(
            ask(&held("alias-a", Some("a"))).is_err(),
            "the grant on the other authority's ledger admits nothing"
        );
    }

    /// Routes unchanged, Data has a tenant: the call's resource is the ledger the request names, by
    /// the ids of the mirror that answers to it, under the tenant its coordinator listed the zone
    /// under, in the native form; a grant on another ledger or of another tenant refuses it, and
    /// ids no mirror answers to are out of scope unless the grant covers the whole plane or every
    /// native resource of the tenant.
    #[test]
    fn sec_048_a_call_is_authorized_under_its_mirrors_tenant_and_ids() {
        const ZONE: &str = "0198f2aa-0000-7000-8000-000000000010";
        const LEDGER: &str = "0198f2aa-0000-7000-8000-000000000020";
        let zone = ZoneId::parse(ZONE).expect("a zone's id");
        let ledger = LedgerId::parse(LEDGER).expect("a ledger's id");
        let tenant = Tenant::parse("2000000000000170").expect("a tenant");
        let root = scratch("ids");
        let path = at(&root, tenant, zone, ledger);
        std::fs::create_dir_all(&path).expect("created");
        store::record(
            &path,
            &store::Identity {
                tenant,
                task: Some("00000000-0000-0000-0000-000000000000/local".to_owned()),
                authority: Some(AUTHORITY),
                zone_id: zone,
                zone_name: "payroll".to_owned(),
                ledger_id: ledger,
                ledger_name: "main".to_owned(),
                server: format!("host:{}", AUTHORITY.hex()),
            },
        )
        .expect("recorded");
        confirmed(&root, Vec::new());
        let closed = Authorization::closed();
        // The request names the zone's tenant, as `check --tenant` does.
        let ask_in = |named: Tenant, selector: &str, zone: &str| {
            evaluation(
                &closed,
                &token("billing", operations::DECISION_EVALUATE, selector),
                Some(&root),
                TIMEOUT,
                named,
                Some(zone),
                Some(LEDGER),
            )
        };
        let ask = |selector: &str, zone: &str| ask_in(tenant, selector, zone);
        // Named under `platform`, the zone is one this plane does not hold, even to a grant
        // on its ids there.
        assert_eq!(
            ask_in(
                Tenant::Platform,
                &format!("plane/data/tenant/platform/profile/native/zone/{ZONE}/ledger/{LEDGER}"),
                ZONE
            )
            .expect_err("not held in application")
            .http_status(),
            403
        );
        assert_eq!(
            ledger_resource(tenant, zone, ledger).to_string(),
            format!("plane/data/tenant/{tenant}/profile/native/zone/{ZONE}/ledger/{LEDGER}")
        );
        assert_eq!(
            ask(
                &format!("plane/data/tenant/{tenant}/profile/native/zone/{ZONE}/ledger/{LEDGER}"),
                ZONE
            )
            .expect("the ledger named"),
            Some((zone, ledger))
        );
        for elsewhere in [
            format!(
                "plane/data/tenant/{tenant}/profile/native/zone/{ZONE}/ledger/0198f2aa-0000-7000-8000-000000000021"
            ),
            // `platform`'s grant on these very ids: another tenant's zone.
            format!("plane/data/tenant/platform/profile/native/zone/{ZONE}/ledger/{LEDGER}"),
        ] {
            assert_eq!(
                ask(&elsewhere, ZONE).expect_err(&elsewhere).http_status(),
                403,
                "{elsewhere}"
            );
        }
        // Ids no mirror answers to: the same refusal as another's ledger, unless the whole plane or
        // the tenant's native resources.
        let unknown = "0198f2aa-0000-7000-8000-0000000000ff";
        assert_eq!(
            ask(
                &format!("plane/data/tenant/{tenant}/profile/native/zone/{ZONE}/*"),
                unknown
            )
            .expect_err("out of scope")
            .http_status(),
            403
        );
        for covering in [
            format!("plane/data/tenant/{tenant}/profile/native/*"),
            "plane/data/*".to_owned(),
        ] {
            assert_eq!(
                ask(&covering, unknown).expect("its own not found"),
                None,
                "{covering}"
            );
        }
    }

    /// SEC-038, SEC-066: a Data Plane serves a tenant's zones only as the fence it holds of their
    /// coordinator serves the call, whatever the token's selector covers and whoever holds it, the
    /// tenant's own workload included; back from an absence,
    /// with no fence confirmed by a round of this boot, it serves none of them.
    #[test]
    fn sec_038_a_data_plane_serves_a_fenced_tenant_only_as_its_fence_serves() {
        let root = scratch("fenced");
        mirror(&root, "acme", "main");
        let everywhere = token("billing", operations::DECISION_EVALUATE, "plane/data/*");
        let closed = Authorization::closed();
        let ask = || evaluation_at(&closed, &everywhere, &root, Some("acme"), Some("main"));
        assert!(ask().is_ok(), "open");
        confirmed(
            &root,
            vec![permguard_mirror::fences::HeldFence {
                tenant: Tenant::Platform,
                state: permguard_core::fence::FenceState::Suspended,
                generation: 1,
            }],
        );
        let refused = ask().expect_err("suspended");
        assert_eq!(
            (refused.code(), refused.http_status()),
            (permguard_core::codes::iam::TENANT_FENCED, 403)
        );
        // SEC-066: the tenant's own workload is stopped as everyone else is.
        let workload = token_of(
            "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/billing",
            Some(permguard_core::authz::TenantClaim {
                id: Tenant::Platform,
                r#type: permguard_core::identifier::TenantType::Application,
            }),
            operations::DECISION_EVALUATE,
            "plane/data/tenant/platform/*",
        );
        let refused = evaluation_at(&closed, &workload, &root, Some("acme"), Some("main"))
            .expect_err("its tenant suspended");
        assert_eq!(
            (refused.code(), refused.http_status()),
            (permguard_core::codes::iam::TENANT_FENCED, 403)
        );
        // A round of an earlier boot confirms nothing: the plane is back from an absence.
        permguard_mirror::fences::write(
            &root,
            AUTHORITY,
            &permguard_mirror::fences::Held {
                boot: "an-earlier-boot".to_owned(),
                ..permguard_mirror::fences::Held::confirmed(
                    Vec::new(),
                    permguard_core::time::unix_now(),
                )
            },
        )
        .expect("kept");
        assert_eq!(ask().expect_err("absent").http_status(), 503);
    }

    /// SEC-038, the bound of a partitioned Data Plane: cut off from its coordinator, no round
    /// succeeds; it keeps serving the tenant's zones under the fences it holds however late its
    /// rounds, past `tenants.fence.ack_timeout`, and refuses every call on them, `ledger_expired`,
    /// once its mirrors pass `dataPlane.mirrors.expire_after`; never `503` because a round is
    /// late.
    #[test]
    fn sec_038_a_partitioned_data_plane_serves_until_its_mirrors_expire() {
        let root = scratch("partitioned");
        mirror(&root, "acme", "main");
        let path = at(&root, Tenant::Platform, zone_id("acme"), ledger_id("main"));
        let ids = (zone_id("acme"), ledger_id("main"));
        let hour = std::time::Duration::from_secs(3_600);
        let an_hour_ago = std::time::SystemTime::now() - hour;
        // The last round that succeeded, an hour ago: fences and mirrors confirmed then.
        permguard_mirror::fences::write(
            &root,
            AUTHORITY,
            &permguard_mirror::fences::Held::confirmed(
                Vec::new(),
                permguard_core::time::unix_now() - hour.as_secs(),
            ),
        )
        .expect("kept");
        store::touch_synced(&path, an_hour_ago);
        let everywhere = token("billing", operations::DECISION_EVALUATE, "plane/data/*");
        let closed = Authorization::closed();
        assert!(
            TIMEOUT < hour,
            "the last round is past tenants.fence.ack_timeout"
        );
        assert_eq!(
            evaluation_at(&closed, &everywhere, &root, Some("acme"), Some("main"))
                .expect("served under the fences it holds"),
            Some(ids)
        );
        assert!(
            unexpired(Some(&root), Tenant::Platform, &ids, Some(2 * hour)).is_ok(),
            "within expire_after"
        );
        let refused = unexpired(Some(&root), Tenant::Platform, &ids, Some(hour / 2))
            .expect_err("past expire_after");
        assert_eq!(
            (refused.code(), refused.http_status()),
            (permguard_core::codes::pdp_native::LEDGER_EXPIRED, 503)
        );
    }

    /// SEC-012: no call is served on a mirror whose freshness cannot be dated: with no `SYNCED`
    /// marker it is taken as past `expire_after`, never as unbounded.
    #[test]
    fn sec_012_a_mirror_whose_freshness_cannot_be_dated_is_expired() {
        let root = scratch("undated");
        mirror(&root, "acme", "main");
        let ids = (zone_id("acme"), ledger_id("main"));
        let bound = Some(std::time::Duration::from_secs(86_400));
        let refused = unexpired(Some(&root), Tenant::Platform, &ids, bound).expect_err("no marker");
        assert_eq!(
            refused.code(),
            permguard_core::codes::pdp_native::LEDGER_EXPIRED
        );
        assert!(
            unexpired(Some(&root), Tenant::Platform, &ids, None).is_ok(),
            "no bound set: nothing to date"
        );
        let path = at(&root, Tenant::Platform, zone_id("acme"), ledger_id("main"));
        store::touch_synced(&path, std::time::SystemTime::now());
        assert!(
            unexpired(Some(&root), Tenant::Platform, &ids, bound).is_ok(),
            "dated now"
        );
    }

    /// SEC-038: past `expire_after` every call that reads the zone's mirrors or keys is refused
    /// `ledger_expired`, not only a decision; a mirror's age counts from the start of the round that
    /// confirmed it.
    #[test]
    fn sec_038_past_expire_after_every_call_on_the_zone_is_refused() {
        let root = scratch("expired");
        mirror(&root, "acme", "main");
        let path = at(&root, Tenant::Platform, zone_id("acme"), ledger_id("main"));
        let ids = (zone_id("acme"), ledger_id("main"));
        let bound = Some(std::time::Duration::from_secs(60));
        let started = std::time::SystemTime::now() - std::time::Duration::from_secs(30);
        store::touch_synced(&path, started);
        assert!(
            unexpired(Some(&root), Tenant::Platform, &ids, bound).is_ok(),
            "30s old, within 60s"
        );
        // The answer came late, the round started long ago: its age is the round's.
        let long_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(120);
        store::touch_synced(&path, long_ago);
        let refused = unexpired(Some(&root), Tenant::Platform, &ids, bound).expect_err("expired");
        assert_eq!(
            refused.code(),
            permguard_core::codes::pdp_native::LEDGER_EXPIRED
        );
        assert!(
            unexpired(Some(&root), Tenant::Platform, &ids, None).is_ok(),
            "no bound set"
        );
    }

    #[test]
    fn f21_nobody_is_401_and_a_public_grant_on_the_exact_ledger_admits_anonymous() {
        let root = scratch("f21");
        mirror(&root, "acme", "main");
        let closed = Authorization::closed();
        let denied = evaluation_at(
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
            Selector::parse(&format!(
                "plane/data/tenant/platform/profile/native/zone/{}/ledger/{}",
                zone_id("acme"),
                ledger_id("main")
            ))
            .expect("a selector"),
        )]);
        assert!(
            evaluation_at(
                &public,
                &Actor::Anonymous,
                &root,
                Some("acme"),
                Some("main")
            )
            .is_ok()
        );
        assert!(
            evaluation_at(
                &public,
                &Actor::Anonymous,
                &root,
                Some(&zone_id("acme").to_string()),
                Some(&ledger_id("main").to_string())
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
            &format!(
                "plane/data/tenant/platform/profile/native/zone/{}/ledger/{}",
                zone_id("acme"),
                ledger_id("main")
            ),
        );
        let denied = submission_at(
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
            &format!(
                "plane/data/tenant/platform/profile/native/zone/{}/ledger/{}",
                zone_id("acme"),
                ledger_id("main")
            ),
        );
        assert_eq!(
            submission_at(
                &submitting,
                &Actor::Anonymous,
                &root,
                Some("acme"),
                Some("main")
            )
            .expect("admitted"),
            Some((zone_id("acme"), ledger_id("main")))
        );
        assert!(
            evaluation_at(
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
            submission_at(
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
        let (source, authorized) = crate::temporal::gate(
            &submitting,
            &Actor::Anonymous,
            &decider(&root),
            Tenant::Platform,
            &request,
        )
        .expect("admitted");
        assert_eq!(source, "anonymous");
        assert_eq!(authorized, Some((zone_id("acme"), ledger_id("main"))));
        let permissive = Authorization::permissive();
        let sensor = token("sensor", operations::EVENT_SUBMIT, "plane/data/*");
        let (source, _) = crate::temporal::gate(
            &permissive,
            &sensor,
            &decider(&root),
            Tenant::Platform,
            &request,
        )
        .expect("admitted");
        assert_eq!(
            source,
            "permguard://cluster.local/global/local-region/platform/identity-pool/default/workload/sensor",
            "the principal, never the caller's word"
        );
        assert!(
            crate::temporal::gate(
                &permissive,
                &Actor::Unmapped {
                    reason: "test".to_owned()
                },
                &decider(&root),
                Tenant::Platform,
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
            &format!(
                "plane/data/tenant/platform/profile/native/zone/{}/*",
                zone_id("billing")
            ),
        );
        assert!(
            evaluation_at(
                &authorization,
                &billing,
                &root,
                Some("billing"),
                Some("main")
            )
            .is_ok()
        );
        let foreign = evaluation_at(
            &authorization,
            &billing,
            &root,
            Some("people"),
            Some("main"),
        )
        .expect_err("F-22: billing cannot read people");
        assert_eq!(foreign.http_status(), 403);
        let unknown = evaluation_at(
            &authorization,
            &billing,
            &root,
            Some("nobody"),
            Some("main"),
        )
        .expect_err("an unknown name is not disclosed");
        assert_eq!(unknown, foreign, "the same denial, byte for byte");
        let stranger = evaluation_at(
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
