// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use std::sync::Arc;

use super::*;
use crate::api::plans::ApprovePlan;
use crate::api::testing::{Recording, actor, admin, grant_to, reopen_with, scratch};
use crate::authz::authority::DEFAULT_AUDIENCE;
use crate::keys::ring::HOST_OPERATIONS;

const SECOND: &str = "permguard://localhost/global/local/authority-plane/tenants/administration/service-account/second";
const FIRST: &str = "sha256:1111111111111111111111111111111111111111111111111111111111111111";
const OTHER: &str = "sha256:2222222222222222222222222222222222222222222222222222222222222222";

fn code(refusal: &Refusal) -> &str {
    refusal.error().expect("a domain refusal").code()
}

/// A facade holding a trust of the Authority Plane, its audit trail recorded in the answer.
fn facade(tag: &str, regulated: bool) -> (HostApi, Arc<AuthorityTrust>, Arc<Recording>) {
    let trail = Arc::new(Recording::default());
    let (api, _, volume) = reopen_with(&scratch(tag), vec![HOST_OPERATIONS], Arc::clone(&trail));
    std::mem::forget(volume);
    let trust = Arc::new(AuthorityTrust::in_memory(
        Some("https://ap.acme.com:8443"),
        DEFAULT_AUDIENCE,
    ));
    let mut api = api.with_authority(Arc::clone(&trust));
    if regulated {
        api.assurance.profile = "regulated".to_owned();
    }
    (api, trust, trail)
}

fn plan(identity: &str, key: &str) -> PlanAuthorityTrust {
    PlanAuthorityTrust {
        idempotency: Idempotency::keyed(key.to_owned()),
        identity: identity.to_owned(),
        reason: "the Authority Plane was installed again".to_owned(),
    }
}

fn run(receipt: &str, key: &str) -> RunAuthorityTrust {
    RunAuthorityTrust {
        idempotency: Idempotency::keyed(key.to_owned()),
        receipt: receipt.to_owned(),
    }
}

/// SEC-013, `host authority trust` (`req1-iam-community.md` Who the server is, Another Host
/// identity of the Authority Plane): an operator holding `identity.admin` on the Host gives, or
/// confirms, the Host identity the Host trusts, planned then run, both recorded in the Host's
/// trail; a caller without it, a fingerprint that is none, the one trusted already, and a plan
/// made against another identity than the one trusted at its run are refused.
#[tokio::test]
async fn sec_013_host_authority_trust_confirms_a_host_identity_under_identity_admin() {
    let (api, trust, trail) = facade("authority-trust", false);
    grant_to(SECOND, &[operations::IDENTITY_READ], "host/*");
    assert!(matches!(
        api.plan_authority_trust(&actor(SECOND), plan(FIRST, "p0"))
            .await,
        Err(Refusal::Denied(_))
    ));
    let refused = api
        .plan_authority_trust(&admin(), plan("sha256:nothex", "p1"))
        .await
        .expect_err("no fingerprint");
    assert_eq!(code(&refused), codes::common::INVALID_ARGUMENT);

    // Given before the first contact: no approval needed outside dual control.
    let planned = api
        .plan_authority_trust(&admin(), plan(FIRST, "p2"))
        .await
        .expect("planned");
    assert_eq!(planned.approvals_required, 0);
    let trusted = api
        .run_authority_trust(&admin(), run(&planned.receipt, "r2"))
        .await
        .expect("run");
    assert_eq!((trusted.identity.as_str(), trusted.previous), (FIRST, None));
    assert_eq!(trust.identity().as_deref(), Some(FIRST));
    let refused = api
        .plan_authority_trust(&admin(), plan(FIRST, "p3"))
        .await
        .expect_err("trusted already");
    assert_eq!(code(&refused), codes::common::CONFLICT);

    // A plan made while FIRST was trusted, run once another identity is: refused.
    let stale = api
        .plan_authority_trust(&admin(), plan(OTHER, "p4"))
        .await
        .expect("planned");
    trust
        .trust_identity("sha256:3333333333333333333333333333333333333333333333333333333333333333")
        .expect("trusted meanwhile");
    let refused = api
        .run_authority_trust(&admin(), run(&stale.receipt, "r4"))
        .await
        .expect_err("another identity than the plan's");
    assert_eq!(code(&refused), codes::host::REVISION_MISMATCH);

    let recorded: Vec<String> = trail
        .events
        .lock()
        .expect("the trail")
        .iter()
        .map(|(action, ..)| action.clone())
        .collect();
    assert!(
        recorded
            .iter()
            .any(|action| action == AUDIT_AUTHORITY_TRUST_PLANNED),
        "{recorded:?}"
    );
    assert!(
        recorded
            .iter()
            .any(|action| action == AUDIT_AUTHORITY_TRUSTED),
        "{recorded:?}"
    );
}

/// Under `regulated` (`operations.dual_control`), a confirmation runs only once a principal other
/// than its planner, holding `identity.admin`, approved it.
#[tokio::test]
async fn under_dual_control_a_confirmation_runs_once_another_operator_approved_it() {
    let (api, trust, _) = facade("authority-trust-dual", true);
    let planned = api
        .plan_authority_trust(&admin(), plan(OTHER, "p"))
        .await
        .expect("planned");
    assert_eq!(planned.approvals_required, 1);
    let refused = api
        .run_authority_trust(&admin(), run(&planned.receipt, "r0"))
        .await
        .expect_err("not approved");
    assert_eq!(code(&refused), codes::host::PLAN_APPROVALS_MISSING);
    assert_eq!(trust.identity(), None);
    grant_to(SECOND, &[operations::IDENTITY_ADMIN], "host/*");
    api.approve_plan(
        &actor(SECOND),
        &planned.plan_id,
        ApprovePlan {
            idempotency: Idempotency::keyed("a".to_owned()),
        },
    )
    .await
    .expect("approved by another operator");
    api.run_authority_trust(&admin(), run(&planned.receipt, "r1"))
        .await
        .expect("run");
    assert_eq!(trust.identity().as_deref(), Some(OTHER));
}

/// `host authority trust` is a registered security mutation type: its record, the fingerprint,
/// replays whole, and anything else is a gap.
#[test]
fn host_authority_trust_is_a_registered_security_mutation() {
    let mut registry = permguard_core::security::MutationRegistry::default();
    register(&mut registry).expect("registered");
    assert_eq!(
        registry
            .decode(TRUSTED, 1, FIRST.as_bytes())
            .expect("replayed"),
        Trusted {
            identity: FIRST.to_owned()
        }
    );
    assert!(registry.decode(TRUSTED, 1, b"sha256:nothex").is_err());
    assert!(registry.decode(TRUSTED, 2, FIRST.as_bytes()).is_err());
}
