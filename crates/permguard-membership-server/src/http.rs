// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The REST half: each route one call into the facade of the memberships, in the store pool of its
//! listener.

use std::sync::Arc;

use axum::extract::{Path, RawQuery, State};
use axum::response::Response;
use permguard_core::authz::operations;
use permguard_host_core::operations::host::VerifyIdentity;
use permguard_host_core::operations::membership::{
    AppraiseMember, ApproveMember, ChangeGrant, ChangeMember, ChangeMemberRecord, CreateGrant,
    PlanMemberRevoke, ReleaseControl, ReplaceControl, RunMemberRevoke, SyncMembership,
    VerifyMember,
};
use permguard_server::host_api::http::{
    Closed, awaited, awaited_on, blocking_on, read_query, refuse_query,
};
use permguard_server::plane::Routes;
use permguard_server::plane::routes::{get, post};
use permguard_transport::{ActorOf, Idempotent};

use crate::ServedMemberships;

/// The REST routes of the memberships.
pub(crate) fn routes(served: &ServedMemberships) -> Routes {
    Routes::new()
        .route("/host/v1/identity/verify", post(verify_identity))
        .route("/host/v1/sessions/hello", post(session_over_rest))
        .route("/host/v1/sessions/prove", post(session_over_rest))
        .route("/host/v1/members", get(list_members))
        .route(
            "/host/v1/members/grants",
            get(list_grants).post(create_grant),
        )
        .route("/host/v1/members/grants/{id}", get(get_grant))
        .route("/host/v1/members/grants/{id}/suspend", post(suspend_grant))
        .route("/host/v1/members/grants/{id}/resume", post(resume_grant))
        .route("/host/v1/members/grants/{id}/revoke", post(revoke_grant))
        .route("/host/v1/members/enroll", post(enroll_over_rest))
        .route("/host/v1/members/{id}", get(get_member))
        .route("/host/v1/members/{id}/verify", post(verify_member))
        .route("/host/v1/members/{id}/approve", post(approve_member))
        .route("/host/v1/members/{id}/reject", post(reject_member))
        .route("/host/v1/members/{id}/suspend", post(suspend_member))
        .route("/host/v1/members/{id}/resume", post(resume_member))
        .route("/host/v1/members/{id}/fence", post(fence_member))
        .route("/host/v1/imports/gaps/accept", post(accept_import_gaps))
        .route("/host/v1/members/{id}/record", post(change_member_record))
        .route("/host/v1/members/{id}/appraise", post(appraise_member))
        .route("/host/v1/members/{id}/sessions", get(member_sessions))
        .route(
            "/host/v1/tasks/{task}/session",
            post(task_session_over_rest),
        )
        .route(
            "/host/v1/members/{id}/revoke/plan",
            post(plan_member_revoke),
        )
        .route("/host/v1/members/{id}/revoke/run", post(run_member_revoke))
        .route(
            "/host/v1/memberships/control/replace",
            post(replace_control),
        )
        .route(
            "/host/v1/memberships/control/release",
            post(release_control),
        )
        .route("/host/v1/memberships/{id}/sync", post(sync_membership))
        .with_state(served.clone())
}

/// Peer sessions are never separate requests: refused whoever asks, before any body is read
/// (WP-2.3).
async fn session_over_rest(State(served): State<ServedMemberships>) -> Response {
    served.host.refuse(&served.memberships.session_over_rest())
}

async fn verify_identity(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Closed(verify): Closed<VerifyIdentity>,
) -> Response {
    awaited(&served.host, move |api| async move {
        api.verify_identity(&actor, verify).await
    })
    .await
}

async fn list_members(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let ([status, page_size, page_token], malformed) =
        read_query(query.as_deref(), ["status", "page_size", "page_token"]);
    let Ok(page_size) = page_size.as_deref().map(str::parse::<usize>).transpose() else {
        return refuse_query(
            &served.host,
            &actor,
            &[operations::MEMBERSHIP_READ],
            None,
            "`page_size` is a number",
        );
    };
    if let Some(malformed) = malformed {
        return refuse_query(
            &served.host,
            &actor,
            &[operations::MEMBERSHIP_READ],
            None,
            &malformed,
        );
    }
    blocking_on(&served.host, &served.memberships, move |api| {
        api.members(&actor, status.as_deref(), page_size, page_token.as_deref())
    })
    .await
}

async fn get_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
) -> Response {
    blocking_on(&served.host, &served.memberships, move |api| {
        api.member(&actor, &id)
    })
    .await
}

async fn verify_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut verify): Closed<VerifyMember>,
) -> Response {
    verify.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.verify_member(&actor, &id, verify).await
    })
    .await
}

async fn approve_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut approve): Closed<ApproveMember>,
) -> Response {
    approve.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.approve_member(&actor, &id, approve).await
    })
    .await
}

async fn reject_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut change): Closed<ChangeMember>,
) -> Response {
    change.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.reject_member(&actor, &id, change).await
    })
    .await
}

async fn suspend_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut change): Closed<ChangeMember>,
) -> Response {
    change.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.suspend_member(&actor, &id, change).await
    })
    .await
}

async fn resume_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut change): Closed<ChangeMember>,
) -> Response {
    change.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.resume_member(&actor, &id, change).await
    })
    .await
}

async fn fence_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut change): Closed<ChangeMember>,
) -> Response {
    change.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.fence_member(&actor, &id, change).await
    })
    .await
}

async fn accept_import_gaps(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    Closed(mut accept): Closed<permguard_host_core::operations::membership::AcceptImportGaps>,
) -> Response {
    accept.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.accept_import_gaps(&actor, accept).await
    })
    .await
}

async fn change_member_record(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut change): Closed<ChangeMemberRecord>,
) -> Response {
    change.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.change_member_record(&actor, &id, change).await
    })
    .await
}

async fn appraise_member(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut appraise): Closed<AppraiseMember>,
) -> Response {
    appraise.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.appraise_member(&actor, &id, appraise).await
    })
    .await
}

async fn member_sessions(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
) -> Response {
    blocking_on(&served.host, &served.memberships, move |api| {
        api.member_sessions(&actor, &id)
    })
    .await
}

async fn plan_member_revoke(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut plan): Closed<PlanMemberRevoke>,
) -> Response {
    plan.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.plan_member_revoke(&actor, &id, plan).await
    })
    .await
}

async fn run_member_revoke(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut run): Closed<RunMemberRevoke>,
) -> Response {
    run.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.run_member_revoke(&actor, &id, run).await
    })
    .await
}

async fn replace_control(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    Closed(mut replace): Closed<ReplaceControl>,
) -> Response {
    replace.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.replace_control(&actor, replace).await
    })
    .await
}

async fn release_control(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    Closed(mut release): Closed<ReleaseControl>,
) -> Response {
    release.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.release_control(&actor, release).await
    })
    .await
}

async fn sync_membership(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(mut sync): Closed<SyncMembership>,
) -> Response {
    sync.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.sync_membership(&actor, &id, sync).await
    })
    .await
}

async fn list_grants(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    RawQuery(query): RawQuery,
) -> Response {
    let ([status, page_size, page_token], malformed) =
        read_query(query.as_deref(), ["status", "page_size", "page_token"]);
    let page_size = match page_size.as_deref().map(str::parse::<usize>).transpose() {
        Ok(size) => size,
        Err(_) => {
            return refuse_query(
                &served.host,
                &actor,
                &[operations::MEMBERSHIP_READ],
                None,
                "`page_size` is a number",
            );
        }
    };
    if let Some(malformed) = malformed {
        return refuse_query(
            &served.host,
            &actor,
            &[operations::MEMBERSHIP_READ],
            None,
            &malformed,
        );
    }
    blocking_on(&served.host, &served.memberships, move |api| {
        api.grants(&actor, status.as_deref(), page_size, page_token.as_deref())
    })
    .await
}

async fn create_grant(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Idempotent(idempotency): Idempotent,
    Closed(mut create): Closed<CreateGrant>,
) -> Response {
    create.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.create_grant(&actor, create).await
    })
    .await
}

async fn get_grant(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
) -> Response {
    blocking_on(&served.host, &served.memberships, move |api| {
        api.grant(&actor, &id)
    })
    .await
}

async fn change_grant(
    served: ServedMemberships,
    actor: Arc<permguard_core::authz::Actor>,
    id: String,
    change: permguard_host::membership::grants::GrantChange,
    idempotency: permguard_core::idempotency::Idempotency,
    mut request: ChangeGrant,
) -> Response {
    request.idempotency = idempotency;
    awaited_on(&served.host, &served.memberships, move |api| async move {
        api.change_grant(&actor, &id, change, request).await
    })
    .await
}

async fn suspend_grant(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(request): Closed<ChangeGrant>,
) -> Response {
    use permguard_host::membership::grants::GrantChange;
    change_grant(
        served,
        actor,
        id,
        GrantChange::Suspend,
        idempotency,
        request,
    )
    .await
}

async fn resume_grant(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(request): Closed<ChangeGrant>,
) -> Response {
    use permguard_host::membership::grants::GrantChange;
    change_grant(served, actor, id, GrantChange::Resume, idempotency, request).await
}

async fn revoke_grant(
    State(served): State<ServedMemberships>,
    ActorOf(actor): ActorOf,
    Path(id): Path<String>,
    Idempotent(idempotency): Idempotent,
    Closed(request): Closed<ChangeGrant>,
) -> Response {
    use permguard_host::membership::grants::GrantChange;
    change_grant(served, actor, id, GrantChange::Revoke, idempotency, request).await
}

/// An enrollment is never a request of its own: refused whoever asks, before any body is read.
async fn enroll_over_rest(State(served): State<ServedMemberships>) -> Response {
    served.host.refuse(&served.memberships.enroll_over_rest())
}

async fn task_session_over_rest(State(served): State<ServedMemberships>) -> Response {
    served
        .host
        .refuse(&served.memberships.task_session_over_rest())
}
