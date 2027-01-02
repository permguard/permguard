// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host's phases make of its memberships, which are a part of another crate: what each
//! Plane is handed of them, what none reaches, and the passes that keep them.

#![allow(clippy::expect_used)]

use permguard_core::config::{
    SETTING_EVENTS_PULL_MAX_STALENESS, SETTING_EVENTS_PULL_MODE, SETTING_MIRRORS_ENABLED,
};
use permguard_core::keys::KeyManager;
use permguard_core::planes::settings::{CONTROL_CREDENTIAL, DATA_CREDENTIAL};
use permguard_core::{PlaneContext, ServerContext};
use permguard_host::api::HostApi;
use permguard_host::api::members::MembershipsApi;
use permguard_host::audit::ship::ShippedState;
use permguard_host::composition::{
    ArrivalsRelayed, CONTROL_ATTEST, Declaration, Registration, RingCustody, RingId,
};
use permguard_host::jobs::Jobs;
use permguard_host::keys::ring::statement_of;
use permguard_host::membership::contracts::POLICY_MIRROR;
use permguard_host::membership::registrations::RegistrationSlot;
use permguard_host::membership::store::SharedMembers;
use permguard_host::membership::task::SharedSessions;
use permguard_host::registration::store::SharedRegistrations;
use permguard_host::secrets::SharedSecrets;
use permguard_host::tasks::contracts::ContractRole;
use permguard_host::tasks::local::LOCAL_TASK;
use permguard_host::tasks::watch::Relayed;
use permguard_host_core::statement::keys_digest;

use super::super::Composition;
use super::TestHost;
use crate::drain::DrivenParts;

fn control() -> Declaration {
    coordinating(Declaration::new("control"))
}

/// `declaration` with what a Control Plane that serves its mirrors declares.
fn coordinating(declaration: Declaration) -> Declaration {
    declaration
        .keeps_ring(CONTROL_ATTEST, RingCustody::Default)
        .receives_runs()
        .fences_tenants()
        .learns_revoked_hosts()
        .coordinates_registrations()
        .provides_task(POLICY_MIRROR.signed_under(CONTROL_ATTEST))
}

fn data() -> Declaration {
    Declaration::new("data").task(&POLICY_MIRROR, ContractRole::Consumer)
}

/// Each Data Plane of a list mirrors the Control Plane beside it when its own entry asks for
/// mirrors, whatever the configuration of the process, which holds no entry's settings.
#[tokio::test]
async fn each_data_plane_of_a_list_mirrors_the_control_plane_beside_it_by_its_entry() {
    let host = TestHost::new("composed-mirrors");
    host.administered();
    host.signing();
    let composition = host
        .composition()
        .with_keys_factory(permguard_offline::factories::key_manager_for)
        .with_declared_settings(CONTROL_CREDENTIAL.settings())
        .with_declared_settings(DATA_CREDENTIAL.settings())
        .with_declared_settings([SETTING_MIRRORS_ENABLED])
        .with_plane_declaration(|_| Some(("control", true, control())))
        .with_plane_declaration(|_| Some(("data", true, data())));
    let (cert, key) = host.credential("control-plane/default");
    let config = host
        .config(
            &composition,
            &[
                (CONTROL_CREDENTIAL.cert, cert.as_str()),
                (CONTROL_CREDENTIAL.key, key.as_str()),
            ],
        )
        .with_plane_instances(
            "data",
            [("mirroring", "true"), ("serving", "false")]
                .map(|(name, mirrors)| {
                    host.data_plane(&composition, name, &[(SETTING_MIRRORS_ENABLED, mirrors)])
                })
                .to_vec(),
        );
    let (storage, identified) = host.identified_with(&composition, &config);
    let declared = [control(), data()];
    let capabilities = composition
        .open_capabilities(&declared, &storage, &identified)
        .expect("the capabilities");
    let prepared = composition
        .prepare(
            &host.file(),
            &declared,
            &storage,
            &identified,
            &capabilities,
        )
        .await
        .expect("the Host");

    let registered = composition
        .register_planes(&storage, &identified, &capabilities, prepared)
        .await
        .expect("the Planes");

    let server = &registered.prepared.context.server;
    let mirrors: Vec<bool> = server
        .plane_instances("data")
        .iter()
        .map(|plane| {
            let handles = server
                .plane_handles::<Registration>(plane.key)
                .expect("its handles");
            let tasks = handles.member_tasks().expect("its tasks").tasks();
            tasks.iter().any(|task| task.task_id == LOCAL_TASK)
        })
        .collect();
    assert_eq!(mirrors, [true, false]);
}

/// The copies of the Control Plane beside it verify under the ring its task declares, whatever
/// other ring that Plane keeps and in whatever order.
#[tokio::test]
async fn the_local_mirror_verifies_with_the_ring_its_task_declares() {
    let host = TestHost::new("composed-mirror-ring");
    host.administered();
    host.signing();
    let first = RingId::new("control.anchors");
    let control =
        move || coordinating(Declaration::new("control").keeps_ring(first, RingCustody::Default));
    let composition = host
        .composition()
        .with_keys_factory(permguard_offline::factories::key_manager_for)
        .with_declared_settings(CONTROL_CREDENTIAL.settings())
        .with_declared_settings(DATA_CREDENTIAL.settings())
        .with_declared_settings([SETTING_MIRRORS_ENABLED])
        .with_plane_declaration(move |_| Some(("control", true, control())))
        .with_plane_declaration(|_| Some(("data", true, data())));
    let (cert, key) = host.credential("control-plane/default");
    let config = host
        .config(
            &composition,
            &[
                (CONTROL_CREDENTIAL.cert, cert.as_str()),
                (CONTROL_CREDENTIAL.key, key.as_str()),
            ],
        )
        .with_plane_instances(
            "data",
            vec![host.data_plane(
                &composition,
                "mirroring",
                &[(SETTING_MIRRORS_ENABLED, "true")],
            )],
        );
    let (storage, identified) = host.identified_with(&composition, &config);
    let declared = [control(), data()];
    let capabilities = composition
        .open_capabilities(&declared, &storage, &identified)
        .expect("the capabilities");
    // Their first keys, as the maintenance of the Host gives them.
    for (_, _, ring) in &capabilities.rings.of_spaces {
        ring.maintain().expect("its keys");
    }
    let prepared = composition
        .prepare(
            &host.file(),
            &declared,
            &storage,
            &identified,
            &capabilities,
        )
        .await
        .expect("the Host");
    let registered = composition
        .register_planes(&storage, &identified, &capabilities, prepared)
        .await
        .expect("the Planes");

    let server = &registered.prepared.context.server;
    let mirroring = server.plane_instances("data")[0].key;
    let handles = server
        .plane_handles::<Registration>(mirroring)
        .expect("its handles");
    let tasks = handles.member_tasks().expect("its tasks");
    let listed = tasks.tasks();
    let local = listed
        .iter()
        .find(|task| task.task_id == LOCAL_TASK)
        .expect("the local task");
    let session = tasks.open(local).await.expect("its session");
    let verified_under = session.ring().expect("its ring").key_set_digest;
    let digest = |named: RingId| {
        let rings = &capabilities.rings.of_spaces;
        let (_, _, ring) = rings
            .iter()
            .find(|(_, ring, _)| *ring == named)
            .expect("the ring");
        let statement = statement_of(ring).expect("its statement");
        keys_digest(&statement).expect("its digest")
    };
    assert_ne!(digest(first), digest(CONTROL_ATTEST));
    assert_eq!(verified_under, digest(CONTROL_ATTEST));
}

/// Has `reached` look at the server of `host`, whose Control Plane `composition` runs.
async fn composed(
    host: &TestHost,
    composition: Composition,
    reached: impl FnOnce(&ServerContext<'_>),
) {
    started(host, composition, reached).await.expect("the Host");
}

/// [`composed`], or why the Host does not start.
async fn started(
    host: &TestHost,
    composition: Composition,
    reached: impl FnOnce(&ServerContext<'_>),
) -> anyhow::Result<()> {
    let composition = composition
        .with_keys_factory(permguard_offline::factories::key_manager_for)
        .with_declared_settings(CONTROL_CREDENTIAL.settings())
        .with_plane_declaration(|_| Some(("control", true, control())));
    let (cert, key) = host.credential("control-plane/default");
    let config = host.config(
        &composition,
        &[
            (CONTROL_CREDENTIAL.cert, cert.as_str()),
            (CONTROL_CREDENTIAL.key, key.as_str()),
        ],
    );
    let (storage, identified) = host.identified_with(&composition, &config);
    let declared = [control()];
    let capabilities = composition.open_capabilities(&declared, &storage, &identified)?;
    let prepared = composition
        .prepare(
            &host.file(),
            &declared,
            &storage,
            &identified,
            &capabilities,
        )
        .await?;
    let registered = composition
        .register_planes(&storage, &identified, &capabilities, prepared)
        .await?;
    reached(&registered.prepared.context.server);
    Ok(())
}

/// SEC-018: no Plane reaches what a part hands the services of the Host, through which it would
/// change a membership, or the space of another Plane, with no authorization.
#[tokio::test]
async fn no_plane_reaches_what_the_memberships_hand_the_host() {
    let host = TestHost::new("handed-apart");
    host.administered();
    host.signing();
    composed(&host, host.composition(), |server| {
        let plane = PlaneContext::new(server, server.plane_instances("control")[0].key);
        let registration = plane.handles::<Registration>().expect("its registration");
        assert!(
            registration
                .registration_slot::<RegistrationSlot>()
                .is_some()
        );
        assert!(server.host_handles::<HostApi>().is_some());
        assert!(server.host_handles::<MembershipsApi>().is_some());
        assert!(server.host_handles::<DrivenParts>().is_some());
        assert!(plane.extension::<HostApi>().is_none());
        assert!(plane.extension::<MembershipsApi>().is_none());
        assert!(plane.extension::<DrivenParts>().is_none());
        assert!(plane.extension::<RegistrationSlot>().is_none());
    })
    .await;
}

/// SEC-018, on a backend other instances share: no Plane reaches the memberships of any space,
/// their sessions, or what the Host keeps and sends there for itself. It reaches what its own
/// stores are made of.
#[tokio::test]
async fn no_plane_reaches_what_the_host_keeps_on_a_shared_backend() {
    let host = TestHost::new("handed-apart-shared");
    host.administered();
    let composition = host.on_a_shared_backend(host.composition());
    composed(&host, composition, |server| {
        let plane = PlaneContext::new(server, server.plane_instances("control")[0].key);
        assert!(server.host_handles::<MembershipsApi>().is_some());
        let of_the_host = [
            (
                "SharedMembers",
                plane.extension::<SharedMembers>().is_some(),
            ),
            (
                "SharedSessions",
                plane.extension::<SharedSessions>().is_some(),
            ),
            (
                "SharedSecrets",
                plane.extension::<SharedSecrets>().is_some(),
            ),
            ("ShippedState", plane.extension::<ShippedState>().is_some()),
            ("Relayed", plane.extension::<Relayed>().is_some()),
            (
                "ArrivalsRelayed",
                plane.extension::<ArrivalsRelayed>().is_some(),
            ),
        ];
        let reached: Vec<_> = of_the_host.iter().filter(|(_, held)| *held).collect();
        assert!(reached.is_empty(), "{reached:?}");
        assert!(plane.extension::<SharedRegistrations>().is_some());
        assert!(plane.extension::<Jobs>().is_some());
    })
    .await;
}

/// On a shared backend the task sessions are every instance's (WP-28.4): without what keeps them
/// there, a member two instances hold at once would meet no clone alarm, and its tasks' concurrency
/// would count this process alone. The Host refuses to start, and says what the backend lacks.
#[tokio::test]
async fn a_shared_backend_that_keeps_no_task_sessions_is_refused() {
    refused_without::<SharedSessions>("no-sessions-shared", "keeps no task sessions").await;
}

/// So is one that keeps no memberships, or no secrets of the spaces: a Plane that holds memberships
/// brings their part to its Host, and the backend is opened with what keeps them only for a Plane
/// that says it needs them.
#[tokio::test]
async fn a_shared_backend_that_keeps_no_memberships_is_refused() {
    refused_without::<SharedMembers>("no-members-shared", "keeps no memberships: the Plane").await;
    refused_without::<SharedSecrets>("no-secrets-shared", "keeps no secrets of its spaces").await;
}

/// A Host on a backend that gives no `T` does not start, and its refusal holds `why`.
async fn refused_without<T: 'static>(name: &str, why: &str) {
    let host = TestHost::new(name);
    host.administered();
    let composition = host.on_a_shared_backend_without::<T>(host.composition());
    let refused = started(&host, composition, |_| ())
        .await
        .expect_err("no Host starts without it");
    assert!(format!("{refused:#}").contains(why), "{refused:#}");
}

/// A Host whose Data Planes are a list imports their history on a pass of its own when an entry
/// asks for `shared-bounded`, whatever the Host's own configuration, which holds no entry's
/// settings; without one, the memberships' pass brings it.
#[tokio::test]
async fn the_history_of_a_shared_bounded_entry_of_a_list_has_a_pass_of_its_own() {
    for (name, mode, a_pass) in [
        ("import-bounded", "shared-bounded", true),
        ("import-eventual", "shared-eventual", false),
    ] {
        let host = TestHost::new(name);
        host.administered();
        host.signing();
        let composition = host
            .with_data_plane(Declaration::receives_imports)
            .with_keys_factory(permguard_offline::factories::key_manager_for)
            .with_declared_settings([SETTING_EVENTS_PULL_MODE, SETTING_EVENTS_PULL_MAX_STALENESS]);
        let config = host.config(&composition, &[]).with_plane_instances(
            "data",
            vec![
                host.data_plane(&composition, "local", &[]),
                host.data_plane(
                    &composition,
                    "asking",
                    &[
                        (SETTING_EVENTS_PULL_MODE, mode),
                        (SETTING_EVENTS_PULL_MAX_STALENESS, "20s"),
                    ],
                ),
            ],
        );
        let (storage, identified) = host.identified_with(&composition, &config);
        let declared = [Declaration::new("data")];
        let capabilities = composition
            .open_capabilities(&declared, &storage, &identified)
            .expect("the capabilities");

        let prepared = composition
            .prepare(
                &host.file(),
                &declared,
                &storage,
                &identified,
                &capabilities,
            )
            .await
            .expect("prepared");

        let passes = prepared.tasks.names();
        assert!(passes.contains(&"the memberships' pass"), "{passes:?}");
        assert_eq!(
            passes.contains(&"the history's import"),
            a_pass,
            "{name}: {passes:?}"
        );
    }
}
