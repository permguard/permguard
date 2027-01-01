// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An application embedding the Data Plane as a member of a served coordinator: the embedded
//! composition whole, with the repository's examples as its verified mirror, and what it owes its
//! coordinator shipped before it stops.

#![cfg(unix)]
#![allow(clippy::expect_used)]

use permguard_host::membership::contracts::{DECISIONS_SHIP, ZONE_SECRETS};
use std::sync::Arc;
use std::time::Duration;

use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_host::api::members::MembershipsApi;

#[path = "../../permguard-data-plane/tests/support/examples.rs"]
#[allow(dead_code)]
mod examples;
#[path = "../../permguard-server/tests/support/peer.rs"]
mod peer;

use peer::members::Trusted;
use peer::{Registers, admin, decisions, embedded_connector, granted, scratch, streaming_side};

/// The whole of it, in one process and over one wire: an application embeds the Data Plane with
/// no listener, joins a served coordinator at start, inside a grant, is approved, receives the zone keys
/// its coordinator mints per tenant over `zone.secrets` (D-617), decides the repository's example,
/// records each decision on its Host's stream, and ships them to the
/// coordinator over the `decisions.ship` task of its membership when it stops. Nothing is owed
/// once it has stopped, and the stop is complete.
#[tokio::test(flavor = "multi_thread")]
async fn an_embedded_data_plane_decides_and_ships_its_decisions_to_the_coordinator_it_joined() {
    use permguard_core::{BoxFuture, BuildSettings, ProductIdentity, ServerContext};
    use permguard_embedded::Embedded;
    use permguard_host_core::manifest::Role;
    use permguard_host_core::operations::membership::ApproveMember;

    const ZONE_ID: &str = "01a1a166-5743-7014-b7bf-197ed0437363";
    const LEDGER_ID: &str = "01a1a166-5747-7d8c-a96a-6e17f5281a37";

    /// A service of the application's own: it hands the test the Operations API composed in
    /// process.
    struct Probe(
        std::sync::Mutex<Option<tokio::sync::oneshot::Sender<Option<Arc<MembershipsApi>>>>>,
    );

    impl permguard_core::Service for Probe {
        fn name(&self) -> &'static str {
            "probe"
        }

        fn start<'a>(
            &'a self,
            context: &'a ServerContext<'a>,
        ) -> BoxFuture<'a, anyhow::Result<()>> {
            Box::pin(async move {
                if let Some(report) = self.0.lock().ok().and_then(|mut held| held.take()) {
                    let _ = report.send(context.host_handles::<MembershipsApi>());
                }
                Ok(())
            })
        }
    }

    let root = scratch("embedded-ships");
    let trusted = Trusted::new();
    let coordinator = streaming_side(
        &root.join("coordinator"),
        &trusted,
        "coordinator",
        "host.operations",
        permguard_host::membership::contracts::testing::acting([
            (DECISIONS_SHIP.task_type, Role::Coordinator),
            (ZONE_SECRETS.task_type, Role::Coordinator),
        ]),
        None,
    )
    .await;
    // The zone keys the member records with: its zone's shared pseudonym key and its ledger's
    // input-tag key, delivered by its coordinator under the root of the zone's tenant, never a
    // root of its own (D-617).
    let zone_keys = |task_id: &str, selector: String, purpose: &str| {
        permguard_host_core::operations::membership::TaskView {
            task_id: task_id.to_owned(),
            task_type: "zone.secrets".to_owned(),
            selector,
            resource_types: vec![purpose.to_owned()],
            ..decisions()
        }
    };
    let zone = format!("plane/data/tenant/platform/profile/native/zone/{ZONE_ID}");
    let tasks = vec![
        decisions(),
        zone_keys(
            "zone-pseudonyms",
            format!("{zone}/*"),
            permguard_core::domains::kdf::AUDIT_PSEUDONYM,
        ),
        zone_keys(
            "ledger-tags",
            format!("{zone}/ledger/{LEDGER_ID}"),
            permguard_core::domains::kdf::DECISION_COMMITMENT,
        ),
    ];
    // The grant the application's Data Plane joins under, at start.
    granted(&coordinator, "plane/data/*", tasks).await;

    // The application's Host: its volume, its credentials, its rings, a decision log, one public
    // grant, the Control Plane its Data Plane follows, and no listener anywhere.
    let volume = root.join("embedded-volume");
    let secrets = volume.join("operations/secrets");
    std::fs::create_dir_all(&secrets).expect("the secrets directory");
    std::fs::write(secrets.join("audit-pseudonym"), "6b".repeat(32)).expect("the key");
    // The Platform Plane's document, read before and kept on the volume: the Host works on it
    // while the Platform Plane does not answer.
    permguard_host::platform::testing::record("https://localhost:8443")
        .and_then(|record| permguard_host::platform::testing::keep(&volume, &record))
        .expect("the platform record");
    let anchor = root.join("anchor.pem");
    std::fs::write(&anchor, trusted.ca.pem()).expect("the platform anchor");
    let file = root.join("embedded.yml");
    std::fs::write(
        &file,
        format!(
            "assurance:\n  profile: development\nworking_dir: {volume}\nhost:\n  addr: \"off\"\n  \
             authz:\n    \
             public:\n      - operations: [decision.evaluate]\n        selector: \
             \"plane/data/tenant/platform/profile/native/zone/{ZONE_ID}/ledger/{LEDGER_ID}\"\n\
             audit:\n  ship_interval: 1s\noperations:\n  keys:\n    enabled: true\n    \
             publish_ahead: 1h\n    rotate_every: 30d\n    retain: 365d\n  secrets:\n    \
             provider: directory\n  audit:\n    \
             pseudonym:\n      enabled: true\n      key_ref: audit-pseudonym\n      \
             key_version: \"v1\"\ncredential:\n  cert: {host_cert}\n  key: {host_key}\n\
             platform:\n  url: https://localhost:1\n  \
             identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  anchor: {anchor}\n\
             dataPlane:\n  credential:\n    cert: {plane_cert}\n    key: {plane_key}\n  \
             control:\n    url: \"{control_url}\"\n    identifier: \"{control}\"\n  \
             decisions:\n    log:\n      enabled: \"true\"\n",
            host_cert = root.join("embedded-host.pem").display(),
            host_key = root.join("embedded-host.key").display(),
            plane_cert = root.join("embedded-data-plane.pem").display(),
            plane_key = root.join("embedded-data-plane.key").display(),
            volume = volume.display(),
            anchor = anchor.display(),
            control_url = coordinator.peer_url(),
            control = coordinator.control.identifier(),
        ),
    )
    .expect("the configuration file");

    let (probe, probed) = tokio::sync::oneshot::channel();
    let (embedded, started) = Embedded::builder(
        ProductIdentity::new("an-application", "An Application", "", "", ""),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
    )
    .build()
    .expect("the build's languages are registered once");
    // Every space starts with its credential: the Data Plane's here, the Host's once its
    // identity is open.
    permguard_host::credential::testing::write_credential(
        &root.join("embedded-data-plane.pem"),
        &root.join("embedded-data-plane.key"),
        "permguard://cluster.local/global/local-region/platform/data-plane/local",
    )
    .expect("the Data Plane's credential");
    let embedded = embedded
        .with_membership()
        .with_authority_refresh()
        .compose(|composition| {
            composition
                .with_service(Box::new(Probe(std::sync::Mutex::new(Some(probe)))))
                // The tokens of the test Authority Plane in place of those the Host obtains at
                // the Authority Plane its platform record names, none answering here.
                .with_host_part(Box::new(permguard_server::MembershipsPart::reaching({
                    let trusted = Arc::clone(&trusted);
                    move |_, context| Ok(embedded_connector(&trusted, context))
                })))
                .with_service(Box::new(Registers {
                    trusted: Arc::clone(&trusted),
                    identifier: coordinator.control.identifier().clone(),
                    url: coordinator.peer_url(),
                }))
                .with_host_credential_provisioner(|config, host_id| {
                    permguard_host::credential::testing::provision_host(config, host_id)
                        .map_err(anyhow::Error::msg)
                })
        });
    let config = embedded.config(&file).expect("the server's configuration");
    assert!(config.admin_addr().is_none(), "no listener is configured");
    // The mirrors live in the Data Plane's space: recorded before the Host's first start.
    let (_, mirrors) = permguard_host::spaces::testing::registered(
        config.working_dir(),
        "permguard://cluster.local/global/local-region/platform/data-plane/local",
    )
    .expect("the Data Plane's space");
    examples::provision_as(
        &mirrors,
        "basics",
        ZoneId::parse(ZONE_ID).expect("a zone's id"),
        LedgerId::parse(LEDGER_ID).expect("a ledger's id"),
    );

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let application = async {
        let api = probed
            .await
            .ok()
            .flatten()
            .expect("the membership side is composed with no listener");
        let handle = started.handle().await.expect("the Plane started");

        // Joined by itself, pending until the coordinator approves; then active by itself.
        let mut pending = Vec::new();
        for _ in 0..400 {
            pending = coordinator
                .api
                .members(&admin(), Some("pending"), None, None)
                .expect("listed")
                .members;
            if !pending.is_empty() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let joined = pending.first().expect("the coordinator holds the join");
        coordinator
            .api
            .approve_member(
                &admin(),
                &joined.membership_id,
                ApproveMember {
                    idempotency: permguard_core::idempotency::Idempotency::keyed(
                        "approve".to_owned(),
                    ),
                    expected_revision: joined.revision,
                    narrow: None,
                    lease_policy: None,
                    assurance: None,
                    groups: None,
                    name: None,
                },
            )
            .await
            .expect("approved");

        // The member reads its approval over a session it opens: the pass its join runs every
        // fifteen seconds, asked for here at once. What it decided is then owed its coordinator:
        // a required subscription holds the stream until it is acknowledged.
        let mut active = false;
        for _ in 0..200 {
            if api
                .sync_joined(&joined.membership_id)
                .await
                .is_ok_and(|view| view.status == "active")
            {
                active = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(active, "the member never read its approval");
        // A member now: the example decided as its cases say, each decision recorded on the
        // Host's stream before it is answered, once the zone keys its coordinator delivers are
        // held: received at the member's zone pass, which runs at start and every minute.
        let mut decided = 0;
        for (name, case) in examples::cases("basics") {
            let Some(wanted) = case.expect.decision.as_deref() else {
                continue;
            };
            let mut answered = None;
            for _ in 0..300 {
                let asked = handle
                    .evaluate(
                        &permguard_core::authz::Actor::Anonymous,
                        examples::request(&name, &case),
                        None,
                    )
                    .await;
                let waiting = asked
                    .as_ref()
                    .is_err_and(|refused| format!("{refused:?}").contains("key is not held"));
                answered = Some(asked);
                if !waiting {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            let answer = answered
                .expect("asked")
                .unwrap_or_else(|refused| panic!("{name}/{}: refused: {refused:?}", case.name));
            assert_eq!(answer.decision, wanted == "permit", "{name}/{}", case.name);
            decided += 1;
        }
        assert!(decided > 0, "the example claims decisions");

        let mut owed = false;
        for _ in 0..200 {
            if api.host().shipping_behind().unwrap_or(false) {
                owed = true;
                break;
            }
            let _ = api.register_subscriptions();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let _ = stop.send(());
        (api, owed)
    };

    let (served, (api, owed)) = tokio::join!(
        embedded.serve(&config, &file, async {
            let _ = stopped.await;
        }),
        application
    );
    assert!(owed, "the decisions were never owed the coordinator");
    served.expect("the Host stopped with nothing owed: the drain shipped every decision");
    assert!(
        !api.host().shipping_behind().expect("read"),
        "decisions are still owed the coordinator after the stop"
    );
}
