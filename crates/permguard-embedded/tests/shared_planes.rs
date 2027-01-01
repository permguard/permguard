// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An application that embeds the Data Plane and composes the partition's Audit and Inventory
//! Planes beside it, as the all-in-one composes them (`req1-iam-community.md` New Planes): each
//! section naming its credential, each Plane runs in a space of its own, ready since the platform
//! record names it, and answers the application through its facade with the Host's authorization.
//!
//! | What the application does               | What it proves                                    |
//! | --------------------------------------- | ------------------------------------------------- |
//! | composes both, its file names them      | each in its own space, under its credential      |
//! | awaits each facade                      | both up, ready on the platform record             |
//! | reads each under the public grants      | both serve, with the Host's authorization         |
//! | reads what no grant gives               | default deny, as on their routes                  |
//!
//! A binary of its own: the evaluation path is composed once per process.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;

use permguard_core::identifier::Kind;
use permguard_core::lifecycle::Phase;
use permguard_core::{BuildSettings, ProductIdentity};
use permguard_embedded::{Actor, Embedded, Health};

/// The Planes the configuration runs, attested as; the shared ones as the platform record names
/// them.
const DATA_PLANE: &str = "permguard://cluster.local/global/local-region/platform/data-plane/local";
const AUDIT_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/audit-plane/default";
const INVENTORY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/inventory-plane/default";

/// A configuration file naming the credential of the Data Plane, the Audit Plane and the
/// Inventory Plane, with the public grants of a read of each, and the volume it names: the test
/// `tag`'s own, since a Host holds its volume's lock while it serves and the tests of this binary
/// may run at once in one process.
fn fixture(tag: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "permguard-embedded-shared-test-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the fixture directory");
    let volume = dir.join("volume");
    let file = dir.join("config.yml");
    let path = |name: &str| dir.join(name).to_str().expect("a UTF-8 path").to_owned();
    std::fs::write(
        &file,
        format!(
            "assurance:\n  profile: development\nworking_dir: {}\nhost:\n  addr: \"off\"\n  \
             authz:\n    public:\n      - operations: [audit.read]\n        selector: \
             \"plane/audit\"\n      - operations: [inventory.read]\n        selector: \
             \"plane/inventory/*\"\n\
             credential:\n  cert: {}\n  key: {}\n\
             platform:\n  url: https://localhost:1\n  \
             identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  anchor: {}\n\
             dataPlane:\n  credential:\n    cert: {}\n    key: {}\n\
             auditPlane:\n  credential:\n    cert: {}\n    key: {}\n\
             inventoryPlane:\n  credential:\n    cert: {}\n    key: {}\n",
            volume.to_str().expect("a UTF-8 path"),
            path("host.pem"),
            path("host.key"),
            path("anchor.pem"),
            path("data-plane.pem"),
            path("data-plane.key"),
            path("audit-plane.pem"),
            path("audit-plane.key"),
            path("inventory-plane.pem"),
            path("inventory-plane.key"),
        ),
    )
    .expect("the configuration file");
    std::fs::write(
        dir.join("anchor.pem"),
        permguard_host_core::x509::testing::Ca::new("the test's platform anchor", None).pem(),
    )
    .expect("the anchor");
    // The platform record the Host holds names this Audit Plane and this Inventory Plane.
    permguard_host::platform::testing::record("https://localhost:8443")
        .and_then(|record| permguard_host::platform::testing::keep(&volume, &record))
        .expect("the platform record");
    for (name, identifier) in [
        ("data-plane", DATA_PLANE),
        ("audit-plane", AUDIT_PLANE),
        ("inventory-plane", INVENTORY_PLANE),
    ] {
        permguard_host::credential::testing::write_credential(
            &dir.join(format!("{name}.pem")),
            &dir.join(format!("{name}.key")),
            identifier,
        )
        .expect("a credential");
    }
    (file, volume)
}

/// Whether the Plane `plane` is ready, nothing held: the platform record names it.
fn ready(health: &Health, plane: &str) -> bool {
    matches!(
        health.lifecycle().phase(plane),
        Some(Phase::Ready | Phase::Serving)
    ) && health.lifecycle().awaiting(plane).is_empty()
}

#[tokio::test(flavor = "multi_thread")]
async fn test_an_embedded_host_with_their_sections_composes_and_serves_the_audit_and_inventory_planes()
 {
    let (file, volume) = fixture("local");
    let (embedded, started) = Embedded::builder(
        ProductIdentity::new("an-application", "An Application", "", "", ""),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
    )
    .build()
    .expect("the build's languages are registered once");
    let embedded = embedded.with_authority_refresh().compose(|composition| {
        composition.with_host_credential_provisioner(|config, host_id| {
            permguard_host::credential::testing::provision_host(config, host_id)
                .map_err(anyhow::Error::msg)
        })
    });
    let (embedded, audit) = embedded.with_audit_plane();
    let (embedded, inventory) = embedded.with_inventory_plane();
    let config = embedded.config(&file).expect("the server's configuration");

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let application = async {
        let handle = started.handle().await?;
        let audit = audit.plane().await.expect("the Audit Plane is composed");
        let inventory = inventory
            .plane()
            .await
            .expect("the Inventory Plane is composed");
        let health = handle.health();

        // Each under the identifier its credential names, the one the platform record names:
        // ready.
        assert_eq!(audit.identifier().to_string(), AUDIT_PLANE);
        assert_eq!(audit.standing().not_ready(audit.identifier()), None);
        assert!(
            ready(&health, "audit"),
            "{:?}",
            health.lifecycle().components()
        );
        assert_eq!(inventory.own().to_string(), INVENTORY_PLANE);
        assert!(
            ready(&health, "inventory"),
            "{:?}",
            health.lifecycle().components()
        );

        // Both serve their reads, authorized by the Host as their routes are.
        let hosts = audit
            .hosts(&Actor::Anonymous, None, None)
            .expect("the Hosts that ship here");
        assert!(hosts.hosts.is_empty(), "no Host shipped yet");
        let partition = inventory
            .partition(&Actor::Anonymous, None)
            .expect("the partition");
        assert_eq!(partition.partition, "global");
        assert!(partition.regions.is_empty(), "no Host reported yet");

        // A read no public grant gives is refused before anything is read: a tenant's trails.
        let refused = audit.trails(&Actor::Anonymous, "platform", None, None);
        assert!(refused.is_err(), "a tenant's trails answered: {refused:?}");

        stop.send(()).expect("the Host is still running");
        Some(())
    };

    let (served, application) = tokio::join!(
        embedded.serve(&config, &file, async {
            let _ = stopped.await;
        }),
        application
    );
    served.expect("the Host started, drained and stopped");
    application.expect("the Planes started on the Host composed for it");

    // Each in a space of its own, under its identifier.
    let space = |kind| {
        permguard_host::spaces::space_at(&volume, kind)
            .expect("the registry reads")
            .expect("a space of the kind")
    };
    let (data, audit, inventory) = (
        space(Kind::DataPlane),
        space(Kind::AuditPlane),
        space(Kind::InventoryPlane),
    );
    assert_eq!(audit.identifier().to_string(), AUDIT_PLANE);
    assert_eq!(inventory.identifier().to_string(), INVENTORY_PLANE);
    assert_ne!(audit.plane_id(), data.plane_id());
    assert_ne!(inventory.plane_id(), data.plane_id());
    assert_ne!(audit.plane_id(), inventory.plane_id());
}

/// The configuration an embedding reads holds the Planes it composes, each with the settings its
/// credential is stated under, so a key a token or a KMS holds is found whichever Plane it is of.
/// No listener is bound, so an address publishes nothing; a `public_url` does, the application
/// that serves the Plane there having said so, and the Host's own follows the same rule.
#[test]
fn test_an_embedded_configuration_holds_the_planes_composed_and_publishes_what_is_stated() {
    use permguard_core::planes::discovery::{discovered_planes, grpc_planes};
    use permguard_core::planes::settings::PlaneSettingKeys;

    let (file, _volume) = fixture("registered");
    let text = std::fs::read_to_string(&file).expect("the configuration");
    let listening = text
        .replace(
            "auditPlane:\n",
            "auditPlane:\n  public:\n    http:\n      addr: 127.0.0.1:1\n    grpc:\n      \
             addr: 127.0.0.1:1\n",
        )
        .replace(
            "inventoryPlane:\n",
            "inventoryPlane:\n  public:\n    http:\n      public_url: \
             https://inventory.acme.com/\n    grpc:\n      public_url: \
             https://inventory.acme.com:10444\n",
        );
    std::fs::write(&file, format!("{listening}peer:\n  addr: 127.0.0.1:1\n"))
        .expect("the configuration rewritten");
    let (embedded, _started) = Embedded::builder(
        ProductIdentity::new("an-application", "An Application", "", "", ""),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
    )
    .build()
    .expect("the build's languages are registered once");
    let (embedded, _audit) = embedded.with_audit_plane();
    let (embedded, _inventory) = embedded.with_inventory_plane();
    let config = embedded.config(&file).expect("the server's configuration");

    let planes: Vec<_> = config
        .planes()
        .iter()
        .map(|plane| (plane.id().as_str(), plane.credential()))
        .collect();
    assert_eq!(
        planes,
        [
            ("audit", Some(PlaneSettingKeys::AUDIT.credential())),
            ("data", Some(PlaneSettingKeys::DATA.credential())),
            ("inventory", Some(PlaneSettingKeys::INVENTORY.credential())),
        ]
    );
    let published: Vec<_> = discovered_planes(&config)
        .into_iter()
        .map(|plane| (plane.id, plane.http_base))
        .collect();
    assert_eq!(
        published,
        [("inventory-plane", "https://inventory.acme.com".to_owned())]
    );
    assert_eq!(
        grpc_planes(&config),
        [(
            "inventory-plane",
            "https://inventory.acme.com:10444".to_owned()
        )]
    );
    assert_eq!(config.peer_public_url(), None);
}

/// D-889 (Audit Plane: "Every Host ships"; Key registration): an embedded Host whose platform
/// record names an Audit and an Inventory Plane this process does not run reaches them on their
/// Peer API, as a server Host does, with `shared-planes`; built without it, the start is refused,
/// naming the feature, rather than leaving its trails silently unshipped.
#[tokio::test(flavor = "multi_thread")]
async fn test_an_embedded_host_whose_record_names_remote_shared_planes_needs_the_client() {
    let (file, _volume) = fixture("remote");
    // The Data Plane alone: the shared Planes' sections go.
    let text = std::fs::read_to_string(&file).expect("the configuration");
    let alone = text
        .split_once("auditPlane:")
        .map_or(text.as_str(), |(head, _)| head)
        .to_owned();
    std::fs::write(&file, alone).expect("the configuration rewritten");
    let (embedded, started) = Embedded::builder(
        ProductIdentity::new("an-application", "An Application", "", "", ""),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
    )
    .build()
    .expect("the build's languages are registered once");
    // Neither shared Plane composed beside it: both run in another process.
    let embedded = embedded.with_authority_refresh().compose(|composition| {
        composition.with_host_credential_provisioner(|config, host_id| {
            permguard_host::credential::testing::provision_host(config, host_id)
                .map_err(anyhow::Error::msg)
        })
    });
    let config = embedded.config(&file).expect("the server's configuration");
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let application = async {
        let handle = started.handle().await?;
        let health = handle.health();
        let _ = stop.send(());
        Some(health)
    };
    let (served, health) = tokio::join!(
        embedded.serve(&config, &file, async {
            let _ = stopped.await;
        }),
        application
    );
    if cfg!(feature = "shared-planes") {
        served.expect("the Host started and stopped");
        let health = health.expect("the Plane started");
        let host = health
            .lifecycle()
            .component(permguard_core::lifecycle::HOST)
            .expect("the Host");
        assert!(
            !host
                .degraded
                .iter()
                .any(|held| held.capability == "shared_planes"),
            "{:?}",
            host.degraded
        );
    } else {
        let refused = served.expect_err("refused at start").to_string();
        assert!(refused.contains("shared-planes"), "{refused}");
        assert!(refused.contains(AUDIT_PLANE), "{refused}");
    }
}
