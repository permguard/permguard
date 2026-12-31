// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An application that embeds the Data Plane and composes no Host by hand: from the configuration
//! file a server reads, the Host is opened on its volume by the headless runtime, the Data Plane
//! runs as its one Plane with no listener, the repository's example is decided as its cases say,
//! and the application's own signal ends it in order.
//!
//! | What the application does         | What it proves                                                     |
//! | --------------------------------- | ------------------------------------------------------------------ |
//! | builds, reads the file, serves    | the Host composed for it: identity, rings, authorization           |
//! | awaits the handle, decides        | the pipeline both transports use, with no transport                |
//! | asks without the public grant     | the Host's authorization decides, default deny                     |
//! | resolves its shutdown future      | drained and stopped in order, the volume released                  |
//! | composes the shared Planes        | its file names neither: dormant, no space, no facade               |
//! | the same, without `shared-planes` | its file names both: each runs here, in a space of its own (D-889) |
//!
//! A binary of its own: the evaluation path is composed once per process.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;

use permguard_core::identifier::{LedgerId, ZoneId};
use permguard_core::{BuildSettings, ProductIdentity};
use permguard_embedded::{Actor, Embedded};

#[allow(dead_code)]
#[path = "../../permguard-data-plane/tests/support/examples.rs"]
mod examples;

const ZONE_ID: &str = "01a1a166-5743-7014-b7bf-197ed0437363";
const LEDGER_ID: &str = "01a1a166-5747-7d8c-a96a-6e17f5281a37";
/// A second ledger of the same example, which the configuration grants nobody.
const CLOSED_LEDGER_ID: &str = "01a1a166-5747-7d8c-a96a-6e17f5281a38";
/// The Data Plane the configuration runs, attested as.
const DATA_PLANE: &str = "permguard://cluster.local/global/local-region/platform/data-plane/local";
/// The partition's Audit and Inventory Plane, as the platform record names them.
const SHARED_PLANES: [(&str, &str); 2] = [
    (
        "auditPlane",
        "permguard://cluster.local/global/local-region/platform/audit-plane/default",
    ),
    (
        "inventoryPlane",
        "permguard://cluster.local/global/local-region/platform/inventory-plane/default",
    ),
];
/// Whether this build reaches an Audit or Inventory Plane in another process. Without it the
/// Host refuses a platform record that names one it does not run (D-889), so the file names both
/// and they run here, as a purely local embedded Host keeps them; with it, the file names neither
/// and both stay dormant.
const REACHES_SHARED_PLANES: bool = cfg!(feature = "shared-planes");

/// A configuration file and the volume it names, each the test's own: the server's contract,
/// with no listener asked for and one public grant, the evaluations of one ledger.
fn fixture() -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("permguard-embedded-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the fixture directory");
    let volume = dir.join("volume");
    let file = dir.join("config.yml");
    let mut shared = String::new();
    if !REACHES_SHARED_PLANES {
        for (section, identifier) in SHARED_PLANES {
            let (cert, key) = (
                dir.join(format!("{section}.pem")),
                dir.join(format!("{section}.key")),
            );
            permguard_host::credential::testing::write_credential(&cert, &key, identifier)
                .expect("a shared Plane's credential");
            shared.push_str(&format!(
                "{section}:\n  credential:\n    cert: {}\n    key: {}\n",
                cert.to_str().expect("a UTF-8 path"),
                key.to_str().expect("a UTF-8 path"),
            ));
        }
    }
    std::fs::write(
        &file,
        format!(
            "assurance:\n  profile: development\nworking_dir: {}\nhost:\n  addr: \"off\"\n  \
             authz:\n    public:\n      - operations: [decision.evaluate]\n        selector: \
             \"plane/data/tenant/platform/profile/native/zone/{ZONE_ID}/ledger/{LEDGER_ID}\"\n\
             credential:\n  cert: {}\n  key: {}\n\
             platform:\n  url: https://localhost:1\n  \
             identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  anchor: {}\n\
             dataPlane:\n  credential:\n    cert: {}\n    key: {}\n{shared}",
            volume.to_str().expect("a UTF-8 path"),
            dir.join("host.pem").to_str().expect("a UTF-8 path"),
            dir.join("host.key").to_str().expect("a UTF-8 path"),
            dir.join("anchor.pem").to_str().expect("a UTF-8 path"),
            dir.join("data-plane.pem").to_str().expect("a UTF-8 path"),
            dir.join("data-plane.key").to_str().expect("a UTF-8 path"),
        ),
    )
    .expect("the configuration file");
    // The Platform Plane names the partition's Planes: its document read before, kept on the
    // volume, which the Host works on while the Platform Plane does not answer.
    std::fs::write(
        dir.join("anchor.pem"),
        permguard_host_core::x509::testing::Ca::new("the test's platform anchor", None).pem(),
    )
    .expect("the anchor");
    permguard_host::platform::testing::record("https://localhost:8443")
        .and_then(|record| permguard_host::platform::testing::keep(&volume, &record))
        .expect("the platform record");
    // Every space starts with its credential: the Data Plane's here, the Host's once its
    // identity is open.
    permguard_host::credential::testing::write_credential(
        &dir.join("data-plane.pem"),
        &dir.join("data-plane.key"),
        DATA_PLANE,
    )
    .expect("the Data Plane's credential");
    (file, volume)
}

#[tokio::test(flavor = "multi_thread")]
async fn test_an_application_embeds_the_data_plane_over_a_host_composed_for_it() {
    let (file, volume) = fixture();
    let (embedded, started) = Embedded::builder(
        ProductIdentity::new("an-application", "An Application", "", "", ""),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
    )
    .build()
    .expect("the build's languages are registered once");
    // The Host's credential, written once its identity is open, and the client it reads its
    // Platform Plane with.
    let embedded = embedded.with_authority_refresh().compose(|composition| {
        composition.with_host_credential_provisioner(|config, host_id| {
            permguard_host::credential::testing::provision_host(config, host_id)
                .map_err(anyhow::Error::msg)
        })
    });
    // The partition's Audit and Inventory Planes, composed as the all-in-one composes them:
    // dormant when the file names neither's credential, running here when it names both.
    let (embedded, audit) = embedded.with_audit_plane();
    let (embedded, inventory) = embedded.with_inventory_plane();
    let config = embedded.config(&file).expect("the server's configuration");
    // The mirrors live in the Data Plane's space: recorded before the Host's first start.
    let (_, mirrors) = permguard_host::spaces::testing::registered(&volume, DATA_PLANE)
        .expect("the Data Plane's space");
    let zone_id = ZoneId::parse(ZONE_ID).expect("a zone's id");
    let id_of = |text: &str| LedgerId::parse(text).expect("a ledger's id");
    examples::provision_as(&mirrors, "basics", zone_id, id_of(LEDGER_ID));
    // The same example again, as a ledger the configuration grants nobody.
    examples::provision_named(
        &mirrors,
        "basics",
        examples::manifest("basics"),
        (zone_id, examples::ZONE),
        (id_of(CLOSED_LEDGER_ID), "closed"),
    );

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let application = async {
        // Nothing started when the Host ended first: its own result, below, says why.
        let handle = started.handle().await?;
        assert!(handle.health().is_ready(), "ready once its services run");
        assert_eq!(
            audit.plane().await.is_some(),
            !REACHES_SHARED_PLANES,
            "a dormant Audit Plane composes nothing, a named one its facade"
        );
        assert_eq!(
            inventory.plane().await.is_some(),
            !REACHES_SHARED_PLANES,
            "a dormant Inventory Plane composes nothing, a named one its facade"
        );

        let mut decided = 0;
        for (name, case) in examples::cases("basics") {
            let Some(wanted) = case.expect.decision.as_deref() else {
                continue;
            };
            let answer = handle
                .evaluate(&Actor::Anonymous, examples::request(&name, &case), None)
                .await
                .unwrap_or_else(|refused| panic!("{name}/{}: refused: {refused:?}", case.name));
            assert_eq!(answer.decision, wanted == "permit", "{name}/{}", case.name);
            decided += 1;
        }
        assert!(decided > 0, "the example claims decisions");

        // The Host's authorization decides before any policy is read: the same question of the
        // ledger nobody was granted is refused, whatever its policies would say.
        let (name, case) = examples::cases("basics")
            .into_iter()
            .find(|(_, case)| case.expect.decision.as_deref() == Some("permit"))
            .expect("a case the example permits");
        let mut asked = serde_json::to_value(examples::request(&name, &case)).expect("JSON");
        asked["ledger"] = serde_json::Value::String("closed".to_owned());
        let refused = handle
            .evaluate(
                &Actor::Anonymous,
                serde_json::from_value(asked).expect("a request"),
                None,
            )
            .await;
        assert!(
            refused.is_err(),
            "a ledger nobody was granted answered: {refused:?}"
        );
        stop.send(()).expect("the Host is still running");
        Some(handle)
    };

    let (served, handle) = tokio::join!(
        embedded.serve(&config, &file, async {
            let _ = stopped.await;
        }),
        application
    );
    served.expect("the Host started, drained and stopped");
    let handle = handle.expect("the Plane started on the Host composed for it");
    assert!(!handle.health().is_ready(), "a stopped Host takes no work");

    // Dormant, neither shared Plane was given a space; named, each has its own.
    for kind in [
        permguard_core::identifier::Kind::AuditPlane,
        permguard_core::identifier::Kind::InventoryPlane,
    ] {
        assert_eq!(
            permguard_host::spaces::space_at(&volume, kind)
                .expect("the registry reads")
                .is_some(),
            !REACHES_SHARED_PLANES,
            "{kind:?}: a space only when the file names its credential"
        );
    }

    // The volume is released, and holds the identity the start provisioned under `development`.
    let claimed = permguard_host_core::storage::volume::Volume::claim(
        &volume,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("the volume is released once the Host returns");
    assert!(
        permguard_host::identity::witness_of(&claimed)
            .expect("the identity is read")
            .is_some(),
        "the start provisioned no identity"
    );
}
