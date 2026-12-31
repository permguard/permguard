// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What each profile of the application does, built by itself.
//!
//! | Profile                     | What is proven                                                  |
//! | --------------------------- | --------------------------------------------------------------- |
//! | no language                 | the start is refused: a Data Plane decides with a language      |
//! | `cedar`                     | a Host with no listener, a ledger decided, an ordered shutdown  |
//! | without `decision-evidence` | a configuration that turns the log on is refused, by the name   |
//! | without `event-evidence`    | a configuration that turns the events on is refused, by the name |
//!
//! A test a binary: the evaluation path is composed once per process.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::path::PathBuf;

use permguard_core::{BuildSettings, ProductIdentity};
use permguard_native_fixture::Embedded;

#[allow(dead_code)]
#[path = "../../../crates/permguard-data-plane/tests/support/examples.rs"]
mod examples;

const ZONE_ID: &str = "01a1a166-5743-7014-b7bf-197ed0437363";
const LEDGER_ID: &str = "01a1a166-5747-7d8c-a96a-6e17f5281a37";
/// The Data Plane the configuration runs, attested as.
const DATA_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/data-plane/default";

/// A configuration file and the volume it names: the server's contract, with no listener asked
/// for, one public grant, the Host's and the Data Plane's credential, the Platform Plane it reads
/// and the anchor that attests it, what `data_plane` adds to the Data Plane's section and what
/// `more` adds beside. The Platform Plane does not answer: the Host works on the record it read
/// before, kept on the volume, which names the partition's Audit and Inventory Plane in another
/// process, reached with `shared-planes`.
fn fixture(tag: &str, data_plane: &str, more: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "permguard-native-fixture-{tag}-{}",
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
             authz:\n    public:\n      - operations: [decision.evaluate]\n        selector: \
             \"plane/data/tenant/platform/profile/native/zone/{ZONE_ID}/ledger/{LEDGER_ID}\"\n\
             credential:\n  cert: {}\n  key: {}\n\
             platform:\n  url: https://localhost:1\n  \
             identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  anchor: {}\n\
             dataPlane:\n  credential:\n    cert: {}\n    key: {}\n{data_plane}{more}",
            volume.to_str().expect("a UTF-8 path"),
            path("host.pem"),
            path("host.key"),
            path("anchor.pem"),
            path("data-plane.pem"),
            path("data-plane.key"),
        ),
    )
    .expect("the configuration file");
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

fn application() -> (Embedded, permguard_embedded::Started) {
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
    (embedded, started)
}

/// What a start that must be refused says.
#[allow(dead_code)]
async fn refusal(tag: &str, data_plane: &str, more: &str) -> String {
    let (file, _) = fixture(tag, data_plane, more);
    let (embedded, _started) = application();
    let config = match embedded.config(&file) {
        Ok(config) => config,
        Err(refused) => return format!("{refused:#}"),
    };
    let refused = embedded
        .serve(&config, &file, std::future::pending::<()>())
        .await
        .expect_err("the start is refused");
    format!("{refused:#}")
}

#[cfg(not(any(feature = "cedar", feature = "rego")))]
#[tokio::test(flavor = "multi_thread")]
async fn with_no_language_the_start_is_refused() {
    let said = refusal("no-language", "", "").await;
    assert!(said.contains("no policy language"), "{said}");
}

#[cfg(feature = "cedar")]
#[tokio::test(flavor = "multi_thread")]
async fn the_data_plane_decides_over_a_host_with_no_listener_and_stops_in_order() {
    use permguard_core::identifier::{LedgerId, ZoneId};
    use permguard_native_fixture::Actor;

    let (file, volume) = fixture("decides", "", "");
    let (embedded, started) = application();
    let config = embedded.config(&file).expect("the server's configuration");
    // The mirrors live in the Data Plane's space: recorded before the Host's first start, with
    // the example narrowed to the one language this build carries.
    let (_, mirrors) = permguard_host::spaces::testing::registered(&volume, DATA_PLANE)
        .expect("the Data Plane's space");
    examples::provision_manifest(
        &mirrors,
        "basics",
        examples::manifest_narrowed_to("basics", "cedar"),
        ZoneId::parse(ZONE_ID).expect("a zone's id"),
        LedgerId::parse(LEDGER_ID).expect("a ledger's id"),
    );

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let asks = async {
        let handle = started.handle().await?;
        assert!(handle.health().is_ready(), "ready once its services run");
        let mut decided = 0;
        // The cases Cedar answers by itself: they ask the default profile and carry its entities.
        let alone = |case: &examples::Case| {
            case.profile.is_none()
                && std::path::Path::new(&case.request)
                    .file_name()
                    .and_then(std::ffi::OsStr::to_str)
                    .is_some_and(|request| ["permit.json", "deny.json"].contains(&request))
        };
        for (name, case) in examples::cases("basics") {
            let Some(wanted) = case.expect.decision.as_deref().filter(|_| alone(&case)) else {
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
        stop.send(()).expect("the Host is still running");
        Some(handle)
    };
    let (served, handle) = tokio::join!(
        embedded.serve(&config, &file, async {
            let _ = stopped.await;
        }),
        asks
    );
    served.expect("the Host started, drained and stopped");
    let handle = handle.expect("the Plane started on the Host composed for it");
    assert!(!handle.health().is_ready(), "a stopped Host takes no work");
}

#[cfg(all(feature = "cedar", not(feature = "decision-evidence")))]
#[tokio::test(flavor = "multi_thread")]
async fn a_decision_log_this_build_does_not_keep_is_refused_by_name() {
    let said = refusal(
        "no-log",
        "  decisions:\n    log:\n      enabled: \"true\"\n",
        "operations:\n  audit:\n    pseudonym:\n      enabled: \"true\"\n      key_ref: audit-pseudonym\n",
    )
    .await;
    assert!(said.contains("decision-evidence"), "{said}");
}

#[cfg(all(feature = "cedar", not(feature = "event-evidence")))]
#[tokio::test(flavor = "multi_thread")]
async fn a_temporal_interface_this_build_does_not_serve_is_refused_by_name() {
    let said = refusal("no-events", "  events:\n    enabled: \"true\"\n", "").await;
    assert!(said.contains("event-evidence"), "{said}");
}
