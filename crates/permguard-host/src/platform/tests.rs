// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;
use permguard_core::identifier::Kind;
use permguard_core::platform::PlatformPlaneConfig;

const PLANES: &str = "permguard://acme.com/global/eu-west-1";

fn id(path: &str) -> Identifier {
    Identifier::parse(&format!("{PLANES}/{path}")).expect("an identifier")
}

/// The record the Platform Plane publishes from `audit`'s block, its history newest first.
fn published(audit: &str, history: &[&str], authority_url: &str) -> PlatformRecord {
    let history: String = history
        .iter()
        .map(|former| {
            format!("\n    - {{ identifier: \"{PLANES}/{former}\", url: \"https://old.acme.com:9443\" }}")
        })
        .collect();
    let text = format!(
        "attestation:
  cert: /etc/permguard/attestation/platform-plane.pem
  key: /etc/permguard/attestation/platform-plane.key
authority:
  identifier: {PLANES}/authority-plane
  url: {authority_url}
audit:
  identifier: {PLANES}/{audit}
  peer: https://audit.acme.internal:5445
  url: https://audit.acme.com:9443
  history:{}
inventory:
  identifier: {PLANES}/inventory-plane
  peer: https://inventory.acme.internal:5445
  url: https://inventory.acme.com:10443
",
        if history.is_empty() {
            " []".to_owned()
        } else {
            history
        }
    );
    let section: permguard_core::Value = serde_norway::from_str(&text).expect("YAML");
    let config = PlatformPlaneConfig::parse(&section).expect("a platformPlane section");
    document::publish(&config, &id("platform-plane")).expect("published")
}

fn first() -> PlatformRecord {
    published("audit-plane", &[], "https://ap.acme.com:8443")
}

#[derive(Default)]
struct Recorded(Mutex<Vec<String>>);

impl PlatformRecorder for Recorded {
    fn followed(&self, before: Option<&str>, after: &str, change: &str) -> Result<(), String> {
        self.0.lock().expect("lock").push(format!(
            "followed {change} {} {after}",
            before.unwrap_or("-")
        ));
        Ok(())
    }

    fn refused(&self, held: &str, offered: &str, reason: &str) -> Result<(), String> {
        self.0
            .lock()
            .expect("lock")
            .push(format!("refused {held} {offered} {reason}"));
        Ok(())
    }
}

/// The document a Host reads is the one the Platform Plane publishes, digest checked: the same at
/// both paths, with no member beyond the contract's and nothing of the configuration's secrets.
#[test]
fn arch_009_the_document_is_a_projection_of_named_fields_its_digest_checked() {
    let record = first();
    let bytes = document::encode(&record).expect("encoded");
    assert_eq!(document::decode(&bytes).expect("decoded"), record);
    let value: serde_json::Value = serde_json::from_slice(&bytes).expect("JSON");
    let members: Vec<&str> = value
        .as_object()
        .expect("an object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        members,
        [
            "audit",
            "authority",
            "digest",
            "inventory",
            "org",
            "partition",
            "platform",
            "version"
        ]
    );
    let text = String::from_utf8(bytes.clone()).expect("text");
    assert!(
        !text.contains("platform-plane.key") && !text.contains("attestation"),
        "{text}"
    );
    assert_eq!(value["authority"]["issuer"], "https://ap.acme.com:8443");
    assert_eq!(value["org"], "acme.com");
    assert_eq!(value["partition"], "global");

    let tampered = text.replace("audit.acme.com", "audit.pluto.com");
    let said = document::decode(tampered.as_bytes()).expect_err("refused");
    assert!(said.contains("digest"), "{said}");
    let extra = text.replacen("{\"audit\"", "{\"admin\":\"x\",\"audit\"", 1);
    assert!(document::decode(extra.as_bytes()).is_err());
    let foreign = text.replace("\"org\":\"acme.com\"", "\"org\":\"pluto.com\"");
    assert!(document::decode(foreign.as_bytes()).is_err());
}

/// ARCH-003 (`req1-iam-community.md` Extension points for Enterprise: the Platform Plane replaced
/// on the same state changes no identifier and the Planes between them keep their protocols): a
/// Platform Plane of another implementation publishing the same configuration is the same record
/// to every Host. Its document, served with its own spacing and member order, decodes to the record
/// Community's publishes, its digest checked; a Host holding Community's follows nothing, records
/// nothing and reports no change.
#[test]
fn arch_003_another_platform_plane_serving_the_same_document_changes_nothing() {
    let record = first();
    let community = document::encode(&record).expect("encoded");
    // What another implementation serves: the same members, written its own way.
    let value: serde_json::Value = serde_json::from_slice(&community).expect("JSON");
    let reordered: serde_json::Map<String, serde_json::Value> = value
        .as_object()
        .expect("an object")
        .iter()
        .rev()
        .map(|(name, member)| (name.clone(), member.clone()))
        .collect();
    let served = serde_json::to_vec_pretty(&reordered).expect("written");
    assert_ne!(served, community, "written another way");
    let read = document::decode(&served).expect("the same document, its digest checked");
    assert_eq!(read, record);

    let recorded = Arc::new(Recorded::default());
    let held = HeldPlatform::in_memory(id("platform-plane"))
        .recording(Arc::clone(&recorded) as Arc<dyn PlatformRecorder>);
    assert_eq!(held.offer(record.clone()), Offered::Held(Followed::Moved));
    assert_eq!(held.offer(read), Offered::Held(Followed::Same));
    assert_eq!(held.current(), Some(record));
    assert_eq!(
        recorded.0.lock().expect("lock").len(),
        1,
        "the first record alone is recorded"
    );
    let lifecycle = permguard_core::lifecycle::Lifecycle::new();
    lifecycle.enter(
        permguard_core::lifecycle::HOST,
        permguard_core::lifecycle::Kind::Host,
        true,
        permguard_core::lifecycle::Phase::Ready,
    );
    held.report(&lifecycle);
    let degraded = lifecycle
        .component(permguard_core::lifecycle::HOST)
        .expect("the Host")
        .degraded;
    assert!(degraded.is_empty(), "no change reported: {degraded:?}");
}

/// SEC-047, at the Host: the first record is held and recorded; a new address applies at once; a
/// declared succession is followed; another Authority Plane and a changed history never are, the
/// held record kept and `platform_changed` reported.
#[test]
fn sec_047_the_host_holds_and_follows_only_what_the_platform_plane_declares() {
    let recorded = Arc::new(Recorded::default());
    let held = HeldPlatform::in_memory(id("platform-plane"))
        .recording(Arc::clone(&recorded) as Arc<dyn PlatformRecorder>);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let told = Arc::clone(&seen);
    held.follow(Box::new(move |record: &PlatformRecord| {
        told.lock()
            .expect("lock")
            .push(record.audit().identifier.to_string());
    }));
    let lifecycle = permguard_core::lifecycle::Lifecycle::new();
    lifecycle.enter(
        permguard_core::lifecycle::HOST,
        permguard_core::lifecycle::Kind::Host,
        true,
        permguard_core::lifecycle::Phase::Ready,
    );
    held.report(&lifecycle);
    assert!(!lifecycle.ready(), "no record: not ready");

    assert_eq!(held.offer(first()), Offered::Held(Followed::Moved));
    held.report(&lifecycle);
    assert!(lifecycle.ready(), "a record held: ready");
    assert_eq!(held.offer(first()), Offered::Held(Followed::Same));

    let moved = published("audit-plane", &[], "https://ap-2.acme.com:8443");
    assert_eq!(held.offer(moved.clone()), Offered::Held(Followed::Moved));
    assert_eq!(
        held.current().expect("held").authority().url,
        "https://ap-2.acme.com:8443"
    );

    let succeeded = published(
        "audit-plane/2027",
        &["audit-plane"],
        "https://ap-2.acme.com:8443",
    );
    assert_eq!(
        held.offer(succeeded.clone()),
        Offered::Held(Followed::Succeeded(vec![Kind::AuditPlane]))
    );
    let back = published("audit-plane", &[], "https://ap-2.acme.com:8443");
    assert!(matches!(held.offer(back), Offered::Refused(_)));
    assert_eq!(
        held.current(),
        Some(succeeded.clone()),
        "the held record kept"
    );
    held.report(&lifecycle);
    let degraded: Vec<String> = lifecycle
        .component(permguard_core::lifecycle::HOST)
        .expect("the Host")
        .degraded
        .into_iter()
        .map(|degraded| degraded.capability)
        .collect();
    assert!(degraded.contains(&CHANGED.to_owned()), "{degraded:?}");
    assert!(
        lifecycle.ready(),
        "a Host that holds its record keeps working"
    );

    held.unreachable("connection refused".to_owned());
    held.report(&lifecycle);
    let degraded: Vec<String> = lifecycle
        .component(permguard_core::lifecycle::HOST)
        .expect("the Host")
        .degraded
        .into_iter()
        .map(|degraded| degraded.capability)
        .collect();
    assert!(degraded.contains(&UNREACHABLE.to_owned()), "{degraded:?}");
    assert!(
        lifecycle.ready(),
        "unreachable: the held record keeps serving"
    );

    assert_eq!(
        *seen.lock().expect("lock"),
        [
            id("audit-plane").to_string(),
            id("audit-plane").to_string(),
            id("audit-plane").to_string(),
            id("audit-plane/2027").to_string()
        ],
        "the first, the same read again, the new address, the succession"
    );
    let trail = recorded.0.lock().expect("lock").clone();
    assert_eq!(trail.len(), 4, "{trail:?}");
    assert!(trail[0].starts_with("followed first -"), "{trail:?}");
    assert!(trail[2].starts_with(&format!("followed succession {}", moved.digest())));
    assert!(trail[3].starts_with("refused"), "{trail:?}");
}

#[test]
fn a_document_of_another_platform_plane_is_never_held() {
    let held = HeldPlatform::in_memory(id("platform-plane").clone());
    let other = HeldPlatform::in_memory(
        Identifier::parse("permguard://acme.com/global/us-east-1/platform-plane")
            .expect("an identifier"),
    );
    assert!(matches!(other.offer(first()), Offered::Refused(_)));
    assert!(other.current().is_none());
    assert!(matches!(held.offer(first()), Offered::Held(_)));
}

/// The record is `host/platform.cbor` on a volume: a restart holds it again, and a record of
/// another Platform Plane is not held.
#[test]
fn the_record_is_kept_on_the_volume_and_held_again_at_start() {
    let root = std::env::temp_dir().join(format!(
        "permguard-host-platform-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let _volume = crate::storage::volume::Volume::claim(
        &root,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("claimed");
    let store: Arc<dyn PlatformStore> = Arc::new(VolumePlatform::new(&root));
    let held = HeldPlatform::kept_in(id("platform-plane"), Arc::clone(&store));
    assert!(held.current().is_none());
    assert!(!held.fetched());
    held.offer(first());
    assert!(root.join("host").join(FILE).is_file());

    let again = HeldPlatform::kept_in(id("platform-plane"), Arc::clone(&store));
    assert_eq!(again.current(), Some(first()));
    assert!(!again.fetched(), "held from the volume, not read this boot");
    let elsewhere = HeldPlatform::kept_in(
        Identifier::parse("permguard://acme.com/global/us-east-1/platform-plane")
            .expect("an identifier"),
        store,
    );
    assert!(elsewhere.current().is_none());
    let _ = std::fs::remove_dir_all(&root);
}
