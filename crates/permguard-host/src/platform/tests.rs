// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

#![allow(clippy::expect_used)]

use super::*;
use permguard_core::identifier::Kind;
use permguard_core::platform::PlatformPlaneConfig;

const PLANES: &str = "permguard://acme.com/global/eu-west-1/platform";

fn id(path: &str) -> PermguardId {
    PermguardId::parse(&format!("{PLANES}/{path}")).expect("an identifier")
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
        "credential:
  cert: /etc/permguard/credentials/platform-plane.pem
  key: /etc/permguard/credentials/platform-plane.key
authority:
  identifier: {PLANES}/authority-plane
  url: {authority_url}
audit:
  identifier: {PLANES}/{audit}
  peer: https://audit.acme.internal:5445
  url: https://audit.acme.com:9443
  history:{}
inventory:
  identifier: {PLANES}/inventory-plane/default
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
    document::publish(&config, &id("platform-plane"), sources()).expect("published")
}

/// The infrastructure's sources of the partition: a private CA and a SPIFFE trust domain.
fn sources() -> Vec<permguard_core::platform::InfrastructureSource> {
    use permguard_core::platform::{InfrastructureSource, SourceKind};
    vec![
        InfrastructureSource {
            name: "acme-ca".to_owned(),
            kind: SourceKind::X509,
        },
        InfrastructureSource {
            name: "acme-spire".to_owned(),
            kind: SourceKind::Spiffe,
        },
    ]
}

fn first() -> PlatformRecord {
    published("audit-plane/default", &[], "https://ap.acme.com:8443")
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
            "infrastructure",
            "inventory",
            "org",
            "partition",
            "platform",
            "version"
        ]
    );
    let text = String::from_utf8(bytes.clone()).expect("text");
    assert!(
        !text.contains("platform-plane.key") && !text.contains("credential"),
        "{text}"
    );
    assert_eq!(value["authority"]["issuer"], "https://ap.acme.com:8443");
    assert_eq!(value["org"], "acme.com");
    assert_eq!(value["partition"], "global");
    // The infrastructure's sources by name and kind only, inside the digest.
    assert_eq!(
        value["infrastructure"],
        serde_json::json!({ "sources": [
            { "name": "acme-ca", "kind": "x509" },
            { "name": "acme-spire", "kind": "spiffe" }
        ] })
    );
    let narrowed = text.replace(",{\"kind\":\"spiffe\",\"name\":\"acme-spire\"}", "");
    assert_ne!(narrowed, text);
    let said = document::decode(narrowed.as_bytes()).expect_err("refused");
    assert!(said.contains("digest"), "{said}");
    let oidc = text.replace("\"kind\":\"spiffe\"", "\"kind\":\"oidc\"");
    let said = document::decode(oidc.as_bytes()).expect_err("refused");
    assert!(said.contains("`acme-spire` of kind `oidc`"), "{said}");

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

    let moved = published("audit-plane/default", &[], "https://ap-2.acme.com:8443");
    assert_eq!(held.offer(moved.clone()), Offered::Held(Followed::Moved));
    assert_eq!(
        held.current().expect("held").authority().url,
        "https://ap-2.acme.com:8443"
    );

    let succeeded = published(
        "audit-plane/2027",
        &["audit-plane/default"],
        "https://ap-2.acme.com:8443",
    );
    assert_eq!(
        held.offer(succeeded.clone()),
        Offered::Held(Followed::Succeeded(vec![Kind::AuditPlane]))
    );
    let back = published("audit-plane/default", &[], "https://ap-2.acme.com:8443");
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
            id("audit-plane/default").to_string(),
            id("audit-plane/default").to_string(),
            id("audit-plane/default").to_string(),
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
        PermguardId::parse("permguard://acme.com/global/us-east-1/platform/platform-plane")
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
    let _volume = permguard_host_core::storage::volume::Volume::claim(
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
        PermguardId::parse("permguard://acme.com/global/us-east-1/platform/platform-plane")
            .expect("an identifier"),
        store,
    );
    assert!(elsewhere.current().is_none());
    let _ = std::fs::remove_dir_all(&root);
}

/// The record of `first()`'s Planes whose infrastructure's sources are `sources`.
fn proved_by(sources: &[(&str, permguard_core::platform::SourceKind)]) -> PlatformRecord {
    let record = first();
    document::sealed(
        record.platform().clone(),
        sources
            .iter()
            .map(
                |(name, kind)| permguard_core::platform::InfrastructureSource {
                    name: (*name).to_owned(),
                    kind: *kind,
                },
            )
            .collect(),
        record.authority().clone(),
        record.audit().clone(),
        record.inventory().clone(),
    )
    .expect("sealed")
}

/// SEC-054, D29: a Host refuses a credential it holds, its own or a space's, of a kind no source of
/// `infrastructure.sources` has, naming the setting: a certificate in a SPIFFE-only platform, an
/// SVID in a CA-only one; a platform that names both kinds takes both.
#[test]
fn sec_054_a_credential_of_a_kind_no_infrastructure_source_has_is_refused_naming_its_setting() {
    use permguard_core::platform::SourceKind::{Spiffe, X509};
    let certificate = |setting| HeldCredential {
        setting,
        kind: X509,
    };
    let svid = |setting| HeldCredential {
        setting,
        kind: Spiffe,
    };
    let ca_only = proved_by(&[("acme-ca", X509)]);
    let spiffe_only = proved_by(&[("acme-spire", Spiffe)]);
    let both = proved_by(&[("acme-ca", X509), ("acme-spire", Spiffe)]);

    let said = check_credentials(
        &spiffe_only,
        &[certificate("credential"), svid("dataPlane.credential")],
    )
    .expect_err("a certificate in a SPIFFE-only platform");
    assert!(
        said.starts_with(
            "`credential` is a certificate, of kind `x509`, and the platform's \
             platformPlane.infrastructure.sources names no source of that kind, only acme-spire \
             (spiffe)"
        ),
        "{said}"
    );
    assert!(
        said.ends_with("give it an SVID of a `spiffe` source it names"),
        "{said}"
    );

    let said = check_credentials(
        &ca_only,
        &[certificate("credential"), svid("dataPlane.credential")],
    )
    .expect_err("an SVID in a CA-only platform");
    assert!(
        said.starts_with("`dataPlane.credential` is an SVID, of kind `spiffe`"),
        "{said}"
    );
    assert!(said.contains("only acme-ca (x509)"), "{said}");

    check_credentials(
        &both,
        &[certificate("credential"), svid("dataPlane.credential")],
    )
    .expect("a platform of both kinds");
    check_credentials(&ca_only, &[certificate("credential")]).expect("certificates on a CA");
    check_credentials(&spiffe_only, &[svid("credential")]).expect("SVIDs on a trust domain");
}

/// SEC-054 at the first start: the first document that names no source of a credential the Host
/// holds is not held, and the Host stops, its reason kept; a record held already is followed when
/// a refresh removes the kind, its next token and next start refused, never the running Host.
#[test]
fn sec_054_the_first_document_without_a_source_of_a_held_credential_stops_the_host() {
    use permguard_core::platform::SourceKind::{Spiffe, X509};
    use std::sync::atomic::AtomicUsize;
    let stops = Arc::new(AtomicUsize::new(0));
    let stopping = || {
        let stops = Arc::clone(&stops);
        Box::new(move || {
            stops.fetch_add(1, Ordering::SeqCst);
        }) as Stop
    };
    let held = vec![HeldCredential {
        setting: "credential",
        kind: Spiffe,
    }];

    let fresh = HeldPlatform::in_memory(id("platform-plane")).admitting(held.clone(), stopping());
    let refused = fresh.offer(proved_by(&[("acme-ca", X509)]));
    assert!(
        matches!(&refused, Offered::Refused(reason) if reason.starts_with("`credential` is an SVID")),
        "{refused:?}"
    );
    assert_eq!(fresh.current(), None, "nothing is held");
    assert_eq!(stops.load(Ordering::SeqCst), 1);
    assert!(
        fresh
            .stop_reason()
            .is_some_and(|reason| reason.contains("acme-ca (x509)"))
    );
    assert!(!fresh.is_changed(), "no platform_changed: the Host stops");

    let admitted = HeldPlatform::in_memory(id("platform-plane")).admitting(held, stopping());
    let both = proved_by(&[("acme-ca", X509), ("acme-spire", Spiffe)]);
    assert!(matches!(admitted.offer(both), Offered::Held(_)));
    let removed = proved_by(&[("acme-ca", X509)]);
    assert!(matches!(
        admitted.offer(removed.clone()),
        Offered::Held(Followed::Moved)
    ));
    assert_eq!(admitted.current(), Some(removed));
    assert_eq!(
        stops.load(Ordering::SeqCst),
        1,
        "a running Host is not stopped"
    );
    assert_eq!(admitted.stop_reason(), None);
}
