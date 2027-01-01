// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A member's decision log starts before its coordinator delivered the zone keys, and records once
//! they arrive (BUG-0344, iteration 05 decision C11).
//!
//! A binary of its own: the log is composed once per process (`decisions::host_log`), so a test
//! beside it that composed the plane first would hand this one its cached log.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use permguard_core::config::{
    SETTING_AUDIT_PSEUDONYM_ENABLED, SETTING_AUDIT_PSEUDONYM_KEY_REF, SETTING_LOG_ENABLED,
    SETTING_WORKING_DIR,
};
use permguard_core::identifier::{HostId, ZoneId};
use permguard_core::keys::{Jwk, PublicSet, Sign, Signature};
use permguard_core::lifecycle::{HOST, Kind, Phase};
use permguard_core::{BuildSettings, Config, KeyId, KeyManager, Layers, Maintenance};
use permguard_host::composition::{DATA_ATTEST, Host};
use permguard_host::secrets::{
    Coordinator, KeyVersion, Root, ZoneHandle, ZoneKeyring, ZonePurpose,
};

struct Ring(&'static str);

impl Sign for Ring {
    fn active_key_id(&self) -> permguard_core::keys::Result<KeyId> {
        Ok(KeyId::new(self.0))
    }

    fn sign(&self, payload: &[u8]) -> permguard_core::keys::Result<Signature> {
        Ok(Signature::new(
            KeyId::new(self.0),
            "EdDSA",
            payload.to_vec(),
        ))
    }
}

impl PublicSet for Ring {
    fn public_keys(&self) -> permguard_core::keys::Result<Vec<Jwk>> {
        Ok(vec![Jwk::okp(self.0, "Ed25519", "EdDSA", "x")])
    }
}

impl KeyManager for Ring {
    fn name(&self) -> &'static str {
        "ring"
    }

    fn maintain(&self) -> permguard_core::keys::Result<Maintenance> {
        Ok(Maintenance::default())
    }
}

fn config(settings: &[(&str, &str)]) -> Config {
    Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(
            settings
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect::<Vec<(String, String)>>(),
        ),
    )
    .expect("the config builds")
}

/// An engine serving the decision stream, which owes nothing and takes nothing: enough for the
/// plane to compose its decision log.
struct Engine;

impl permguard_host::composition::StreamAppender for Engine {
    fn append(
        &self,
        _: &permguard_core::authz::Resource,
        _: &[u8],
    ) -> Result<permguard_host::composition::StreamReceipt, String> {
        Err("not in this test".to_owned())
    }

    fn append_with(
        &self,
        _: &permguard_core::authz::Resource,
        _: permguard_host::composition::BuildRecords<'_>,
    ) -> Result<permguard_host::composition::StreamReceipt, String> {
        Err("not in this test".to_owned())
    }

    fn pressure(
        &self,
        _: &permguard_core::authz::Resource,
        _: u64,
        _: u64,
    ) -> Result<Option<&'static str>, String> {
        Ok(None)
    }
}

impl permguard_host::composition::StreamEngine for Engine {
    fn producer(&self, _: &str) -> Option<Arc<dyn permguard_host::composition::StreamAppender>> {
        Some(Arc::new(Engine))
    }
}

/// The Data Plane's space on the volume at `working`, claimed: where its decision log witnesses its
/// zone keys, by tenant.
fn on_volume(
    working: &std::path::Path,
) -> (
    permguard_host_core::storage::volume::Volume,
    permguard_host::spaces::Space,
) {
    let volume = permguard_host_core::storage::volume::Volume::claim(
        working,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("the volume is claimed");
    let space = permguard_host::spaces::Space::new(
        permguard_host_core::ids::PlaneId::from_bytes([0xd0; 16]),
        permguard_core::identifier::PermguardId::parse(
            "permguard://cluster.local/global/local-region/platform/data-plane/dp",
        )
        .expect("an identifier"),
    )
    .expect("a space");
    (volume, space)
}

/// BUG-0344: a Data Plane holding no coordinator root and no delivered key yet starts its decision
/// log, which records nothing and holds the process's readiness, saying why; once the zone keys
/// its coordinator delivered are in the Host's keyring the log takes them, names them by their
/// fingerprint, and readiness is released, without a restart.
#[tokio::test]
async fn a_member_records_under_the_zone_keys_delivered_after_it_started() {
    use permguard_core::PlaneTask as _;

    let working = std::env::temp_dir().join(format!(
        "permguard-data-plane-log-zone-keys-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&working);
    std::fs::create_dir_all(&working).expect("a working directory");
    let logging = config(&[
        (SETTING_LOG_ENABLED, "true"),
        (SETTING_AUDIT_PSEUDONYM_ENABLED, "true"),
        (SETTING_AUDIT_PSEUDONYM_KEY_REF, "audit-pseudonym"),
        (SETTING_WORKING_DIR, working.to_str().expect("a path")),
    ]);
    let keyring = Arc::new(ZoneKeyring::default());
    let (volume, space) = on_volume(&working);
    let registration = Host::builder()
        .contracts(permguard_host::membership::contracts::contracts())
        .volume(&volume)
        .space_ring(space.plane_id(), DATA_ATTEST, Arc::new(Ring("data")))
        .space_streams(space.plane_id(), Arc::new(Engine))
        .space("data", space)
        .host_id(HostId::from_bytes([1; 16]))
        .zone_keyring(Arc::clone(&keyring))
        .build()
        .register(permguard_data_plane::plane::declaration(&logging))
        .expect("registers");
    let identity =
        permguard_core::ProductIdentity::new("permguard-data-plane", "Permguard", "", "", "");
    let storage = permguard_std::storage::MemoryStorage::new();
    let audit = permguard_std::audit::RecordingAuditSink::new();
    let server = permguard_core::ServerContext::new(identity, &logging, &storage, &audit)
        .with_plane_handles("data", Arc::new(registration));
    server
        .health()
        .lifecycle()
        .enter("data", Kind::Plane, true, Phase::Serving);
    server.health().lifecycle().advance(HOST, Phase::Serving);
    let context = permguard_core::PlaneContext::new(&server, "data");

    let service = permguard_data_plane::decisions::DecisionService::new();
    service
        .start(&context)
        .await
        .expect("a member without keys yet starts");
    let log = permguard_data_plane::decisions::host_log(&context).expect("the log");
    assert!(log.keys().is_none());
    assert!(!context.health().is_ready(), "nothing can be recorded yet");
    let host = context
        .health()
        .report()
        .components
        .into_iter()
        .find(|component| component.component == HOST)
        .expect("the Host");
    assert!(
        host.reason
            .as_deref()
            .is_some_and(|reason| reason.contains("zone.secrets")),
        "{:?}",
        host.reason
    );

    // The coordinator's keys, as the zone pass holds them once they are received.
    let coordinator = Coordinator::of_root(
        Root::from_material(&[9u8; 32], KeyVersion::new(1).expect("v1")).expect("a root"),
        HostId::from_bytes([5; 16]),
    );
    keyring.replace(vec![
        ZoneHandle::coordinated(ZonePurpose::DecisionCommitment, coordinator.clone()),
        ZoneHandle::coordinated(ZonePurpose::AuditPseudonym, coordinator.clone()),
    ]);
    let mut ready = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if context.health().is_ready() {
            ready = true;
            break;
        }
    }
    assert!(ready, "readiness released once the keys are held");
    let keys = log.keys().expect("in force");
    let zone = ZoneId::from_bytes([2u8; 16]);
    assert_eq!(
        keys.pseudonyms
            .as_ref()
            .expect("the zone's pseudonym key")
            .fingerprint(
                permguard_core::identifier::Tenant::Platform,
                &zone,
                &zone.uuid()
            ),
        ZoneHandle::coordinated(ZonePurpose::AuditPseudonym, coordinator).fingerprint(
            permguard_core::identifier::Tenant::Platform,
            &zone,
            &zone.uuid()
        ),
        "the coordinator's key, named by the coordinator's fingerprint"
    );
    service.stop(&context).await.expect("it stops");
    let _ = std::fs::remove_dir_all(&working);
}
