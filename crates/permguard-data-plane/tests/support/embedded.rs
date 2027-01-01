// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What an application composes to embed the Data Plane, for the suites that start it: the Host
//! on its volume, the Data Plane's space in it, a stream engine that keeps what it is handed, the
//! Data Plane's ring, its zone keys, and the configuration the repository's examples are written
//! for.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use permguard_core::authz::Resource;
use permguard_core::config::{
    SETTING_ASSURANCE_PROFILE, SETTING_AUDIT_PSEUDONYM_ENABLED, SETTING_AUDIT_PSEUDONYM_KEY_REF,
    SETTING_LOG_ENABLED, SETTING_WORKING_DIR,
};
use permguard_core::identifier::HostId;
use permguard_core::keys::{Jwk, PublicSet, Sign, Signature};
use permguard_core::{BuildSettings, Config, KeyId, KeyManager, Layers, Maintenance, Metrics};
use permguard_data_plane::embedded::Capabilities;
use permguard_host::composition::{
    Authorization, BuildRecords, DATA_ATTEST, Host, StreamAppender, StreamEngine, StreamPosition,
    StreamReceipt,
};
use permguard_host::secrets::{Coordinator, KeyVersion, Root, ZoneHandle, ZonePurpose};

/// The Data Plane's signing ring, as the Host composes it: a key that signs whatever it is given.
pub struct Ring;

impl Sign for Ring {
    fn active_key_id(&self) -> permguard_core::keys::Result<KeyId> {
        Ok(KeyId::new("data"))
    }

    fn sign(&self, payload: &[u8]) -> permguard_core::keys::Result<Signature> {
        Ok(Signature::new(
            KeyId::new("data"),
            "EdDSA",
            payload.to_vec(),
        ))
    }
}

impl PublicSet for Ring {
    fn public_keys(&self) -> permguard_core::keys::Result<Vec<Jwk>> {
        Ok(vec![Jwk::okp("data", "Ed25519", "EdDSA", "x")])
    }
}

impl KeyManager for Ring {
    fn name(&self) -> &'static str {
        "data"
    }

    fn maintain(&self) -> permguard_core::keys::Result<Maintenance> {
        Ok(Maintenance::default())
    }
}

/// The Host's stream engine as the application composed it, keeping every record it was handed,
/// by the resource it was appended under.
#[derive(Default)]
pub struct Recording {
    records: Mutex<BTreeMap<String, Vec<Vec<u8>>>>,
}

impl Recording {
    pub fn count(&self) -> usize {
        self.records.lock().unwrap().values().map(Vec::len).sum()
    }
}

impl StreamAppender for Recording {
    fn append(&self, resource: &Resource, record: &[u8]) -> Result<StreamReceipt, String> {
        let mut records = self.records.lock().unwrap();
        let held = records.entry(resource.to_string()).or_default();
        held.push(record.to_vec());
        Ok(StreamReceipt {
            run_id: [7; 16],
            seq: held.len() as u64,
        })
    }

    fn append_with(
        &self,
        resource: &Resource,
        build: BuildRecords<'_>,
    ) -> Result<StreamReceipt, String> {
        let mut records = self.records.lock().unwrap();
        let held = records.entry(resource.to_string()).or_default();
        let built = build(StreamPosition {
            run_id: [7; 16],
            seq: held.len() as u64 + 1,
            prev: [0; 32],
        })?;
        held.extend(built);
        Ok(StreamReceipt {
            run_id: [7; 16],
            seq: held.len() as u64,
        })
    }

    fn pressure(&self, _: &Resource, _: u64, _: u64) -> Result<Option<&'static str>, String> {
        Ok(None)
    }
}

/// The engine hands the one recording appender to every stream it serves but the event history's,
/// whose producer keeps the floor a loaded window reads from: the Plane refuses one that does not.
pub struct Engine {
    recording: Arc<Recording>,
    events: Arc<permguard_data_plane::temporal::testing::MemoryProducer>,
}

impl StreamEngine for Engine {
    fn producer(&self, stream: &str) -> Option<Arc<dyn StreamAppender>> {
        if stream == permguard_events::stream::STREAM {
            return Some(Arc::clone(&self.events) as Arc<dyn StreamAppender>);
        }
        Some(Arc::clone(&self.recording) as Arc<dyn StreamAppender>)
    }
}

pub fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "pg-embedded-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    dir
}

/// The configuration of an embedded Data Plane on `working`, with `extra` settings over the
/// suite's own.
pub fn config(working: &std::path::Path, extra: &[(&str, &str)]) -> Config {
    Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(
            [
                // The profile the repository's examples are written for: their partitions list no
                // `interfaces`, which `production` requires.
                (SETTING_ASSURANCE_PROFILE, "development"),
                (SETTING_LOG_ENABLED, "true"),
                (SETTING_AUDIT_PSEUDONYM_ENABLED, "true"),
                (SETTING_AUDIT_PSEUDONYM_KEY_REF, "audit-pseudonym"),
                (SETTING_WORKING_DIR, working.to_str().expect("a path")),
            ]
            .iter()
            .chain(extra)
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect::<Vec<(String, String)>>(),
        ),
    )
    .expect("the configuration builds")
}

/// The Data Plane's space in the Host the application composes: a plane id of the suite's own.
pub fn space() -> permguard_host::spaces::Space {
    permguard_host::spaces::Space::new(
        permguard_host_core::ids::PlaneId::from_bytes([0xd0; 16]),
        permguard_core::identifier::PermguardId::parse(
            "permguard://cluster.local/global/local-region/platform/data-plane/embedded",
        )
        .expect("an identifier"),
    )
    .expect("a Data Plane's space")
}

/// Where the Data Plane keeps its mirrors on the volume at `working`: its data in its space,
/// `spaces/<plane_id>/data/`.
pub fn mirrors(working: &std::path::Path) -> PathBuf {
    working
        .join(space().directory())
        .join(permguard_host::spaces::DATA)
}

/// The Host the application composes on its volume at `working`: its id, the Data Plane's space,
/// its stream engine, the Data Plane's ring, the zone keys its decision log commits and
/// pseudonymizes with, and an authorization that admits the application's own caller, who is the
/// subject of this suite rather than its authorization.
pub fn host(working: &std::path::Path, streams: Arc<Recording>) -> Host {
    // The application claims its volume, and holds it for as long as the Data Plane runs: here,
    // for the life of the suite's process.
    let volume: &'static permguard_host_core::storage::volume::Volume = Box::leak(Box::new(
        permguard_host_core::storage::volume::Volume::claim(
            working,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("the volume is claimed"),
    ));
    let coordinator = Coordinator::of_root(
        Root::from_material(&[9u8; 32], KeyVersion::new(1).expect("v1")).expect("a root"),
        HostId::from_bytes([1; 16]),
    );
    Host::builder()
        .contracts(permguard_host::membership::contracts::contracts())
        .host_id(HostId::from_bytes([1; 16]))
        .volume(volume)
        .space(permguard_data_plane::PLANE, space())
        .space_streams(
            space().plane_id(),
            Arc::new(Engine {
                recording: streams,
                events: Arc::default(),
            }),
        )
        .space_ring(space().plane_id(), DATA_ATTEST, Arc::new(Ring))
        .zone_key(ZoneHandle::coordinated(
            ZonePurpose::DecisionCommitment,
            coordinator.clone(),
        ))
        .zone_key(ZoneHandle::coordinated(
            ZonePurpose::AuditPseudonym,
            coordinator,
        ))
        .authorization(Arc::new(Authorization::permissive()))
        .build()
}

pub fn capabilities(config: Config, streams: Arc<Recording>) -> Capabilities {
    Capabilities {
        identity: permguard_core::ProductIdentity::new(
            "an-embedding-application",
            "Permguard",
            "",
            "",
            "",
        ),
        host: host(config.working_dir(), streams),
        config,
        storage: Arc::new(permguard_std::storage::MemoryStorage::new()),
        audit: Arc::new(permguard_std::audit::RecordingAuditSink::new()),
        metrics: Metrics::none(),
    }
}
