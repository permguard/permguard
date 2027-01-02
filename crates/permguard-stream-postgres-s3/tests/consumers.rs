// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Plane that receives streams asks the backend for, and when.
//!
//! The test needs both servers, as `permguard_host_postgres::testing` and `permguard_s3::testing`
//! say, and is skipped without them.

#![allow(clippy::expect_used)]

use std::sync::Arc;
use std::time::Duration;

use permguard_core::config::{self, BuildSettings, Config, Layers};
use permguard_core::domains::{digest, protected};
use permguard_host::composition::{ArrivalsRelayed, Backend, Opening, StreamOpening};
use permguard_host::identity::{Identity, Suite, directories};
use permguard_host::keys::FileKeyProvider;
use permguard_host::keys::ring::{Policy, Ring};
use permguard_host_postgres::testing::{Cases, server};
use permguard_host_postgres_s3::{Connected, shared};
use permguard_stream::engine::consumer::store::ConsumerRuns;
use permguard_stream::engine::open::PlaneStreams;
use permguard_stream::engine::{Descriptor, RecordCodec, ResourceShape, Retention};
use permguard_stream_postgres_s3::{OWNER, SCHEMA};

/// SEC-018: a Plane finds where its consumers' runs are kept; what relays the arrivals between the
/// instances is the Host's alone.
#[test]
fn a_plane_is_handed_the_runs_and_not_the_relay_on_postgresql_and_s3() {
    let test = "a_plane_is_handed_the_runs_and_not_the_relay_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), permguard_s3::testing::scratch(test)) else {
        return;
    };
    let cases = Cases::with(server, &[SCHEMA]);
    let connected = Connected {
        database: cases.next(),
        bucket,
    };
    let backend = shared(&connected, &[OWNER]).expect("the stores");

    assert!(backend.handle::<ConsumerRuns>().is_some());
    assert!(backend.host_handle::<ConsumerRuns>().is_none());
    assert!(backend.host_handle::<ArrivalsRelayed>().is_some());
    assert!(backend.handle::<ArrivalsRelayed>().is_none());
}

/// The records of the stream below: text.
struct Text;

impl RecordCodec for Text {
    type Record = String;

    fn encode(&self, record: &String) -> Result<Vec<u8>, String> {
        Ok(record.as_bytes().to_vec())
    }

    fn decode(&self, bytes: &[u8]) -> Result<String, String> {
        String::from_utf8(bytes.to_vec()).map_err(|error| error.to_string())
    }
}

/// Memberships that say nothing of any stream.
struct Silent;

impl permguard_host::streams::Retention for Silent {
    fn seconds(
        &self,
        _: permguard_host_core::manifest::TaskType,
        _: &str,
        _: &permguard_core::identifier::HostId,
    ) -> Option<u64> {
        None
    }

    fn receives(&self, _: permguard_host_core::manifest::TaskType, _: &str) -> bool {
        false
    }
}

/// A Plane asks the backend for the runs of the streams it receives when it opens one, not before:
/// on a backend that keeps none, a Plane that receives nothing opens, and its producers are none,
/// as on any shared backend; one that opens a consumer is refused, saying what is missing.
#[test]
fn a_plane_asks_for_the_runs_of_a_stream_when_it_receives_it_on_postgresql_and_s3() {
    let test = "a_plane_asks_for_the_runs_of_a_stream_when_it_receives_it_on_postgresql_and_s3";
    let (Some(server), Some(bucket)) = (server(test), permguard_s3::testing::scratch(test)) else {
        return;
    };
    let cases = Cases::with(server, &[SCHEMA]);
    let connected = Connected {
        database: cases.next(),
        bucket,
    };
    let keeps = shared(&connected, &[OWNER]).expect("the stores, with the streams'");
    let keeps_none = shared(&connected, &[]).expect("the Host's stores");
    let config = Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test"),
        [config::SETTING_RUNTIME_PLANES],
        Layers::new().with_file([(
            config::SETTING_DEVELOPMENT_MODE.to_owned(),
            "true".to_owned(),
        )]),
    )
    .expect("the settings read");

    let root =
        std::env::temp_dir().join(format!("permguard-stream-consumers-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let volume = permguard_host_core::storage::volume::Volume::claim(
        &root,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("the keys' directory");
    let now = permguard_core::time::unix_now();
    let identity = Arc::new(
        Identity::provision(
            &volume,
            Arc::new(FileKeyProvider::new(
                directories(&volume).expect("the identity directory").1,
            )),
            Suite::Ed25519Sha256V1,
            now,
            now * 1000,
        )
        .expect("provisioned"),
    );
    let time = Arc::new(permguard_host::time::TimeGuard::system(
        Duration::from_secs(30),
    ));
    let operations = Arc::new(
        Ring::open(
            &volume,
            permguard_host_core::rings::HOST_OPERATIONS,
            Suite::Ed25519Sha256V1,
            Policy {
                publish_ahead: Duration::from_secs(600),
                rotate_every: Duration::from_secs(3600),
                retain: Duration::from_secs(7200),
            },
            Arc::clone(&time),
        )
        .expect("the ring opens")
        .with_binder(identity.clone()),
    );
    let retention: Arc<dyn permguard_host::streams::Retention> = Arc::new(Silent);
    let descriptor = || Descriptor {
        plane: "data".to_owned(),
        stream_type: "decisions".to_owned(),
        version: 1,
        batch_typ: protected::DECISION_BATCH,
        record_domain: digest::DECISION_RECORD,
        codec_version: 1,
        event_types: Vec::new(),
        resource_shape: ResourceShape::Ledger,
        max_record_bytes: 4096,
        max_batch_records: 100,
        retention: Retention::Evidence,
        subscription_required: true,
        ring: permguard_host_core::rings::DATA_ATTEST,
        task: None,
    };
    let opening = |shared| Opening {
        plane: "control",
        config: &config,
        space: None,
        backend: Backend::Shared(shared),
        streams: Some(StreamOpening {
            identity: &identity,
            operations: &operations,
            time: &time,
            retention: &retention,
            rings: &[],
            planes: &["control"],
        }),
    };

    let keeps = opening(&keeps);
    PlaneStreams::open(&keeps)
        .expect("opened")
        .expect("a Host with its operations ring")
        .consumer(descriptor(), Text)
        .expect("the backend keeps its runs");

    let keeps_none = opening(&keeps_none);
    let streams = PlaneStreams::open(&keeps_none)
        .expect("a Plane that receives nothing opens")
        .expect("a Host with its operations ring");
    assert!(
        streams
            .producer(descriptor(), Text)
            .expect("asked for nothing")
            .is_none()
    );
    let refused = streams
        .consumer(descriptor(), Text)
        .expect_err("no store for what it receives");
    assert!(
        format!("{refused:#}").contains("the shared backend keeps no stream consumer's runs"),
        "{refused:#}"
    );
    let _ = std::fs::remove_dir_all(&root);
}
