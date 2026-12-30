// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The control plane's composition (WP-2.1, P1): what it declares to the Host, and that it gets
//! those handles and nothing else.
//!
//! The plane holds no key manager, audit recorder or secret store: its declaration is what reaches
//! the Host, and the registration answers typed handles for what it declared. A handle it did not
//! declare is refused, and a declaration that collides with another plane's stops the start.

#![allow(clippy::expect_used)]

use std::sync::Arc;

use permguard_core::identifier::HostId;
use permguard_core::keys::{Jwk, PublicSet, Sign, Signature};
use permguard_core::{BuildSettings, Config, KeyId, KeyManager, Layers, Maintenance};
use permguard_host::composition::{
    CompositionError, DATA_ATTEST, DecisionBatchV1, Declaration, HOST_OPERATIONS, HeadStatementV1,
    Host,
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
    fn key_set(&self) -> permguard_core::keys::Result<permguard_core::keys::KeySetView> {
        Ok(permguard_core::keys::KeySetView {
            epoch: 1,
            digest: [0x5a; 32],
            algorithm: "EdDSA",
        })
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

fn config() -> Config {
    Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Vec::<String>::new(),
        Layers::new(),
    )
    .expect("the config builds")
}

fn host() -> Host {
    Host::builder()
        .ring(
            permguard_host::composition::CONTROL_ATTEST,
            Arc::new(Ring("control")),
        )
        .ring(DATA_ATTEST, Arc::new(Ring("data")))
        .ring(HOST_OPERATIONS, Arc::new(Ring("operations")))
        .build()
}

#[test]
fn both_planes_register_on_one_host_without_colliding() {
    let host = host();
    let config = config();
    host.register(permguard_control_plane_server::module().declaration(&config))
        .expect("the control plane registers");
    host.register(permguard_data_plane::plane::declaration(&config))
        .expect("the data plane registers beside it");
}

#[test]
fn the_control_plane_gets_what_it_declared_and_nothing_else() {
    let registration = host()
        .register(permguard_control_plane_server::module().declaration(&config()))
        .expect("registers");

    let signer = registration
        .signer::<HeadStatementV1>()
        .expect("declared")
        .expect("the ring is composed");
    assert_eq!(signer.active_key_id().expect("a key").as_str(), "control");
    registration
        .public_keys(DATA_ATTEST)
        .expect("declared")
        .expect("composed");

    for refused in [
        registration.signer::<DecisionBatchV1>().map(|_| ()),
        registration.public_keys(HOST_OPERATIONS).map(|_| ()),
        registration
            .audit::<permguard_data_plane::handles::DataPlaneAudit>()
            .map(|_| ()),
    ] {
        assert!(
            matches!(refused, Err(CompositionError::Undeclared { .. })),
            "{refused:?}"
        );
    }
}

#[test]
fn a_declaration_colliding_with_the_control_planes_fails_registration() {
    let host = host();
    let config = config();
    host.register(permguard_control_plane_server::module().declaration(&config))
        .expect("registers");

    let twice = host
        .register(permguard_control_plane_server::module().declaration(&config))
        .expect_err("a plane registers once");
    assert!(
        matches!(twice, CompositionError::AlreadyRegistered(_)),
        "{twice}"
    );

    let rival = host
        .register(Declaration::new("rival").signs::<HeadStatementV1>())
        .expect_err("another plane signing head statements");
    assert!(
        matches!(&rival, CompositionError::Collision { first, .. } if first == "control"),
        "{rival}"
    );
}

/// WP-2.12: with the Host's clock in anomaly the control plane's head statements, which carry
/// `signed_at`, are not signed; once the wall clock catches up they are again.
#[test]
fn a_clock_anomaly_stops_the_control_planes_head_statements() {
    use permguard_host::time::{ManualClock, ManualMonotonic, TimeGuard};
    use permguard_objects::digest::Digest;
    use permguard_objects::statement::HeadStatement;

    const START: i64 = 1_800_000_000;
    let wall = Arc::new(ManualClock::at(START));
    let time = Arc::new(TimeGuard::new(
        wall.clone(),
        Arc::new(ManualMonotonic::default()),
        std::time::Duration::from_secs(30),
    ));
    let host = Host::builder()
        .ring(
            permguard_host::composition::CONTROL_ATTEST,
            Arc::new(Ring("control")),
        )
        .time(time)
        .build();
    let registration = host
        .register(permguard_control_plane_server::module().declaration(&config()))
        .expect("the control plane registers");
    let signer = registration
        .signer::<HeadStatementV1>()
        .expect("declared")
        .expect("composed");
    let statement = HeadStatement {
        zone: "0198f2aa-0000-7000-8000-000000000001".into(),
        ledger: "0198f3bb-0000-7000-8000-000000000002".into(),
        r#ref: "main".into(),
        digest: Digest::compute(b"commit"),
        counter: 1,
        signed_at: START,
        authority_host_id: HostId::from_bytes([0x11; 16]),
        ref_digest: Digest::compute(b"ref state"),
        ring_epoch: 0,
        key_set_digest: Digest::compute(b"key set"),
    };
    // The typed signer signs the statement, never bytes (WP-3.2).
    let sign = |statement: &HeadStatement| signer.sign(statement);
    sign(&statement).expect("a sound clock signs");

    wall.jump(-3_600);
    let refused = sign(&statement).expect_err("in anomaly");
    assert!(refused.to_string().contains("anomaly"), "{refused}");

    wall.jump(3_600);
    sign(&statement).expect("the wall clock caught up");
}

/// WP-2.3: the content types reserved to the Host, its identity document, a succession, a ring
/// binding and its session protocol, are no plane's artifact: the control plane's ring declaring
/// one as its artifact is refused, and its own declaration names none.
#[test]
fn the_control_plane_cannot_declare_what_only_the_host_identity_signs() {
    use permguard_host::composition::{Artifact, HOST_RESERVED};

    struct ForgedProof;

    impl Artifact for ForgedProof {
        const TYPE: &'static str = permguard_core::domains::protected::HOST_SESSION;
        const RING: permguard_host::composition::RingId =
            permguard_host::composition::CONTROL_ATTEST;
        const TIME_SENSITIVE: bool = false;
    }

    let Err(refused) = host().register(Declaration::new("control").signs::<ForgedProof>()) else {
        panic!("the Host's session protocol is no plane's artifact");
    };
    assert!(
        matches!(&refused, CompositionError::Reserved { artifact, .. } if artifact == ForgedProof::TYPE),
        "{refused}"
    );
    assert!(HOST_RESERVED.contains(&permguard_core::domains::protected::HOST_RING_BINDING));
    host()
        .register(permguard_control_plane_server::module().declaration(&config()))
        .expect("the control plane declares nothing reserved");
}

/// WP-2.11: the composed binary, under the default `production` profile, refuses a public listener
/// serving in the clear on every interface before it binds anything, naming the listener and the
/// two ways out.
#[test]
fn the_composed_binary_refuses_a_public_listener_in_the_clear_beyond_loopback() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-control-plane-clear-listener-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let config = dir.join("config.yml");
    std::fs::write(
        &config,
        format!(
            "working_dir: {}\ncontrolPlane:\n  public:\n    http:\n      addr: 0.0.0.0:0\n",
            dir.display()
        ),
    )
    .expect("the configuration is written");
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_permguard-control-plane"));
    for (variable, _) in std::env::vars_os() {
        if variable.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(variable);
        }
    }
    let mut child = command
        .arg(&config)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the binary runs");
    // A process that did not refuse would serve until stopped: bounded, then failed.
    let started = std::time::Instant::now();
    while child.try_wait().expect("waitable").is_none() {
        if started.elapsed() > std::time::Duration::from_secs(30) {
            let _ = child.kill();
            panic!("the binary started serving a public listener in the clear");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let output = child.wait_with_output().expect("its output");
    assert!(!output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stderr).into_owned()
        + String::from_utf8_lossy(&output.stdout).as_ref();
    assert!(text.contains("the control-http listener"), "{text}");
    assert!(
        text.contains(permguard_core::domains::assurance::RELAX_TLS_TERMINATED_UPSTREAM),
        "{text}"
    );
    assert!(!text.contains("panicked"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The membership store's answer a test fixes, as the Operations API would give it.
struct Members;

impl permguard_host::composition::ServingMembers for Members {
    fn serving_members(
        &self,
        _: &permguard_core::authz::Resource,
    ) -> Vec<permguard_host::api::members::ServingMemberView> {
        Vec::new()
    }

    fn import_origins(
        &self,
        _: &permguard_core::authz::Resource,
    ) -> Result<permguard_host::membership::import::OriginSet, String> {
        Ok(permguard_host::membership::import::OriginSet {
            revision: [3; 32],
            origins: Vec::new(),
            spaces: Vec::new(),
        })
    }
}

/// WP-6.2c1: the control plane provides `events.import`, so it signs its checkpoints and reads the
/// required origins; the data plane does neither, and no plane may claim the side the member's Host
/// serves.
#[test]
fn the_import_provider_reads_the_origins_and_signs_checkpoints_and_nothing_else_does() {
    use permguard_host::composition::ImportCheckpointV1;
    use permguard_host::membership::record::TaskType;

    let host = Host::builder()
        .ring(
            permguard_host::composition::CONTROL_ATTEST,
            Arc::new(Ring("control")),
        )
        .ring(DATA_ATTEST, Arc::new(Ring("data")))
        .memberships(Arc::new(Members))
        .build();
    let config = config();
    let control = host
        .register(permguard_control_plane_server::module().declaration(&config))
        .expect("the control plane registers");
    let ledger = permguard_core::authz::Resource::ledger(
        "data",
        permguard_core::identifier::Tenant::Platform,
        permguard_core::identifier::ZoneId::from_bytes([0x0a; 16]),
        permguard_core::identifier::LedgerId::from_bytes([0x0b; 16]),
    );
    control
        .signer::<ImportCheckpointV1>()
        .expect("declared")
        .expect("the ring is composed");
    assert_eq!(
        control
            .import_origins(&ledger)
            .expect("the provider of events.import")
            .expect("read")
            .revision,
        [3; 32]
    );
    let data = host
        .register(permguard_data_plane::plane::declaration(&config))
        .expect("the data plane registers");
    assert!(data.import_origins(&ledger).is_none(), "not its task");
    assert!(data.serving_members(&ledger).is_empty());
    assert!(matches!(
        data.signer::<ImportCheckpointV1>(),
        Err(CompositionError::Undeclared { .. })
    ));
    let claiming = host
        .register(Declaration::new("rival").uses_task(TaskType::EventsImport, 1))
        .expect_err("the member's Host consumes events.import");
    assert!(
        matches!(&claiming, CompositionError::Collision { first, .. } if first == "host"),
        "{claiming}"
    );
}
