// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! An unfederated Host (`req1-iam-community.md` Trust: federated or unfederated; SEC-049): it
//! starts with no Platform Plane, no credential and no Authority Plane client, answers as
//! `<host.namespace>infrastructure-host/<host_id>`, holds nothing of a partition, keeps and seals
//! its own trail, and refuses a Plane that needs a space.

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use permguard_core::identifier::{Kind, PermguardId};
use permguard_core::{BoxFuture, BuildSettings, ProductIdentity, ServerContext, ServerHost};
use permguard_runtime::Composition;
use permguard_std::audit::RecordingAuditSink;
use permguard_std::storage::MemoryStorage;

const NAMESPACE: &str = "permguard://acme.com/global/eu-west-1/";

/// What the server host saw of the Host when it ran.
#[derive(Debug, Default, Clone)]
struct Seen {
    runs: usize,
    identifier: Option<PermguardId>,
    holds: Vec<String>,
    degraded: Vec<String>,
}

/// A server host that binds nothing: it records what the Host gave it and returns when asked to
/// stop.
struct Recording(Arc<Mutex<Seen>>);

impl ServerHost for Recording {
    fn name(&self) -> &'static str {
        "recording"
    }

    fn run<'a>(
        &'a self,
        context: &'a ServerContext<'a>,
        shutdown: BoxFuture<'a, ()>,
    ) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            {
                let mut seen = self.0.lock().expect("not poisoned");
                seen.runs += 1;
                seen.identifier = context
                    .identifier(permguard_core::server::HOST_IDENTIFIER)
                    .cloned();
                let lifecycle = context.health().lifecycle();
                seen.holds = lifecycle.holds().into_values().collect();
                seen.degraded = lifecycle
                    .report(permguard_core::lifecycle::HOST)
                    .degraded
                    .into_iter()
                    .map(|degraded| degraded.capability)
                    .collect();
            }
            shutdown.await;
            Ok(())
        })
    }
}

/// A composition with no credential provisioner and no client to read a Platform Plane with:
/// what an unfederated build composes. It still supplies how a Host reaches its Audit and Inventory
/// Plane, as every `PlaneServer` does, and that reach refuses to be built: an unfederated Host
/// never asks for it.
fn composition(seen: &Arc<Mutex<Seen>>) -> Composition {
    Composition::new(
        ProductIdentity::new("demo-x", "Demo X", "A tagline", "Demo X CLI", "<art>"),
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Box::new(Recording(Arc::clone(seen))),
        Box::new(MemoryStorage::new()),
        Box::new(RecordingAuditSink::new()),
    )
    .with_shutdown_signal(|| Box::pin(std::future::ready(())))
    .with_shared_peers(|_, _| {
        Err(anyhow::anyhow!(
            "an unfederated Host built how it reaches an Audit or Inventory Plane"
        ))
    })
}

fn fixture(name: &str, rest: &str) -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!(
        "permguard-runtime-trust-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the fixture directory");
    let volume = dir.join("volume");
    let file = dir.join("config.yml");
    std::fs::write(
        &file,
        format!(
            "assurance:\n  profile: development\nworking_dir: {}\npublic:\n  http: 127.0.0.1:0\n\
             host:\n  trust: unfederated\n  namespace: {NAMESPACE}\n{rest}",
            volume.to_str().expect("a UTF-8 path"),
        ),
    )
    .expect("the configuration file");
    (file, volume)
}

async fn start(composition: &Composition, file: &Path) -> Result<()> {
    let config = composition.config_from(Some(file), std::iter::empty())?;
    let mut out = Vec::new();
    composition.serve(&config, file, &mut out).await
}

#[tokio::test]
async fn sec_049_an_unfederated_host_starts_alone_as_an_infrastructure_host() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let composition = composition(&seen);
    let (file, volume) = fixture("alone", "");

    start(&composition, &file)
        .await
        .expect("an unfederated Host needs no Platform Plane, credential or Authority client");

    let seen = seen.lock().expect("not poisoned").clone();
    assert_eq!(seen.runs, 1, "the server host ran once");
    let identifier = seen.identifier.expect("the Host answers as an identifier");
    assert_eq!(identifier.kind(), Kind::InfrastructureHost);
    let text = identifier.to_string();
    assert!(text.starts_with(NAMESPACE), "{text}");
    // The name is the host_id the identity holds.
    let claimed = permguard_host_core::storage::volume::Volume::claim(
        &volume,
        permguard_core::assurance::AssuranceProfile::Development,
    )
    .expect("the volume is released once the start returns");
    let host_id = permguard_host::identity::witness_of(&claimed)
        .expect("the identity is read")
        .map(|_| identifier.name().map(|name| name.as_str().to_owned()))
        .expect("the start provisioned an identity");
    assert!(host_id.is_some(), "{text}");
    // Nothing of a partition holds or degrades it: no Platform Plane, no Authority Plane.
    assert!(
        !seen
            .holds
            .iter()
            .any(|hold| hold.contains("Platform Plane")),
        "{:?}",
        seen.holds
    );
    assert!(
        !seen
            .degraded
            .iter()
            .any(|capability| capability.starts_with("platform") || capability == "token-status"),
        "{:?}",
        seen.degraded
    );
    // It holds no platform record and no credential of its own.
    assert!(!volume.join("host/platform.cbor").exists());
    // Its own trail is kept on its volume.
    assert!(volume.join("host/audit").exists(), "the Host's trail");
}

#[tokio::test]
async fn sec_049_an_unfederated_host_runs_no_space() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let composition = composition(&seen).with_plane_declaration(|_| {
        Some((
            "control",
            true,
            permguard_host::composition::Declaration::new("control"),
        ))
    });
    // Declared and not turned off: every declared Plane runs unless `runtime.planes` says.
    let (file, volume) = fixture("space", "");

    let refused = start(&composition, &file)
        .await
        .expect_err("a Plane that needs a space");

    let said = format!("{refused:#}");
    assert!(said.contains("unfederated"), "{said}");
    assert!(said.contains("control"), "{said}");
    assert_eq!(seen.lock().expect("not poisoned").runs, 0);
    assert!(!volume.exists(), "refused before the volume is touched");
}

#[tokio::test]
async fn sec_049_an_unfederated_host_naming_a_platform_never_starts() {
    let seen = Arc::new(Mutex::new(Seen::default()));
    let composition = composition(&seen);
    let (file, _) = fixture(
        "platform",
        "platform:\n  url: https://platform.example:11443\n  identifier: \
         permguard://acme.com/global/eu-west-1/platform/platform-plane\n  anchor: anchor.pem\n",
    );

    let refused = start(&composition, &file)
        .await
        .expect_err("a platform on an unfederated Host");

    let said = format!("{refused:#}");
    assert!(said.contains("`platform`"), "{said}");
    assert_eq!(seen.lock().expect("not poisoned").runs, 0);
}
