// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Audit Plane's server as it runs: what its Host answers on its two APIs is its own alone,
//! and what the memberships and the streams of a Host answer is not there, over REST and gRPC.
//!
//! The binary runs by itself, in development, its Platform Plane named and not running. Its
//! listeners refuse a caller who proves nothing before they look at what is asked, so the caller
//! here is the Host's recovery principal: a certificate of the local authority, committed on the
//! volume while the server is stopped, as `permguard host grants bootstrap` does.

#![allow(clippy::expect_used)]

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use permguard_conformance::ports::free_port;
use permguard_core::assurance::AssuranceProfile;
use permguard_host::authz::store::files::FileBootstrap;
use permguard_host::operations::grants::bootstrap;
use permguard_host::operations::mutation::Mutations;
use permguard_host_core::storage::volume::Volume;
use permguard_peer_client::endpoint::Endpoint;
use permguard_peer_client::grpc::GrpcChannel;
use permguard_peer_client::http::Client;
use permguard_peer_client::narrate::Silent;
use permguard_peer_client::tls::{TlsOptions, load_certificates};
use tonic::Code;
use tonic::codegen::http::uri::PathAndQuery;

/// The directory the server works in, removed at the end, and the ports of its two APIs.
struct Deployed {
    dir: PathBuf,
    operations: u16,
    peer: u16,
}

impl Drop for Deployed {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The server as it runs, stopped when dropped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The configuration of an Audit Plane's server whose two APIs listen.
fn configuration(operations: u16, peer: u16, host: u16, audit: u16, platform: u16) -> String {
    format!(
        "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
         log:\n  level: info\n  format: json\n\
         host:\n  addr: 127.0.0.1:{host}\n\
         admin:\n  addr: 127.0.0.1:{operations}\n  \
         tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
         peer:\n  addr: 127.0.0.1:{peer}\n\
         platform:\n  url: https://localhost:{platform}\n  \
         identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  \
         anchor: tls/ca.pem\n\
         auditPlane:\n  name: default\n  public:\n    \
         http: {{ addr: 127.0.0.1:{audit}, tls: {{ cert: tls/audit-plane.pem, key: tls/audit-plane.key }} }}\n"
    )
}

/// Starts the server on `dir`, and waits until its two APIs listen.
fn start(dir: &Path) -> Running {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-audit-plane"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    let mut child = command
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", dir)
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(dir.join("stderr.log")).expect("a log"))
        .spawn()
        .expect("the server starts");
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let running = Running(child);
    let listening = |seen: &str| {
        seen.contains("operations_api.listening") && seen.contains("peer_api.listening")
    };
    let mut seen = String::new();
    let mut buffer = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(60);
    while Instant::now() < deadline && !listening(&seen) {
        match stdout.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => seen.push_str(&String::from_utf8_lossy(&buffer[..read])),
        }
    }
    assert!(
        listening(&seen),
        "{seen}\n{}",
        std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default()
    );
    std::thread::spawn(move || std::io::copy(&mut stdout, &mut std::io::sink()));
    running
}

/// A volume a first start provisioned, a certificate it made committed on it as its recovery
/// principal, and the server started on it again.
fn deployed() -> (Deployed, Running) {
    let port = || free_port().expect("a free loopback port");
    let dir = std::env::temp_dir().join(format!("pg-audit-running-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let deployed = Deployed {
        dir,
        operations: port(),
        peer: port(),
    };
    let dir = &deployed.dir;
    std::fs::write(
        dir.join("config.yml"),
        configuration(deployed.operations, deployed.peer, port(), port(), port()),
    )
    .expect("the configuration is written");
    drop(start(dir));
    let committed =
        load_certificates(&dir.join("tls/audit-plane.pem")).expect("the certificate reads");
    {
        let volume = Volume::claim(dir, AssuranceProfile::Development).expect("a stopped volume");
        let store = FileBootstrap::open(&volume).expect("the commitment's store");
        let mutations = Mutations::open_offline(&volume, permguard_host::audit::REGISTRY, "test")
            .expect("the mutation journal");
        bootstrap(
            &mutations,
            &store,
            &permguard_transport::fingerprint(&committed[0]),
            permguard_core::time::unix_now(),
        )
        .expect("the recovery principal is committed");
    }
    let running = start(dir);
    (deployed, running)
}

/// The recovery principal, trusting the server under the local authority of its volume.
fn recovery(dir: &Path) -> TlsOptions {
    TlsOptions {
        ca_file: Some(dir.join("tls/ca.pem")),
        cert_file: Some(dir.join("tls/audit-plane.pem")),
        key_file: Some(dir.join("tls/audit-plane.key")),
        ..TlsOptions::default()
    }
}

/// A whole request of `host identity verify`: what it names is never reached.
const VERIFIED: &str = r#"{"address":"https://localhost:1","identifier":"permguard://cluster.local/global/local-region/platform/control-plane/billing"}"#;

/// The status a REST call is answered, a change asked with the body of `host identity verify`.
fn rest(deployed: &Deployed, address: &str, method: &str, path: &str) -> u16 {
    let body = (method == "POST").then_some(VERIFIED);
    Client::new(Duration::from_secs(10), recovery(&deployed.dir), true)
        .expect("a client")
        .request(
            &Endpoint::parse(address).expect("an endpoint"),
            method,
            path,
            body,
        )
        .expect("answered")
        .status
}

/// The code a gRPC call of `method` is answered, asked with an empty message.
fn grpc(deployed: &Deployed, address: &str, method: &'static str) -> Code {
    let connected = GrpcChannel::connect(
        &address.replace("https", "grpcs"),
        &recovery(&deployed.dir),
        Box::new(Silent),
    )
    .expect("a channel");
    let mut client = tonic::client::Grpc::new(connected.channel());
    connected
        .run(method, async {
            client
                .ready()
                .await
                .map_err(|error| tonic::Status::unavailable(error.to_string()))?;
            client
                .unary(
                    tonic::Request::new(()),
                    PathAndQuery::from_static(method),
                    tonic_prost::ProstCodec::<(), ()>::default(),
                )
                .await
        })
        .map_or_else(|refused| refused.code(), |_| Code::Ok)
}

/// D-044: an operator who asked `host identity verify` here was refused `503`, over a peer client
/// this server has no use for, and the reads of its streams were refused `503` too.
#[test]
fn the_memberships_and_the_streams_answer_nothing_on_either_api() {
    let (deployed, _running) = deployed();
    let operations = format!("https://localhost:{}", deployed.operations);
    let peer = format!("https://audit-plane.localhost:{}", deployed.peer);
    for address in [&operations, &peer] {
        for (method, path) in [
            ("POST", "/host/v1/identity/verify"),
            ("GET", "/host/v1/members"),
            ("GET", "/host/v1/members/grants"),
            ("POST", "/host/v1/memberships/control/release"),
            ("GET", "/host/v1/streams"),
        ] {
            assert_eq!(
                rest(&deployed, address, method, path),
                404,
                "{method} {path} at {address}"
            );
        }
        for method in [
            "/permguard.membership.v1.MembershipService/VerifyIdentity",
            "/permguard.membership.v1.MembershipService/ListMembers",
            "/permguard.membership.v1.GrantService/ListGrants",
            "/permguard.membership.v1.PeerSessionService/PeerChannel",
            "/permguard.stream.v1.StreamService/ListStreams",
        ] {
            assert_eq!(
                grpc(&deployed, address, method),
                Code::Unimplemented,
                "{method} at {address}"
            );
        }
        // The same caller is answered what the Host says of itself, over both transports.
        assert_eq!(
            rest(&deployed, address, "GET", "/host/v1/identity"),
            200,
            "the Host's identity at {address}"
        );
        assert_eq!(
            grpc(
                &deployed,
                address,
                "/permguard.host.v1.IdentityService/GetIdentity"
            ),
            Code::Ok,
            "the Host's identity at {address}"
        );
    }
}
