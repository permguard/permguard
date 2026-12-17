// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Platform Plane's routes, on its listener, in a process that runs it alone
//! (`req1-iam-community.md` Platform Plane: Read-only, Public, and proved, Starts alone; ARCH-009).
//!
//! `GET /.well-known/permguard-platform` and `GET /platform/v1` serve the same document, without a
//! token; no other method changes anything there, and the Plane has no gRPC service.

#![allow(clippy::expect_used)]

mod support;

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use permguard_client::narrate::Silent;
use permguard_client::tls::TlsOptions;

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-all-in-one"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .expect("a free port")
        .local_addr()
        .expect("its address")
        .port()
}

/// The process and its volume, both gone when dropped.
struct Running {
    child: Child,
    dir: PathBuf,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Starts the runtime with the Platform Plane alone on `port`: no Authority, Audit, Inventory,
/// Control or Data Plane runs beside it.
fn start(dir: &Path, port: u16) -> Running {
    start_reading(dir, port, port, free_port())
}

/// The same, the Host reading the Platform Plane's document at `https://localhost:{url_port}` and
/// its probes on `host`.
fn start_reading(dir: &Path, port: u16, url_port: u16, host: u16) -> Running {
    std::fs::write(
        dir.join("config.yml"),
        format!(
            concat!(
                "development_mode: true\nautogenerate: true\n",
                "assurance: {{ profile: development }}\n",
                "log: {{ level: warn, format: json }}\n",
                "host:\n  addr: 127.0.0.1:{host}\n",
                "runtime: {{ planes: [platform] }}\n",
                "{platform}",
                "operations:\n",
                "  keys: {{ enabled: true, publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n",
                "  secrets: {{ provider: directory }}\n",
            ),
            host = host,
            platform = support::platform(port, "https://localhost:8443", &support::SHARED)
                .replacen(
                    &format!("url: https://localhost:{port}\n"),
                    &format!("url: https://localhost:{url_port}\n"),
                    1
                ),
        ),
    )
    .expect("the configuration is written");
    let child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", dir)
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(dir.join("stderr.log")).expect("a log"))
        .spawn()
        .expect("the runtime starts");
    Running {
        child,
        dir: dir.to_path_buf(),
    }
}

#[test]
fn arch_009_the_platform_plane_serves_its_document_read_only_and_no_grpc() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-all-in-one-platform-routes-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let port = free_port();
    let running = start(&dir, port);
    // The local CA provisioning writes at the first start attests the Plane's listener.
    let deadline = Instant::now() + Duration::from_secs(60);
    while !dir.join("tls/ca.pem").is_file() {
        assert!(
            Instant::now() < deadline,
            "the volume was never provisioned"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let tls = TlsOptions {
        ca_file: Some(dir.join("tls/ca.pem")),
        ..TlsOptions::default()
    };
    let client = permguard_client::http::Client::new(Duration::from_secs(5), tls.clone(), true)
        .expect("a client");
    let endpoint =
        permguard_client::Endpoint::parse(&format!("https://localhost:{port}")).expect("parsed");
    let raw = |method: &str, path: &str| {
        client
            .request_raw(&endpoint, method, path, "application/json", None)
            .map(|answer| (answer.status, answer.body))
    };

    // Served without a token, once the Plane is up.
    let deadline = Instant::now() + Duration::from_secs(60);
    let well_known = loop {
        match raw("GET", "/.well-known/permguard-platform") {
            Ok((200, body)) => break body,
            _ if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(200)),
            other => panic!(
                "the Platform Plane never served its document: {other:?}\n{}",
                std::fs::read_to_string(running.dir.join("stderr.log")).unwrap_or_default()
            ),
        }
    };
    let (status, api) = raw("GET", "/platform/v1").expect("answered");
    assert_eq!(status, 200);
    assert_eq!(api, well_known, "the same document at both paths");
    let document: serde_json::Value = serde_json::from_slice(&api).expect("JSON");
    assert_eq!(document["platform"], support::PLATFORM_PLANE);
    assert_eq!(
        document["authority"]["identifier"],
        "permguard://localhost/global/local/authority-plane"
    );

    // No route of the Platform Plane changes anything: any other method is refused, at both
    // paths, and the document is what it was.
    for path in ["/.well-known/permguard-platform", "/platform/v1"] {
        for method in ["POST", "PUT", "PATCH", "DELETE"] {
            let (status, _) = raw(method, path).expect("answered");
            assert_eq!(status, 405, "{method} {path}");
        }
    }
    assert_eq!(
        raw("GET", "/platform/v1").expect("answered"),
        (200, well_known)
    );

    // No gRPC service: a gRPC call is refused, none is served.
    let channel = permguard_client::grpc::GrpcChannel::connect(
        &format!("grpcs://localhost:{port}"),
        &tls,
        Box::new(Silent),
    )
    .expect("a channel");
    assert!(
        channel
            .probe(
                permguard_client::grpc::Plane::Control,
                Duration::from_secs(5),
            )
            .is_err(),
        "no gRPC service"
    );
    drop(running);
}

/// D-WP35-18: a Host that runs the Platform Plane it follows holds the record that Plane publishes
/// without reading it through `platform.url`, which, behind a Service that routes to ready pods
/// alone, answers only once the Host is ready: here the address answers nothing at all, and the
/// Host is ready all the same.
#[test]
fn the_platform_planes_own_host_is_ready_though_its_platform_url_does_not_answer() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-all-in-one-platform-own-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let (port, nowhere, host) = (free_port(), free_port(), free_port());
    let running = start_reading(&dir, port, nowhere, host);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let ready = std::net::TcpStream::connect(("127.0.0.1", host))
            .ok()
            .and_then(|mut stream| {
                use std::io::{Read as _, Write as _};
                stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
                stream
                    .write_all(
                        b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    .ok()?;
                let mut answer = String::new();
                stream.read_to_string(&mut answer).ok()?;
                Some(answer.starts_with("HTTP/1.1 200"))
            })
            .unwrap_or(false);
        if ready {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the Host never became ready: its record waits on an address that does not answer\n{}",
            std::fs::read_to_string(running.dir.join("stderr.log")).unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(250));
    }
    drop(running);
}
