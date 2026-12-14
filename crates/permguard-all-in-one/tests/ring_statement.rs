// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Host is presented without a Host API listener (iteration 06, D9): a Server whose
//! configuration names no `admin` address, the Docker image's own among them, still answers
//! `GetRingStatement`, or a workspace pinning its Host identity could pull nothing from it.

#![allow(clippy::expect_used)]

mod support;

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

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

/// A plain `GET` on loopback: the status and the body.
fn get(port: u16, path: &str) -> Option<(u16, Vec<u8>)> {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    let end = answer.windows(4).position(|window| window == b"\r\n\r\n")?;
    let status = std::str::from_utf8(&answer[..end])
        .ok()?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    Some((status, answer[end + 4..].to_vec()))
}

#[test]
fn a_server_without_a_host_api_listener_still_presents_its_host() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-all-in-one-ring-statement-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let (host, control, data) = (free_port(), free_port(), free_port());
    // No `admin` section: the Host API has no listener, as in the Docker image's configuration.
    std::fs::write(
        dir.join("config.yml"),
        format!(
            concat!(
                "development_mode: true\nautogenerate: true\n",
                "assurance: {{ profile: development }}\n",
                "log: {{ level: warn, format: json }}\n",
                "host:\n",
                "  addr: 127.0.0.1:{host}\n",
                "  authz:\n",
                "    public:\n",
                "      - {{ operations: [catalog.read], selector: \"plane/control/*\" }}\n",
                "runtime: {{ planes: [platform, control, data] }}\n",
                "{platform}",
                "controlPlane:\n",
                "  public:\n",
                "    http: {{ enabled: true, addr: 127.0.0.1:{control} }}\n",
                "dataPlane:\n",
                "  public:\n",
                "    http: {{ enabled: true, addr: 127.0.0.1:{data} }}\n",
                "operations:\n",
                "  keys: {{ enabled: true, publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n",
                "  secrets: {{ provider: directory, coordinator_root_ref: zone-root }}\n",
            ),
            host = host,
            control = control,
            data = data,
            platform = support::platform(free_port(), "https://localhost:8443"),
        ),
    )
    .expect("the configuration is written");
    let child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", &dir)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("the runtime starts");
    let _running = Running {
        child,
        dir: dir.clone(),
    };

    let deadline = Instant::now() + Duration::from_secs(60);
    // Until the plane is up: its health first, as a refused route and a plane not listening yet
    // must not read alike.
    while get(control, "/health").is_none_or(|(status, _)| status != 200) {
        assert!(
            Instant::now() < deadline,
            "the Control Plane never became healthy"
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    let answer = loop {
        match get(control, "/control-plane/v1/ring-statement") {
            Some((status, body)) if status != 503 || Instant::now() >= deadline => {
                break (status, body);
            }
            None if Instant::now() >= deadline => panic!("the Control Plane never answered"),
            _ => std::thread::sleep(Duration::from_millis(200)),
        }
    };

    let (status, body) = answer;
    assert_eq!(
        status,
        200,
        "the ring statement is answered: {}",
        String::from_utf8_lossy(&body)
    );
    let body: serde_json::Value =
        serde_json::from_slice(&body).expect("the ring statement is JSON");
    for field in ["presentation", "statement"] {
        assert!(
            body[field].as_str().is_some_and(|value| !value.is_empty()),
            "the answer carries its {field}: {body}"
        );
    }
}
