// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The first start of the shipped development all-in-one, `config.local.yml`, on a fresh volume:
//! what an operator sees the first time. Nothing has failed, so nothing is logged as an error;
//! the sweep at start seals what the start recorded under the key the start made.

#![allow(clippy::expect_used)]

#[path = "support/ports.rs"]
mod ports;

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// Every port `config.local.yml` binds or names, each moved to a free one so the test runs beside
/// others: the Host's, the Operations API's and each Plane's.
const SHIPPED_PORTS: [u16; 8] = [5443, 5444, 6443, 7443, 8443, 9443, 10443, 11443];

/// The scratch directory, the volume, removed at the end.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The runtime, stopped when dropped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The binary, without the `PERMGUARD_*` variables of the shell that runs the tests: the server
/// refuses one it does not read (WP-2.9).
fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-all-in-one"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
}

/// `config.local.yml` as it ships, every port it binds or names moved to a free one.
fn shipped_on_free_ports(dir: &Path) -> PathBuf {
    let shipped = Path::new(env!("CARGO_MANIFEST_DIR")).join("config.local.yml");
    let mut text = std::fs::read_to_string(shipped).expect("the shipped file reads");
    for port in SHIPPED_PORTS {
        let free = ports::free_port();
        text = text.replace(&format!(":{port}\n"), &format!(":{free}\n"));
        text = text.replace(&format!(":{port}\""), &format!(":{free}\""));
    }
    for port in SHIPPED_PORTS {
        assert!(
            !text.contains(&format!(":{port}\n")) && !text.contains(&format!(":{port}\"")),
            "{port} is moved everywhere the file names it"
        );
    }
    let config = dir.join("config.yml");
    std::fs::write(&config, text).expect("the configuration writes");
    config
}

/// A fresh volume's first start logs no error, and seals the trails it began: the sweep at start
/// waits for the `host.operations` ring's first key instead of failing a seal no key could make
/// (`audit.checkpoint_unsealed`).
#[test]
fn a_first_start_of_the_shipped_development_all_in_one_logs_no_error() {
    let dir = std::env::temp_dir().join(format!("permguard-first-start-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory");
    let _scratch = Scratch(dir.clone());
    let config = shipped_on_free_ports(&dir);

    let mut child = binary()
        .arg(&config)
        .env("PERMGUARD_WORKING_DIR", &dir)
        .env("PERMGUARD_LOG_FORMAT", "json")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the runtime starts");
    let (lines, read) = mpsc::channel::<String>();
    for stream in [
        Box::new(child.stdout.take().expect("stdout")) as Box<dyn std::io::Read + Send>,
        Box::new(child.stderr.take().expect("stderr")),
    ] {
        let lines = lines.clone();
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                if lines.send(line).is_err() {
                    break;
                }
            }
        });
    }
    let running = Running(child);

    // The sweep at start seals the trails the start began, once the ring holds its first key; an
    // error before it is the answer already.
    let error = |line: &String| line.contains("\"level\":\"ERROR\"");
    let deadline = Instant::now() + Duration::from_secs(180);
    let mut said: Vec<String> = Vec::new();
    while !said
        .iter()
        .any(|line| line.contains("\"audit.swept\"") || error(line))
    {
        let left = deadline.saturating_duration_since(Instant::now());
        match read.recv_timeout(left) {
            Ok(line) => said.push(line),
            Err(_) => panic!(
                "no `audit.swept` within three minutes:\n{}",
                said.join("\n")
            ),
        }
    }
    // A moment more of the start, then stopped.
    let settle = Instant::now() + Duration::from_secs(2);
    while let Ok(line) = read.recv_timeout(settle.saturating_duration_since(Instant::now())) {
        said.push(line);
    }
    drop(running);

    let errors: Vec<&String> = said.iter().filter(|line| error(line)).collect();
    assert!(
        errors.is_empty(),
        "a first start logs no error:\n{}",
        errors
            .iter()
            .map(|line| line.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        said.iter().any(|line| line.contains("\"audit.swept\"")),
        "the sweep at start sealed the trails the start began"
    );
    assert!(
        said.iter()
            .any(|line| line.contains("\"telemetry.listening\"")),
        "the runtime served"
    );
}
