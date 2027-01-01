// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Control Plane's own binary under `autogenerate`, with no `runtime.planes`: it makes material
//! for the Planes it serves and for no other, and is never asked for the name of one it does not
//! contain, in a setting it would then refuse.

#![cfg(all(unix, feature = "bin"))]
#![allow(clippy::expect_used)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The scratch directory, removed at the end.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "permguard-development-planes-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The server, stopped when dropped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    permguard_conformance::ports::free_port().expect("a free loopback port")
}

/// A development Control Plane named `default`, its volume below `dir`, with `rest` beside it: its
/// configuration says nothing of which Planes it runs.
fn configured(dir: &Path, rest: &str) -> PathBuf {
    let file = dir.join("config.yml");
    std::fs::write(
        &file,
        format!(
            "assurance:\n  profile: development\ndevelopment_mode: true\nautogenerate: true\n\
             working_dir: {volume}\n\
             platform:\n  url: https://localhost:1\n  \
             identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  \
             anchor: tls/ca.pem\n\
             host:\n  addr: 127.0.0.1:{host}\n\
             controlPlane:\n  name: default\n  public:\n    http:\n      \
             addr: 127.0.0.1:{control}\n      \
             tls: {{ cert: tls/control-plane.pem, key: tls/control-plane.key }}\n{rest}",
            volume = dir.join("volume").display(),
            host = free_port(),
            control = free_port(),
        ),
    )
    .expect("the configuration file");
    file
}

/// The binary, without the `PERMGUARD_*` variables of the shell that runs the tests: the server
/// refuses one it does not read.
fn start(config: &Path, log: &Path) -> Running {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-control-plane"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    let said = std::fs::File::create(log).expect("the log file");
    Running(
        command
            .arg(config)
            .stdin(Stdio::null())
            .stdout(said.try_clone().expect("the log file again"))
            .stderr(said)
            .spawn()
            .expect("the server starts"),
    )
}

/// The names of the files of `directory`, sorted.
fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .expect("the directory reads")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// On files: the Control Plane and the Host have a credential, and nobody else does. The Authority
/// Plane this binary carries has no listener here, so it does not run, and the two people it would
/// know are not attested.
#[test]
fn on_files_only_what_the_binary_runs_is_given_a_credential() {
    let scratch = Scratch::new("files");
    let (dir, log) = (&scratch.0, scratch.0.join("said.log"));
    let mut server = start(&configured(dir, ""), &log);

    let volume = dir.join("volume");
    // The Host's credential is the last one a start makes.
    let host = volume.join("tls/host.key");
    let deadline = Instant::now() + Duration::from_secs(120);
    while !host.is_file() {
        let said = || std::fs::read_to_string(&log).unwrap_or_default();
        if let Some(status) = server.0.try_wait().expect("the server's state") {
            panic!("the server ended, {status}:\n{}", said());
        }
        assert!(Instant::now() < deadline, "no credential:\n{}", said());
        std::thread::sleep(Duration::from_millis(50));
    }

    assert_eq!(
        names(&volume.join("tls")),
        [
            "ca.crl",
            "ca.key",
            "ca.pem",
            "control-plane.key",
            "control-plane.pem",
            "host.key",
            "host.pem",
            "server.key",
            "server.pem",
        ]
    );
    assert_eq!(
        names(&volume.join("operations/state/names")),
        ["control-plane"]
    );
}

/// On `postgresql-s3` every Plane is named by its configuration, and a Control Plane that names
/// itself is asked for nothing more: the start goes as far as its database, which is not there.
#[test]
fn on_the_shared_backend_the_name_of_no_other_plane_is_asked_for() {
    let scratch = Scratch::new("shared");
    let (dir, log) = (&scratch.0, scratch.0.join("said.log"));
    let secrets = dir.join("volume/operations/secrets");
    std::fs::create_dir_all(&secrets).expect("the secret directory");
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).expect("owner-only");
    for name in ["postgres-password", "s3-secret", "kek"] {
        let path = secrets.join(name);
        std::fs::write(&path, [0x5a; 32]).expect("a secret");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only");
    }
    let storage = "storage:\n  backend: postgresql-s3\n  postgresql:\n    host: 127.0.0.1\n    \
                   port: 1\n    database: nowhere\n    user: nobody\n    \
                   password_ref: postgres-password\n    tls: disabled\n  s3:\n    \
                   endpoint: http://127.0.0.1:1\n    region: nowhere\n    bucket: nowhere\n    \
                   prefix: nowhere/\n    access_key: nobody\n    secret_ref: s3-secret\n    \
                   encryption: none\n\
                   operations:\n  secrets: { provider: directory }\n  \
                   keys: { enabled: true, custody: file, kek_ref: kek, publish_ahead: 5m, \
                   rotate_every: 1h, retain: 2h }\n";
    let mut server = start(&configured(dir, storage), &log);

    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = server.0.try_wait().expect("the server's state") {
            break status;
        }
        assert!(Instant::now() < deadline, "the start did not end");
        std::thread::sleep(Duration::from_millis(50));
    };
    let said = std::fs::read_to_string(&log).expect("the log reads");

    assert!(!status.success(), "{said}");
    assert!(
        said.contains("opening the `postgresql-s3` storage backend"),
        "{said}"
    );
    assert!(!said.contains("is required on `postgresql-s3`"), "{said}");
}
