// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Several Hosts of one partition, each a process of the runtime on a volume of its own, under
//! the one local authority the first Host provisioned (`req1-iam-community.md` Memberships,
//! Instances: replicas on volumes of their own are distinct Hosts).
//!
//! The first Host runs the Platform and Authority Planes and a Control Plane; every other Host
//! takes the first one's local authority before its first start, so its own credential, and
//! every space's, chain to the authority the Authority Plane trusts, as an operator gives every
//! Host a certificate of the domain's CA. Each Host is driven through the CLI as the development
//! administrator, its certificate the first Host's.

#![allow(dead_code)]

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

pub const PREFIX: &str = "permguard://cluster.local/global/local-region/platform";
pub const AUTHORITY: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";
pub const ADMINISTRATOR: &str = "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/administrator";

pub fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-all-in-one"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
}

pub fn free_port() -> u16 {
    super::ports::free_port()
}

/// A scratch directory, removed at the end.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("permguard-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");
        Self(dir)
    }

    /// A Host's volume below it.
    pub fn volume(&self, name: &str) -> PathBuf {
        let dir = self.0.join(name);
        std::fs::create_dir_all(dir.join("tls")).expect("the volume is created");
        dir
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        // Kept for a look at what failed when the run asks it.
        if std::env::var_os("PERMGUARD_TEST_KEEP_SCRATCH").is_none() {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// The runtime running on a volume, stopped when dropped.
pub struct Running(Child);

impl Running {
    /// Asked to stop as an orchestrator asks, SIGTERM, then waited for: the volume is released.
    #[cfg(unix)]
    pub fn stop(mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status();
        let deadline = Instant::now() + Duration::from_secs(150);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.0.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Off Unix there is no SIGTERM to ask with: the process is ended and waited for, which
    /// releases the volume as well.
    #[cfg(not(unix))]
    pub fn stop(mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts the runtime on `dir`, configured already, and waits until it serves.
pub fn start(dir: &Path) -> Running {
    start_with(dir, &[])
}

/// [`start`], `env` setting variables of the process.
///
/// Its stop gets the time to end its sessions on a loaded machine, unless its configuration says
/// how long: cut short, the next start on `dir` is held as a clone until they expire
/// (`registration_clone`), which is its own test's subject.
pub fn start_with(dir: &Path, env: &[(&str, &str)]) -> Running {
    let mut command = binary();
    if !std::fs::read_to_string(dir.join("config.yml")).is_ok_and(|text| text.contains("shutdown:"))
    {
        command.env("PERMGUARD_SHUTDOWN_TIMEOUT", "120s");
    }
    let mut child = command
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", dir)
        .envs(env.iter().copied())
        .stdout(std::process::Stdio::piped())
        .stderr(std::fs::File::create(dir.join("stderr.log")).expect("a log"))
        .spawn()
        .expect("the runtime starts");
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut seen = String::new();
    let deadline = Instant::now() + Duration::from_secs(90);
    let mut buffer = [0u8; 4096];
    while Instant::now() < deadline && !seen.contains("server.started") {
        match stdout.read(&mut buffer) {
            Ok(0) | Err(_) => break,
            Ok(read) => seen.push_str(&String::from_utf8_lossy(&buffer[..read])),
        }
    }
    let running = Running(child);
    assert!(
        seen.contains("server.started"),
        "{}: {seen}\n{}",
        dir.display(),
        logged(dir)
    );
    // What it said up to now is in the log once this returns, whatever a test reads there next.
    use std::io::Write as _;
    let mut log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("stdout.log"))
        .expect("the log opens");
    log.write_all(seen.as_bytes()).expect("the log is written");
    std::thread::spawn(move || {
        let _ = std::io::copy(&mut stdout, &mut log);
    });
    running
}

/// What the runtime on `dir` logged.
pub fn logged(dir: &Path) -> String {
    let mut log = std::fs::read_to_string(dir.join("stdout.log")).unwrap_or_default();
    log.push_str(&std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default());
    log
}

/// Gives the volume `to` the local authority of the volume `from`, before its first start: its
/// provisioning then signs every credential it makes under it.
pub fn share_authority(from: &Path, to: &Path) {
    for file in ["ca.pem", "ca.key", "ca.crl", "server.pem", "server.key"] {
        let source = from.join("tls").join(file);
        if source.is_file() {
            std::fs::copy(&source, to.join("tls").join(file)).expect("copied");
        }
    }
}

/// Issues the credential of `identifier` under the local authority of the volume `authority`,
/// to `<into>/tls/<stem>.pem` and `.key`, with its own DNS name for the Peer API.
pub fn issue_credential(authority: &Path, into: &Path, stem: &str, identifier: &str) {
    let tls = authority.join("tls");
    let authority_key = rcgen::KeyPair::from_pem(
        &std::fs::read_to_string(tls.join("ca.key")).expect("the local authority's key"),
    )
    .expect("parses");
    let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "permguard local development authority",
    );
    let issuer = rcgen::Issuer::new(params, authority_key);
    let mut params =
        rcgen::CertificateParams::new(vec![format!("{stem}.localhost"), "localhost".to_owned()])
            .expect("parameters");
    params.subject_alt_names.push(rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(identifier).expect("a URI"),
    ));
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, stem);
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
    ];
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let certificate = params.signed_by(&key, &issuer).expect("signed");
    let out = into.join("tls");
    std::fs::write(out.join(format!("{stem}.pem")), certificate.pem()).expect("written");
    let key_path = out.join(format!("{stem}.key"));
    std::fs::write(&key_path, key.serialize_pem()).expect("written");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only");
    }
}

/// The SHA-256 of the certificate in the PEM file `pem`, in DER, as lower-case hex.
pub fn fingerprint(pem: &Path) -> String {
    use base64::Engine as _;
    let text = std::fs::read_to_string(pem).expect("the certificate reads");
    let body: String = text
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(body)
        .expect("PEM is base64");
    ring::digest::digest(&ring::digest::SHA256, &der)
        .as_ref()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// A listener over HTTP and gRPC on `port`, serving `cert`.
pub fn public(port: u16, cert: &str, client_auth: &str, indent: &str) -> String {
    let tls =
        format!("tls: {{ cert: tls/{cert}.pem, key: tls/{cert}.key, client_auth: {client_auth} }}");
    format!(
        "http: {{ enabled: true, addr: 127.0.0.1:{port}, \
         public_url: \"https://localhost:{port}\", {tls} }}\n{indent}\
         grpc: {{ enabled: true, addr: 127.0.0.1:{port}, {tls} }}"
    )
}

/// What every Host's configuration holds: development, its Host and Operations API listeners,
/// its keys and secrets, the Platform Plane it reads, and the Planes it runs.
pub fn host_config(operations: u16, peer: Option<u16>, planes: &str, platform: &str) -> String {
    format!(
        "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
         log:\n  level: info\n  format: json\n\
         host:\n  addr: 127.0.0.1:{host}\n\
         admin:\n  addr: 127.0.0.1:{operations}\n  \
         tls: {{ cert: tls/server.pem, key: tls/server.key, client_auth: credential }}\n\
         {peer}\
         public:\n  tls: {{ cert: tls/server.pem, key: tls/server.key }}\n\
         runtime:\n  planes: {planes}\n\
         audit:\n  ship_interval: 5s\n\
         revocation:\n  refresh: 2s\n\
         operations:\n\
         \x20 keys: {{ enabled: \"true\", publish_ahead: 5m, rotate_every: 1h, retain: 1d }}\n\
         \x20 secrets: {{ provider: directory }}\n\
         \x20 audit: {{ pseudonym: {{ enabled: true, key_ref: audit-pseudonym, key_version: \"v1\" }} }}\n\
         {platform}",
        host = free_port(),
        peer = peer.map_or_else(String::new, |port| format!(
            "peer:\n  addr: 127.0.0.1:{port}\n"
        )),
    )
}

/// The configuration of a Host that runs the trust root alone, the Platform Plane listening on
/// `platform` and the Authority Plane on `authority`; `storage` ([`shared_storage`]) says where its
/// state is when it is not the volume.
pub fn trust_root(platform: u16, authority: u16, storage: Option<&str>) -> String {
    let mut host = host_config(
        free_port(),
        None,
        "[platform, authority]",
        &super::platform(
            platform,
            &format!("https://localhost:{authority}"),
            &super::SHARED,
        ),
    );
    if let Some(storage) = storage {
        // Its `operations` are the Host's own here, its keys sealed by the key it names.
        let (storage, _) = storage
            .split_once("operations:\n")
            .expect("the storage and its secrets");
        host = host.replace(
            "keys: { enabled",
            "keys: { custody: file, kek_ref: kek, enabled",
        ) + storage;
    }
    format!(
        "{host}authorityPlane:\n  public:\n    {}\n",
        public(authority, "authority-plane", "none", "    "),
    )
}

/// The `platform` section of a Host that runs no Platform Plane, reading the one at `port`.
pub fn platform_reader(port: u16) -> String {
    format!(
        "platform:\n  url: https://localhost:{port}\n  identifier: {}\n  anchor: tls/ca.pem\n",
        super::PLATFORM_PLANE
    )
}

/// One Control Plane of a Host's `controlPlane` list.
pub fn control_plane(stem: &str, port: u16) -> String {
    format!(
        "\x20 - credential: {{ cert: tls/{stem}.pem, key: tls/{stem}.key }}\n\
         \x20   public:\n      {}\n",
        public(port, stem, "credential", "      "),
    )
}

/// One Data Plane of a Host's `dataPlane` list, following the Control Plane `control` at the Peer
/// API `peer`, its mirrors read every second.
pub fn data_plane(stem: &str, port: u16, peer: u16, control: &str) -> String {
    format!(
        "\x20 - credential: {{ cert: tls/{stem}.pem, key: tls/{stem}.key }}\n\
         \x20   public:\n      {}\n\
         \x20   control: {{ url: \"https://localhost:{peer}\", identifier: \"{control}\" }}\n\
         \x20   mirrors: {{ enabled: \"true\", interval: 1s }}\n\
         \x20   decisions: {{ log: {{ enabled: \"true\" }} }}\n",
        public(port, stem, "credential", "      "),
    )
}

/// What one command line answered: its status, its report on stdout as JSON when it is one, and
/// its refusal's code on stderr.
pub struct Answered {
    pub status: u8,
    pub report: serde_json::Value,
    pub code: String,
    pub said: String,
    /// What it printed on stdout, as the terminal shows it.
    pub printed: String,
}

/// A certificate, its key and the file of its intermediates, as the CLI is given them.
pub struct Credential {
    pub certificate: PathBuf,
    pub key: PathBuf,
    pub chain: Option<PathBuf>,
}

/// The CLI as the development administrator of the first Host `first`, finding the Authority
/// Plane through the Platform Plane at `platform`.
#[derive(Clone)]
pub struct Cli {
    pub first: PathBuf,
    pub platform: u16,
}

impl Cli {
    /// Runs `args` under `-o json`; the first call after a change of permissions may meet the token it
    /// revoked, dropped, and the next asks a new one.
    pub fn run(&self, args: &[&str]) -> Answered {
        let first = self.once(args);
        if first.status != 0 && first.code == "unauthenticated" {
            return self.once(args);
        }
        first
    }

    fn once(&self, args: &[&str]) -> Answered {
        self.as_identity("administrator", args)
    }

    /// Runs `args` under `-o json` with the credential `tls/<stem>.pem` of the first Host's
    /// volume as the credential, its tokens kept beside the administrator's.
    pub fn as_identity(&self, stem: &str, args: &[&str]) -> Answered {
        let tls = self.first.join("tls");
        let credential = Credential {
            certificate: tls.join(format!("{stem}.pem")),
            key: tls.join(format!("{stem}.key")),
            chain: None,
        };
        self.with(&credential, true, args)
    }

    /// Runs `args` with `credential`, under `-o json` when `json`, else as the terminal prints
    /// it, its tokens kept beside the administrator's.
    pub fn with(&self, credential: &Credential, json: bool, args: &[&str]) -> Answered {
        let tls = self.first.join("tls");
        let path = |name: &str| tls.join(name).display().to_string();
        let platform = format!("https://localhost:{}", self.platform);
        let config = self.first.join("cli/config.yml").display().to_string();
        let mut line: Vec<String> = vec!["permguard".to_owned(), "--config".to_owned(), config];
        if json {
            line.extend(["-o".to_owned(), "json".to_owned()]);
        }
        line.extend(
            [
                "--tls-ca-file",
                &path("ca.pem"),
                "--credential-cert",
                &credential.certificate.display().to_string(),
                "--credential-key",
                &credential.key.display().to_string(),
                "--platform-endpoint",
                &platform,
                "--platform-anchor",
                &path("ca.pem"),
                "--platform",
                super::PLATFORM_PLANE,
            ]
            .iter()
            .map(|arg| (*arg).to_owned()),
        );
        if let Some(chain) = &credential.chain {
            line.extend(["--credential-chain".to_owned(), chain.display().to_string()]);
        }
        line.extend(args.iter().map(|arg| (*arg).to_owned()));
        let captured = permguard_cli::shell::run_captured(line, false);
        let said = String::from_utf8_lossy(&captured.stderr).into_owned();
        Answered {
            status: captured.status,
            report: serde_json::from_slice(&captured.stdout).unwrap_or(serde_json::Value::Null),
            printed: String::from_utf8_lossy(&captured.stdout).into_owned(),
            code: serde_json::from_str::<serde_json::Value>(&said)
                .ok()
                .and_then(|refusal| refusal["code"].as_str().map(str::to_owned))
                .unwrap_or_default(),
            said,
        }
    }

    /// A command line that succeeds, and its report.
    pub fn ok(&self, args: &[&str]) -> serde_json::Value {
        let answered = self.run(args);
        assert_eq!(answered.status, 0, "{args:?}: {}", answered.said);
        answered.report
    }

    /// A command line toward the Control Plane `identifier` listening on `port`.
    pub fn toward(&self, identifier: &str, port: u16, args: &[&str]) -> Answered {
        let endpoint = format!("https://localhost:{port}");
        let mut line = vec![
            "--control-plane",
            identifier,
            "--control-endpoint",
            &endpoint,
        ];
        line.extend(args);
        self.run(&line)
    }

    /// A command line toward the Operations API listening on `port`.
    pub fn host(&self, port: u16, args: &[&str]) -> Answered {
        let endpoint = format!("https://localhost:{port}");
        let mut line = vec!["--host-endpoint", endpoint.as_str()];
        line.extend(args);
        self.run(&line)
    }

    /// Attaches `permissions` toward `resource` to the identity of `identifier`, made first when
    /// the Authority Plane holds none ([`super::identities::attach`]).
    pub fn attach(&self, identifier: &str, resource: &str, permissions: &[&str]) {
        super::identities::attach(&|args| self.ok(args), identifier, resource, permissions);
    }

    /// Detaches every assignment toward `resource` of the identity of `identifier`.
    pub fn detach(&self, identifier: &str, resource: &str) {
        super::identities::detach(&|args| self.ok(args), identifier, resource, &[]);
    }

    /// Detaches the one assignment `assignment` toward `resource` of the identity of
    /// `identifier`.
    pub fn detach_assignment(&self, identifier: &str, resource: &str, assignment: &str) {
        super::identities::detach_assignment(
            &|args| self.ok(args),
            identifier,
            resource,
            assignment,
        );
    }
}

/// Waits until `done` holds, at most two minutes, failing with `what` and the logs of `dirs`.
pub fn wait_until(dirs: &[&Path], what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(120);
    while !done() {
        if Instant::now() >= deadline {
            let logs: Vec<String> = dirs
                .iter()
                .map(|dir| {
                    let log = logged(dir);
                    let tail: Vec<&str> = log.lines().rev().take(40).collect();
                    format!(
                        "== {}\n{}",
                        dir.display(),
                        tail.into_iter().rev().collect::<Vec<_>>().join("\n")
                    )
                })
                .collect();
            panic!("{what}, never seen:\n{}", logs.join("\n"));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// The test an offline command line runs in, when the test binary is started for it.
pub const OFFLINE_LINE: &str = "PERMGUARD_HOSTS_OFFLINE_LINE";

/// Where the offline command line writes what it printed, when its caller reads it.
pub const OFFLINE_OUT: &str = "PERMGUARD_HOSTS_OFFLINE_OUT";

/// Runs the command line [`OFFLINE_LINE`] names, and exits with its status; nothing when it names
/// none. Called from a test of its own in each binary.
pub fn offline_entry() {
    let Ok(line) = std::env::var(OFFLINE_LINE) else {
        return;
    };
    let line: Vec<String> = serde_json::from_str(&line).expect("a JSON array");
    let captured = permguard_cli::shell::run_captured(line, false);
    if let Ok(out) = std::env::var(OFFLINE_OUT) {
        std::fs::write(out, &captured.stdout).expect("what it printed is written");
    }
    eprint!("{}", String::from_utf8_lossy(&captured.stderr));
    std::process::exit(i32::from(captured.status));
}

/// Runs the command line `line` on the volume `dir` in a process of its own, `test` being the
/// binary's test that calls [`offline_entry`]: an offline command claims the volume, and its claim
/// ends with its process. It runs in the server's environment, its working directory the volume,
/// as an operator runs it beside the stopped server.
pub fn offline(test: &str, dir: &Path, line: &serde_json::Value) {
    let output = offline_output(test, dir, line);
    assert!(
        output.status.success(),
        "{line}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// [`offline`], whatever it answers.
pub fn offline_output(test: &str, dir: &Path, line: &serde_json::Value) -> std::process::Output {
    Command::new(std::env::current_exe().expect("this test binary"))
        .args([test, "--exact", "--nocapture"])
        .env(OFFLINE_LINE, line.to_string())
        .env("PERMGUARD_WORKING_DIR", dir)
        .output()
        .expect("the offline command runs")
}

/// What the offline command line `args` prints under `-o json`, run as [`offline`] runs one, whatever
/// its status.
pub fn offline_report(test: &str, dir: &Path, args: &[&str]) -> serde_json::Value {
    let out = dir.join("offline.json");
    let mut line = vec!["permguard", "-o", "json"];
    line.extend(args);
    let output = Command::new(std::env::current_exe().expect("this test binary"))
        .args([test, "--exact", "--nocapture"])
        .env(OFFLINE_LINE, serde_json::json!(line).to_string())
        .env(OFFLINE_OUT, &out)
        .env("PERMGUARD_WORKING_DIR", dir)
        .output()
        .expect("the offline command runs");
    let printed = std::fs::read(&out).unwrap_or_default();
    serde_json::from_slice(&printed).unwrap_or_else(|_| {
        panic!(
            "{args:?}, no JSON report: {}{}",
            String::from_utf8_lossy(&printed),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

/// The `host_id` of the Host identity provisioned offline on the volume `dir`, before its first
/// start ([`offline_report`]), as an operator reads it to issue the Host's credential.
pub fn provisioned_host_id(test: &str, dir: &Path) -> String {
    let volume = dir.display().to_string();
    let provisioned = offline_report(
        test,
        dir,
        &[
            "host",
            "identity",
            "provision",
            "--if-missing",
            "--volume",
            &volume,
        ],
    );
    provisioned["host_id"]
        .as_str()
        .unwrap_or_else(|| panic!("a host_id: {provisioned}"))
        .to_owned()
}

/// Commits the recovery principal of the stopped Host on `dir`, the administrator's certificate,
/// offline ([`offline`]).
pub fn bootstrap(test: &str, dir: &Path, administrator: &Path) {
    offline(
        test,
        dir,
        &serde_json::json!([
            "permguard",
            "host",
            "grants",
            "bootstrap",
            "--volume",
            dir.display().to_string(),
            "--fingerprint",
            fingerprint(administrator)
        ]),
    );
}

/// The bootstrap bundle, of the tenant `platform`, that gives the development administrator, of
/// type `administration`, `authority-admin` toward the Authority Plane, proved by the `x509`
/// Identity Source `source` of type `administration` whose CA is the PEM file `ca`
/// (`req1-iam-community.md` Manage identities and permissions, `bootstrap`).
pub fn administrator_bundle(source: &str, ca: &Path) -> String {
    let pem = serde_json::to_string(&std::fs::read_to_string(ca).expect("the CA reads"))
        .expect("a JSON string");
    format!(
        "version: 1\ntenant: platform\nidentity_sources:\n  - name: {source}\n    type: administration\n    \
         kind: x509\n    anchor: {{ pem: {pem} }}\nidentities:\n  - name: administrator\n    \
         type: administration\n    identifier: {ADMINISTRATOR}\n    subject: {ADMINISTRATOR}\n    \
         sources: [ {source} ]\n    \
         permissions:\n      - resource: {AUTHORITY}\n        assignments: [ \
         \"authority-admin@plane/authority\" ]\n"
    )
}

/// Applies `bundle`, the bootstrap bundle, to the stopped Authority Plane of the volume `dir`,
/// read through its configuration `config.yml` there, offline ([`offline`]), as an operator does
/// with `permguard authority bootstrap` before the Authority Plane serves anybody (SEC-061).
pub fn authority_bootstrap(test: &str, dir: &Path, bundle: &str) {
    let file = dir.join("bootstrap.yaml");
    std::fs::write(&file, bundle).expect("the bundle is written");
    offline(
        test,
        dir,
        &serde_json::json!([
            "permguard",
            "-o",
            "json",
            "authority",
            "bootstrap",
            "--volume",
            dir.display().to_string(),
            "--server-config",
            dir.join("config.yml").display().to_string(),
            "--file",
            file.display().to_string()
        ]),
    );
}

/// The membership task file of `task` on `selector`, written to `path`: `policy.mirror` served by
/// the coordinator, as the specification's `mirror.json`.
pub fn mirror_tasks(path: &Path, selector: &str) {
    std::fs::write(
        path,
        serde_json::json!([{
            "version": 1,
            "task_id": "policy-mirror",
            "type": "policy.mirror",
            "provider_role": "coordinator",
            "consumer_role": "member",
            "selector": selector,
            "resource_types": ["policy"],
            "required": true,
            "limits": {
                "max_body_bytes": 1_048_576,
                "max_concurrency": 4,
                "max_rate_per_minute": 600,
                "max_batch_records": 1000,
                "retention_seconds": 86_400
            },
            "assurance_requirements": []
        }])
        .to_string(),
    )
    .expect("the task file");
}

/// A membership task file of `tasks`, each `(task_id, type, selector, resource type)`, its sides
/// the ones its type fixes, written to `path`.
pub fn tasks(path: &Path, tasks: &[(&str, &str, &str, &str)]) {
    let tasks: Vec<serde_json::Value> = tasks
        .iter()
        .map(|(task_id, kind, selector, resource_type)| {
            serde_json::json!({
                "version": 1,
                "task_id": task_id,
                "type": kind,
                "selector": selector,
                "resource_types": [resource_type],
                "required": true,
                "limits": {
                    "max_body_bytes": 1_048_576,
                    "max_concurrency": 4,
                    "max_rate_per_minute": 600,
                    "max_batch_records": 1000,
                    "retention_seconds": 86_400
                },
                "assurance_requirements": []
            })
        })
        .collect();
    std::fs::write(path, serde_json::Value::Array(tasks).to_string()).expect("the task file");
}

/// The fingerprint of the Host identity the runtime on `dir` opened, as its log says it.
pub fn identity_of(dir: &Path) -> String {
    logged(dir)
        .lines()
        .rev()
        .filter(|line| line.contains("\"host.identity_opened\""))
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find_map(|line| line["fingerprint"].as_str().map(str::to_owned))
        .expect("the Host identity opened")
}

/// The Host identifier the volume `dir` attests, `…/host/<host_id>`, and its `host_id`.
pub fn host_of(dir: &Path) -> (String, String) {
    let host = permguard_host::credential::identifier_of(&dir.join("tls/host.pem"))
        .expect("the Host's credential");
    let host_id = host.name().expect("a Host's name").as_str().to_owned();
    (host.to_string(), host_id)
}

/// The `storage` section of a Host on the test's PostgreSQL schema and its bucket's prefix, and the
/// secrets it names, written to the volume's secret directory, owner-only: the database's password,
/// the bucket's secret, and the key-encryption key that seals the Host's keys in the database.
#[cfg(unix)]
pub fn shared_storage(
    dir: &Path,
    database: &permguard_postgres::Config,
    bucket: &permguard_s3::Config,
) -> String {
    use std::os::unix::fs::PermissionsExt as _;

    let secrets = dir.join("operations/secrets");
    std::fs::create_dir_all(&secrets).expect("the secret directory");
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).expect("owner-only");
    let mut kek = [0u8; 32];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut kek).expect("random");
    // The directory store drops a newline a file ends with, as an editor adds one: a key ending
    // in `\n` or `\r` would be read a byte short and refused, one run in about a hundred.
    kek[31] |= 0x80;
    for (name, value) in [
        (
            "postgres-password",
            database.password.clone().unwrap_or_default().into_bytes(),
        ),
        ("s3-secret", bucket.secret.as_bytes().to_vec()),
        ("kek", kek.to_vec()),
    ] {
        let path = secrets.join(name);
        std::fs::write(&path, value).expect("a secret");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("owner-only");
    }
    let (scheme, ca) = match std::env::var("PERMGUARD_TEST_S3_CA") {
        Ok(ca) => ("https", format!("    ca: {ca}\n")),
        Err(_) => ("http", String::new()),
    };
    format!(
        "storage:\n  backend: postgresql-s3\n  postgresql:\n    host: {host}\n    port: {port}\n    \
         database: {name}\n    user: {user}\n    password_ref: postgres-password\n    \
         schema: {schema}\n    tls: disabled\n  s3:\n    endpoint: {scheme}://{s3host}:{s3port}\n    \
         region: {region}\n    bucket: {bucket_name}\n    prefix: {prefix}\n    \
         access_key: {access}\n    secret_ref: s3-secret\n    encryption: none\n{ca}\
         operations:\n  secrets: {{ provider: directory }}\n  keys: {{ custody: file, kek_ref: kek }}\n",
        host = database.host,
        port = database.port,
        name = database.database,
        user = database.user,
        schema = database
            .schema
            .as_deref()
            .expect("a schema of the test's own"),
        s3host = bucket.host,
        s3port = bucket.port,
        region = bucket.region,
        bucket_name = bucket.bucket,
        prefix = bucket.prefix,
        access = bucket.access_key,
    )
}
