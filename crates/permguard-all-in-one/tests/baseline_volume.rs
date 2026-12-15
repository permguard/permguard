// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! WP-7.7: a volume the plan's baseline commit wrote recovers through every migration.
//!
//! `tests/fixtures/legacy/baseline-8390f612/volume` is the whole working directory an all-in-one of
//! commit `8390f612` left behind under its experimental configuration, captured once by
//! `scripts/capture-baseline-volume.sh`: `examples/basics` and `examples/dogwood-session-access`
//! applied, decisions recorded and shipped, a temporal trace submitted, the key rings, the audit
//! chain and the secrets it generated. `capture.json` holds what the baseline answered.
//!
//! The upgrade an operator runs on it, with today's binary:
//!
//! | Step                                | What it proves                                                                                            |
//! | ----------------------------------- | --------------------------------------------------------------------------------------------------------- |
//! | start with the baseline's version   | refused, naming the pseudonym key version to raise (WP-3.3)                                               |
//! | raise it and start                  | the server migrates the audit chain and the rings itself; the Data Plane's spool and journals stay unread |
//! | `migrate finalize`, every subsystem | each old generation removed; the rollback horizon ends there                                              |
//! | `volume verify` and `audit verify`  | nothing on the volume is damaged; the legacy chain and its seal verify                                    |
//! | start again                         | the same answers                                                                                          |
//!
//! The Data Plane's version 1 decision spool and legacy event journals are neither read, nor
//! archived, nor migrated (`req1-iam-community.md` A structural change, S-001): they stay on the
//! volume as the baseline left them.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;

use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::time::{Duration, Instant};

use serde_json::Value;

/// The subsystems the upgrade migrates, every one the baseline's volume holds.
/// The layouts this build reads of the baseline's: the legacy audit chain and the Host's own
/// operations ring. The baseline's Control and Data Plane rings were laid out by kind, which no
/// space of this release reads (S-001): their layouts are no layout this build serves.
const SUBSYSTEMS: [&str; 2] = ["audit-legacy", "keys-host-operations"];

/// The event journal's retention: the least this build admits, what its temporal runtimes look
/// back (a day) with the lateness and the skew below.
const RETENTION_SECONDS: u64 = 86_400 + 5 * 60 + 30;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/legacy/baseline-8390f612")
}

fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples")
}

/// The binary, without the `PERMGUARD_*` variables of the shell that runs the tests.
fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-all-in-one"));
    // Its own process group on Windows, so a test can send it Ctrl-Break: the stop Windows has.
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        command.creation_flags(CREATE_NEW_PROCESS_GROUP);
    }
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
}

/// Copies the baseline volume owner-only, as the Host that wrote it kept it (TS-5): git keeps no
/// mode, and `volume verify` judges it (BUG-0324).
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("a directory");
    owner_only(to, 0o700);
    for entry in std::fs::read_dir(from).expect("readable") {
        let entry = entry.expect("an entry");
        let target = to.join(entry.file_name());
        if entry.file_type().expect("a type").is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).expect("copied");
            owner_only(&target, 0o600);
        }
    }
}

#[cfg(unix)]
fn owner_only(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("owner-only");
}

/// On Windows the copy inherits the scratch folder's list, the user's own.
#[cfg(not(unix))]
fn owner_only(_path: &Path, _mode: u32) {}

/// Three loopback ports nothing listens on at this moment, all held at once so that no two are
/// the same. The listeners are released before the server is started, a process of its own that
/// cannot be handed them: another process may take one in between, which [`Upgrade::start`]
/// answers by choosing three more.
fn free_ports() -> [u16; 3] {
    let held: Vec<std::net::TcpListener> = (0..3)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").expect("a port"))
        .collect();
    [0, 1, 2].map(|at: usize| held[at].local_addr().expect("an address").port())
}

/// How many times a start that lost a port to another process is tried again.
const PORT_ATTEMPTS: usize = 5;

/// What a server says when an address it was configured with is taken: the operating system's
/// own words, `EADDRINUSE` on Unix and `WSAEADDRINUSE`, error 10048, on Windows.
const ADDRESS_IN_USE: &[&str] = &["Address already in use", "os error 10048"];

/// Whether `said` names an address that was taken.
fn address_in_use(said: &str) -> bool {
    ADDRESS_IN_USE.iter().any(|words| said.contains(words))
}

/// A copy of the baseline volume and a configuration of today's schema for it.
struct Upgrade {
    dir: PathBuf,
    volume: PathBuf,
    config: PathBuf,
    /// The Host's, the Control Plane's and the Data Plane's ports, chosen again when a start
    /// loses one.
    ports: std::cell::Cell<[u16; 3]>,
    /// The key versions the configuration was last written with, to write it again as it was.
    versions: std::cell::RefCell<(String, String)>,
}

impl Upgrade {
    fn new(tag: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("permguard-baseline-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let volume = dir.join("volume");
        copy_tree(&fixture().join("volume"), &volume);
        let upgrade = Self {
            config: dir.join("config.yml"),
            volume,
            dir,
            ports: std::cell::Cell::new(free_ports()),
            versions: std::cell::RefCell::default(),
        };
        upgrade.configure("v2", "v2");
        upgrade
    }

    /// Today's configuration of the baseline's experimental deployment, with the two key versions
    /// an upgrade from it raises.
    fn configure(&self, pseudonym: &str, zone_keys: &str) {
        *self.versions.borrow_mut() = (pseudonym.to_owned(), zone_keys.to_owned());
        let [host, control, data] = self.ports.get();
        std::fs::write(
            &self.config,
            format!(
                "working_dir: {volume}
development_mode: true
autogenerate: true
assurance: {{ profile: development }}
log: {{ level: info, format: json }}
experimental: {{ dogwood: {{ enabled: \"true\" }} }}
host:
  addr: 127.0.0.1:{host}
  authz:
    public:
      - {{ operations: [catalog.read, catalog.write, policy.push], selector: \"plane/control/*\" }}
      - {{ operations: [decision.evaluate, event.submit], selector: \"plane/data/*\" }}
runtime: {{ planes: [platform, control, data] }}
{platform}controlPlane:
  public:
    http: {{ enabled: true, addr: 127.0.0.1:{control} }}
    grpc: {{ enabled: true, addr: 127.0.0.1:{control} }}
  decisions: {{ enabled: \"true\" }}
  events: {{ enabled: \"true\" }}
dataPlane:
  public:
    http: {{ enabled: true, addr: 127.0.0.1:{data} }}
    grpc: {{ enabled: true, addr: 127.0.0.1:{data} }}
  mirrors:
    enabled: \"true\"
    interval: 1s
  decisions:
    log:
      enabled: \"true\"
      spool: {{ bytes: 64M, age: 24h }}
      mode: required
      sample: {{ permits: \"1.0\" }}
  events:
    enabled: \"true\"
    retention: {{ minimum: {RETENTION_SECONDS}s, allowed_lateness: 5m, clock_skew: 30s }}
    pull: {{ mode: local }}
operations:
  keys: {{ enabled: true, publish_ahead: 5m, rotate_every: 1h, retain: 1d }}
  secrets: {{ provider: directory, coordinator_root_ref: zone-root, zone_key_version: \"{zone_keys}\" }}
  audit:
    retention: 7d
    pseudonym: {{ enabled: true, key_ref: audit-pseudonym, key_version: \"{pseudonym}\" }}
",
                volume = self.volume.display(),
                // The Platform Plane, in this process, on a port of its own each time.
                platform = support::platform(free_ports()[0], "https://localhost:8443"),
            ),
        )
        .expect("the configuration writes");
    }

    /// The Host's port.
    fn host(&self) -> u16 {
        self.ports.get()[0]
    }

    /// The Data Plane's port.
    fn data(&self) -> u16 {
        self.ports.get()[2]
    }

    /// Starts the server: `Ok` once it is ready, `Err` with what it said when it exits first.
    ///
    /// A start that exits because an address is taken lost a port to another process between the
    /// moment it was found free and the moment the server bound it: the same configuration is
    /// written again over three other ports and the start tried again. Nothing else is retried:
    /// a server that refuses its configuration is what two of these tests are about.
    fn start(&self) -> Result<Server, String> {
        let mut said = String::new();
        for _ in 0..PORT_ATTEMPTS {
            match self.start_once() {
                Err(refused) if address_in_use(&refused) => {
                    said = refused;
                    self.ports.set(free_ports());
                    let (pseudonym, zone_keys) = self.versions.borrow().clone();
                    self.configure(&pseudonym, &zone_keys);
                }
                other => return other,
            }
        }
        Err(said)
    }

    fn start_once(&self) -> Result<Server, String> {
        let log = self.dir.join("server.log");
        let out = std::fs::File::create(&log).expect("a log");
        let mut child = binary()
            .arg(&self.config)
            .stdout(out.try_clone().expect("a handle"))
            .stderr(out)
            .spawn()
            .expect("the server starts");
        let deadline = Instant::now() + Duration::from_secs(90);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                return Err(std::fs::read_to_string(&log).unwrap_or_default());
            }
            if get(self.host(), "/readyz").0 == 200 {
                return Ok(Server { child });
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        let _ = child.kill();
        let _ = child.wait();
        panic!(
            "the server was not ready in time:\n{}",
            std::fs::read_to_string(&log).unwrap_or_default()
        );
    }

    /// Asks the Data Plane about one of `examples/basics`' requests, once: its status and body.
    fn ask(&self, request: &str) -> (u16, String) {
        let path = examples().join("basics/requests").join(request);
        let mut payload: Value =
            serde_json::from_str(&std::fs::read_to_string(&path).expect("a request"))
                .expect("JSON");
        payload["zone"] = "acme".into();
        payload["ledger"] = "main-ledger".into();
        post(
            self.data(),
            permguard_languages::request::EVALUATION_PATH,
            &payload,
        )
    }

    /// Runs one of the server binary's offline commands.
    fn offline(&self, args: &[&str]) -> Output {
        binary().args(args).output().expect("the command runs")
    }

    fn volume(&self) -> &str {
        self.volume.to_str().expect("UTF-8")
    }
}

impl Drop for Upgrade {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// A running server, stopped as an orchestrator stops it: `SIGTERM`, then the wait.
struct Server {
    child: Child,
}

impl Server {
    fn stop(mut self) {
        // Asked to stop as its platform asks, then the wait, then the hard kill: SIGTERM on Unix, as an
        // orchestrator sends it; Ctrl-Break on Windows, which has no SIGTERM (1-architecture-server).
        #[cfg(unix)]
        let _ = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status();
        #[cfg(windows)]
        ctrl_break(self.child.id());
        let deadline = Instant::now() + Duration::from_secs(30);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// One plain HTTP exchange on loopback: the status and the body.
fn exchange(port: u16, request: &str) -> (u16, String) {
    let Ok(mut stream) = std::net::TcpStream::connect(("127.0.0.1", port)) else {
        return (0, String::new());
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("a timeout");
    if stream.write_all(request.as_bytes()).is_err() {
        return (0, String::new());
    }
    let mut answer = String::new();
    let _ = stream.read_to_string(&mut answer);
    let status = answer
        .split_whitespace()
        .nth(1)
        .and_then(|status| status.parse().ok())
        .unwrap_or(0);
    let body = answer
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default();
    (status, body)
}

fn get(port: u16, path: &str) -> (u16, String) {
    exchange(
        port,
        &format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    )
}

fn post(port: u16, path: &str, payload: &Value) -> (u16, String) {
    let body = payload.to_string();
    exchange(
        port,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// What the baseline answered, as the capture recorded it.
fn captured() -> Value {
    serde_json::from_str(
        &std::fs::read_to_string(fixture().join("capture.json")).expect("capture.json"),
    )
    .expect("JSON")
}

/// The answers of `examples/basics` the upgraded server gives, against the baseline's.
/// The baseline's catalog, `data/zones`, is not read: the Control Plane keeps its zones in its
/// space, by tenant, and nothing of the baseline's is migrated there (S-001, a first setup), so
/// none of its ledgers is served.
fn serves_none_of_the_baselines_ledgers(upgrade: &Upgrade) {
    for request in ["permit", "deny", "gateway-permit"] {
        let (status, body) = upgrade.ask(&format!("{request}.json"));
        assert_eq!(status, 404, "{request}: {body}");
        assert!(body.contains("ledger_not_served"), "{request}: {body}");
    }
}

#[test]
fn test_the_capture_is_the_baselines() {
    let capture = captured();
    assert_eq!(
        capture["commit"],
        "8390f61244c304ea9b60d3781700cf76838531be"
    );
    // What the example's own tests claim, as the baseline answered it.
    assert_eq!(capture["decided"]["permit"], true);
    assert_eq!(capture["decided"]["deny"], false);
    assert_eq!(capture["decided"]["gateway-permit"], true);
    assert_eq!(capture["temporal"]["read-before-login"], false);
    assert_eq!(capture["temporal"]["read-inside-window"], true);
    assert!(
        capture["captured_at"].as_u64().is_some(),
        "the recovery test reads the archive's horizon from the capture's time"
    );
    // The stores the migrations read, and the Data Plane's legacy spool and journals no build
    // reads, as the baseline laid them out.
    let volume = fixture().join("volume");
    for store in [
        "operations/audit",
        "operations/keys/operations/ring.json",
        "operations/keys/control/ring.json",
        "operations/keys/data/ring.json",
        "data/decisions/spool",
        "data/events",
    ] {
        assert!(
            volume.join(store).exists(),
            "the baseline volume holds {store}"
        );
    }
}

/// A port found free may be taken before the server binds it: the server is a process of its
/// own and cannot be handed a listener. A start that loses one is tried again over other ports,
/// the configuration otherwise as it was, so the suite does not fail for what another process
/// did.
#[test]
fn test_a_start_that_loses_a_port_to_another_process_is_tried_again_over_others() {
    // Another process takes the Data Plane's port after it was found free: this test, which
    // must be the one holding it for the whole start. A port a third process took in between
    // is no port this test holds, so the volume is laid out again over other ports (E32).
    let (upgrade, lost, taken) = (0..8)
        .find_map(|attempt| {
            let upgrade = Upgrade::new(&format!("lost-port-{attempt}"));
            let lost = upgrade.data();
            std::net::TcpListener::bind(("127.0.0.1", lost))
                .ok()
                .map(|taken| (upgrade, lost, taken))
        })
        .expect("a port this test holds, in eight tries");

    let server = upgrade.start().expect("the server starts over other ports");
    assert_ne!(upgrade.data(), lost, "the port another process holds");
    assert_eq!(get(upgrade.host(), "/readyz").0, 200);
    server.stop();
    drop(taken);
}

/// Until the operator raises it, the pseudonym key version the baseline's audit chain was sealed
/// under refuses the start, and the refusal names the version to raise: nothing is written under a
/// version that now means two keys. The zone key version is not: the Data Plane's legacy spool,
/// whose markers named the baseline's, is never read (S-001), and each tenant's witness starts in
/// its space.
#[test]
fn test_the_baseline_volume_refuses_to_start_until_its_key_versions_are_raised() {
    let upgrade = Upgrade::new("versions");
    upgrade.configure("v1", "v2");
    let refused = upgrade
        .start()
        .err()
        .expect("the baseline's pseudonym version is refused");
    assert!(refused.contains("audit.pseudonym.key_version"), "{refused}");
}

#[test]
fn test_the_baseline_volume_recovers_through_every_migration() {
    let upgrade = Upgrade::new("recovers");

    // The baseline mirrored its own Control Plane over a configured URL: its mirrors sit in the
    // first shape, `data/mirrors/<zone>/<ledger>` (WP-7.7).
    let mirrors = upgrade.volume.join("data/mirrors");
    let listed = |root: &Path| -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(root)
            .map(|entries| {
                entries
                    .flatten()
                    .map(|entry| entry.file_name().to_string_lossy().into_owned())
                    .collect()
            })
            .unwrap_or_default();
        names.sort();
        names
    };
    let baseline = listed(&mirrors);
    assert!(!baseline.is_empty(), "the baseline mirrored over a URL");

    // The first start migrates what it can itself; nothing of the baseline's mirrors is read and
    // the baseline's catalog is not read (S-001), so none of its ledgers is served or mirrored.
    let server = upgrade.start().expect("the upgraded server starts");
    serves_none_of_the_baselines_ledgers(&upgrade);
    server.stop();
    assert_eq!(
        listed(&mirrors),
        baseline,
        "the baseline's mirrors are not read"
    );
    let space = permguard_host::spaces::state_at(
        Path::new(upgrade.volume()),
        permguard_core::identifier::Kind::DataPlane,
    )
    .expect("the registry reads")
    .expect("the Data Plane's space");
    assert_eq!(
        listed(&space.join("tenants/application/zones")).len(),
        0,
        "nothing mirrored into the Data Plane's space: this Host's Control Plane holds none of \
         the baseline's zones"
    );

    // The Data Plane's legacy spool and journals are neither read nor archived (S-001): no layout
    // of theirs is laid out, and they stay as the baseline left them.
    let unread = |store: &str| {
        let mut files = Vec::new();
        let mut pending = vec![upgrade.volume.join(store)];
        while let Some(at) = pending.pop() {
            for entry in std::fs::read_dir(&at).expect("listed").flatten() {
                if entry.path().is_dir() {
                    pending.push(entry.path());
                } else {
                    files.push((entry.path(), std::fs::read(entry.path()).expect("read")));
                }
            }
        }
        files.sort();
        files
    };
    let fixture_volume = fixture().join("volume");
    for store in ["data/decisions/spool", "data/events"] {
        let held: Vec<_> = unread(store)
            .into_iter()
            .map(|(path, bytes)| {
                (
                    path.strip_prefix(&upgrade.volume)
                        .expect("below the volume")
                        .to_path_buf(),
                    bytes,
                )
            })
            .collect();
        assert!(!held.is_empty(), "{store} is on the volume");
        for (path, bytes) in held {
            assert_eq!(
                std::fs::read(fixture_volume.join(&path)).ok(),
                Some(bytes),
                "{} is as the baseline left it",
                path.display()
            );
        }
    }

    let status = upgrade.offline(&["migrate", "status", "--volume", upgrade.volume()]);
    assert!(status.status.success(), "{}", text(&status));
    let status = text(&status);
    for subsystem in SUBSYSTEMS {
        assert!(
            status.lines().any(
                |line| line.starts_with(&format!("{subsystem}:")) && line.contains("committed")
            ),
            "{subsystem} is not committed:\n{status}"
        );
    }

    // The rollback horizon ends where the operator ends it.
    for subsystem in SUBSYSTEMS {
        let finalized = upgrade.offline(&[
            "migrate",
            "finalize",
            "--volume",
            upgrade.volume(),
            "--subsystem",
            subsystem,
        ]);
        assert!(
            finalized.status.success(),
            "{subsystem}: {}",
            text(&finalized)
        );
    }
    let status = text(&upgrade.offline(&["migrate", "status", "--volume", upgrade.volume()]));
    assert_eq!(
        status
            .lines()
            .filter(|line| line.contains("(idle)") && !line.starts_with("keys-authority-"))
            .count(),
        SUBSYSTEMS.len(),
        "{status}"
    );
    for legacy in ["operations/audit", "operations/keys/operations"] {
        assert!(
            !upgrade.volume.join(legacy).exists(),
            "{legacy} outlived its finalize"
        );
    }

    let verified = upgrade.offline(&["volume", "verify", "--volume", upgrade.volume()]);
    assert!(verified.status.success(), "{}", text(&verified));
    assert!(
        text(&verified).contains(" 0 findings"),
        "{}",
        text(&verified)
    );
    let audited = upgrade.offline(&[
        "audit",
        "verify",
        "--directory",
        upgrade
            .volume
            .join("host/audit/legacy")
            .to_str()
            .expect("UTF-8"),
    ]);
    assert!(audited.status.success(), "{}", text(&audited));
    assert!(
        text(&audited).contains("legacy chain verified"),
        "{}",
        text(&audited)
    );

    // And the migrated volume serves as the baseline's did.
    let server = upgrade.start().expect("the migrated server starts again");
    serves_none_of_the_baselines_ledgers(&upgrade);
    server.stop();
}

/// Sends Ctrl-Break to the process group `pid` leads, the stop a Windows console process is asked
/// for: [`binary`] starts every server in a group of its own.
#[cfg(windows)]
fn ctrl_break(pid: u32) {
    unsafe extern "system" {
        fn GenerateConsoleCtrlEvent(event: u32, process_group: u32) -> i32;
    }
    const CTRL_BREAK_EVENT: u32 = 1;
    // SAFETY: a kernel32 call with two integers and no pointer; it reaches only the process group
    // `pid` leads, which shares this test's console, and a group already gone is a failed call.
    let _ = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) };
}
