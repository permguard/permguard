// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The composition root, run as the binary it ships as. Nothing here starts
//! a server: `--help` and a bad invocation both exercise the entry path —
//! identity, argument parsing, the composed plane set — and exit.

#![allow(clippy::expect_used)]

mod support;

use std::process::Command;

/// The binary, without the `PERMGUARD_*` variables of the shell that runs the tests: the server
/// refuses one it does not read (WP-2.9), and a developer's stray export is not what a test tests.
fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-all-in-one"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
}

#[test]
fn help_names_the_product_and_exits_cleanly() {
    let output = binary().arg("--help").output().expect("the binary runs");

    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("permguard"), "{text}");
}

#[test]
fn version_reports_the_workspace_version() {
    let output = binary().arg("--version").output().expect("the binary runs");

    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains(env!("CARGO_PKG_VERSION")), "{text}");
}

#[test]
fn a_missing_configuration_file_is_a_clean_refusal_not_a_panic() {
    let output = binary()
        .arg("/nonexistent/permguard-config.yml")
        .output()
        .expect("the binary runs");

    assert!(!output.status.success());
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(!text.contains("panicked"), "{text}");
}

/// WP-2.9: a `PERMGUARD_*` variable no setting reads — a typo, a retired name — fails startup by
/// name instead of being ignored.
#[test]
fn an_unknown_permguard_variable_fails_startup_by_name() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-all-in-one-unknown-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    std::fs::write(
        dir.join("config.yml"),
        "assurance:\n  profile: development\n",
    )
    .expect("the configuration is written");

    let output = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_SHUTDOWN_TIMOUT", "10s")
        .output()
        .expect("the binary runs");

    assert!(!output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stderr);
    assert!(text.contains("PERMGUARD_SHUTDOWN_TIMOUT"), "{text}");
    assert!(!text.contains("panicked"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .map(|address| address.port())
        .expect("a free port")
}

/// Starts the binary on `config`, in a scratch directory of its own, and answers whether it
/// started and what it said on stderr. A process still running after a minute was not refused:
/// it is stopped and reported as started, so a start that is wrongly allowed fails the test
/// rather than hanging it.
fn refused_start(tag: &str, config: &str) -> (bool, String) {
    use std::io::Read as _;
    use std::time::{Duration, Instant};

    let dir =
        std::env::temp_dir().join(format!("permguard-all-in-one-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    std::fs::write(dir.join("config.yml"), config).expect("the configuration is written");
    let mut child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", &dir)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the binary runs");
    let deadline = Instant::now() + Duration::from_secs(60);
    let exited = loop {
        if let Some(status) = child.try_wait().expect("the binary is waited for") {
            break Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut said = String::new();
    if let Some(mut stderr) = child.stderr.take() {
        let _ = stderr.read_to_string(&mut said);
    }
    let _ = std::fs::remove_dir_all(&dir);
    (exited.is_none_or(|status| status.success()), said)
}

/// BUG-0464: a malformed `authorityPlane.operations` stops the start whatever Planes this process
/// runs, the Authority Plane elsewhere included.
#[test]
fn a_malformed_authority_operation_stops_the_start_where_the_authority_plane_runs_elsewhere() {
    let (started, said) = refused_start(
        "external-operations",
        &format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             runtime:\n  planes: [control, data]\n\
             {}\
             authorityPlane:\n  operations: [control.x]\n\
             controlPlane:\n  public:\n    http: 127.0.0.1:0\n\
             dataPlane:\n  public:\n    http: 127.0.0.1:0\n",
            support::platform(free_port(), "https://sts.example", &support::SHARED),
        ),
    );
    assert!(!started, "{said}");
    assert!(said.contains("names `control.x`"), "{said}");
    assert!(!said.contains("panicked"), "{said}");
}

#[test]
fn the_composed_runtime_starts_serves_and_stops() {
    use std::io::Read as _;

    let dir =
        std::env::temp_dir().join(format!("permguard-all-in-one-smoke-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");

    // Ephemeral ports everywhere but the Platform Plane's, which every Host names.
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             telemetry:\n  addr: 127.0.0.1:0\n\
             {}\
             controlPlane:\n  public:\n    http: 127.0.0.1:0\n\
             dataPlane:\n  public:\n    http: 127.0.0.1:0\n",
            support::platform(free_port(), "https://localhost:8443", &support::SHARED),
        ),
    )
    .expect("the config writes");

    let mut child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", &dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the runtime starts");

    // The runtime says it started; that record is the assertion.
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut seen = String::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut buffer = [0u8; 4096];
    while std::time::Instant::now() < deadline && !seen.contains("server.started") {
        match stdout.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => seen.push_str(&String::from_utf8_lossy(&buffer[..read])),
            Err(_) => break,
        }
    }

    let _ = child.kill();
    let _ = child.wait();

    assert!(seen.contains("server.started"), "{seen}");
    assert!(
        seen.contains("control-plane") && seen.contains("data-plane"),
        "both planes compose: {seen}"
    );
}

#[test]
fn a_zero_plane_deployment_serves_the_host_surface_and_nothing_else() {
    use std::io::Read as _;

    let dir =
        std::env::temp_dir().join(format!("permguard-zero-plane-smoke-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");

    // No plane selected and no plane address: the process is the Server Host alone, its Platform
    // Plane elsewhere. It must start, answer its whole operations surface, and advertise an empty
    // plane registry.
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:0\n\
             runtime:\n  planes: []\n\
             {}",
            support::platform(free_port(), "https://localhost:8443", &support::SHARED),
        ),
    )
    .expect("the config writes");

    let mut child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", &dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the runtime starts");

    // Wait for the surface to bind, and learn where it bound from its own record.
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut seen = String::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut buffer = [0u8; 4096];
    while std::time::Instant::now() < deadline
        && !(seen.contains("server.started") && seen.contains("telemetry.listening"))
    {
        match stdout.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => seen.push_str(&String::from_utf8_lossy(&buffer[..read])),
            Err(_) => break,
        }
    }

    let address = seen
        .lines()
        .filter(|line| line.contains("telemetry.listening"))
        .find_map(|line| {
            let (_, rest) = line.split_once("\"address\":\"")?;
            let (address, _) = rest.split_once('\"')?;
            Some(address.to_owned())
        });

    let body = address.as_ref().and_then(|address| {
        let output = Command::new("curl")
            .args(["-sS", "--max-time", "5"])
            .arg(format!("http://{address}/.well-known/server-configuration"))
            .output()
            .ok()?;
        output
            .status
            .success()
            .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
    });

    let _ = child.kill();
    let _ = child.wait();

    assert!(seen.contains("server.started"), "{seen}");
    // Every plane says it was not selected — and none of their work runs: no listener binds,
    // no GC follows, no audit worker queues. The host's own lifecycle records for the gated
    // services remain, and rightly: a registered service that no-ops is still taken through its
    // lifecycle. Six Planes: the Platform, Authority, Audit, Control, Data and Inventory Planes.
    assert_eq!(
        seen.matches("plane is not selected by runtime configuration")
            .count(),
        6,
        "{seen}"
    );
    for plane_work in [
        "plane.listening",
        "gc.following",
        "authz.audit_worker",
        "sync.",
    ] {
        assert!(
            !seen.contains(plane_work),
            "`{plane_work}` belongs to a plane and nothing selected one: {seen}"
        );
    }
    let body =
        body.unwrap_or_else(|| panic!("the well-known document answers at {address:?}: {seen}"));
    assert!(body.contains("\"planes\":{}"), "{body}");
}

/// BUG-0063: an all-in-one whose optional data plane cannot bind its port starts, stays ready, and
/// lists the data plane `failed` with every duty it had started stopped: none is `running` beside
/// a `failed` plane, and none goes on synchronizing or shipping.
#[test]
fn an_optional_data_plane_whose_port_is_held_fails_with_its_duties_stopped() {
    use std::io::{Read as _, Write as _};

    let dir = std::env::temp_dir().join(format!(
        "permguard-all-in-one-held-port-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    // The port the data plane is given, held for the whole test.
    let held = std::net::TcpListener::bind("127.0.0.1:0").expect("a port to hold");
    let port = held.local_addr().expect("its address").port();
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             telemetry:\n  addr: 127.0.0.1:0\n\
             runtime:\n  planes: [platform, authority, control, data]\n  optional_planes: [data]\n\
             {}\
             controlPlane:\n  public:\n    http: 127.0.0.1:0\n\
             dataPlane:\n  public:\n    http: 127.0.0.1:{port}\n",
            support::platform(free_port(), "https://localhost:8443", &support::SHARED),
        ),
    )
    .expect("the config writes");

    let mut child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", &dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the runtime starts");
    let mut stdout = child.stdout.take().expect("stdout is piped");
    let mut seen = String::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let mut buffer = [0u8; 4096];
    let control = |seen: &str| {
        seen.lines()
            .filter(|line| line.contains("plane.listening") && line.contains("control-plane"))
            .find_map(|line| {
                let (_, rest) = line.split_once("\"address\":\"")?;
                let (address, _) = rest.split_once('"')?;
                Some(address.to_owned())
            })
    };
    while std::time::Instant::now() < deadline
        && !(seen.contains("server.started") && control(&seen).is_some())
    {
        match stdout.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => seen.push_str(&String::from_utf8_lossy(&buffer[..read])),
            Err(_) => break,
        }
    }
    let ask = |address: &str| {
        let mut stream = std::net::TcpStream::connect(address).ok()?;
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .ok()?;
        stream
            .write_all(b"GET /health HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
            .ok()?;
        let mut answer = String::new();
        stream.read_to_string(&mut answer).ok()?;
        let (_, body) = answer.split_once("\r\n\r\n")?;
        serde_json::from_str::<serde_json::Value>(body.trim()).ok()
    };
    // Asked until the Host holds the platform record, which it reads from its own Platform Plane
    // once that listens, and no longer than the deadline.
    let health = control(&seen).and_then(|address| {
        loop {
            let health = ask(&address);
            let ready = health
                .as_ref()
                .is_some_and(|health| health["ready"] == true);
            if ready || std::time::Instant::now() >= deadline {
                break health;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    });
    let _ = child.kill();
    let _ = child.wait();
    drop(held);

    assert!(
        seen.contains("server.started"),
        "the process starts: {seen}"
    );
    let health = health.unwrap_or_else(|| panic!("the control plane answers /health: {seen}"));
    assert_eq!(
        health["ready"], true,
        "an optional plane does not gate readiness: {health}"
    );
    let state = |name: &str| {
        health["components"]
            .as_array()
            .expect("components")
            .iter()
            .find(|component| component["component"] == name)
            .map(|component| component["state"].as_str().unwrap_or_default().to_owned())
    };
    assert_eq!(state("data").as_deref(), Some("failed"), "{health}");
    for duty in ["sync", "decisions", "events", "authz-audit"] {
        let held = state(duty);
        assert!(
            held.as_deref().is_some_and(|state| state != "running"),
            "`{duty}` is not running beside a failed data plane: {held:?} in {health}"
        );
    }
    let after = seen
        .split_once("\"plane.failed\"")
        .map(|(_, after)| after)
        .unwrap_or_default();
    assert!(
        !after.contains("sync.round") && !after.contains("decisions.shipped"),
        "nothing synchronizes or ships after the plane failed: {after}"
    );
}
