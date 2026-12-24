// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The first administrator, end to end (`req1-iam-community.md` Configure; SEC-059, SEC-061): a
//! fresh all-in-one running the Authority Plane makes no identity of its own and writes no
//! credential at its first start; under `autogenerate` the development administrator is its local
//! CA's, and its certificate obtains a token bound to it at the token endpoint, while a client
//! secret is refused. A second start makes nothing new.

#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::process::{Child, Command};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use permguard_conformance::authority_plane::wire::{Request, Wire};

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-all-in-one"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
}

/// The status and body of one request with curl, its extra arguments before the URL.
fn curl(method: &str, url: &str, extra: &[&str]) -> (u16, String) {
    let output = Command::new("curl")
        .args([
            "-sS",
            "--max-time",
            "10",
            "-X",
            method,
            "-w",
            "\n%{http_code}",
        ])
        .args(extra)
        .arg(url)
        .output()
        .expect("curl runs");
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let (body, status) = text.rsplit_once('\n').unwrap_or(("", "0"));
    (status.trim().parse().unwrap_or(0), body.to_owned())
}

/// A loopback port nothing listens on now.
fn free_port() -> u16 {
    support::ports::free_port()
}

/// What a server says when an address it was configured with is taken: the operating system's
/// own words, `EADDRINUSE` on Unix and `WSAEADDRINUSE`, error 10048, on Windows.
const ADDRESS_IN_USE: &[&str] = &["Address already in use", "os error 10048"];

/// Whether `said` names an address that was taken.
fn address_in_use(said: &str) -> bool {
    ADDRESS_IN_USE.iter().any(|words| said.contains(words))
}

/// Whether the server that ran in `dir` exited because another process held one of its ports:
/// said on standard error, which a start keeps in `stderr.log`, or in what it logged.
fn lost_a_port(dir: &std::path::Path, seen: &str) -> bool {
    address_in_use(seen)
        || std::fs::read_to_string(dir.join("stderr.log")).is_ok_and(|said| address_in_use(&said))
}

/// Runs `boot`, which empties `dir`, chooses ports, writes the configuration and starts the
/// server, and runs it again when the server lost a port: a port found free is released before
/// the server, a process of its own, binds it, and another process may take it in between. Any
/// other outcome is returned as it is, a server that did not start included.
fn booted<T>(
    dir: &std::path::Path,
    mut boot: impl FnMut() -> (T, Child, String),
) -> (T, Child, String) {
    for _ in 0..2 {
        let (ports, mut child, seen) = boot();
        if seen.contains("server.started") || !lost_a_port(dir, &seen) {
            return (ports, child, seen);
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    boot()
}

/// Starts the runtime on `dir` and reads its log until it serves: the child and what it logged.
fn start(dir: &std::path::Path) -> (Child, String) {
    let mut child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", dir)
        .stdout(std::process::Stdio::piped())
        // Kept, so that a start that lost a port can be told from one that failed.
        .stderr(std::fs::File::create(dir.join("stderr.log")).expect("a log"))
        .spawn()
        .expect("the runtime starts");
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
    (child, seen)
}

fn stop(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn a_fresh_host_makes_no_administrator_of_its_own_and_the_certificate_administers() {
    let dir = std::env::temp_dir().join(format!("permguard-first-admin-{}", std::process::id()));
    let ((port, host_port), child, seen) = booted(&dir, || {
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");
        let port = free_port();
        let host_port = free_port();
        std::fs::write(
            dir.join("config.yml"),
            format!(
                "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
                 log:\n  level: info\n  format: json\n\
                 host:\n  addr: 127.0.0.1:{host_port}\n\
                 runtime:\n  planes: [platform, authority]\n\
                 {}\
                 authorityPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{port}, public_url: \"https://localhost:{port}\", tls: {{ cert: tls/authority-plane.pem, key: tls/authority-plane.key }} }}\n",
                support::platform(free_port(), &format!("https://localhost:{port}"), &support::SHARED),
            ),
        )
        .expect("the config writes");
        let (child, seen) = start(&dir);
        ((port, host_port), child, seen)
    });
    let space =
        permguard_host::spaces::state_at(&dir, permguard_core::identifier::Kind::AuthorityPlane)
            .expect("the space registry")
            .expect("the Authority Plane's space");
    let base = format!("https://localhost:{port}");
    // The Authority Plane serves its credential, under the volume's local authority.
    let tls = dir.join("tls");
    let administrator = "permguard://localhost/global/local/authority-plane/tenants/administration/identity/administrator";
    let outcome = (|| {
        let wire = Wire::new(
            &base,
            Some(&tls.join("ca.pem")),
            None,
            &tls.join("administrator.pem"),
            None,
            &tls.join("administrator.key"),
        )?;
        let asked = |form: &str, headers: Vec<(&'static str, String)>, credential: bool| {
            wire.send(&Request {
                method: "POST",
                path: "/authority/v1/token",
                headers,
                form: Some(format!(
                    "grant_type=client_credentials&client_id={administrator}{form}"
                )),
                credential,
            })
            .map(|answer| {
                (
                    answer.status,
                    String::from_utf8_lossy(&answer.body).into_owned(),
                )
            })
        };
        let issued = asked("", Vec::new(), true)?;
        // A client secret, `client_secret_basic` or `client_secret_post`, proves nobody.
        let basic = asked(
            "",
            vec![(
                "Authorization",
                format!("Basic {}", BASE64.encode("administrator:a-secret")),
            )],
            false,
        )?;
        let post = asked("&client_secret=a-secret", Vec::new(), false)?;
        let token = issued
            .1
            .split_once("\"access_token\":\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(token, _)| token.to_owned())
            .ok_or(format!("no token: {}", issued.1))?;
        // The Server Host verifies a token as every Plane does: one that does not verify is
        // refused at discovery too.
        let discovery = format!("http://127.0.0.1:{host_port}/.well-known/server-configuration");
        let forged = curl(
            "GET",
            &discovery,
            &["-H", "authorization: Bearer not.a.token"],
        );
        Ok::<_, String>((issued, basic, post, token, forged))
    })();
    stop(child);
    let (issued, basic, post, token, forged) =
        outcome.unwrap_or_else(|reason| panic!("{reason}: {seen}"));
    assert_eq!(forged.0, 401, "{}", forged.1);
    assert!(seen.contains("authority.development_seeded"), "{seen}");
    let key_files: Vec<String> = std::fs::read_dir(&space)
        .expect("the space")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".key"))
        .collect();
    assert!(key_files.is_empty(), "no credential written: {key_files:?}");
    assert_eq!(issued.0, 200, "{}", issued.1);
    assert!(
        issued.1.contains("\"token_type\":\"Bearer\""),
        "{}",
        issued.1
    );
    let claims = permguard_host::authz::access_tokens::claims_of(&token).expect("its claims");
    assert_eq!(claims["sub"], administrator);
    assert!(claims["cnf"]["x5t#S256"].is_string(), "{claims}");
    for (status, body) in [basic, post] {
        assert_eq!(status, 401, "{body}");
        assert!(body.contains("\"error\":\"invalid_client\""), "{body}");
    }

    // Restarted, nothing new is made, and no credential is written.
    let (child, again) = start(&dir);
    stop(child);
    assert!(again.contains("server.started"), "{again}");
    assert!(!again.contains("authority.development_seeded"), "{again}");
    let _ = std::fs::remove_dir_all(&dir);
}
