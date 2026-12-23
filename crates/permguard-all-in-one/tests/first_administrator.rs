// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The first administrator, end to end: a fresh all-in-one running the Authority Plane makes the
//! service account `admin` at its first start, its access key and secret key in a file of the
//! volume only its owner reads and never in the log; the key obtains a token at the token
//! endpoint, and the token administers the service accounts. A second start makes nothing new.

#![allow(clippy::expect_used)]

mod support;

use std::io::Read as _;
use std::process::{Child, Command};

// `--ssl-revoke-best-effort`: curl on Windows (Schannel) refuses a certificate whose revocation
// it cannot check, and the test's own authority publishes no list a client could fetch; the
// option is ignored by every other TLS backend.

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
#[ignore = "WP-04 and WP-07: it reads `admin` from `GET /authority/v1/service-accounts`, which WP-03 removed with the accounts; the identities' routes are WP-04's, their commands WP-07's"]
fn a_fresh_host_makes_its_administrator_once_and_its_key_administers() {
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
    let key_file =
        permguard_host::spaces::state_at(&dir, permguard_core::identifier::Kind::AuthorityPlane)
            .expect("the space registry")
            .expect("the Authority Plane's space")
            .join("admin.key");
    let base = format!("https://localhost:{port}");
    // The Authority Plane serves its credential, under the volume's local authority.
    let ca = dir
        .join("tls")
        .join("ca.pem")
        .to_string_lossy()
        .into_owned();
    let outcome = (|| {
        let text = std::fs::read_to_string(&key_file).map_err(|error| error.to_string())?;
        let field = |name: &str| {
            text.lines()
                .find_map(|line| line.strip_prefix(name).map(str::trim).map(str::to_owned))
                .ok_or(format!("no {name} in the key file"))
        };
        let (access_key, secret_key) = (field("access_key:")?, field("secret_key:")?);
        let refused = curl(
            "POST",
            &format!("{base}/authority/v1/token"),
            &[
                "--ssl-revoke-best-effort",
                "--cacert",
                &ca,
                "-u",
                &format!("{access_key}:pgsk_wrong"),
                "--data",
                "grant_type=client_credentials",
            ],
        );
        let issued = curl(
            "POST",
            &format!("{base}/authority/v1/token"),
            &[
                "--ssl-revoke-best-effort",
                "--cacert",
                &ca,
                "-u",
                &format!("{access_key}:{secret_key}"),
                "--data",
                "grant_type=client_credentials",
            ],
        );
        let token = issued
            .1
            .split_once("\"access_token\":\"")
            .and_then(|(_, rest)| rest.split_once('"'))
            .map(|(token, _)| token.to_owned())
            .ok_or(format!("no token: {}", issued.1))?;
        let accounts = curl(
            "GET",
            &format!("{base}/authority/v1/service-accounts"),
            &[
                "--ssl-revoke-best-effort",
                "--cacert",
                &ca,
                "-H",
                &format!("authorization: Bearer {token}"),
            ],
        );
        let anonymous = curl(
            "GET",
            &format!("{base}/authority/v1/service-accounts"),
            &["--ssl-revoke-best-effort", "--cacert", &ca],
        );
        // The Server Host verifies the token as every Plane does: a client sending it to
        // discovery is read as itself, and a token that does not verify is refused there too.
        let discovery = format!("http://127.0.0.1:{host_port}/.well-known/server-configuration");
        let discovered = curl(
            "GET",
            &discovery,
            &["-H", &format!("authorization: Bearer {token}")],
        );
        let forged = curl(
            "GET",
            &discovery,
            &["-H", "authorization: Bearer not.a.token"],
        );
        Ok::<_, String>((
            access_key, secret_key, refused, issued, accounts, anonymous, discovered, forged,
        ))
    })();
    stop(child);
    let (access_key, secret_key, refused, issued, accounts, anonymous, discovered, forged) =
        outcome.unwrap_or_else(|reason| panic!("{reason}: {seen}"));
    assert_eq!(discovered.0, 200, "{}", discovered.1);
    assert_eq!(forged.0, 401, "{}", forged.1);

    assert!(seen.contains("authority.admin_created"), "{seen}");
    assert!(seen.contains(&access_key), "the log names the access key");
    assert!(
        !seen.contains(&secret_key),
        "the secret key never reaches the log"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&key_file)
            .expect("the key file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "the key file is its owner's alone");
    }
    assert_eq!(refused.0, 401, "{}", refused.1);
    assert_eq!(issued.0, 200, "{}", issued.1);
    assert!(
        issued.1.contains("\"token_type\":\"Bearer\""),
        "{}",
        issued.1
    );
    assert_eq!(accounts.0, 200, "{}", accounts.1);
    assert!(accounts.1.contains("\"name\":\"admin\""), "{}", accounts.1);
    assert_eq!(anonymous.0, 401, "{}", anonymous.1);

    // Restarted, the administrator is the one it made: nothing new is created.
    let (child, again) = start(&dir);
    stop(child);
    assert!(again.contains("server.started"), "{again}");
    assert!(!again.contains("authority.admin_created"), "{again}");
    let text = std::fs::read_to_string(&key_file).expect("the key file stays");
    assert!(text.contains(&access_key));
    let _ = std::fs::remove_dir_all(&dir);
}
