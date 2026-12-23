// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The `permguard-authority-plane` binary (`2-security/8` Where it runs): it names its product,
//! and started with `runtime.planes: [authority]` it serves the Authority Plane alone, making no
//! identity of its own and writing no credential at its first start but the development people
//! under `autogenerate`, and issuing the development administrator a token for its certificate, as
//! the all-in-one does: bound to the certificate, or, with a DPoP proof by its key carrying the
//! nonce the token endpoint gave, to that key (`req1-iam-community.md` Who can use mTLS, Configure,
//! RFC 9449).

#![allow(clippy::expect_used)]

use std::io::Read as _;
use std::process::{Child, Command};

// `--ssl-revoke-best-effort`: curl on Windows (Schannel) refuses a certificate whose revocation
// it cannot check, and the test's own authority publishes no list a client could fetch; the
// option is ignored by every other TLS backend.

/// The development administrator, as provisioning attests it.
const ADMINISTRATOR: &str = "permguard://localhost/global/local/authority-plane/tenants/administration/identity/administrator";

fn binary() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_permguard-authority-plane"));
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("PERMGUARD_") {
            command.env_remove(name);
        }
    }
    command
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .map(|address| address.port())
        .expect("a free port")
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

fn stop(mut child: Child) {
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn help_names_the_product_and_exits_cleanly() {
    let output = binary().arg("--help").output().expect("the binary runs");
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.contains("Permguard authority plane"), "{text}");
    assert!(text.contains("permguard-authority-plane"), "{text}");
}

#[test]
fn the_binary_serves_the_authority_plane_alone_and_issues_a_token() {
    let dir =
        std::env::temp_dir().join(format!("permguard-authority-binary-{}", std::process::id()));
    let ((port, _host_port), child, seen) = booted(&dir, || {
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");
        let (port, host_port) = (free_port(), free_port());
        configure(&dir, port, host_port);
        let (child, seen) = start(&dir);
        ((port, host_port), child, seen)
    });
    let outcome = (|| {
        if !seen.contains("server.started") {
            return Err(format!("the binary did not start: {seen}"));
        }
        // No identity is built in, and no credential written: the volume holds no key file.
        let space = permguard_host::spaces::state_at(
            &dir,
            permguard_core::identifier::Kind::AuthorityPlane,
        )
        .expect("the space registry")
        .expect("the Authority Plane's space");
        let written = std::fs::read_dir(&space)
            .map_err(|error| format!("{}: {error}", space.display()))?
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".key"))
            .collect::<Vec<_>>();
        if !written.is_empty() {
            return Err(format!("a key file in the space: {written:?}"));
        }
        // The listener serves the Authority Plane's credential, under the volume's authority; the
        // development administrator shows its certificate.
        let ca = dir.join("tls").join("ca.pem");
        let (certificate, key) = (
            dir.join("tls").join("administrator.pem"),
            dir.join("tls").join("administrator.key"),
        );
        let issued = Command::new("curl")
            .args([
                "-sS",
                "--max-time",
                "10",
                "-w",
                "\n%{http_code}",
                "--ssl-revoke-best-effort",
                "--cacert",
            ])
            .arg(&ca)
            .arg("--cert")
            .arg(&certificate)
            .arg("--key")
            .arg(&key)
            .args(["--data", "grant_type=client_credentials", "--data"])
            .arg(format!("client_id={ADMINISTRATOR}"))
            .arg(format!("https://localhost:{port}/authority/v1/token"))
            .output()
            .expect("curl runs");
        let issued = String::from_utf8_lossy(&issued.stdout).into_owned();
        // With a proof of the certificate's key: refused first for the nonce, which the answer
        // gives, then bound to the key.
        let url = format!("https://localhost:{port}/authority/v1/token");
        let client = Prover::of(&key);
        let ask = |proof: &str| {
            let answered = Command::new("curl")
                .args([
                    "-sS",
                    "--http1.1",
                    "--max-time",
                    "10",
                    "-D",
                    "-",
                    "--ssl-revoke-best-effort",
                    "--cacert",
                ])
                .arg(&ca)
                .arg("--cert")
                .arg(&certificate)
                .arg("--key")
                .arg(&key)
                .args(["--data", "grant_type=client_credentials", "--data"])
                .arg(format!("client_id={ADMINISTRATOR}"))
                .arg("-H")
                .arg(format!("DPoP: {proof}"))
                .arg(&url)
                .output()
                .expect("curl runs");
            String::from_utf8_lossy(&answered.stdout).into_owned()
        };
        let challenged = ask(&client.proof(&url, None));
        let nonce = challenged
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("dpop-nonce")
                    .then(|| value.trim().to_owned())
            })
            .ok_or(format!("no DPoP-Nonce: {challenged}"))?;
        let bound = ask(&client.proof(&url, Some(&nonce)));
        let discovery = Command::new("curl")
            .args([
                "-sS",
                "--max-time",
                "10",
                "--ssl-revoke-best-effort",
                "--cacert",
            ])
            .arg(&ca)
            .arg(format!(
                "https://localhost:{port}/.well-known/server-configuration"
            ))
            .output()
            .expect("curl runs");
        Ok::<_, String>((
            issued,
            String::from_utf8_lossy(&discovery.stdout).into_owned(),
            (challenged, bound, client.jkt()),
        ))
    })();
    stop(child);
    let _ = std::fs::remove_dir_all(&dir);
    let (issued, discovery, (challenged, bound, jkt)) =
        outcome.unwrap_or_else(|reason| panic!("{reason}"));
    assert!(issued.trim_end().ends_with("200"), "{issued}");
    assert!(issued.contains("\"token_type\":\"Bearer\""), "{issued}");
    let body = issued.rsplit_once('\n').map_or("", |(body, _)| body);
    let answer: serde_json::Value = serde_json::from_str(body).expect("JSON");
    let claims = permguard_host::authz::access_tokens::claims_of(
        answer["access_token"].as_str().expect("a token"),
    )
    .expect("the claims read");
    assert!(
        claims["cnf"]["x5t#S256"].is_string(),
        "bound to the certificate: {claims}"
    );
    assert_eq!(claims["sub"], ADMINISTRATOR);
    assert!(challenged.starts_with("HTTP/1.1 400"), "{challenged}");
    assert!(
        challenged.contains("\"error\":\"use_dpop_nonce\""),
        "{challenged}"
    );
    assert!(bound.starts_with("HTTP/1.1 200"), "{bound}");
    assert!(bound.contains("\"token_type\":\"DPoP\""), "{bound}");
    let body = bound.split("\r\n\r\n").nth(1).expect("a body");
    let answer: serde_json::Value = serde_json::from_str(body).expect("JSON");
    let claims = permguard_host::authz::access_tokens::claims_of(
        answer["access_token"].as_str().expect("a token"),
    )
    .expect("the claims read");
    assert_eq!(claims["cnf"], serde_json::json!({ "jkt": jkt }));
    assert!(
        discovery.contains("\"plane\":\"authority-plane\""),
        "{discovery}"
    );
    assert!(seen.contains("authority.development_seeded"), "{seen}");
}

/// Writes the configuration of a development Authority Plane alone in `dir`, its listener on
/// `port` and its Host's on `host_port`, beside the platform record it was given before.
fn configure(dir: &std::path::Path, port: u16, host_port: u16) {
    // The Platform Plane runs elsewhere and does not answer: the record it published, naming this
    // Authority Plane, was read before and is kept on the volume.
    permguard_host::platform::testing::record(&format!("https://localhost:{port}"))
        .and_then(|record| permguard_host::platform::testing::keep(dir, &record))
        .expect("the platform record");
    std::fs::write(
        dir.join("config.yml"),
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             log:\n  level: info\n  format: json\n\
             host:\n  addr: 127.0.0.1:{host_port}\n\
             runtime:\n  planes: [authority]\n\
             platform:\n  url: https://localhost:{}\n  \
             identifier: permguard://localhost/global/local/platform-plane\n  anchor: tls/ca.pem\n\
             authorityPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{port}, \
             public_url: \"https://localhost:{port}\", \
             tls: {{ cert: tls/authority-plane.pem, key: tls/authority-plane.key }} }}\n",
            free_port(),
        ),
    )
    .expect("the config writes");
}

/// Starts the binary on the configuration of `dir`, and reads what it writes until it says it
/// started, exits, or 30 seconds pass.
fn start(dir: &std::path::Path) -> (Child, String) {
    let mut child = binary()
        .arg(dir.join("config.yml"))
        .env("PERMGUARD_WORKING_DIR", dir)
        .stdout(std::process::Stdio::piped())
        // Kept, so that a start that lost a port can be told from one that failed.
        .stderr(std::fs::File::create(dir.join("stderr.log")).expect("a log"))
        .spawn()
        .expect("the binary starts");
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

/// SEC-055: the first start lays the store out at version 1, the manifest first; a volume of
/// another release, its Authority Plane's state there and no manifest, is refused at start with
/// the refusal that says to recreate the store, and nothing of it is read or changed.
#[test]
fn sec_055_a_volume_of_another_release_is_refused_at_start() {
    let dir =
        std::env::temp_dir().join(format!("permguard-authority-layout-{}", std::process::id()));
    let ((port, host_port), child, seen) = booted(&dir, || {
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("the scratch directory is created");
        let (port, host_port) = (free_port(), free_port());
        configure(&dir, port, host_port);
        let (child, seen) = start(&dir);
        ((port, host_port), child, seen)
    });
    stop(child);
    assert!(seen.contains("server.started"), "{seen}");
    let manifest = dir.join("host/layout/authority/MANIFEST");
    assert!(manifest.is_file(), "the first start lays the store out");
    // A store at version 1 is served again, its manifest a layout the build reads.
    let (_, child, again) = booted(&dir, || {
        let (port, host_port) = (free_port(), free_port());
        configure(&dir, port, host_port);
        let (child, seen) = start(&dir);
        ((port, host_port), child, seen)
    });
    stop(child);
    assert!(again.contains("server.started"), "{again}");
    let data =
        permguard_host::spaces::state_at(&dir, permguard_core::identifier::Kind::AuthorityPlane)
            .expect("the space registry")
            .expect("the Authority Plane's space");
    // The volume as another release left it: the Authority Plane's state, no manifest.
    std::fs::remove_file(&manifest).expect("the manifest goes");
    let held: Vec<_> = std::fs::read_dir(&data)
        .expect("the state")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert!(!held.is_empty(), "the Authority Plane's state is there");
    configure(&dir, port, host_port);
    let (mut child, mut seen) = start(&dir);
    let status = child.wait().expect("the binary exits");
    if let Some(mut stdout) = child.stdout.take() {
        let _ = stdout.read_to_string(&mut seen);
    }
    seen.push_str(&std::fs::read_to_string(dir.join("stderr.log")).unwrap_or_default());
    let after: Vec<_> = std::fs::read_dir(&data)
        .expect("the state")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    let written = manifest.exists();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!status.success(), "{seen}");
    assert!(!seen.contains("server.started"), "{seen}");
    assert!(
        seen.contains(permguard_authority_plane::layout::REFUSED),
        "{seen}"
    );
    assert_eq!(held, after, "nothing of the store changed");
    assert!(
        !written,
        "no manifest is written over a store of another layout"
    );
}

/// A P-256 key a client signs its DPoP proofs with.
struct Prover(ring::signature::EcdsaKeyPair);

impl Prover {
    /// The prover of the P-256 key in the PKCS #8 PEM file `key`, a credential's.
    fn of(key: &std::path::Path) -> Self {
        use base64::Engine as _;
        use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
        let pem = std::fs::read_to_string(key).expect("the key reads");
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        let pkcs8 = base64::engine::general_purpose::STANDARD
            .decode(body)
            .expect("PEM is base64");
        Self(
            EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_FIXED_SIGNING,
                &pkcs8,
                &ring::rand::SystemRandom::new(),
            )
            .expect("a P-256 key"),
        )
    }

    fn jwk(&self) -> serde_json::Value {
        use base64::Engine as _;
        use ring::signature::KeyPair as _;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let point = self.0.public_key().as_ref();
        serde_json::json!({
            "kty": "EC", "crv": "P-256", "x": encode(&point[1..33]), "y": encode(&point[33..65]),
        })
    }

    fn jkt(&self) -> String {
        permguard_host::authz::dpop::thumbprint(&self.jwk()).expect("a thumbprint")
    }

    /// A proof of `POST` to `url`, with `nonce` when given.
    fn proof(&self, url: &str, nonce: Option<&str>) -> String {
        use base64::Engine as _;
        use ring::rand::SecureRandom as _;
        let encode = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let random = ring::rand::SystemRandom::new();
        let mut jti = [0u8; 16];
        random.fill(&mut jti).expect("random");
        let iat = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after the epoch")
            .as_secs();
        let mut claims =
            serde_json::json!({ "jti": encode(&jti), "htm": "POST", "htu": url, "iat": iat });
        if let Some(nonce) = nonce {
            claims["nonce"] = serde_json::json!(nonce);
        }
        let header = serde_json::json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": self.jwk() });
        let signing = format!(
            "{}.{}",
            encode(header.to_string().as_bytes()),
            encode(claims.to_string().as_bytes())
        );
        let signature = self.0.sign(&random, signing.as_bytes()).expect("signed");
        format!("{signing}.{}", encode(signature.as_ref()))
    }
}
