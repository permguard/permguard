// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The external Authority Plane profile against the managed Authority Plane, by its URL
//! (`req1-iam-community.md` An Authority Plane of another product; D22, ARCH-014).
//!
//! A development Authority Plane is served as its binary composes it, on a listener of its own;
//! `permguard-conformance authority-plane` is then run as a command, from a directory outside the
//! repository, with the development administrator's certificate, which the volume's `local`
//! source vouches for, and the administrator's one destination, the Authority Plane. Every check
//! passes, each DPoP vector the token endpoint can receive among them, and a token asked with no
//! `client_id` is the administrator's (5. Exchange it for a token, step 4). Asked for a
//! destination the identity is given nothing toward, the same command fails, naming the check and
//! the refusal.

#![allow(clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::Output;

use permguard_core::{ProductIdentity, brand, build};
use permguard_server::plane::{PlaneServer, addresses_for_plane, build_settings};

/// The development Authority Plane, as its credential names it: the administrator's destination.
const AUTHORITY_PLANE: &str =
    "permguard://cluster.local/global/local-region/platform/authority-plane";

/// The development administrator, the Permguard ID its certificate's URI SAN names.
const ADMINISTRATOR: &str = "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/administrator";

/// A loopback port reserved for this test ([`permguard_conformance::ports`]).
fn free_port() -> u16 {
    permguard_conformance::ports::free_port().expect("a free loopback port")
}

/// A development Authority Plane alone in `dir`, its listener on `port`, beside the platform
/// record that names it.
fn configure(dir: &Path, port: u16) -> PathBuf {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir).expect("the scratch directory is created");
    permguard_host::platform::testing::record(&format!("https://localhost:{port}"))
        .and_then(|record| permguard_host::platform::testing::keep(dir, &record))
        .expect("the platform record");
    let path = dir.join("config.yml");
    std::fs::write(
        &path,
        format!(
            "development_mode: true\nautogenerate: true\nassurance:\n  profile: development\n\
             working_dir: {}\n\
             host:\n  addr: 127.0.0.1:{}\n\
             runtime:\n  planes: [authority]\n\
             platform:\n  url: https://localhost:{}\n  \
             identifier: permguard://cluster.local/global/local-region/platform/platform-plane\n  anchor: tls/ca.pem\n\
             authorityPlane:\n  public:\n    http: {{ addr: 127.0.0.1:{port}, \
             public_url: \"https://localhost:{port}\", \
             tls: {{ cert: tls/authority-plane.pem, key: tls/authority-plane.key }} }}\n",
            dir.display(),
            free_port(),
            free_port(),
        ),
    )
    .expect("the config writes");
    path
}

/// Serves the managed Authority Plane until `stop` is sent, as its binary composes it.
async fn serve(path: &Path, stop: tokio::sync::oneshot::Receiver<()>) {
    let app = PlaneServer::new(
        ProductIdentity::new(
            "permguard-authority-plane",
            "Permguard Authority Plane",
            brand::PERMGUARD_TAGLINE,
            "Permguard authority plane",
            brand::PERMGUARD_ART,
        ),
        build_settings(build::VERSION),
    )
    .with_plane(
        permguard_authority_plane_server::module(),
        addresses_for_plane("authority").expect("authority plane addresses are known"),
    )
    .compose()
    .with_authority_client();
    let config = app.config(path).expect("the configuration reads");
    app.serve_until(&config, path, async move {
        let _ = stop.await;
    })
    .await
    .expect("the Authority Plane serves and stops cleanly");
}

/// The discovery document of the listener on `port`, read under the authority `ca` as a client
/// reads it; `None` when it does not answer one yet.
fn discovered(ca: PathBuf, port: u16) -> Option<serde_json::Value> {
    let client = permguard_client::http::Client::new(
        std::time::Duration::from_secs(5),
        permguard_client::tls::TlsOptions {
            ca_file: Some(ca),
            ..permguard_client::tls::TlsOptions::default()
        },
        true,
    )
    .ok()?;
    let endpoint =
        permguard_client::endpoint::Endpoint::parse(&format!("https://localhost:{port}")).ok()?;
    let answer = client
        .get(&endpoint, "/.well-known/server-configuration")
        .ok()?;
    serde_json::from_str(&answer.body).ok()
}

/// Waits until the listener on `port` answers its discovery document `serving`, over the TLS of
/// the volume in `dir`.
async fn serving(dir: &Path, port: u16) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    while std::time::Instant::now() < deadline {
        let ca = dir.join("tls").join("ca.pem");
        let answered = tokio::task::spawn_blocking(move || discovered(ca, port))
            .await
            .expect("the discovery read's task");
        if answered.is_some_and(|document| document["state"] == "serving") {
            return true;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    false
}

/// `permguard-conformance authority-plane` against the listener on `port`, for `resource`, run
/// from `outside`, with the development administrator's credential of the volume in `dir`.
async fn profile(dir: &Path, outside: &Path, port: u16, resource: &str) -> Output {
    let tls = dir.join("tls");
    let outside = outside.to_owned();
    let resource = resource.to_owned();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(env!("CARGO_BIN_EXE_permguard-conformance"))
            .current_dir(&outside)
            .args(["authority-plane", "--url"])
            .arg(format!("https://localhost:{port}"))
            .arg("--credential-cert")
            .arg(tls.join("administrator.pem"))
            .arg("--credential-key")
            .arg(tls.join("administrator.key"))
            .arg("--tls-ca-file")
            .arg(tls.join("ca.pem"))
            .args(["--resource", &resource])
            .output()
            .expect("the command runs")
    })
    .await
    .expect("the command's task")
}

#[tokio::test(flavor = "multi_thread")]
async fn arch_014_the_external_profile_passes_against_the_managed_authority_plane_by_its_url() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-authority-profile-{}",
        std::process::id()
    ));
    // Outside the repository: the command reads nothing of it.
    let outside = std::env::temp_dir().join(format!(
        "permguard-authority-profile-ci-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir_all(&outside).expect("the directory the command runs in");
    let port = free_port();
    let path = configure(&dir, port);
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let ((), (ready, passed, failed)) = tokio::join!(serve(&path, stopped), async {
        let ready = serving(&dir, port).await;
        let passed = profile(&dir, &outside, port, AUTHORITY_PLANE).await;
        let failed = profile(
            &dir,
            &outside,
            port,
            "permguard://cluster.local/global/local-region/platform/control-plane/nowhere",
        )
        .await;
        let _ = stop.send(());
        (ready, passed, failed)
    });
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside);
    assert!(ready, "the Authority Plane never served");

    let said = String::from_utf8_lossy(&passed.stdout).into_owned();
    // What the profile printed, in the test's output: the report a product's CI keeps.
    println!("{said}");
    assert!(
        passed.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&passed.stderr)
    );
    for check in [
        "discovery",
        "metadata",
        "keys",
        "token, the nonce",
        "token, bound to a proof",
        "token, bound to a certificate",
        "token, without a `client_id`",
        "token, another `client_id`",
        "status list",
        "published sources",
        "revocations",
        "admission",
    ] {
        assert!(
            said.contains(&format!("ok      {check}: ")),
            "{check}: {said}"
        );
    }
    // Every vector a token request can carry, its answer the vector's: the accepted ones bound to
    // the credential's key, a replayed proof refused, and each refusal by its code.
    let vectors: serde_json::Value =
        serde_json::from_str(permguard_conformance::authority_plane::DPOP_VECTORS)
            .expect("the vectors");
    let sent: Vec<&str> = vectors["proofs"]
        .as_array()
        .expect("proofs")
        .iter()
        .filter(|vector| {
            !vector["outcomes"]
                .as_array()
                .expect("outcomes")
                .iter()
                .any(|outcome| matches!(outcome["check"].as_str(), Some("ath" | "jkt")))
        })
        .map(|vector| vector["name"].as_str().expect("a name"))
        .collect();
    assert_eq!(sent.len(), 35, "{sent:?}");
    for name in &sent {
        assert!(
            said.contains(&format!("ok      DPoP vector {name}: ")),
            "{name}: {said}"
        );
    }
    assert!(
        said.contains("ok      DPoP vector replayed_jti: accepted, then `dpop_proof_replayed`"),
        "{said}"
    );
    assert!(
        said.contains("ok      DPoP vector token_endpoint_no_nonce: `use_dpop_nonce`"),
        "{said}"
    );
    // Step 4 of 5. Exchange it for a token: the certificate alone names the administrator, and a
    // `client_id` sent is exactly the Permguard ID it proves.
    assert!(
        said.contains(&format!(
            "ok      token, without a `client_id`: a `DPoP` token, `sub` {ADMINISTRATOR}\n"
        )),
        "{said}"
    );
    assert!(
        said.contains(
            "ok      token, another `client_id`: `invalid_client` for a prefix that covers it, an \
             identifier it covers\n"
        ),
        "{said}"
    );
    assert!(
        said.contains(&format!("{} checks, 0 failed", 12 + sent.len())),
        "{said}"
    );

    // A destination the identity is given nothing toward: the profile fails, naming the check and
    // the Authority Plane's refusal.
    let said = String::from_utf8_lossy(&failed.stdout).into_owned();
    assert_eq!(failed.status.code(), Some(1), "{said}");
    assert!(
        said.lines().any(
            |line| line.starts_with("FAILED  token, bound to a proof: answered 400")
                && line.contains("invalid_target")
        ),
        "{said}"
    );
    assert!(said.contains("ok      discovery: "), "{said}");
}

/// An external PKI, 5. Exchange it for a token (step 4): a certificate the PKI names by its own
/// names alone proves a Permguard ID only its source's rules give, so the profile is given it as
/// `--client-id` and never takes it from the Authority Plane's answer; without it the profile
/// cannot run, exit `2`, before it asks anything.
#[test]
fn a_certificate_that_names_no_permguard_id_needs_its_client_id() {
    let dir = std::env::temp_dir().join(format!(
        "permguard-authority-profile-pki-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("the scratch directory is created");
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
    let mut params =
        rcgen::CertificateParams::new(vec!["orders.apps.eu-west-1.acme.internal".to_owned()])
            .expect("parameters");
    params.subject_alt_names.push(rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from("https://id.acme.internal/eu-west-1/app/orders")
            .expect("a URI"),
    ));
    let certificate = params.self_signed(&key).expect("signed");
    let (pem, key_path) = (dir.join("orders.pem"), dir.join("orders.key"));
    std::fs::write(&pem, certificate.pem()).expect("the certificate writes");
    std::fs::write(&key_path, key.serialize_pem()).expect("the key writes");

    let ran = std::process::Command::new(env!("CARGO_BIN_EXE_permguard-conformance"))
        .args(["authority-plane", "--url", "https://localhost:1"])
        .arg("--credential-cert")
        .arg(&pem)
        .arg("--credential-key")
        .arg(&key_path)
        .args(["--resource", AUTHORITY_PLANE])
        .output()
        .expect("the command runs");
    let _ = std::fs::remove_dir_all(&dir);
    let said = String::from_utf8_lossy(&ran.stderr).into_owned();
    assert_eq!(ran.status.code(), Some(2), "{said}");
    assert!(
        said.contains(
            "the certificate names no Permguard ID as a `permguard://` URI SAN: give the one it \
             proves as `--client-id`"
        ),
        "{said}"
    );
    assert!(ran.stdout.is_empty(), "no check ran");
}
