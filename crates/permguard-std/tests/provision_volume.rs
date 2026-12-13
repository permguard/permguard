#![cfg(feature = "provision")]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a run creates, what it refuses to touch, and what it refuses to do without permission.

use std::fs;
use std::path::{Path, PathBuf};

use permguard_core::{BuildSettings, Config, Layers};
use permguard_std::provision::{Volume, prepare};

/// A volume location nothing else is using.
fn volume(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "permguard-volume-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = fs::remove_dir_all(&path);

    path
}

/// Builds a configuration out of settings, as the file layer would supply them.
fn config(pairs: &[(&str, &str)]) -> Config {
    Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        Vec::<String>::new(),
        Layers::new().with_file(
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect::<Vec<_>>(),
        ),
    )
    .expect("the config builds")
}

/// The settings a local run uses: everything relative to the volume, generation allowed.
fn generating(root: &Path, extra: &[(&str, &str)]) -> Config {
    let mut pairs = vec![
        (
            "PERMGUARD_WORKING_DIR",
            root.to_str().expect("a UTF-8 path"),
        ),
        ("PERMGUARD_AUTOGENERATE", "true"),
        ("PERMGUARD_SECRETS_PROVIDER", "directory"),
        ("PERMGUARD_AUDIT_PSEUDONYM_ENABLED", "true"),
        ("PERMGUARD_AUDIT_PSEUDONYM_KEY_REF", "audit-pseudonym"),
    ];
    pairs.extend_from_slice(extra);

    config(&pairs)
}

#[test]
fn test_the_volume_is_created_even_when_nothing_may_be_generated() {
    let root = volume("bare");
    let config = config(&[(
        "PERMGUARD_WORKING_DIR",
        root.to_str().expect("a UTF-8 path"),
    )]);

    prepare(&config).expect("the volume is prepared");

    // The directory is where the server keeps what it keeps; creating it grants no trust.
    assert!(root.is_dir());
    assert!(root.join("data").is_dir());
    assert!(!root.join("tls").exists(), "nothing was generated");
}

#[test]
fn test_a_secret_is_generated_when_generation_is_allowed() {
    let root = volume("secret");
    let config = generating(&root, &[]);

    prepare(&config).expect("the volume is prepared");

    let secret = root.join("operations/secrets").join("audit-pseudonym");
    let material = fs::read_to_string(&secret).expect("the secret is there");

    // 32 bytes, hex encoded, and not something a person typed.
    assert_eq!(material.len(), 64, "{material}");
    assert!(material.chars().all(|c| c.is_ascii_hexdigit()));
}

#[test]
fn test_two_runs_never_produce_the_same_secret() {
    let first = volume("random-a");
    let second = volume("random-b");

    prepare(&generating(&first, &[])).expect("the first volume");
    prepare(&generating(&second, &[])).expect("the second volume");

    assert_ne!(
        fs::read_to_string(first.join("operations/secrets/audit-pseudonym"))
            .expect("the first secret"),
        fs::read_to_string(second.join("operations/secrets/audit-pseudonym"))
            .expect("the second secret"),
        "a generated key that repeats is not a key"
    );
}

#[test]
fn test_what_is_already_there_is_never_overwritten() {
    let root = volume("existing");
    fs::create_dir_all(root.join("operations/secrets")).expect("creating the directory");
    fs::write(
        root.join("operations/secrets/audit-pseudonym"),
        "supplied-by-somebody-else",
    )
    .expect("writing the secret");

    prepare(&generating(&root, &[])).expect("the volume is prepared");

    assert_eq!(
        fs::read_to_string(root.join("operations/secrets/audit-pseudonym"))
            .expect("the secret is there"),
        "supplied-by-somebody-else",
        "a file that exists is a file somebody meant to put there"
    );
}

#[test]
fn test_certificates_are_generated_only_when_the_configuration_wants_tls() {
    use permguard_core::planes::settings::{CONTROL_ATTESTATION, DATA_ATTESTATION};
    // No listener asks for TLS, and the Planes that run here have attestations of their own.
    let without = volume("no-tls");
    let pairs = [
        (
            "PERMGUARD_WORKING_DIR",
            without.to_str().expect("a UTF-8 path"),
        ),
        ("PERMGUARD_AUTOGENERATE", "true"),
        ("PERMGUARD_SECRETS_PROVIDER", "directory"),
        ("PERMGUARD_AUDIT_PSEUDONYM_ENABLED", "true"),
        ("PERMGUARD_AUDIT_PSEUDONYM_KEY_REF", "audit-pseudonym"),
        (
            permguard_core::config::SETTING_RUNTIME_PLANES,
            "control,data",
        ),
        (
            CONTROL_ATTESTATION.cert,
            "/etc/permguard/attestation/control-plane.pem",
        ),
        (
            CONTROL_ATTESTATION.key,
            "/etc/permguard/attestation/control-plane.key",
        ),
        (
            DATA_ATTESTATION.cert,
            "/etc/permguard/attestation/data-plane.pem",
        ),
        (
            DATA_ATTESTATION.key,
            "/etc/permguard/attestation/data-plane.key",
        ),
    ];
    let mut declared = vec![permguard_core::config::SETTING_RUNTIME_PLANES.to_owned()];
    declared.extend(
        CONTROL_ATTESTATION
            .settings()
            .into_iter()
            .chain(DATA_ATTESTATION.settings())
            .map(str::to_owned),
    );
    let planes = Config::from_layers(
        BuildSettings::new("9.9.9", "2026", "Test Holder"),
        declared,
        Layers::new().with_file(
            pairs
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                .collect::<Vec<_>>(),
        ),
    )
    .expect("the config builds");
    prepare(&planes).expect("the volume is prepared");
    assert!(
        !without.join("tls/server.pem").exists(),
        "nothing asked for TLS"
    );

    let with = volume("tls");
    prepare(&generating(
        &with,
        &[
            ("PERMGUARD_PUBLIC_TLS_CERT", "tls/server.pem"),
            ("PERMGUARD_PUBLIC_TLS_KEY", "tls/server.key"),
        ],
    ))
    .expect("the volume is prepared");

    for file in ["tls/ca.pem", "tls/server.pem", "tls/server.key"] {
        assert!(with.join(file).is_file(), "{file} was not generated");
    }
    // `req1-iam-community.md` What goes away: no operator's client certificate, no bootstrap
    // principal: the people of a development volume are attested by the local authority.
    for file in ["tls/client.pem", "tls/client.key"] {
        assert!(!with.join(file).exists(), "{file} was generated");
    }
}

/// The issuer of the certificate at `path`, and whether its extended key usage allows client and
/// server authentication.
fn attested(path: &Path) -> (String, (bool, bool)) {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let pem = fs::read(path).expect("the certificate reads");
    let (_, pem) = x509_parser::pem::parse_x509_pem(&pem).expect("a PEM");
    let (_, certificate) = X509Certificate::from_der(&pem.contents).expect("a certificate");
    let usage = certificate
        .extended_key_usage()
        .expect("its extended key usage reads")
        .expect("an extended key usage")
        .value;
    (
        certificate.issuer().to_string(),
        (usage.client_auth, usage.server_auth),
    )
}

/// `req1-iam-community.md` What goes away: beside a development Authority Plane, the local
/// authority attests two people, the administrator of `administration` and the developer of
/// `application`, each by the one URI SAN of a certificate it signed, for client authentication
/// only, where a space's attestation serves too; their keys are their owner's alone, and a
/// certificate the volume holds is kept.
#[test]
fn test_the_local_authority_attests_the_administrator_and_the_developer() {
    let root = volume("identities");
    prepare(&generating(&root, &[])).expect("the volume is prepared");
    let (authority, usage) = attested(&root.join("tls/authority-plane.pem"));
    assert_eq!(usage, (true, true), "a space's: client and server");
    let expected = [
        "permguard://localhost/global/local/authority-plane/tenants/administration/identity/administrator",
        "permguard://localhost/global/local/authority-plane/tenants/application/identity/developer",
    ];
    for (person, expected) in permguard_host::attestation::DEVELOPMENT_PEOPLE
        .iter()
        .zip(expected)
    {
        assert_eq!(person.identifier, expected);
        let (certificate, key) = person.development;
        assert_eq!(
            permguard_host::attestation::identifier_of(&root.join(certificate))
                .expect("one identifier")
                .to_string(),
            expected
        );
        let (issuer, usage) = attested(&root.join(certificate));
        assert_eq!(issuer, authority, "signed by the local authority");
        assert_eq!(usage, (true, false), "a person's: client only");
        assert!(root.join(key).is_file(), "{key}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(root.join(key))
                .expect("the key is there")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{key} is {mode:o}");
        }
    }
    let made = fs::read(root.join("tls/developer.pem")).expect("the developer reads");
    prepare(&generating(&root, &[])).expect("prepared again");
    assert_eq!(
        fs::read(root.join("tls/developer.pem")).expect("the developer reads"),
        made,
        "a certificate the volume holds is kept"
    );
}

#[test]
fn test_the_authority_plane_run_here_is_given_an_attestation_by_the_local_authority() {
    // No listener asks for TLS, but the Planes run here with no attestation configured: the local
    // authority is made, and signs each one naming its development identifier.
    let root = volume("attestation");
    prepare(&generating(&root, &[])).expect("the volume is prepared");
    for file in [
        "tls/ca.pem",
        "tls/authority-plane.pem",
        "tls/authority-plane.key",
        "tls/control-plane.pem",
        "tls/control-plane.key",
        "tls/data-plane.pem",
        "tls/data-plane.key",
    ] {
        assert!(root.join(file).is_file(), "{file} was not generated");
    }
    for (file, identifier) in [
        (
            "tls/authority-plane.pem",
            "permguard://localhost/global/local/authority-plane",
        ),
        (
            "tls/control-plane.pem",
            "permguard://localhost/global/local/control-plane/local",
        ),
        (
            "tls/data-plane.pem",
            "permguard://localhost/global/local/data-plane/local",
        ),
    ] {
        assert_eq!(
            permguard_host::attestation::identifier_of(&root.join(file))
                .expect("one identifier")
                .to_string(),
            identifier
        );
    }
    // The Host's, once its identity names it.
    let host_id = "01a26437-4af8-7cdf-a862-9ef8d58f9abf";
    permguard_std::provision::prepare_host_attestation(&generating(&root, &[]), host_id)
        .expect("the Host's attestation");
    assert_eq!(
        permguard_host::attestation::identifier_of(&root.join("tls/host.pem"))
            .expect("one identifier")
            .to_string(),
        format!("permguard://localhost/global/local/host/{host_id}")
    );
    let made = fs::read(root.join("tls/authority-plane.pem")).expect("the attestation reads");
    prepare(&generating(&root, &[])).expect("prepared again");
    assert_eq!(
        fs::read(root.join("tls/authority-plane.pem")).expect("the attestation reads"),
        made,
        "an attestation the volume holds is kept"
    );
}

#[test]
fn test_half_a_set_of_certificates_is_refused_rather_than_completed() {
    let root = volume("half");
    fs::create_dir_all(root.join("tls")).expect("creating the directory");
    fs::write(root.join("tls/server.pem"), "-----BEGIN CERTIFICATE-----\n").expect("writing");
    fs::write(root.join("tls/server.key"), "-----BEGIN PRIVATE KEY-----\n").expect("writing");

    let error = prepare(&generating(
        &root,
        &[
            ("PERMGUARD_PUBLIC_TLS_CERT", "tls/server.pem"),
            ("PERMGUARD_PUBLIC_TLS_KEY", "tls/server.key"),
        ],
    ))
    .expect_err("the set is incomplete");

    // Signing a server certificate with an authority that is no longer there verifies against
    // nothing, so it says so instead of quietly making one.
    assert!(format!("{error:#}").contains("incomplete"), "{error:#}");
}

#[test]
fn test_nothing_is_generated_without_permission() {
    let root = volume("forbidden");
    let config = config(&[
        (
            "PERMGUARD_WORKING_DIR",
            root.to_str().expect("a UTF-8 path"),
        ),
        ("PERMGUARD_AUDIT_PSEUDONYM_ENABLED", "true"),
        ("PERMGUARD_AUDIT_PSEUDONYM_KEY_REF", "audit-pseudonym"),
        ("PERMGUARD_SECRETS_PROVIDER", "directory"),
    ]);

    prepare(&config).expect("the volume is prepared");

    assert!(
        !root.join("operations/secrets/audit-pseudonym").exists(),
        "generation must take saying so"
    );
}

#[test]
fn test_the_volume_is_the_working_directory() {
    let root = volume("where");
    let config = config(&[(
        "PERMGUARD_WORKING_DIR",
        root.to_str().expect("a UTF-8 path"),
    )]);

    assert_eq!(Volume::of(&config).root(), root);
}

#[cfg(unix)]
#[test]
fn test_generated_material_is_readable_by_nobody_else() {
    use std::os::unix::fs::PermissionsExt;

    let root = volume("modes");
    prepare(&generating(
        &root,
        &[
            ("PERMGUARD_PUBLIC_TLS_CERT", "tls/server.pem"),
            ("PERMGUARD_PUBLIC_TLS_KEY", "tls/server.key"),
        ],
    ))
    .expect("the volume is prepared");

    // The certificates and the revocation list too: `production` verifies every file of the
    // volume private, and refused the server's own generated certificates when they were 0644.
    for private in [
        "operations/secrets/audit-pseudonym",
        "tls/server.key",
        "tls/ca.key",
        "tls/server.pem",
        "tls/ca.pem",
        "tls/ca.crl",
    ] {
        let mode = fs::metadata(root.join(private))
            .expect("the file is there")
            .permissions()
            .mode()
            & 0o777;

        assert_eq!(mode, 0o600, "{private} is {mode:o}");
    }
}
