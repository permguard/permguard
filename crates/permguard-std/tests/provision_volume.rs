#![cfg(feature = "provision")]
// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a run creates, what it refuses to touch, and what it refuses to do without permission.

use std::fs;
use std::path::{Path, PathBuf};

use permguard_core::identifier::HostId;
use permguard_core::{BuildSettings, Config, Layers};
use permguard_host::credential::{
    AUDIT_PLANE, AUTHORITY_PLANE, CONTROL_PLANE, DATA_PLANE, HostedSpace, INVENTORY_PLANE, PLANES,
    Space,
};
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
        [
            permguard_core::planes::settings::SETTING_CONTROL_NAME,
            permguard_core::planes::settings::SETTING_DATA_NAME,
            permguard_core::planes::settings::CONTROL_CREDENTIAL.cert,
            permguard_core::planes::settings::CONTROL_CREDENTIAL.key,
            permguard_core::config::SETTING_RUNTIME_PLANES,
        ]
        .map(str::to_owned),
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

/// The spaces of `planes` under `config`, as the composition of a process that runs them answers.
fn running(config: &Config, planes: &[Space]) -> Vec<HostedSpace> {
    planes
        .iter()
        .map(|space| HostedSpace {
            space: *space,
            config: std::sync::Arc::new(config.clone()),
        })
        .collect()
}

#[test]
fn test_the_volume_is_created_even_when_nothing_may_be_generated() {
    let root = volume("bare");
    let config = config(&[(
        "PERMGUARD_WORKING_DIR",
        root.to_str().expect("a UTF-8 path"),
    )]);

    prepare(&config, &[]).expect("the volume is prepared");

    // The directory is where the server keeps what it keeps; creating it grants no trust. Every
    // Plane keeps its files in its space, which the Host creates: no `data/` (Files on the volume).
    assert!(root.is_dir());
    assert!(root.join("operations/state").is_dir());
    assert!(!root.join("data").exists(), "no directory of a Plane kind");
    assert!(!root.join("tls").exists(), "nothing was generated");
}

#[test]
fn test_a_secret_is_generated_when_generation_is_allowed() {
    let root = volume("secret");
    let config = generating(&root, &[]);

    prepare(&config, &[]).expect("the volume is prepared");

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

    prepare(&generating(&first, &[]), &[]).expect("the first volume");
    prepare(&generating(&second, &[]), &[]).expect("the second volume");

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

    prepare(&generating(&root, &[]), &[]).expect("the volume is prepared");

    assert_eq!(
        fs::read_to_string(root.join("operations/secrets/audit-pseudonym"))
            .expect("the secret is there"),
        "supplied-by-somebody-else",
        "a file that exists is a file somebody meant to put there"
    );
}

#[test]
fn test_certificates_are_generated_only_when_the_configuration_wants_tls() {
    use permguard_core::planes::settings::{CONTROL_CREDENTIAL, DATA_CREDENTIAL};
    // No listener asks for TLS, and the Planes that run here have credentials of their own.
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
            CONTROL_CREDENTIAL.cert,
            "/etc/permguard/credentials/control-plane.pem",
        ),
        (
            CONTROL_CREDENTIAL.key,
            "/etc/permguard/credentials/control-plane.key",
        ),
        (
            DATA_CREDENTIAL.cert,
            "/etc/permguard/credentials/data-plane.pem",
        ),
        (
            DATA_CREDENTIAL.key,
            "/etc/permguard/credentials/data-plane.key",
        ),
    ];
    let mut declared = vec![permguard_core::config::SETTING_RUNTIME_PLANES.to_owned()];
    declared.extend(
        CONTROL_CREDENTIAL
            .settings()
            .into_iter()
            .chain(DATA_CREDENTIAL.settings())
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
    prepare(&planes, &running(&planes, &[CONTROL_PLANE, DATA_PLANE]))
        .expect("the volume is prepared");
    assert!(
        !without.join("tls/server.pem").exists(),
        "nothing asked for TLS"
    );

    let with = volume("tls");
    prepare(
        &generating(
            &with,
            &[
                ("PERMGUARD_PUBLIC_TLS_CERT", "tls/server.pem"),
                ("PERMGUARD_PUBLIC_TLS_KEY", "tls/server.key"),
            ],
        ),
        &[],
    )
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
/// authority attests two people of `platform`, the administrator of type `administration` and the
/// developer of type `application`, each by the one URI SAN of a certificate it signed, for client authentication
/// only, where a space's credential serves too; their keys are their owner's alone, and a
/// certificate the volume holds is kept.
#[test]
fn test_the_local_authority_attests_the_administrator_and_the_developer() {
    let root = volume("identities");
    let config = generating(&root, &[]);
    let planes = running(&config, &[AUTHORITY_PLANE]);
    prepare(&config, &planes).expect("the volume is prepared");
    let (authority, usage) = attested(&root.join("tls/authority-plane.pem"));
    assert_eq!(usage, (true, true), "a space's: client and server");
    let expected = [
        "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/administrator",
        "permguard://cluster.local/global/local-region/platform/identity-pool/default/identity/developer",
    ];
    for (person, expected) in permguard_host::credential::DEVELOPMENT_PEOPLE
        .iter()
        .zip(expected)
    {
        assert_eq!(person.identifier, expected);
        let (certificate, key) = person.development;
        assert_eq!(
            permguard_host::credential::identifier_of(&root.join(certificate))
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
    prepare(&config, &planes).expect("prepared again");
    assert_eq!(
        fs::read(root.join("tls/developer.pem")).expect("the developer reads"),
        made,
        "a certificate the volume holds is kept"
    );
}

#[test]
fn test_the_authority_plane_run_here_is_given_a_credential_by_the_local_authority() {
    // No listener asks for TLS, but the Planes run here with no credential configured: the local
    // authority is made, and signs each one naming its development identifier. The Data Plane is
    // named by its configuration; the Control Plane, named by nothing, takes a UUID v7 at its first
    // start, kept on the volume (Names, Generated once).
    let root = volume("credential");
    let named = [(
        permguard_core::planes::settings::SETTING_DATA_NAME,
        "default",
    )];
    let config = generating(&root, &named);
    let hosted = [AUTHORITY_PLANE, CONTROL_PLANE, DATA_PLANE];
    prepare(&config, &running(&config, &hosted)).expect("the volume is prepared");
    let generated = fs::read_to_string(root.join("operations/state/names/control-plane"))
        .expect("the Control Plane's name is kept");
    let generated = permguard_core::identifier::Name::parse(generated.trim_end()).expect("a name");
    assert!(generated.is_uuid(), "{generated}");
    assert_eq!(
        fs::read_to_string(root.join("operations/state/names/data-plane"))
            .expect("the Data Plane's name is kept"),
        "default\n"
    );
    let control =
        format!("permguard://cluster.local/global/local-region/platform/control-plane/{generated}");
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
            "permguard://cluster.local/global/local-region/platform/authority-plane",
        ),
        ("tls/control-plane.pem", control.as_str()),
        (
            "tls/data-plane.pem",
            "permguard://cluster.local/global/local-region/platform/data-plane/default",
        ),
    ] {
        assert_eq!(
            permguard_host::credential::identifier_of(&root.join(file))
                .expect("one identifier")
                .to_string(),
            identifier
        );
    }
    // The Host's, once its identity names it.
    let host_id = "01a26437-4af8-7cdf-a862-9ef8d58f9abf";
    permguard_std::provision::prepare_host_credential(
        &generating(&root, &[]),
        HostId::parse_hyphenated(host_id).expect("a Host's id"),
    )
    .expect("the Host's credential");
    assert_eq!(
        permguard_host::credential::identifier_of(&root.join("tls/host.pem"))
            .expect("one identifier")
            .to_string(),
        format!("permguard://cluster.local/global/local-region/platform/host/{host_id}")
    );
    let made = fs::read(root.join("tls/authority-plane.pem")).expect("the credential reads");
    let config = generating(&root, &[]);
    prepare(&config, &running(&config, &hosted)).expect("prepared again");
    assert_eq!(
        fs::read(root.join("tls/authority-plane.pem")).expect("the credential reads"),
        made,
        "a credential the volume holds is kept"
    );
    assert_eq!(
        fs::read_to_string(root.join("operations/state/names/control-plane"))
            .expect("the Control Plane's name is kept"),
        format!("{generated}\n"),
        "a name generated once is read back, never generated again"
    );
}

#[test]
fn test_a_kind_whose_every_listed_space_states_its_credential_is_given_none_and_named_nothing() {
    // A `controlPlane` list runs one space per entry, each read from its own configuration: when
    // each states its credential, provisioning makes no development credential for the kind and
    // names no Control Plane, so a Host on `postgresql-s3`, where a Plane nothing names is refused,
    // starts. One entry stating none still wants one, and is refused there unless named.
    let root = volume("listed");
    let shared = [
        (permguard_core::config::SETTING_RUNTIME_PLANES, "control"),
        (
            permguard_core::config::SETTING_STORAGE_BACKEND,
            "postgresql-s3",
        ),
    ];
    let entry = |name: &str| {
        let mut pairs = shared.to_vec();
        let (cert, key) = (format!("tls/{name}.pem"), format!("tls/{name}.key"));
        pairs.extend([
            (
                permguard_core::planes::settings::CONTROL_CREDENTIAL.cert,
                cert.as_str(),
            ),
            (
                permguard_core::planes::settings::CONTROL_CREDENTIAL.key,
                key.as_str(),
            ),
        ]);
        generating(&root, &pairs)
    };
    let listed = |entries: [Config; 2]| {
        entries
            .iter()
            .flat_map(|entry| running(entry, &[CONTROL_PLANE]))
            .collect::<Vec<_>>()
    };
    let config = generating(&root, &shared);
    prepare(&config, &listed([entry("billing"), entry("payments")]))
        .expect("the volume is prepared");
    assert!(
        !root.join("tls/control-plane.pem").exists(),
        "no credential made"
    );
    assert!(
        !root.join("operations/state/names/control-plane").exists(),
        "no Control Plane named"
    );

    let refused = prepare(&config, &listed([entry("billing"), config.clone()]))
        .expect_err("an entry with no credential, named nothing");
    assert!(
        format!("{refused:#}").contains("PERMGUARD_CONTROL_NAME is required on `postgresql-s3`"),
        "{refused:#}"
    );
}

#[test]
fn test_half_a_set_of_certificates_is_refused_rather_than_completed() {
    let root = volume("half");
    fs::create_dir_all(root.join("tls")).expect("creating the directory");
    fs::write(root.join("tls/server.pem"), "-----BEGIN CERTIFICATE-----\n").expect("writing");
    fs::write(root.join("tls/server.key"), "-----BEGIN PRIVATE KEY-----\n").expect("writing");

    let error = prepare(
        &generating(
            &root,
            &[
                ("PERMGUARD_PUBLIC_TLS_CERT", "tls/server.pem"),
                ("PERMGUARD_PUBLIC_TLS_KEY", "tls/server.key"),
            ],
        ),
        &[],
    )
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

    prepare(&config, &[]).expect("the volume is prepared");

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

/// Opens `root`, made here before provisioning runs, to others: what provisioning must narrow.
#[cfg(unix)]
fn open_to_others(root: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    for directory in [root.to_path_buf(), root.join("tls")] {
        fs::create_dir_all(&directory).expect("the directory is created");
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).expect("opened");
    }
}

/// Opens `root`, made here before provisioning runs, to others: `Users` may read it and everything
/// it will hold, as a folder of a shared machine may grant them.
#[cfg(windows)]
fn open_to_others(root: &Path) {
    fs::create_dir_all(root).expect("the directory is created");
    let granted = std::process::Command::new("icacls")
        .arg(root)
        .args(["/grant", "*S-1-5-32-545:(OI)(CI)R"])
        .output()
        .expect("icacls runs");
    assert!(granted.status.success(), "{granted:?}");
    assert!(
        !permguard_owner_only::access_beyond_owner(root)
            .expect("its access list reads")
            .is_empty(),
        "the volume is open to others before provisioning"
    );
}

/// Asserts that `path` is its owner's alone: `0700` for a directory and `0600` for a file on Unix.
#[cfg(unix)]
fn assert_owner_only(path: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let metadata = fs::metadata(path).expect("it is there");
    let mode = metadata.permissions().mode() & 0o777;
    let expected = if metadata.is_dir() { 0o700 } else { 0o600 };
    assert_eq!(mode, expected, "{} is {mode:o}", path.display());
}

/// Asserts that `path` is its owner's alone: an access list that grants nobody but the owner,
/// `SYSTEM` and the Administrators on Windows.
#[cfg(windows)]
fn assert_owner_only(path: &Path) {
    assert_eq!(
        permguard_owner_only::access_beyond_owner(path).expect("its access list reads"),
        Vec::<String>::new(),
        "{} may be read by others",
        path.display()
    );
}

/// SEC-015, `req1-iam-community.md` The key is the identity: no private key is readable by anyone
/// but its owner, on every platform. Every key provisioning writes (the local authority's, the
/// server's, each space's credential and the two people's) is its owner's alone, and so are the
/// secret, the certificates and the revocation list beside them, and the directories that hold
/// them, though the volume was open to others before: `0600` and `0700` on Unix, an access list
/// granting the owner alone on Windows. `production` verifies every file of the volume private,
/// and refused the server's own generated certificates when they were `0644`.
#[test]
fn sec_015_every_key_provisioning_writes_is_readable_by_its_owner_alone() {
    use permguard_host::credential::{
        AUTHORITY_PLANE, CONTROL_PLANE, DATA_PLANE, DEVELOPMENT_PEOPLE, HOST,
    };

    let root = volume("sec-015");
    open_to_others(&root);
    let config = generating(
        &root,
        &[
            ("PERMGUARD_PUBLIC_TLS_CERT", "tls/server.pem"),
            ("PERMGUARD_PUBLIC_TLS_KEY", "tls/server.key"),
        ],
    );
    prepare(&config, &running(&config, &PLANES.map(|(_, space)| space)))
        .expect("the volume is prepared");
    permguard_std::provision::prepare_host_credential(
        &config,
        HostId::parse_hyphenated("01a26437-4af8-7cdf-a862-9ef8d58f9abf").expect("a Host's id"),
    )
    .expect("the Host's credential");

    let mut files = vec![
        "tls/ca.key",
        "tls/server.key",
        "tls/ca.pem",
        "tls/ca.crl",
        "tls/server.pem",
        "operations/secrets/audit-pseudonym",
    ];
    for (certificate, key) in [HOST, AUTHORITY_PLANE, CONTROL_PLANE, DATA_PLANE]
        .map(|space| space.development)
        .into_iter()
        .chain(DEVELOPMENT_PEOPLE.map(|person| person.development))
    {
        files.extend([key, certificate]);
    }
    for file in files {
        let path = root.join(file);
        assert!(path.is_file(), "{file} was not generated");
        assert_owner_only(&path);
    }
    for directory in ["tls", "operations", "operations/secrets"] {
        assert_owner_only(&root.join(directory));
    }
    assert_owner_only(&root);
}

/// The Subject Key Identifier of the certificate at `path`, and its Authority Key Identifier.
fn key_identifiers(path: &Path) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    use x509_parser::extensions::ParsedExtension;
    use x509_parser::prelude::{FromDer, X509Certificate};
    let pem = fs::read(path).expect("the certificate reads");
    let (_, pem) = x509_parser::pem::parse_x509_pem(&pem).expect("a PEM");
    let (_, certificate) = X509Certificate::from_der(&pem.contents).expect("a certificate");
    let mut subject = None;
    let mut authority = None;
    for extension in certificate.extensions() {
        match extension.parsed_extension() {
            ParsedExtension::SubjectKeyIdentifier(id) => subject = Some(id.0.to_vec()),
            ParsedExtension::AuthorityKeyIdentifier(id) => {
                authority = id.key_identifier.as_ref().map(|id| id.0.to_vec());
            }
            _ => {}
        }
    }
    (subject, authority)
}

/// Every certificate the local authority makes passes a strict X.509 verifier, as Python 3.13 and
/// newer verify by default (`VERIFY_X509_STRICT`): the authority states its key usage and its
/// Subject Key Identifier, and each certificate it signs, the server's, every space's credential
/// and the two people's, carries its own Subject Key Identifier and names the authority's as its
/// Authority Key Identifier (RFC 5280, section 4.2.1). Checked by reading the extensions, then by
/// `openssl verify -x509_strict`.
#[test]
fn test_every_certificate_the_local_authority_makes_passes_a_strict_verifier() {
    use permguard_host::credential::{
        AUTHORITY_PLANE, CONTROL_PLANE, DATA_PLANE, DEVELOPMENT_PEOPLE, HOST,
    };

    let root = volume("strict");
    let config = generating(
        &root,
        &[
            ("PERMGUARD_PUBLIC_TLS_CERT", "tls/server.pem"),
            ("PERMGUARD_PUBLIC_TLS_KEY", "tls/server.key"),
        ],
    );
    prepare(&config, &running(&config, &PLANES.map(|(_, space)| space)))
        .expect("the volume is prepared");
    permguard_std::provision::prepare_host_credential(
        &config,
        HostId::parse_hyphenated("01a26437-4af8-7cdf-a862-9ef8d58f9abf").expect("a Host's id"),
    )
    .expect("the Host's credential");

    let authority = root.join("tls/ca.pem");
    let (authority_key, _) = key_identifiers(&authority);
    let authority_key = authority_key.expect("the authority carries its Subject Key Identifier");
    let mut signed = vec!["tls/server.pem"];
    signed.extend(
        [HOST, AUTHORITY_PLANE, CONTROL_PLANE, DATA_PLANE]
            .map(|space| space.development.0)
            .into_iter()
            .chain(DEVELOPMENT_PEOPLE.map(|person| person.development.0)),
    );
    for file in signed {
        let path = root.join(file);
        let (subject, issuer) = key_identifiers(&path);
        assert!(
            subject.is_some(),
            "{file} carries no Subject Key Identifier"
        );
        assert_eq!(
            issuer.as_deref(),
            Some(authority_key.as_slice()),
            "{file} does not name the local authority's key"
        );
        let verified = std::process::Command::new("openssl")
            .args(["verify", "-x509_strict", "-CAfile"])
            .arg(&authority)
            .arg(&path)
            .output()
            .expect("openssl runs: install it and put it on the PATH");
        assert!(
            verified.status.success(),
            "{file} fails a strict verifier: {}{}",
            String::from_utf8_lossy(&verified.stdout),
            String::from_utf8_lossy(&verified.stderr)
        );
    }
}

/// A process makes material for the Planes it runs alone: no other Plane is given a credential nor
/// named on its volume, and on `postgresql-s3`, where a Plane nothing names is refused, it asks for
/// the names of no other.
#[test]
fn only_the_planes_a_process_runs_are_named_and_given_a_credential() {
    let absent = |root: &Path, planes: &[Space]| {
        for space in planes {
            let kind = space.kind.as_str();
            let (certificate, key) = space.development;
            for file in [certificate, key, &format!("operations/state/names/{kind}")] {
                assert!(!root.join(file).exists(), "{file} was made");
            }
        }
    };

    let root = volume("one-plane");
    let config = generating(&root, &[]);
    prepare(&config, &running(&config, &[CONTROL_PLANE])).expect("the volume is prepared");
    assert!(root.join("tls/control-plane.pem").is_file());
    absent(
        &root,
        &[AUTHORITY_PLANE, AUDIT_PLANE, DATA_PLANE, INVENTORY_PLANE],
    );
    for person in permguard_host::credential::DEVELOPMENT_PEOPLE {
        let certificate = person.development.0;
        assert!(!root.join(certificate).exists(), "{certificate} was made");
    }

    let root = volume("one-plane-shared");
    let backend = (
        permguard_core::config::SETTING_STORAGE_BACKEND,
        "postgresql-s3",
    );
    let name = (
        permguard_core::planes::settings::SETTING_CONTROL_NAME,
        "default",
    );
    let named = generating(&root, &[backend, name]);
    prepare(&named, &running(&named, &[CONTROL_PLANE])).expect("only its own name is asked for");
    absent(&root, &[AUDIT_PLANE, DATA_PLANE, INVENTORY_PLANE]);

    let unnamed = generating(&volume("one-plane-unnamed"), &[backend]);
    let refused = prepare(&unnamed, &running(&unnamed, &[CONTROL_PLANE])).expect_err("unnamed");
    assert!(
        format!("{refused:#}").contains("PERMGUARD_CONTROL_NAME is required on `postgresql-s3`"),
        "{refused:#}"
    );
}
