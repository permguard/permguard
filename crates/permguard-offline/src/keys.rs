// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The custody a volume's key rings are opened through, built from the configuration as `serve`
//! builds it, so an offline command sees the keys the server signs with.

use std::sync::Arc;

use anyhow::{Context, Result};
use permguard_core::Config;
use permguard_core::secrets::SecretStore;

/// Builds the key ring the effective configuration names.
///
/// It hands back an `Arc` rather than a `Box` because a key ring is maintained by work that outlives
/// any single call — see [`ServerContext::with_keys`](permguard_core::ServerContext::with_keys).
/// Resolves the root `reference` names at the text `version` (`vN`), witnessed in `witnesses`; the
/// errors name the reference and never the material (WP-3.3).
pub fn resolve_root(
    secrets: &dyn SecretStore,
    witnesses: &permguard_host::secrets::Witnesses,
    reference: &permguard_core::SecretRef,
    version: &str,
    what: &str,
    role: &str,
) -> Result<permguard_host::secrets::Root> {
    let version: permguard_host::secrets::KeyVersion = version
        .parse()
        .map_err(|error| anyhow::anyhow!("{error}"))
        .with_context(|| format!("reading the version of {what}"))?;
    permguard_host::secrets::resolve(secrets, witnesses, reference, version, role)
        .map_err(|error| anyhow::anyhow!("{error}"))
        .with_context(|| {
            format!(
                "resolving {what} `{}` from the {} secret store",
                reference.name(),
                secrets.name()
            )
        })
}

/// The PKCS#11 token of the `pkcs11` custody (WP-3.2), when this build has the `pkcs11` feature.
#[cfg(feature = "pkcs11")]
struct Token(Arc<crate::custody::pkcs11::Hsm>);

#[cfg(feature = "pkcs11")]
impl Token {
    fn remote(&self) -> Arc<dyn permguard_host::keys::custody::Remote> {
        Arc::new(crate::custody::pkcs11::SharedHsm(Arc::clone(&self.0)))
    }

    fn kek(
        &self,
        label: &str,
        version: u64,
    ) -> Result<Arc<dyn permguard_host::keys::custody::Wrap>> {
        Ok(Arc::new(crate::custody::pkcs11::HsmKek::open(
            Arc::clone(&self.0),
            label,
            version,
        )?))
    }
}

#[cfg(feature = "pkcs11")]
fn token_for(config: &Config, secrets: Option<&dyn SecretStore>) -> Result<Token> {
    let module = config
        .keys_pkcs11_module()
        .context("the `pkcs11` custody needs `operations.keys.pkcs11.module`")?;
    let label = config
        .keys_pkcs11_token_label()
        .context("the `pkcs11` custody needs `operations.keys.pkcs11.token_label`")?;
    let reference = config
        .keys_pkcs11_pin_ref()
        .context("the `pkcs11` custody needs `operations.keys.pkcs11.pin_ref`")?;
    let secrets = secrets.context(
        "the token PIN is resolved from the secret store, and this build resolved none: set \
         `operations.secrets.provider`",
    )?;
    let pin = secrets
        .resolve(reference)
        .with_context(|| format!("resolving the token PIN `{}`", reference.name()))?;
    let pin = zeroize::Zeroizing::new(
        std::str::from_utf8(pin.expose())
            .context("the token PIN is text")?
            .trim()
            .to_owned(),
    );
    Ok(Token(crate::custody::pkcs11::Hsm::open(
        crate::custody::pkcs11::Token {
            module: std::path::PathBuf::from(module),
            label: label.to_owned(),
            pin,
        },
    )?))
}

/// Without the `pkcs11` feature, no token: the custody is refused by name.
#[cfg(not(feature = "pkcs11"))]
struct Token;

#[cfg(not(feature = "pkcs11"))]
impl Token {
    fn remote(&self) -> Arc<dyn permguard_host::keys::custody::Remote> {
        unreachable!("no token is ever opened without the `pkcs11` feature")
    }

    fn kek(
        &self,
        _label: &str,
        _version: u64,
    ) -> Result<Arc<dyn permguard_host::keys::custody::Wrap>> {
        unreachable!("no token is ever opened without the `pkcs11` feature")
    }
}

#[cfg(not(feature = "pkcs11"))]
fn token_for(_config: &Config, _secrets: Option<&dyn SecretStore>) -> Result<Token> {
    anyhow::bail!(
        "the `pkcs11` custody needs a build with the `pkcs11` feature; this one was built without \
         it"
    )
}

/// The Vault Transit client of the `kms` custody (WP-3.2), when this build has the `kms` feature.
#[cfg(feature = "kms")]
struct Kms(Arc<crate::custody::Transit>);

#[cfg(feature = "kms")]
impl Kms {
    fn remote(&self) -> Arc<dyn permguard_host::keys::custody::Remote> {
        Arc::clone(&self.0) as _
    }

    fn kek(
        &self,
        name: &str,
        version: u64,
    ) -> Result<Arc<dyn permguard_host::keys::custody::Wrap>> {
        Ok(Arc::new(crate::custody::TransitKek::open(
            Arc::clone(&self.0),
            name,
            version,
        )?))
    }
}

/// The Vault Transit client of the `kms` custody (WP-3.2): its token from the secret store.
#[cfg(feature = "kms")]
fn transit_for(config: &Config, secrets: Option<&dyn SecretStore>) -> Result<Kms> {
    let address = config.keys_kms_address().context(
        "the `kms` custody reaches a Vault, and `operations.keys.kms.address` names none",
    )?;
    let reference = config
        .keys_kms_token_ref()
        .context("the `kms` custody authenticates with `operations.keys.kms.token_ref`")?;
    let secrets = secrets.context(
        "the KMS token is resolved from the secret store, and this build resolved none: set \
         `operations.secrets.provider`",
    )?;
    let token = secrets
        .resolve(reference)
        .with_context(|| format!("resolving the KMS token `{}`", reference.name()))?;
    let token = zeroize::Zeroizing::new(
        std::str::from_utf8(token.expose())
            .context("the KMS token is text")?
            .trim()
            .to_owned(),
    );
    Ok(Kms(crate::custody::Transit::start(
        crate::custody::Endpoint {
            address: address.to_owned(),
            mount: config.keys_kms_mount().to_owned(),
            token,
            ca: config.keys_kms_ca(),
        },
    )?))
}

/// Without the `kms` feature, no client: the custody is refused by name.
#[cfg(not(feature = "kms"))]
struct Kms;

#[cfg(not(feature = "kms"))]
impl Kms {
    fn remote(&self) -> Arc<dyn permguard_host::keys::custody::Remote> {
        unreachable!("no KMS is ever reached without the `kms` feature")
    }

    fn kek(
        &self,
        _name: &str,
        _version: u64,
    ) -> Result<Arc<dyn permguard_host::keys::custody::Wrap>> {
        unreachable!("no KMS is ever reached without the `kms` feature")
    }
}

#[cfg(not(feature = "kms"))]
fn transit_for(_config: &Config, _secrets: Option<&dyn SecretStore>) -> Result<Kms> {
    anyhow::bail!(
        "the `kms` custody needs a build with the `kms` feature; this one was built without it"
    )
}

/// Each ring's provider from its custody (WP-3.2, owner decisions of 2026-10-08): the
/// key-encryption key of the `file` custody resolved from the secret store and witnessed,
/// with the previous one a rotation leaves behind.
pub fn custodian_for(
    config: &Config,
    secrets: Option<&dyn SecretStore>,
    witnesses: &permguard_host::secrets::Witnesses,
) -> Result<Arc<permguard_host::keys::custody::Custodian>> {
    use permguard_core::config::KeyCustody;
    use permguard_host_core::rings::{
        AUTHORITY_TOKENS, AUTHORITY_TRUST, CONTROL_ATTEST, DATA_ATTEST, HOST_IDENTITY,
        HOST_OPERATIONS,
    };

    // Every ring this build may open: a ring missing here would fall to the plaintext custody.
    // `authority.trust` is kept under the custody of `authority.tokens`.
    let custodies: Vec<(&'static str, KeyCustody)> = [
        HOST_IDENTITY,
        HOST_OPERATIONS,
        CONTROL_ATTEST,
        DATA_ATTEST,
        AUTHORITY_TOKENS,
    ]
    .into_iter()
    .map(|ring| (ring, config.keys_custody_of(ring)))
    .chain([(AUTHORITY_TRUST, config.keys_custody_of(AUTHORITY_TOKENS))])
    .collect();
    let host_custody = config.keys_custody();
    // A space's credential key the custody holds needs the token or the KMS as a ring does.
    let held = held_credential_keys(config);
    let uses = |wanted: KeyCustody| {
        held.contains(&wanted)
            || config
                .keys_custodies()
                .iter()
                .any(|(_, custody)| *custody == wanted)
    };
    // The KMS, when a ring or the KEK lives there: one client for both.
    let kms = if uses(KeyCustody::Kms)
        || (uses(KeyCustody::File)
            && config.keys_kek_provider() == permguard_core::config::KekProvider::Kms)
    {
        Some(transit_for(config, secrets)?)
    } else {
        None
    };
    // The PKCS#11 token, when a ring or the KEK lives there.
    let hsm = if uses(KeyCustody::Pkcs11)
        || (uses(KeyCustody::File)
            && config.keys_kek_provider() == permguard_core::config::KekProvider::Pkcs11)
    {
        Some(token_for(config, secrets)?)
    } else {
        None
    };
    let keks = if uses(KeyCustody::File) {
        keks_for(config, secrets, witnesses, kms.as_ref(), hsm.as_ref())
            .map(Some)
            .map_err(|error| format!("{error:#}"))
    } else {
        Ok(None)
    };
    let mut custodian = permguard_host::keys::custody::Custodian::new(
        move |ring| {
            custodies
                .iter()
                // A space's set by its kind: `<plane_id>.authority.tokens` is kept as `authority.tokens` is.
                .find(|(held, _)| permguard_host_core::rings::of_kind(ring, held))
                // A ring this list does not name takes the Host's custody, never plaintext.
                .map_or(host_custody, |(_, custody)| *custody)
        },
        keks,
    );
    if let Some(kms) = kms {
        custodian = custodian.with_kms(kms.remote());
    }
    if let Some(hsm) = hsm {
        custodian = custodian.with_hsm(hsm.remote());
    }
    Ok(Arc::new(custodian))
}

/// The custodies the credential keys of the Host and of its spaces are held by
/// (`req1-iam-community.md` The key is the identity): `pkcs11` or `kms`, for each credential whose
/// `key` names one, the Host's and that of every Plane registered with `config`, each Plane of a
/// kind given as a list with the credential of its entry. A
/// credential that does not read is the start's to refuse, by its setting.
fn held_credential_keys(config: &Config) -> Vec<permguard_core::config::KeyCustody> {
    use permguard_core::config::KeyCustody;
    use permguard_core::credential::{Credential, CredentialKey, KeyCustodian};

    let planes = config
        .planes()
        .iter()
        .filter_map(|plane| plane.credential().map(|keys| (plane.id(), keys)))
        .flat_map(|(plane, keys)| {
            std::iter::once(config)
                .chain(config.plane_instances(plane.as_str()))
                .filter_map(move |one| {
                    Credential::stated(keys, |key| one.setting(key))
                        .ok()
                        .flatten()
                })
        });
    config
        .credential()
        .cloned()
        .into_iter()
        .chain(planes)
        .filter_map(|credential| match credential {
            Credential::Files {
                key: CredentialKey::Held { custody, .. },
                ..
            } => Some(match custody {
                KeyCustodian::Pkcs11 => KeyCustody::Pkcs11,
                KeyCustodian::Kms => KeyCustody::Kms,
            }),
            _ => None,
        })
        .collect()
}

/// The key-encryption key of the `file` custody, and the previous one.
fn keks_for(
    config: &Config,
    secrets: Option<&dyn SecretStore>,
    witnesses: &permguard_host::secrets::Witnesses,
    kms: Option<&Kms>,
    hsm: Option<&Token>,
) -> Result<permguard_host::keys::custody::Keks> {
    use permguard_core::config::KekProvider;
    use permguard_host::keys::custody::Wrap as KeyWrap;
    use permguard_host::keys::custody::{Keks, SecretKek};

    match config.keys_kek_provider() {
        KekProvider::Secret => {}
        KekProvider::Kms => {
            let transit = kms.context("the KEK is in the KMS, and no KMS is configured")?;
            let version = |text: &str| -> Result<u64> {
                text.parse::<permguard_host::secrets::KeyVersion>()
                    .map(|version| version.get())
                    .map_err(|error| anyhow::anyhow!("{error}"))
            };
            let reference = config.keys_kek_ref().context(
                "the KEK in the KMS is the Transit key `operations.keys.kek_ref` names, and it \
                 names none",
            )?;
            let current: Arc<dyn KeyWrap> =
                transit.kek(reference.name(), version(config.keys_kek_version())?)?;
            let previous = match config.keys_previous_kek() {
                Some((reference, previous)) => {
                    Some(transit.kek(reference.name(), version(previous)?)?)
                }
                None => None,
            };
            return Ok(Keks { current, previous });
        }
        KekProvider::Pkcs11 => {
            let token = hsm.context("the KEK is in a PKCS#11 token, and none is configured")?;
            let reference = config.keys_kek_ref().context(
                "the KEK in the token is the AES key `operations.keys.kek_ref` labels, and it \
                 names none",
            )?;
            let version = |text: &str| -> Result<u64> {
                text.parse::<permguard_host::secrets::KeyVersion>()
                    .map(|version| version.get())
                    .map_err(|error| anyhow::anyhow!("{error}"))
            };
            let current = token.kek(reference.name(), version(config.keys_kek_version())?)?;
            let previous = match config.keys_previous_kek() {
                Some((reference, previous)) => {
                    Some(token.kek(reference.name(), version(previous)?)?)
                }
                None => None,
            };
            return Ok(Keks { current, previous });
        }
    }
    let secrets = secrets.context(
        "the `file` custody resolves its key-encryption key from the secret store, and this \
         build resolved none: set `operations.secrets.provider`",
    )?;
    let reference = config.keys_kek_ref().context(
        "the `file` custody seals every private key under a key-encryption key, and \
         `operations.keys.kek_ref` names none",
    )?;
    let kek = |reference: &permguard_core::SecretRef, version: &str, what: &str| {
        let root = resolve_root(
            secrets,
            witnesses,
            reference,
            version,
            what,
            "key-encryption",
        )?;
        let kek = SecretKek::from_root(reference.name(), &root)
            .map_err(|error| anyhow::anyhow!("{error}"))?;
        Ok::<Arc<dyn KeyWrap>, anyhow::Error>(Arc::new(kek))
    };
    let current = kek(
        reference,
        config.keys_kek_version(),
        "the key-encryption key",
    )?;
    let previous = match config.keys_previous_kek() {
        Some((reference, version)) => {
            Some(kek(reference, version, "the previous key-encryption key")?)
        }
        None => None,
    };
    Ok(Keks { current, previous })
}

/// Every ring of a Host `rings` opens, as `serve` opens them: what an offline command signs with,
/// revokes in or retires with the identity. The Host's own ring, then the sets of every space of
/// `spaces`, the Host's registry (`req1-iam-community.md` Keys): each set the configuration enables
/// and each set `held` says the Host keeps, so a ring the Host signed under is opened whether or not
/// `config` names it, `tokens` included (BUG-0401), and a reset retires the Planes' sets too
/// (BUG-0360).
pub fn rings(
    config: &Config,
    rings: &permguard_host::keys::registry::Opener<'_>,
    spaces: &[permguard_host::spaces::Space],
    held: &dyn Fn(&str) -> bool,
) -> Result<Vec<Arc<permguard_host::keys::ring::Ring>>> {
    use permguard_core::identifier::Kind;
    use permguard_host::composition::{
        AUTHORITY_TOKENS, AUTHORITY_TRUST, CONTROL_ATTEST, DATA_ATTEST, RingCustody,
    };

    let mut opened: Vec<Arc<permguard_host::keys::ring::Ring>> =
        crate::factories::key_manager_for(config, rings)?
            .into_iter()
            .collect();
    for space in spaces {
        // The sets of the space's Plane, each under the rule that Plane declares, and whether the
        // configuration enables it: the Authority Plane's are always kept once held.
        let sets = match space.kind() {
            Kind::ControlPlane => vec![(
                CONTROL_ATTEST,
                RingCustody::Credential,
                config.control_signing_keys_enabled(),
            )],
            Kind::DataPlane => vec![(
                DATA_ATTEST,
                RingCustody::Credential,
                config.data_signing_keys_enabled(),
            )],
            Kind::AuthorityPlane => vec![
                (AUTHORITY_TOKENS, RingCustody::Tokens, false),
                (AUTHORITY_TRUST, RingCustody::Tokens, false),
            ],
            _ => Vec::new(),
        };
        for (ring, custody, enabled) in sets {
            let name = permguard_host_core::rings::in_space(space.plane_id(), ring.as_str());
            let custody = match (enabled, held(name), custody) {
                (true, _, custody) | (false, true, custody @ RingCustody::Tokens) => custody,
                // A set the configuration does not enable, still held: opened as it is kept, to
                // be read, revoked or retired.
                (false, true, _) => RingCustody::Default,
                (false, false, _) => continue,
            };
            opened.push(crate::factories::plane_ring_for(
                config, rings, name, ring, custody,
            )?);
        }
    }
    Ok(opened)
}

/// What the credential keys the custody holds make a command reach.
#[cfg(test)]
mod credentials {
    #![allow(clippy::expect_used)]

    use permguard_core::config::KeyCustody;

    /// A Plane's credential key the custody holds is found wherever the configuration states it:
    /// in the one Plane's section, or in an entry of a list.
    #[test]
    fn a_held_credential_key_is_found_in_an_entry_of_a_list() {
        for (case, text, held) in [
            (
                "one",
                "controlPlane: { credential: { cert: a.pem, key: \"kms:pg-credential-a\" } }\n",
                vec![KeyCustody::Kms],
            ),
            (
                "several",
                "controlPlane:\n  \
                   - credential: { cert: a.pem, key: a.key }\n  \
                   - credential: { cert: b.pem, key: \"pkcs11:credential:b\" }\n\
                 dataPlane:\n  \
                   - credential: { cert: c.pem, key: \"kms:pg-credential-c\" }\n",
                vec![KeyCustody::Pkcs11, KeyCustody::Kms],
            ),
        ] {
            let file = std::env::temp_dir()
                .join(format!("pg-offline-held-{case}-{}.yml", std::process::id()));
            std::fs::write(&file, text).expect("the file");
            let config = crate::volume::config("test", Some(&file)).expect("the configuration");
            std::fs::remove_file(&file).ok();
            assert_eq!(super::held_credential_keys(&config), held, "{case}");
        }
    }

    /// The credential key of every Plane is found, whichever the Plane is.
    #[test]
    fn a_held_credential_key_is_found_in_the_section_of_any_plane() {
        // What the Platform Plane's section states beside its credential.
        let platform = "infrastructure: { sources: [{ name: acme-ca, kind: x509 }] }, \
             authority: { identifier: \"permguard://acme.com/global/eu/platform/authority-plane\", \
             url: \"https://ap.acme.com:8443\" }, \
             audit: { identifier: \"permguard://acme.com/global/eu/platform/audit-plane/default\", \
             peer: \"https://a.acme.com:5445\", url: \"https://a.acme.com:9443\" }, \
             inventory: { identifier: \"permguard://acme.com/global/eu/platform/inventory-plane/default\", \
             peer: \"https://i.acme.com:5445\", url: \"https://i.acme.com:10443\" }";
        for (section, beside) in [
            ("platformPlane", platform),
            ("authorityPlane", ""),
            ("controlPlane", ""),
            ("dataPlane", ""),
            ("auditPlane", ""),
            ("inventoryPlane", ""),
        ] {
            for (key, held) in [
                ("kms:pg-credential", KeyCustody::Kms),
                ("pkcs11:credential", KeyCustody::Pkcs11),
            ] {
                let text = format!(
                    "{section}: {{ credential: {{ cert: a.pem, key: \"{key}\" }}, {beside} }}\n"
                );
                let file = std::env::temp_dir().join(format!(
                    "pg-offline-held-{section}-{held:?}-{}.yml",
                    std::process::id()
                ));
                std::fs::write(&file, text).expect("the file");
                let config = crate::volume::config("test", Some(&file));
                std::fs::remove_file(&file).ok();
                let config = config.unwrap_or_else(|error| panic!("{section}: {error:#}"));
                assert_eq!(
                    super::held_credential_keys(&config),
                    vec![held],
                    "{section}: {key}"
                );
            }
        }
    }
}

/// A build without the `kms` feature carries no client to a KMS: a configuration that names that
/// custody is refused by name, before any ring is opened, and never falls back to another custody.
#[cfg(all(test, not(feature = "kms")))]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::config::{
        Layers, SETTING_ASSURANCE_PROFILE, SETTING_KEYS_CUSTODY, SETTING_KEYS_KMS_ADDRESS,
    };
    use permguard_core::{BuildSettings, Config};

    use super::custodian_for;

    #[test]
    fn test_a_kms_custody_is_refused_by_name_in_a_build_without_the_adapter() {
        let config = Config::from_layers(
            BuildSettings::new("1.2.3", "2026", "Build Holder"),
            [""; 0],
            Layers::new().with_file(
                [
                    (SETTING_ASSURANCE_PROFILE, "development"),
                    (SETTING_KEYS_CUSTODY, "kms"),
                    (SETTING_KEYS_KMS_ADDRESS, "https://vault.example:8200"),
                ]
                .map(|(key, value)| (key.to_owned(), value.to_owned())),
            ),
        )
        .expect("the layers build a config");
        let root =
            std::env::temp_dir().join(format!("permguard-offline-test-kms-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let volume = permguard_host_core::storage::volume::Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("a volume");

        let witnesses = permguard_host::secrets::Witnesses::open(&volume).expect("the witnesses");
        let refused = match custodian_for(&config, None, &witnesses) {
            Ok(_) => panic!("a custody this build cannot reach was accepted"),
            Err(refused) => format!("{refused:#}"),
        };

        assert!(
            refused.contains("the `kms` custody needs a build with the `kms` feature"),
            "{refused}"
        );
    }
}
