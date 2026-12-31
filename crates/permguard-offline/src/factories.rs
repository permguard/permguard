// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What the composition root builds for a plane process: the build metadata,
//! the audit sink, the catalog, and the signing rings — each read from the
//! materialized configuration, each optional, none of them constructed
//! anywhere else.

use std::sync::Arc;

use permguard_core::{
    AuditDestination, AuditSink, BuildSettings, Config, SecretProvider, SecretStore, brand, build,
};
use permguard_host::composition::{RingCustody, RingId};
use permguard_host::identity::Suite;
use permguard_host::keys::registry::Opener;
use permguard_host::keys::ring::{Policy, Ring};
use permguard_host_core::rings::{AUTHORITY_TOKENS, HOST_OPERATIONS};
use permguard_std::catalog::FileCatalog;
use permguard_std::secrets::{DirectorySecretStore, EnvironmentSecretStore};

/// Build metadata from the standard Permguard environment variables.
pub fn build_settings(version: &'static str) -> BuildSettings {
    BuildSettings::new(
        version,
        option_env!("PERMGUARD_COPYRIGHT_YEAR").unwrap_or(brand::PERMGUARD_COPYRIGHT_YEAR),
        option_env!("PERMGUARD_COPYRIGHT_HOLDER").unwrap_or(brand::PERMGUARD_COPYRIGHT_HOLDER),
    )
    .with_commit(build::COMMIT)
}

pub fn audit_sink_for(
    binary_name: &'static str,
    config: &Config,
) -> anyhow::Result<Option<Arc<dyn AuditSink>>> {
    // The audit engine writes every record to its trails on the volume whatever the destination
    // (WP-3.5, owner decision of 2026-10-07): `tracing` also emits each one into the log stream
    // through the build's default sink, and `file`, whose JSON-lines sink the engine replaced,
    // adds nothing. Trails the JSON sink wrote stay readable by `audit verify`.
    let _ = binary_name;
    match config.audit_destination() {
        AuditDestination::Tracing => Ok(None),
    }
}

/// The catalog of zones and ledgers, kept in `data`, the Control Plane's data in its space,
/// `spaces/<plane_id>/data/`, each tenant's zones under `tenants/<tenant>/`.
pub fn catalog_for(
    _config: &Config,
    data: &std::path::Path,
) -> anyhow::Result<Option<Arc<dyn permguard_core::Catalog>>> {
    Ok(Some(Arc::new(FileCatalog::new(data))))
}

/// The catalog of the stopped server whose volume is `volume`, for an offline command to read:
/// the Control Plane's, in the space the Host's registry holds for it; `None` when the Host never
/// ran a Control Plane.
pub fn catalog_on(
    volume: &std::path::Path,
) -> anyhow::Result<Option<Arc<dyn permguard_core::Catalog>>> {
    let data =
        permguard_host::spaces::state_at(volume, permguard_core::identifier::Kind::ControlPlane)
            .map_err(|error| anyhow::anyhow!("the Host's space registry: {error}"))?;
    Ok(data.map(|data| Arc::new(FileCatalog::new(data)) as Arc<dyn permguard_core::Catalog>))
}

/// The lifecycle every Host ring follows: one discipline for every ring this deployment
/// rotates. A retired key stays in the published set for `retain`, which covers the audit
/// retention outside development (WP-3.1).
pub fn ring_policy(config: &Config) -> Policy {
    Policy {
        publish_ahead: config.keys_publish_ahead(),
        rotate_every: config.keys_rotate_every(),
        retain: config.keys_retain(),
    }
}

/// Opens the ring named `name`, the key set `ring` of one Plane, in the space the name says or among
/// the Host's own, under the rule `custody` its Plane declares: every ring of every Plane, of a
/// server that starts and of an offline command on its volume, opens here
/// (`req1-iam-community.md` Keys). It signs that Plane's artifacts and no other's.
pub fn plane_ring_for(
    config: &Config,
    rings: &Opener<'_>,
    name: &'static str,
    ring: RingId,
    custody: RingCustody,
) -> anyhow::Result<Arc<Ring>> {
    match custody {
        RingCustody::Default => {}
        RingCustody::Credential => credential_custody(config, ring.as_str())?,
        RingCustody::Tokens => tokens_custody(config, name)?,
    }
    Ok(rings.open(name, Suite::Ed25519Sha256V1, ring_policy(config))?)
}

/// Refuses `ring`, a credential ring that takes the Host's custody, outside a PKCS#11 token or a
/// KMS under `regulated` (iteration 06, D11). It signs head statements or sealed batches, outside a
/// decision's wait, so a KMS is allowed; response signing on the decision path keeps its own rule.
fn credential_custody(config: &Config, ring: &str) -> anyhow::Result<()> {
    use permguard_core::assurance::AssuranceProfile;
    use permguard_core::config::KeyCustody;

    let custody = config.keys_custody_of(ring);
    if config.assurance().profile() == AssuranceProfile::Regulated
        && !matches!(custody, KeyCustody::Pkcs11 | KeyCustody::Kms)
    {
        anyhow::bail!(
            "the `regulated` profile keeps `{ring}` in a PKCS#11 token or a KMS, and its custody, \
             the Host's, is `{}`: set {} (operations.keys.custody)",
            custody.as_str(),
            permguard_core::config::SETTING_KEYS_CUSTODY
        );
    }
    Ok(())
}

/// Refuses `ring`, one that takes the custody of `authority.tokens`, in plaintext outside
/// `development`, and outside a PKCS#11 token or a KMS under `regulated`: what it signs decides on
/// every Plane, never on a decision path, so any other custody may hold it.
fn tokens_custody(config: &Config, ring: &str) -> anyhow::Result<()> {
    use permguard_core::assurance::AssuranceProfile;
    use permguard_core::config::KeyCustody;

    let custody = config.keys_custody_of(AUTHORITY_TOKENS);
    let profile = config.assurance().profile();
    if profile == AssuranceProfile::Regulated
        && !matches!(custody, KeyCustody::Pkcs11 | KeyCustody::Kms)
    {
        anyhow::bail!(
            "the `regulated` profile keeps `{ring}` in a PKCS#11 token or a KMS, and its \
             custody is `{}`: set {} (operations.keys.rings.\"authority.tokens\".custody)",
            custody.as_str(),
            permguard_core::config::SETTING_KEYS_TOKENS_CUSTODY
        );
    }
    if profile != AssuranceProfile::Development && custody == KeyCustody::Development {
        anyhow::bail!(
            "`{ring}` is under the `development` custody, plaintext files, which the `{}` \
             profile refuses",
            profile.as_str()
        );
    }
    Ok(())
}

/// The capability a Host reports degraded while `authority.tokens` is kept in files on its volume.
pub const TOKEN_CUSTODY: &str = "token-custody";

/// What the Authority Plane's Host says while `authority.tokens` is in `file` custody under `production`
/// (`2-security/8` Profiles): envelope-encrypted files on the volume, which `production` admits
/// and reports, since the ring signs every member's tokens. `None` under any other custody or
/// profile: plaintext and `regulated`'s other custodies are refused at start.
pub fn authority_tokens_custody_advice(config: &Config) -> Option<String> {
    use permguard_core::assurance::AssuranceProfile;
    use permguard_core::config::KeyCustody;

    (config.assurance().profile() == AssuranceProfile::Production
        && config.keys_custody_of(AUTHORITY_TOKENS) == KeyCustody::File)
        .then(|| {
            format!(
                "`{AUTHORITY_TOKENS}` signs every token of the cluster and is kept in files on this volume: \
                 keep it in a PKCS#11 token or a KMS ({})",
                permguard_core::config::SETTING_KEYS_TOKENS_CUSTODY
            )
        })
}

/// The Host's operations ring, `host.operations`, under `host/keys`: no Plane is handed it.
pub fn key_manager_for(config: &Config, rings: &Opener<'_>) -> anyhow::Result<Option<Arc<Ring>>> {
    Ok(Some(rings.open(
        HOST_OPERATIONS,
        Suite::Ed25519Sha256V1,
        ring_policy(config),
    )?))
}

pub fn secret_store_for(config: &Config) -> anyhow::Result<Option<Box<dyn SecretStore>>> {
    Ok(match config.secrets_provider() {
        SecretProvider::None => None,
        SecretProvider::Directory => Some(Box::new(DirectorySecretStore::new(
            config.secrets_directory(),
        ))),
        SecretProvider::Environment => {
            if !config.development_mode() {
                // Allowed — the deployment decides — and said out loud: a process's environment is
                // readable through /proc by anything sharing the user, and inherited by every child.
                // A production posture normally mounts secrets as files or brings a real store.
                tracing::warn!(
                    event.name = "secrets.environment_outside_development",
                    component = "server",
                    "secrets are resolved from the environment and development_mode is off: \
                     the environment is readable via /proc and inherited by child processes"
                );
            }

            Some(Box::new(EnvironmentSecretStore::new(
                config.secrets_env_prefix(),
            )))
        }
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::BuildSettings;
    use permguard_core::assurance::AssuranceProfile;
    use permguard_core::config::{
        Layers, SETTING_ASSURANCE_PROFILE, SETTING_KEYS_CUSTODY, SETTING_KEYS_TOKENS_CUSTODY,
    };
    use permguard_core::identifier::HostId;
    use permguard_host_core::rings::{CONTROL_ATTEST, DATA_ATTEST, in_space};
    use permguard_host_core::storage::volume::Volume;

    fn config(settings: &[(&str, &str)]) -> Config {
        Config::from_layers(
            BuildSettings::new("1.2.3", "2026", "Build Holder"),
            [] as [&str; 0],
            Layers::new().with_file(
                settings
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect::<Vec<_>>(),
            ),
        )
        .expect("the layers build a config")
    }

    fn opened(tag: &str, config: &Config) -> anyhow::Result<Arc<Ring>> {
        opened_as(
            tag,
            config,
            in_space(
                permguard_host::authz::testing::AUTHORITY_SPACE,
                AUTHORITY_TOKENS,
            ),
            permguard_host::composition::AUTHORITY_TOKENS,
            RingCustody::Tokens,
        )
    }

    /// The ring `ring` of a Plane that runs in no space.
    fn opened_under(
        tag: &str,
        config: &Config,
        ring: RingId,
        custody: RingCustody,
    ) -> anyhow::Result<Arc<Ring>> {
        opened_as(tag, config, ring.as_str(), ring, custody)
    }

    fn opened_as(
        tag: &str,
        config: &Config,
        name: &'static str,
        ring: RingId,
        custody: RingCustody,
    ) -> anyhow::Result<Arc<Ring>> {
        let root = std::env::temp_dir().join(format!(
            "pg-authority-tokens-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("a scratch directory");
        let volume = Volume::claim(&root, AssuranceProfile::Development).expect("claimed");
        let time = Arc::new(permguard_host::time::TimeGuard::system(
            std::time::Duration::from_secs(30),
        ));
        let opener = Opener {
            home: Box::new(permguard_host::keys::home::VolumeHome {
                volume: &volume,
                time: Arc::clone(&time),
            }),
            host_id: HostId::from_bytes([7; 16]),
            custodian: Arc::new(permguard_host::keys::custody::Custodian::development()),
            time,
            binder: None,
            recorder: None,
        };
        plane_ring_for(config, &opener, name, ring, custody)
    }

    /// `production` admits `authority.tokens` in `file` custody and says so; no other custody or
    /// profile is reported.
    #[test]
    fn file_custody_of_authority_tokens_is_reported_under_production_only() {
        let advice = |profile: &str, custody: &str| {
            authority_tokens_custody_advice(&config(&[
                (SETTING_ASSURANCE_PROFILE, profile),
                (permguard_core::config::SETTING_KEYS_TOKENS_CUSTODY, custody),
            ]))
        };
        let said = advice("production", "file").expect("reported");
        assert!(said.contains("PKCS#11 token or a KMS"), "{said}");
        assert_eq!(advice("production", "kms"), None);
        assert_eq!(advice("production", "pkcs11"), None);
        assert_eq!(advice("development", "file"), None);
        assert_eq!(advice("regulated", "kms"), None);
    }

    /// Under `development` the Authority Plane's Host opens `authority.tokens` with any custody.
    #[test]
    fn the_authority_tokens_ring_opens_under_development() {
        let ring = opened(
            "development",
            &config(&[(SETTING_ASSURANCE_PROFILE, "development")]),
        )
        .expect("the ring opens");
        assert_eq!(
            ring.id(),
            in_space(
                permguard_host::authz::testing::AUTHORITY_SPACE,
                AUTHORITY_TOKENS
            )
        );
    }

    /// Iteration 06, D11: under `regulated` the credential rings, which take the Host's custody,
    /// are kept in a PKCS#11 token or a KMS; `production` keeps `file`.
    #[test]
    fn regulated_keeps_the_credential_rings_in_a_token_or_a_kms() {
        for ring in [CONTROL_ATTEST, DATA_ATTEST] {
            for custody in ["file", "development"] {
                let refused = credential_custody(
                    &config(&[
                        (SETTING_ASSURANCE_PROFILE, "regulated"),
                        (SETTING_KEYS_CUSTODY, custody),
                    ]),
                    ring,
                )
                .expect_err(custody);
                let said = format!("{refused:#}");
                assert!(said.contains(ring), "{said}");
                assert!(said.contains("PKCS#11 token or a KMS"), "{said}");
            }
            for custody in ["pkcs11", "kms"] {
                credential_custody(
                    &config(&[
                        (SETTING_ASSURANCE_PROFILE, "regulated"),
                        (SETTING_KEYS_CUSTODY, custody),
                    ]),
                    ring,
                )
                .expect(custody);
            }
            credential_custody(
                &config(&[
                    (SETTING_ASSURANCE_PROFILE, "production"),
                    (SETTING_KEYS_CUSTODY, "file"),
                ]),
                ring,
            )
            .expect("production keeps file");
        }
    }

    /// ISO-007: a ring is opened under the rule its Plane declares, whoever the Plane is: the
    /// Host's custody is enough for one, refused for another.
    #[test]
    fn iso_007_a_ring_is_opened_under_the_rule_its_plane_declares() {
        let regulated = config(&[
            (SETTING_ASSURANCE_PROFILE, "regulated"),
            (SETTING_KEYS_CUSTODY, "file"),
        ]);
        let ring = RingId::new("edge.attest");
        let refused = opened_under("edge-credential", &regulated, ring, RingCustody::Credential)
            .expect_err("in files under `regulated`");
        assert_eq!(
            refused.to_string(),
            "the `regulated` profile keeps `edge.attest` in a PKCS#11 token or a KMS, and its \
             custody, the Host's, is `file`: set PERMGUARD_KEYS_CUSTODY \
             (operations.keys.custody)"
        );
        let opened = opened_under("edge-default", &regulated, ring, RingCustody::Default)
            .expect("the Host's custody");
        assert_eq!(opened.id(), "edge.attest");
    }

    /// `regulated` keeps the ring in a token or a KMS, whatever the Host's custody; and no profile
    /// but `development` keeps it in plaintext. Refused before anything is opened.
    #[test]
    fn regulated_or_plaintext_custody_of_authority_tokens_is_refused() {
        for (tag, settings, says) in [
            (
                "regulated-file",
                vec![
                    (SETTING_ASSURANCE_PROFILE, "regulated"),
                    (SETTING_KEYS_CUSTODY, "pkcs11"),
                    (SETTING_KEYS_TOKENS_CUSTODY, "file"),
                ],
                "PKCS#11 token or a KMS",
            ),
            (
                "production-development",
                vec![
                    (SETTING_ASSURANCE_PROFILE, "production"),
                    (SETTING_KEYS_TOKENS_CUSTODY, "development"),
                ],
                "plaintext",
            ),
        ] {
            let refused = opened(tag, &config(&settings)).expect_err(tag);
            assert!(format!("{refused:#}").contains(says), "{tag}: {refused:#}");
        }
    }
}
