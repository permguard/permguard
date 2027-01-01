// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What an offline command needs of the server's start (WP-3.2, owner decision of 2026-10-08):
//! the configuration read as `serve` reads it, and the custody it builds over a volume.
//!
//! The offline `permguard host` commands open the Host identity's keys where `serve` keeps them:
//! a `file` volume through its key-encryption key, a token or a KMS through the same clients, so a
//! command run with the server's configuration sees the keys the server signs with.

use std::path::Path;
use std::sync::Arc;

use anyhow::{Context as _, Result};
use permguard_core::identifier::HostId;
use permguard_core::planes::discovery::{PlaneDescriptor, PlaneName};
use permguard_core::planes::settings::{
    PlaneSettingKeys, SETTING_RUNTIME_PLANES, plane_settings, platform_plane_settings,
    runtime_settings,
};
use permguard_core::{Config, ConfigFile, Layers, Value};
use permguard_host::keys::custody::Custodian;
use permguard_host_core::storage::volume::Volume;

/// The configuration `serve` reads from `file` and the environment, validated as an offline
/// command needs it: no listen address is required, as nothing is bound (BUG-0085). Of the Planes'
/// sections two things are read: each Plane's credential, the space's own credential an offline
/// command reads, as the Authority Plane's namespace at `authority bootstrap`, a key the custody
/// holds; and what says which Planes the server serves, `runtime.planes` and whether a Plane that
/// is dormant without a listener has one. The rest is left unread. A section given as a list is
/// read entry by entry, as the server reads it, each in [`Config::plane_instances`]. With no
/// `file` it is the environment over the defaults, the `development` custody's plaintext files
/// included.
pub fn config(version: &'static str, file: Option<&Path>) -> Result<Config> {
    let Some(path) = file else {
        return checked(layered(version, Vec::new())?);
    };
    let reading = || format!("reading the configuration file {}", path.display());
    let file = ConfigFile::load(path).with_context(reading)?;
    let of = |file: &ConfigFile| {
        let mut settings = file.settings();
        settings.extend(of_the_planes(file).with_context(reading)?);
        layered(version, settings)
    };
    let mut config = of(&file)?;
    for (name, plane, ..) in PLANES.into_iter().filter(|(.., several)| *several) {
        if let Some(each) = file.each_of_a_list(path, name, of)? {
            config = config.with_plane_instances(plane.as_str(), each);
        }
    }
    checked(config)
}

/// The configuration of `settings`, what a file says, and the environment over them.
fn layered(version: &'static str, settings: Vec<(String, String)>) -> Result<Config> {
    Ok(Config::from_layers(
        crate::factories::build_settings(version),
        plane_settings_read(),
        Layers::new()
            .with_file(settings)
            .with_environment(std::env::vars()),
    )?
    .with_planes(
        PLANES
            .into_iter()
            .map(|(_, plane, keys, _)| PlaneDescriptor::new(plane, keys.addresses())),
    ))
}

/// `config`, once what an offline command needs of it holds.
fn checked(config: Config) -> Result<Config> {
    config
        .validate_offline()
        .context("checking the configuration")?;
    Ok(config)
}

/// Each Plane's section in a configuration file, the Plane, the keys of its settings, and whether a
/// Host runs several of it, the section then a list with one entry per space
/// (`req1-iam-community.md` Host, several Planes of one kind).
const PLANES: [(&str, PlaneName, PlaneSettingKeys, bool); 6] = [
    (
        "platformPlane",
        PlaneName::PLATFORM,
        PlaneSettingKeys::PLATFORM,
        false,
    ),
    (
        "authorityPlane",
        PlaneName::AUTHORITY,
        PlaneSettingKeys::AUTHORITY,
        false,
    ),
    (
        "auditPlane",
        PlaneName::AUDIT,
        PlaneSettingKeys::AUDIT,
        false,
    ),
    (
        "inventoryPlane",
        PlaneName::INVENTORY,
        PlaneSettingKeys::INVENTORY,
        false,
    ),
    (
        "controlPlane",
        PlaneName::CONTROL,
        PlaneSettingKeys::CONTROL,
        true,
    ),
    ("dataPlane", PlaneName::DATA, PlaneSettingKeys::DATA, true),
];

/// The Planes that are dormant without a listener of their own, though `runtime.planes` selects
/// them.
const DORMANT_WITHOUT_A_LISTENER: [PlaneSettingKeys; 3] = [
    PlaneSettingKeys::AUTHORITY,
    PlaneSettingKeys::AUDIT,
    PlaneSettingKeys::INVENTORY,
];

/// The settings of the Planes an offline command reads from the server's configuration: every
/// Plane's credential (`req1-iam-community.md` Run a Plane with its credential), and what says
/// which Planes it serves.
fn plane_settings_read() -> Vec<&'static str> {
    let listeners = DORMANT_WITHOUT_A_LISTENER.into_iter().flat_map(|plane| {
        [plane.http(), plane.grpc()]
            .into_iter()
            .flat_map(|endpoint| [endpoint.enabled, endpoint.addr])
    });
    PLANES
        .into_iter()
        .flat_map(|(_, _, plane, _)| plane.credential().settings())
        .chain(listeners)
        .chain([SETTING_RUNTIME_PLANES])
        .collect()
}

/// What the `runtime` section of `file` and each Plane's state of [`plane_settings_read`], read as
/// the server reads the sections, and nothing else of them. A list of a Plane a Host runs several
/// of states nothing here: each of its entries is a configuration of its own.
fn of_the_planes(file: &ConfigFile) -> Result<Vec<(String, String)>> {
    let wanted = plane_settings_read();
    let mut settings = match file.section("runtime") {
        Some(section) => runtime_settings(section).context("reading the `runtime` section")?,
        None => Vec::new(),
    };
    settings.retain(|(key, _)| wanted.contains(&key.as_str()));
    for (name, _, keys, several) in PLANES {
        let Some(section) = file.section(name) else {
            continue;
        };
        if several && matches!(section, Value::Sequence(_)) {
            continue;
        }
        let read = if name == "platformPlane" {
            platform_plane_settings(section)
        } else {
            plane_settings(section, keys)
        }
        .with_context(|| format!("reading the `{name}` section"))?;
        settings.extend(
            read.into_iter()
                .filter(|(key, _)| wanted.contains(&key.as_str())),
        );
    }
    Ok(settings)
}

/// The fewest bytes a recovery key holds (TS-5).
pub const MIN_RECOVERY_KEY_BYTES: usize = 16;

/// The id of the recovery key `config` names (TS-5): the fingerprint of the key
/// `operations.backup.recovery_key` resolves to, through the deployment's secret store, or the
/// qualified provider's `recovery_key_id` when no key is named. A stated id that is not the
/// resolved key's fingerprint is refused. `None` when neither is configured.
pub fn recovery_key_id(config: &Config) -> Result<Option<String>> {
    let store = crate::factories::secret_store_for(config)?;
    recovery_key_id_from(config, store.as_deref())
}

/// [`recovery_key_id`], resolving through `store`: the one `serve` already holds.
pub fn recovery_key_id_from(
    config: &Config,
    store: Option<&dyn permguard_core::secrets::SecretStore>,
) -> Result<Option<String>> {
    let Some(reference) = config.backup_recovery_key() else {
        return Ok(config.backup_recovery_key_id().map(str::to_owned));
    };
    // Separate from every other key the deployment names: the recovery key outlives them.
    let others = [
        ("operations.keys.kek_ref", config.keys_kek_ref()),
        ("operations.keys.kms.token_ref", config.keys_kms_token_ref()),
        (
            "operations.audit.pseudonym.key_ref",
            config.audit_pseudonym_key_ref(),
        ),
    ];
    if let Some((key, _)) = others
        .iter()
        .find(|(_, other)| other.is_some_and(|other| other.name() == reference.name()))
    {
        anyhow::bail!(
            "{}: operations.backup.recovery_key names `{}`, which {key} names too: backups are \
             encrypted under a key of their own",
            permguard_core::codes::storage::RECOVERY_KEY_SHARED,
            reference.name()
        );
    }
    let store = store.ok_or_else(|| {
        anyhow::anyhow!(
            "{}: operations.backup.recovery_key names `{}`, and no secret store is configured \
             to resolve it",
            permguard_core::codes::storage::RECOVERY_KEY_MISSING,
            reference.name()
        )
    })?;
    let key = store.resolve(reference).map_err(|error| {
        anyhow::anyhow!(
            "{}: resolving the recovery key `{}`: {error}",
            permguard_core::codes::storage::RECOVERY_KEY_MISSING,
            reference.name()
        )
    })?;
    // A fingerprint of a short key leaves with every manifest and could be searched for: the key
    // is at least 128 bits.
    if key.len() < MIN_RECOVERY_KEY_BYTES {
        anyhow::bail!(
            "{}: the recovery key `{}` holds {} bytes, fewer than {MIN_RECOVERY_KEY_BYTES}: use \
             at least 128 random bits",
            permguard_core::codes::storage::RECOVERY_KEY_WEAK,
            reference.name(),
            key.len()
        );
    }
    let id = permguard_host::operations::backup::recovery_key_id(key.expose());
    if let Some(stated) = config.backup_recovery_key_id()
        && stated != id
    {
        anyhow::bail!(
            "{}: operations.backup.recovery_key_id states `{stated}`, and the key \
             operations.backup.recovery_key resolves is `{id}`: state the key's fingerprint, or \
             leave the id out",
            permguard_core::codes::storage::RECOVERY_KEY_MISMATCH
        );
    }
    Ok(Some(id))
}

/// From `production` (TS-5) every backup is encrypted under a recovery key, under a declared
/// encryption profile, kept for a declared retention and destroyed by a tested procedure: each
/// is required. Answers the shortfalls; empty, the policy is complete.
pub fn backup_policy_shortfalls(
    config: &Config,
    recovery_key_id: Option<&str>,
) -> Vec<&'static str> {
    [
        // A provider's `recovery_key_id` alone is a string this build cannot verify against any
        // key: from `production` the key itself is named, and resolved here.
        (
            "operations.backup.recovery_key",
            recovery_key_id.is_none() || config.backup_recovery_key().is_none(),
        ),
        (
            "operations.backup.encryption_profile",
            config.backup_encryption_profile().is_none(),
        ),
        (
            "operations.backup.retention",
            config.backup_retention().is_none(),
        ),
        (
            "operations.backup.destruction",
            config.backup_destruction().is_none(),
        ),
    ]
    .into_iter()
    .filter_map(|(key, missing)| missing.then_some(key))
    .collect()
}

/// The custodian `serve` builds for `config` over `volume`: its secret store, its KMS and token
/// clients, its key-encryption keys witnessed on the volume.
pub fn custodian(config: &Config, volume: &Volume) -> Result<Arc<Custodian>> {
    let secrets = crate::factories::secret_store_for(config)?;
    let witnesses = permguard_host::secrets::Witnesses::open(volume)
        .map_err(|error| anyhow::anyhow!("{error}"))
        .context("opening the secrets' witnesses")?;
    crate::keys::custodian_for(config, secrets.as_deref(), &witnesses)
}

/// What provisions the identity a reset makes on `volume` (WP-4.1): the identity's custody, its
/// keys bound to the `host_id` the reset mints, as `serve` composes it.
pub fn provisioner(
    custodian: &Arc<Custodian>,
    volume: &Volume,
    suite: permguard_host::identity::Suite,
) -> Result<permguard_host::identity::reset::Provisioner> {
    use permguard_host::identity::{self, IdentityError};
    let (_, keys) = identity::directories(volume).context("the identity directory")?;
    let keys = keys.path().to_path_buf();
    let custodian = Arc::clone(custodian);
    Ok(Arc::new(move |host_id| {
        let stored = identity::stored_public(permguard_host_core::storage::Dir::open(&keys)?);
        custodian
            .provider(
                permguard_host_core::rings::HOST_IDENTITY,
                *host_id,
                Arc::new(permguard_host::keys::slots::files::FileSlots::new(
                    permguard_host_core::storage::Dir::open(&keys)?,
                )),
                stored,
                suite,
            )
            .map(|(provider, _)| provider)
            .map_err(IdentityError::from)
    }))
}

/// The key rings of the Host `host_id` on `volume`, opened as `serve` opens them (WP-4.1): what an
/// offline reset signs the manifests that end its coordinated memberships with, `host.operations`
/// first, and retires with the identity, as a clone restore does. `binder` is the identity open,
/// absent while a reset is completed. Every ring the configuration enables and every ring the
/// volume holds ([`crate::keys::rings`]).
pub fn rings(
    config: &Config,
    volume: &Volume,
    host_id: HostId,
    binder: Option<Arc<dyn permguard_host::keys::ring::Binder>>,
    custodian: &Arc<Custodian>,
    time: Arc<permguard_host::time::TimeGuard>,
) -> Result<Vec<Arc<permguard_host::keys::ring::Ring>>> {
    let opener = permguard_host::keys::registry::Opener {
        home: Box::new(permguard_host::keys::home::VolumeHome {
            volume,
            time: Arc::clone(&time),
        }),
        host_id,
        custodian: Arc::clone(custodian),
        time,
        binder,
        recorder: None,
    };
    // Every space the registry holds keeps its own sets (`req1-iam-community.md` Keys).
    use permguard_host::spaces::SpaceStore as _;
    let spaces = permguard_host::spaces::VolumeSpaces::new(volume)
        .load()
        .map_err(anyhow::Error::msg)?
        .map(|spaces| spaces.iter().cloned().collect::<Vec<_>>())
        .unwrap_or_default();
    crate::keys::rings(config, &opener, &spaces, &|ring| {
        permguard_host::keys::ring::files::held(volume, ring)
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::secrets::{Secret, SecretRef, SecretStore};

    use super::*;

    /// One secret, `recovery`, and nothing else.
    struct OneKey(&'static [u8]);

    impl SecretStore for OneKey {
        fn name(&self) -> &'static str {
            "one-key"
        }

        fn resolve(&self, reference: &SecretRef) -> permguard_core::secrets::Result<Secret> {
            if reference.name() == "recovery" {
                Ok(Secret::new(self.0.to_vec()))
            } else {
                Err(permguard_core::error::SecretError::NotFound {
                    reference: reference.name().to_owned(),
                })
            }
        }
    }

    fn config(pairs: &[(&str, &str)]) -> Config {
        Config::from_layers(
            crate::factories::build_settings("test"),
            Vec::<String>::new(),
            Layers::new().with_file(
                pairs
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
                    .collect::<Vec<_>>(),
            ),
        )
        .expect("the configuration builds")
    }

    /// An offline command reads each Plane's own credential from the server's configuration file,
    /// as `authority bootstrap` reads the Authority Plane's namespace from it; the rest of
    /// a Plane's section stays unread.
    #[test]
    fn an_offline_command_reads_each_planes_credential_from_the_file() {
        use permguard_core::credential::Credential;

        let dir =
            std::env::temp_dir().join(format!("pg-offline-credential-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("a directory");
        let file = dir.join("authority-plane.yml");
        std::fs::write(
            &file,
            "working_dir: /var/lib/permguard/volume\n\
             authorityPlane:\n  \
               credential: { cert: /a/authority-plane.crt, key: /a/authority-plane.key }\n  \
               public: { http: { addr: 0.0.0.0:8443, tls: { cert: /a/l.crt, key: /a/l.key } } }\n",
        )
        .expect("the file");
        let config = super::config("test", Some(&file)).expect("the configuration");
        std::fs::remove_dir_all(&dir).ok();
        match Credential::stated(PlaneSettingKeys::AUTHORITY.credential(), |key| {
            config.setting(key)
        })
        .expect("it reads")
        {
            Some(Credential::Files { cert, .. }) => {
                assert_eq!(cert, std::path::PathBuf::from("/a/authority-plane.crt"));
            }
            other => panic!("the Authority Plane's credential is not read: {other:?}"),
        }
        let unread = PlaneSettingKeys::AUTHORITY.http().tls.cert;
        assert_eq!(config.setting(unread), None);
    }

    /// An offline command knows which Planes the server serves as the server does: those
    /// `runtime.planes` names, and, of those that are dormant without a listener, each that has
    /// one, over either transport. What the file leaves out is left out here too.
    #[test]
    fn an_offline_command_reads_which_planes_the_server_serves() {
        use permguard_core::planes::discovery::{plane_enabled, plane_http_base};

        let read = |case: &str, text: &str| {
            let file = std::env::temp_dir().join(format!(
                "pg-offline-planes-{case}-{}.yml",
                std::process::id()
            ));
            std::fs::write(&file, text).expect("the file");
            let config = super::config("test", Some(&file)).expect("the configuration");
            std::fs::remove_file(&file).ok();
            config
        };
        let stated = read(
            "stated",
            "runtime: { planes: [control, audit], optional_planes: [audit] }\n\
             auditPlane: { public: { http: { addr: 127.0.0.1:9443 } } }\n\
             inventoryPlane: { public: { grpc: { addr: 127.0.0.1:9543 } } }\n\
             controlPlane: { public: { http: { addr: 127.0.0.1:6443 } } }\n",
        );
        assert_eq!(
            stated.setting(SETTING_RUNTIME_PLANES),
            Some("control,audit")
        );
        assert!(plane_enabled(&stated, "audit") && !plane_enabled(&stated, "inventory"));
        assert!(plane_http_base(&stated, PlaneName::AUDIT).is_some());
        assert_eq!(
            stated.setting(PlaneSettingKeys::INVENTORY.grpc().addr),
            Some("127.0.0.1:9543")
        );
        for unread in [
            PlaneSettingKeys::CONTROL.http().addr,
            permguard_core::planes::settings::SETTING_RUNTIME_OPTIONAL_PLANES,
        ] {
            assert_eq!(stated.setting(unread), None, "{unread}");
        }
        let off = read(
            "off",
            "authorityPlane: { public: { http: { enabled: \"false\", addr: 127.0.0.1:8443 } } }\n",
        );
        assert_eq!(off.setting(SETTING_RUNTIME_PLANES), None);
        assert_eq!(plane_http_base(&off, PlaneName::AUTHORITY), None);
    }

    /// A Control Plane or a Data Plane given as a list is read as the server reads it: each entry
    /// the configuration of its own Plane, what the process states of the kind nothing, and an
    /// empty list, or a list of a Plane a Host runs one of, refused.
    #[test]
    fn an_offline_command_reads_a_list_entry_by_entry() {
        let read = |case: &str, text: &str| {
            let file = std::env::temp_dir()
                .join(format!("pg-offline-list-{case}-{}.yml", std::process::id()));
            std::fs::write(&file, text).expect("the file");
            let config = super::config("test", Some(&file));
            std::fs::remove_file(&file).ok();
            config
        };
        let listed = read(
            "listed",
            "working_dir: /var/lib/permguard/volume\n\
             runtime: { planes: [control, data] }\n\
             controlPlane:\n  \
               - credential: { cert: /a/one.crt, key: /a/one.key }\n    \
                 public: { http: { addr: 127.0.0.1:6443 } }\n  \
               - credential: { cert: /a/two.crt, key: /a/two.key }\n    \
                 public: { http: { addr: 127.0.0.1:6444 } }\n\
             dataPlane:\n  \
               - credential: { cert: /a/three.crt, key: /a/three.key }\n",
        )
        .expect("the configuration");
        let certs = |plane: PlaneName, keys: PlaneSettingKeys| {
            listed
                .plane_instances(plane.as_str())
                .iter()
                .map(|one| {
                    assert_eq!(one.working_dir(), listed.working_dir());
                    assert_eq!(one.setting(keys.http().addr), None, "a listener is unread");
                    one.setting(keys.credential().cert)
                })
                .collect::<Vec<_>>()
        };
        let (control, data) = (PlaneSettingKeys::CONTROL, PlaneSettingKeys::DATA);
        assert_eq!(
            certs(PlaneName::CONTROL, control),
            [Some("/a/one.crt"), Some("/a/two.crt")]
        );
        assert_eq!(certs(PlaneName::DATA, data), [Some("/a/three.crt")]);
        for keys in [control, data] {
            assert_eq!(listed.setting(keys.credential().cert), None);
        }
        assert_eq!(listed.setting(SETTING_RUNTIME_PLANES), Some("control,data"));

        for (case, text, said) in [
            (
                "empty",
                "controlPlane: []\n",
                "`controlPlane` is an empty list, which runs no Plane",
            ),
            (
                "entry",
                "dataPlane: [{}, { credential: 1 }]\n",
                "in entry 1 of `dataPlane`, the configuration of one space",
            ),
            (
                "one",
                "auditPlane: [{}]\n",
                "reading the `auditPlane` section",
            ),
        ] {
            let refused = read(case, text).expect_err(case);
            assert!(format!("{refused:#}").contains(said), "{case}: {refused:#}");
        }
    }

    use permguard_core::config::{
        SETTING_BACKUP_DESTRUCTION, SETTING_BACKUP_ENCRYPTION_PROFILE, SETTING_BACKUP_RECOVERY_KEY,
        SETTING_BACKUP_RECOVERY_KEY_ID, SETTING_BACKUP_RETENTION,
    };

    /// TS-5: the recovery-key id is the resolved key's fingerprint; a stated id must be it; a
    /// provider's id stands alone; a key that cannot be resolved is refused, never skipped.
    #[test]
    fn the_recovery_key_id_is_the_resolved_key_s_fingerprint() {
        let store = OneKey(b"the recovery key");
        let fingerprint = permguard_host::operations::backup::recovery_key_id(b"the recovery key");
        let named = config(&[(SETTING_BACKUP_RECOVERY_KEY, "recovery")]);
        assert_eq!(
            recovery_key_id_from(&named, Some(&store)).expect("resolves"),
            Some(fingerprint.clone())
        );
        let stated = config(&[
            (SETTING_BACKUP_RECOVERY_KEY, "recovery"),
            (SETTING_BACKUP_RECOVERY_KEY_ID, fingerprint.as_str()),
        ]);
        assert_eq!(
            recovery_key_id_from(&stated, Some(&store)).expect("the same id"),
            Some(fingerprint)
        );
        let wrong = config(&[
            (SETTING_BACKUP_RECOVERY_KEY, "recovery"),
            (SETTING_BACKUP_RECOVERY_KEY_ID, "sha256:another"),
        ]);
        let refused = recovery_key_id_from(&wrong, Some(&store)).expect_err("another id");
        assert!(
            refused.to_string().starts_with("recovery_key_mismatch"),
            "{refused}"
        );
        let provider = config(&[(SETTING_BACKUP_RECOVERY_KEY_ID, "kms:recovery")]);
        assert_eq!(
            recovery_key_id_from(&provider, None).expect("a provider's id"),
            Some("kms:recovery".to_owned())
        );
        let missing = config(&[(SETTING_BACKUP_RECOVERY_KEY, "elsewhere")]);
        let refused = recovery_key_id_from(&missing, Some(&store)).expect_err("not found");
        assert!(
            refused.to_string().starts_with("recovery_key_missing"),
            "{refused}"
        );
        let refused = recovery_key_id_from(&named, None).expect_err("no store");
        assert!(
            refused.to_string().starts_with("recovery_key_missing"),
            "{refused}"
        );
        assert_eq!(
            recovery_key_id_from(&config(&[]), None).expect("none"),
            None
        );
    }

    /// TS-5: a recovery key shorter than 128 bits, or one another key of the deployment names, is
    /// refused: its fingerprint leaves with every manifest, and it outlives the other keys.
    #[test]
    fn a_weak_or_shared_recovery_key_is_refused() {
        let weak = OneKey(b"fifteen bytes!!");
        let named = config(&[(SETTING_BACKUP_RECOVERY_KEY, "recovery")]);
        let refused = recovery_key_id_from(&named, Some(&weak)).expect_err("weak");
        assert!(
            refused.to_string().starts_with("recovery_key_weak"),
            "{refused}"
        );
        let shared = config(&[
            (SETTING_BACKUP_RECOVERY_KEY, "recovery"),
            (
                permguard_core::config::SETTING_AUDIT_PSEUDONYM_KEY_REF,
                "recovery",
            ),
        ]);
        let refused =
            recovery_key_id_from(&shared, Some(&OneKey(b"the recovery key"))).expect_err("shared");
        assert!(
            refused.to_string().starts_with("recovery_key_shared"),
            "{refused}"
        );
    }

    /// TS-5: the policy names every missing part, and nothing once all four are declared.
    #[test]
    fn the_backup_policy_names_what_is_missing() {
        assert_eq!(backup_policy_shortfalls(&config(&[]), None).len(), 4);
        let complete = config(&[
            (SETTING_BACKUP_ENCRYPTION_PROFILE, "aes-256-gcm"),
            (SETTING_BACKUP_RETENTION, "90d"),
            (SETTING_BACKUP_DESTRUCTION, "DESTROY-2026-01"),
        ]);
        let keyed = config(&[
            (SETTING_BACKUP_RECOVERY_KEY, "recovery"),
            (SETTING_BACKUP_ENCRYPTION_PROFILE, "aes-256-gcm"),
            (SETTING_BACKUP_RETENTION, "90d"),
            (SETTING_BACKUP_DESTRUCTION, "DESTROY-2026-01"),
        ]);
        assert!(backup_policy_shortfalls(&keyed, Some("sha256:id")).is_empty());
        // A provider's id alone proves no key this build can resolve.
        assert_eq!(
            backup_policy_shortfalls(&complete, Some("kms:recovery")),
            ["operations.backup.recovery_key"]
        );
        assert_eq!(
            backup_policy_shortfalls(&complete, None),
            ["operations.backup.recovery_key"]
        );
    }

    /// BUG-0401, BUG-0360: every ring the volume holds is opened to be retired, whatever the
    /// configuration enables: `authority.tokens` and `authority.trust` too, and the Planes' rings
    /// with no server configuration.
    #[test]
    fn the_rings_are_every_ring_the_volume_holds() {
        use permguard_host::keys::ring::testing::{
            AUTHORITY_TOKENS, AUTHORITY_TRUST, CONTROL_ATTEST, DATA_ATTEST,
        };
        let root = std::env::temp_dir().join(format!(
            "pg-offline-rings-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("a scratch directory");
        let volume = Volume::claim(
            &root,
            permguard_core::assurance::AssuranceProfile::Development,
        )
        .expect("claimed");
        let time = Arc::new(permguard_host::time::TimeGuard::system(
            std::time::Duration::from_secs(30),
        ));
        let custodian = Arc::new(Custodian::development());
        let bare = config(&[]);
        let ids = |config: &Config| -> Vec<&'static str> {
            let mut ids: Vec<_> = rings(
                config,
                &volume,
                HostId::from_bytes([7; 16]),
                None,
                &custodian,
                Arc::clone(&time),
            )
            .expect("the rings open")
            .iter()
            .map(|ring| ring.id())
            .collect();
            ids.sort_unstable();
            ids
        };
        assert_eq!(ids(&bare), vec!["host.operations"]);

        // What a server running the three Planes laid out, each in its space.
        {
            use permguard_host::spaces::SpaceStore as _;
            permguard_host::spaces::VolumeSpaces::new(&volume)
                .store(
                    &permguard_host::spaces::Spaces::from_spaces(
                        permguard_host::keys::ring::testing::spaces(),
                    )
                    .expect("the spaces"),
                )
                .expect("the registry is written");
        }
        let opener = permguard_host::keys::registry::Opener {
            home: Box::new(permguard_host::keys::home::VolumeHome {
                volume: &volume,
                time: Arc::clone(&time),
            }),
            host_id: HostId::from_bytes([7; 16]),
            custodian: Arc::clone(&custodian),
            time: Arc::clone(&time),
            binder: None,
            recorder: None,
        };
        for ring in [
            AUTHORITY_TOKENS,
            AUTHORITY_TRUST,
            CONTROL_ATTEST,
            DATA_ATTEST,
        ] {
            opener
                .open(
                    ring,
                    permguard_host::identity::Suite::Ed25519Sha256V1,
                    crate::factories::ring_policy(&bare),
                )
                .expect("laid out");
        }
        drop(opener);
        assert_eq!(
            ids(&bare),
            vec![
                CONTROL_ATTEST,
                DATA_ATTEST,
                AUTHORITY_TOKENS,
                AUTHORITY_TRUST,
                "host.operations"
            ]
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
