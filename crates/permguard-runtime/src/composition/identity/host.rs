// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Who this Host is: its identity opened, or provisioned where the profile allows it, in the custody
//! of its keys and matched to the witness kept outside.

use std::sync::Arc;

use anyhow::{Context, Result, bail};
use permguard_core::Config;
use permguard_core::identifier::HostId;
use permguard_host::composition::Backend;
use permguard_host::keys::custody::{Custodian, Prepared};
use permguard_host::secrets::Witnesses;
use permguard_host::time::TimeGuard;

/// The Host identity, open.
pub(super) struct HostIdentity {
    pub(super) identity: Arc<permguard_host::identity::Identity>,
    /// Whether this start provisioned it.
    pub(super) provisioned: bool,
    /// The configuration, with the relaxation the custody is.
    pub(super) config: Config,
    /// What the custody did to the identity's keys: sealed in place or rewrapped.
    pub(super) custody: Prepared,
}

/// The witnesses of the secrets on `backend`, once the identity's own is checked: before the
/// custody writes the key-encryption key's.
pub(super) fn checked_witnesses(config: &Config, backend: Backend<'_>) -> Result<Witnesses> {
    match backend {
        Backend::Volume(volume) => {
            identity_witness_checked(
                config,
                permguard_host::identity::witness_of(volume)
                    .map_err(|error| anyhow::anyhow!("{error}"))
                    .context("reading the Host identity's INIT")?,
                &format!("on {}", volume.root().display()),
            )?;
            Witnesses::open(volume)
                .map_err(|error| anyhow::anyhow!("{error}"))
                .context("opening the secrets' witnesses")
        }
        Backend::Shared(shared) => {
            identity_witness_checked(
                config,
                permguard_host::identity::provisioned_in(shared.identity.as_ref(), &shared.home)
                    .map_err(|error| anyhow::anyhow!("{error}"))
                    .context("reading the Host identity's INIT")?
                    .map(|provisioned| provisioned.witness),
                &format!("in the `{}` backend", shared.backend),
            )?;
            Ok(Witnesses::new(Arc::clone(&shared.witnesses)))
        }
    }
}

/// The Host identity `backend` keeps, its keys through `custodian`.
pub(super) fn opened_identity(
    config: &Config,
    backend: Backend<'_>,
    time: &Arc<TimeGuard>,
    custodian: &Arc<Custodian>,
) -> Result<HostIdentity> {
    match backend {
        Backend::Volume(volume) => identity_on_volume(config, volume, time, custodian),
        Backend::Shared(shared) => identity_on_shared(config, shared, time, custodian),
    }
}

/// The Host identity of `volume`: opened when provisioned; provisioned here only under the
/// `development` profile, refused otherwise until `permguard host identity provision` ran
/// (owner decision of 2026-10-08); matched to `host.identity.witness`, which the
/// `production` profile and above require.
fn identity_on_volume(
    config: &Config,
    volume: &permguard_host_core::storage::volume::Volume,
    time: &Arc<permguard_host::time::TimeGuard>,
    custodian: &Arc<permguard_host::keys::custody::Custodian>,
) -> Result<HostIdentity> {
    use permguard_host::identity::{self, Identity, IdentityError};
    use permguard_host_core::rings::HOST_IDENTITY;

    let (_, keys) = identity::directories(volume).with_context(|| {
        format!(
            "opening the identity directory on {}",
            volume.host().path().display()
        )
    })?;
    // A reset a crash interrupted is completed offline before the Host starts: its INIT may
    // already be gone, and provisioning over it would leave the old keys and rings behind.
    if identity::reset::marked(volume)
        .map_err(|error| anyhow::anyhow!("{error}"))?
        .is_some()
    {
        bail!(
            "an identity reset began on this volume and did not complete: run `permguard host \
             identity reset run --volume {}` to complete it",
            volume.root().display()
        );
    }
    let witness = permguard_host::identity::witness_of(volume)
        .map_err(|error| anyhow::anyhow!("{error}"))
        .context("reading the Host identity's INIT")?;
    // Before anything is written to the identity: its custody, a relaxation of the Host the
    // profile may forbid (owner decision of 2026-10-08, until the custody providers of
    // WP-3.2), and its witness, which a replaced or rolled-back volume fails.
    let config = custody_checked(config, custodian)?;
    // The identity's keys through its custody's provider (WP-3.2): a `file` custody seals a
    // key it finds in plaintext, and rewraps one the previous KEK wrapped, before it opens.
    let stored = identity::stored_public(
        permguard_host_core::storage::Dir::open(keys.path())
            .context("opening the identity's keys")?,
    );
    let mut prepared = permguard_host::keys::custody::Prepared::default();
    let (opened, provisioned) = if witness.is_some() {
        let host_id = identity::host_id_of(volume)
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .context("the identity's INIT names no Host")?;
        let suite = identity::suite_of(volume)
            .map_err(|error| anyhow::anyhow!("{error}"))?
            .unwrap_or(identity::Suite::Ed25519Sha256V1);
        let (provider, done) = custodian
            .provider(
                HOST_IDENTITY,
                host_id,
                std::sync::Arc::new(permguard_host::keys::slots::files::FileSlots::new(keys)),
                stored,
                suite,
            )
            .map_err(|error| anyhow::anyhow!("{error}"))
            .context("preparing the custody of the Host identity's keys")?;
        prepared = done;
        (Identity::open(volume, provider), false)
    } else {
        let suite = config
            .host_identity_suite()
            .and_then(identity::Suite::from_name)
            .unwrap_or(identity::Suite::Ed25519Sha256V1);
        let now = time.now_secs();
        (
            Identity::provision_with(
                volume,
                |host_id| {
                    custodian
                        .provider(
                            HOST_IDENTITY,
                            *host_id,
                            std::sync::Arc::new(
                                permguard_host::keys::slots::files::FileSlots::new(keys),
                            ),
                            stored,
                            suite,
                        )
                        .map(|(provider, _)| provider)
                        .map_err(IdentityError::from)
                },
                suite,
                now,
                now.saturating_mul(1000),
            ),
            true,
        )
    };
    let opened = opened
        .map_err(|error| anyhow::anyhow!("{error}"))
        .with_context(|| {
            format!(
                "opening the Host identity on {}",
                volume.host().path().display()
            )
        })?;
    if provisioned
        && let Some(expected) = config.host_identity_witness()
        && expected != opened.witness()
    {
        bail!("`host.identity.witness` names another identity than the one just provisioned");
    }
    // What a reset provisions the next identity with (WP-4.1): the same custody, its keys
    // bound to the `host_id` the reset mints.
    let provisioner = permguard_offline::volume::provisioner(custodian, volume, opened.suite())?;
    Ok(HostIdentity {
        identity: Arc::new(opened.with_provisioner(provisioner)),
        provisioned,
        config,
        custody: prepared,
    })
}

/// The custody of the Host identity's keys, judged before anything is written to it: a
/// relaxation of the Host the profile may forbid (owner decision of 2026-10-08). Answers the
/// configuration with the relaxation it carries.
fn custody_checked(
    config: &Config,
    custodian: &permguard_host::keys::custody::Custodian,
) -> Result<Config> {
    use permguard_core::assurance::Relaxation;
    use permguard_core::config::KeyCustody;

    let config = match custodian.custody_of(permguard_host_core::rings::HOST_IDENTITY) {
        KeyCustody::Development => config
            .clone()
            .with_host_relaxation(Relaxation::CustodyPlaintext),
        KeyCustody::File | KeyCustody::Pkcs11 | KeyCustody::Kms => config.clone(),
    };
    config
        .assurance()
        .check(&config.relaxations_in_force())
        .map_err(|refused| {
            anyhow::anyhow!(
                "{refused}; keys held in plaintext are the `development` custody: set \
                 `operations.keys.custody` to `file`, `pkcs11` or `kms`"
            )
        })?;
    Ok(config)
}

/// The Host identity a shared backend keeps (iteration 03, WP-28.1): opened and verified, or
/// provisioned when the profile allows it, under the deployment's id, its keys through their
/// custody in the backend's slots. What [`identity_on_volume`] does on a volume.
fn identity_on_shared(
    config: &Config,
    shared: &permguard_host::backend::Shared,
    time: &Arc<permguard_host::time::TimeGuard>,
    custodian: &Arc<permguard_host::keys::custody::Custodian>,
) -> Result<HostIdentity> {
    use permguard_host::identity::{self, Home, Identity, IdentityError};
    use permguard_host_core::rings::HOST_IDENTITY;

    // A reset a crash interrupted is completed offline before the Host starts.
    if identity::reset::marked_in(shared.identity.as_ref())
        .map_err(|error| anyhow::anyhow!("{error}"))?
        .is_some()
    {
        bail!(
            "an identity reset began in the `{}` backend and did not complete: complete it \
             before a start",
            shared.backend
        );
    }
    let config = custody_checked(config, custodian)?;
    let provisioned = identity::provisioned_in(shared.identity.as_ref(), &shared.home)
        .map_err(|error| anyhow::anyhow!("{error}"))
        .context("reading the Host identity's INIT")?;
    // One home for every instance: the deployment's id. The claim generation a volume gives a
    // start has no counterpart here; a boot id per instance is WP-28.5's.
    let home = Home {
        id: shared.home,
        generation: 0,
    };
    let provider_for = |host_id: &HostId, suite| {
        custodian.provider(
            HOST_IDENTITY,
            *host_id,
            Arc::clone(&shared.identity_slots),
            identity::stored_public_in(Arc::clone(&shared.identity)),
            suite,
        )
    };
    let mut prepared = permguard_host::keys::custody::Prepared::default();
    let (opened, fresh) = match &provisioned {
        Some(held) => {
            let suite = held.suite.unwrap_or(identity::Suite::Ed25519Sha256V1);
            let (provider, done) = provider_for(&held.host_id, suite)
                .map_err(|error| anyhow::anyhow!("{error}"))
                .context("preparing the custody of the Host identity's keys")?;
            prepared = done;
            (
                Identity::open_in(Arc::clone(&shared.identity), home, provider),
                false,
            )
        }
        None => {
            let suite = config
                .host_identity_suite()
                .and_then(identity::Suite::from_name)
                .unwrap_or(identity::Suite::Ed25519Sha256V1);
            let now = time.now_secs();
            (
                Identity::provision_in(
                    Arc::clone(&shared.identity),
                    home,
                    |host_id| {
                        provider_for(host_id, suite)
                            .map(|(provider, _)| provider)
                            .map_err(IdentityError::from)
                    },
                    suite,
                    now,
                    now.saturating_mul(1000),
                ),
                true,
            )
        }
    };
    let opened = opened
        .map_err(|error| anyhow::anyhow!("{error}"))
        .with_context(|| {
            format!(
                "opening the Host identity in the `{}` backend",
                shared.backend
            )
        })?;
    if fresh
        && let Some(expected) = config.host_identity_witness()
        && expected != opened.witness()
    {
        bail!("`host.identity.witness` names another identity than the one just provisioned");
    }
    // What a reset provisions the next identity with (WP-4.1): the same custody, in the same
    // slots, its keys bound to the `host_id` the reset mints.
    let (slots, store, custody, suite) = (
        Arc::clone(&shared.identity_slots),
        Arc::clone(&shared.identity),
        Arc::clone(custodian),
        opened.suite(),
    );
    let provisioner: permguard_host::identity::reset::Provisioner = Arc::new(move |host_id| {
        custody
            .provider(
                HOST_IDENTITY,
                *host_id,
                Arc::clone(&slots),
                identity::stored_public_in(Arc::clone(&store)),
                suite,
            )
            .map(|(provider, _)| provider)
            .map_err(IdentityError::from)
    });
    Ok(HostIdentity {
        identity: Arc::new(opened.with_provisioner(provisioner)),
        provisioned: fresh,
        config,
        custody: prepared,
    })
}

/// The most bytes a witness file holds: `sha256:`, 64 hex characters, and room for line ends.
const WITNESS_FILE_MAX_BYTES: u64 = 128;

/// The Host identity's witness on `volume`, checked against `config` before anything is written
/// to the volume — the key-encryption key's witness included (WP-3.2): a replaced or rolled-back
/// volume, or one never provisioned where the profile requires it, is refused first.
fn identity_witness_checked(
    config: &Config,
    witness: Option<String>,
    place: &str,
) -> Result<Option<String>> {
    use permguard_core::assurance::{AssuranceProfile, Control};

    let assurance = config.assurance();
    // The witness from its file, when the orchestrator mounts one per replica: a file not there
    // yet is a witness not recorded yet, said below as one. A witness is a line: a file that is
    // not a regular one, or longer than one, holds none.
    let from_file = match config.host_identity_witness_file() {
        Some(path) => match std::fs::metadata(path) {
            Ok(meta) if !meta.is_file() || meta.len() > WITNESS_FILE_MAX_BYTES => bail!(
                "`host.identity.witness_file` {} is not a file holding one witness",
                path.display()
            ),
            Ok(_) => Some(
                std::fs::read_to_string(path)
                    .with_context(|| {
                        format!("reading `host.identity.witness_file` {}", path.display())
                    })?
                    .trim()
                    .to_owned(),
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => {
                return Err(anyhow::anyhow!(
                    "reading `host.identity.witness_file` {}: {error}",
                    path.display()
                ));
            }
        },
        None => None,
    };
    if let Some(stated) = from_file.as_deref() {
        let hex = stated.strip_prefix("sha256:").unwrap_or_default();
        if hex.len() != 64
            || !hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            bail!(
                "`host.identity.witness_file` holds no witness: `sha256:` and 64 lowercase hex \
                 characters, as `permguard host identity provision` prints it"
            );
        }
    }
    let expected = config.host_identity_witness().or(from_file.as_deref());
    if witness.is_none() && assurance.profile() != AssuranceProfile::Development {
        bail!(
            "the Host identity is not provisioned {place}: under the `{}` profile it is \
             created by `permguard host identity provision` before the first start, which \
             prints the witness to keep outside where the identity is kept",
            assurance.profile()
        );
    }
    match (expected, &witness) {
        (Some(expected), Some(held)) if expected != held => bail!(
            "`host.identity.witness` does not match this volume's identity: the volume was \
             replaced or rolled back, or the witness is another Host's"
        ),
        // The value is not printed here: a witness copied from the volume it is meant to check
        // checks nothing. It is the one recorded at provisioning, outside the volume.
        (None, Some(_)) if assurance.requires(Control::IdentityWitness) => bail!(
            "the `{}` profile requires `host.identity.witness`, the value `permguard host \
             identity provision` printed and the operator kept outside the volume{}",
            assurance.profile(),
            config
                .host_identity_witness_file()
                .map(|path| format!(
                    ", in {}: record it there (a chart prints it in the Pod's `identity` log)",
                    path.display()
                ))
                .unwrap_or_default()
        ),
        _ => {}
    }
    Ok(witness)
}
