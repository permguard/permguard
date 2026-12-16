// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Creates the material a deployment was not given — when, and only when, it is allowed to.
//!
//! # Why this is off by default
//!
//! A server that can mint its own certificate authority is a server whose trust nobody vouched for.
//! In production that is never what you want: certificates come from a real authority, keys come from
//! a real store, and a process that quietly generated its own would be trusted by nothing and would
//! not say so.
//!
//! In development it is exactly what you want: start the thing and have it work.
//!
//! Both are served by one rule — **the server generates only what `autogenerate` says it may, and
//! only what is actually missing**. Anything supplied is used untouched, anything missing without
//! permission stops the start with a message that says which file and how to provide it.
//!
//! # What it makes
//!
//! Under the working directory, in the shape a container would have mounted:
//!
//! ```text
//! .volume/
//! ├── data/                                 what the server keeps
//! ├── operations/                           the record-keeping subsystem, backed up as one unit
//! │   ├── state/                            what the server remembers about its own configuration
//! │   ├── audit/                            the trail, when it is kept here rather than in the log
//! │   ├── keys/                             the ring that seals the trail, which maintains itself
//! │   ├── secrets/audit-pseudonym           32 random bytes
//! │   └── secrets/<recovery key>            32 random bytes, when `operations.backup` names one
//! ├── tls/ca.{pem,key}                      a local authority: the Authority Plane's `local` one
//! ├── tls/ca.crl                            its revocation list, revoking nothing yet
//! ├── tls/server.{pem,key}                  for localhost, signed by it
//! ├── tls/<space>.{pem,key}                 the attestation of the Host and of each Plane it runs, when
//! │                                         none is configured: its one URI SAN its development
//! │                                         identifier (`permguard_host::attestation`)
//! ├── tls/administrator.{pem,key}           beside the Authority Plane's, the person who administers
//! │                                         it: an identity of `administration`
//! └── tls/developer.{pem,key}               and the person who develops on it: an identity of
//!                                           `application` (`attestation::DEVELOPMENT_PEOPLE`)
//! ```
//!
//! The local authority attests the two people (`req1-iam-community.md` What goes away): the
//! Authority Plane registers it as `local` at its first start, with this CRL, and gives the
//! administrator the rights `authority rights bootstrap` gives and the developer every zone role of
//! `application`. A person exchanges the certificate for a token at `/token`; no certificate is
//! anybody's principal anywhere else.
//!
//! A realm hosts the same `operations/` subsystem under `realms/<name>/operations/`, and — when it
//! issues tokens — its own signing keys at `realms/<name>/keys`.
//!
//! The directories exist whatever `autogenerate` says — a server that cannot write its own state
//! directory cannot run, and creating a directory grants no trust. Only the *material* inside
//! `secrets/` and `tls/` is generated, and only when it is allowed.
//!
//! Everything it writes is its owner's alone, on every platform: `0600`, in directories that are
//! `0700`, on Unix; a protected access list granting the current user alone on Windows. Nothing is
//! ever overwritten: a file that exists is a file somebody meant to put there.

use permguard_core::encoding::hex;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ring::rand::{SecureRandom, SystemRandom};
use tracing::{info, warn};

use permguard_core::{AuditDestination, Config, SecretProvider};
use permguard_host::attestation;

/// The `component` every record of provisioning carries.
const COMPONENT: &str = "provision";

/// How many bytes of key material a generated secret gets.
const SECRET_BYTES: usize = 32;

/// How long a generated certificate is valid.
///
/// A year: long enough not to interrupt development, short enough that one which escaped into
/// something real expires rather than lingering.
const CERTIFICATE_DAYS: i64 = 365;

/// What a run needs, and where it lives.
#[derive(Debug, Clone)]
pub struct Volume {
    root: PathBuf,
}

impl Volume {
    /// Describes the volume the effective configuration points at.
    ///
    /// The volume *is* the working directory. There is nothing to derive.
    pub fn of(config: &Config) -> Self {
        Self {
            root: config.working_dir().to_path_buf(),
        }
    }

    /// Returns the directory the volume lives in.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Returns where secrets live, which is wherever the configuration resolved them to.
    pub fn secrets(&self, config: &Config) -> PathBuf {
        config.secrets_directory()
    }

    /// Returns where transport material lives.
    pub fn tls(&self) -> PathBuf {
        self.root.join("tls")
    }

    /// Returns the server's operations directory: the record-keeping subsystem, in one place.
    ///
    /// Its keys, secret, trail and state all live under here, so the whole thing backs up as a unit.
    pub fn operations(&self) -> PathBuf {
        self.root.join("operations")
    }

    /// Returns where the server remembers things about its own configuration.
    pub fn state(&self) -> PathBuf {
        self.operations().join("state")
    }

    /// Returns where the audit trail is kept, which is wherever the configuration resolved it to.
    pub fn audit(&self, config: &Config) -> PathBuf {
        config.audit_directory()
    }

    /// Returns where the signing key ring lives, which is wherever the configuration resolved it to.
    pub fn keys(&self, config: &Config) -> PathBuf {
        config.keys_directory()
    }
}

/// Creates whatever the configuration needs and does not have.
///
/// Called before the configuration is validated, so that validation sees the finished picture and
/// reports what is still missing in the same terms whether it was generated or supplied.
pub fn prepare(config: &Config) -> Result<()> {
    let volume = Volume::of(config);

    // The volume exists whatever else happens: it is where the server keeps what it keeps, and one
    // that cannot write its own state directory cannot run. Creating a directory grants no trust —
    // that is what `autogenerate` decides, below.
    create_directory(volume.root())
        .with_context(|| format!("preparing the volume at {}", volume.root().display()))?;

    // `operations/` is created before its children so the container that holds the trail, the keys
    // that seal it and the pseudonymisation secret is itself `0700`, not left at the umask default.
    // Every Plane keeps its own files in its space, which the Host creates: the volume has no
    // `data/` (`req1-iam-community.md` Files on the volume).
    for directory in [volume.operations(), volume.state()] {
        create_directory(&directory)?;
    }

    if config.keys_enabled() {
        create_directory(&volume.keys(config))?;
    }

    if config.audit_destination() == AuditDestination::File {
        create_directory(&volume.audit(config))?;
    }

    if !config.autogenerate() {
        // Nothing further: a deployment that supplies its own material is the normal case, and
        // validation is about to report anything that is actually missing.
        return Ok(());
    }

    warn!(
        event.name = "provision.enabled",
        component = COMPONENT,
        volume = %volume.root().display(),
        "generating missing material: this build trusts material it made itself, which is never \
         appropriate outside development"
    );

    for directory in [volume.secrets(config), volume.tls()] {
        create_directory(&directory)?;
    }

    prepare_secrets(config, &volume)?;
    // Beside certificates the volume holds and provisioning did not make, no attestation is
    // made: the start then names the attestation each Plane lacks.
    let attestations = if signs_its_own(&volume) {
        attestations_wanted(config)?
    } else {
        Vec::new()
    };
    prepare_certificates(config, &volume, !attestations.is_empty())?;
    for space in &attestations {
        let identifier = space
            .development_identifier
            .context("a Plane's development identifier")?;
        prepare_attestation(&volume, space, identifier)?;
    }
    // Beside the development Authority Plane, the two people its local authority attests.
    if attestations.contains(&attestation::AUTHORITY_PLANE) {
        for person in attestation::DEVELOPMENT_PEOPLE {
            attest(
                &volume,
                person.development,
                person
                    .identifier
                    .rsplit('/')
                    .next()
                    .unwrap_or(person.identifier),
                person.identifier,
                &[rcgen::ExtendedKeyUsagePurpose::ClientAuth],
                &[],
            )?;
        }
    }

    Ok(())
}

/// The Planes that run in this process with no attestation of their own configured: provisioning
/// makes each one, so it knows its identifier.
fn attestations_wanted(config: &Config) -> Result<Vec<attestation::Space>> {
    let hosted = |plane: &str| {
        config
            .setting(permguard_core::config::SETTING_RUNTIME_PLANES)
            .is_none_or(|planes| planes.split(',').map(str::trim).any(|named| named == plane))
    };
    let mut wanted = Vec::new();
    for plane in [
        "platform",
        "authority",
        "audit",
        "control",
        "data",
        "inventory",
    ] {
        let Some(space) = attestation::Space::of_plane(plane) else {
            continue;
        };
        if hosted(plane)
            && permguard_core::attestation::Attestation::stated(space.keys, |key| {
                config.setting(key)
            })?
            .is_none()
        {
            wanted.push(space);
        }
    }
    Ok(wanted)
}

/// Writes the Host's own attestation, signed by the local authority, when `autogenerate` allows it
/// and none is configured: its one URI SAN `…/host/<host_id>`, the Host's identifier in
/// development. Called once the Host's identity is open, since its name is its `host_id`. Nothing
/// is made beside certificates the volume holds and provisioning did not make: it never signs
/// with an authority whose key it does not hold.
pub fn prepare_host_attestation(config: &Config, host_id: &str) -> Result<()> {
    if !config.autogenerate() || config.attestation().is_some() {
        return Ok(());
    }
    let volume = Volume::of(config);
    if !signs_its_own(&volume) {
        return Ok(());
    }
    create_directory(&volume.tls())?;
    prepare_certificates(config, &volume, true)?;
    let identifier = format!("{}/host/{host_id}", attestation::DEVELOPMENT_PREFIX);
    prepare_attestation(&volume, &attestation::HOST, &identifier)
}

/// Writes the secrets the configuration names and the store does not have.
///
/// The server's, and then one per realm in the realm's own secrets directory — a *distinct* key, so
/// the same subject pseudonymised in two realms cannot be recognised as the same subject across them.
/// That per-tenant key is the whole privacy point of a realm having its own secret rather than sharing.
fn prepare_secrets(config: &Config, volume: &Volume) -> Result<()> {
    // The server's own key, when the server pseudonymises.
    if config.audit_pseudonym_enabled()
        && let Some(reference) = config.audit_pseudonym_key_ref()
    {
        generate_secret(
            &volume.secrets(config).join(reference.name()),
            reference.name(),
        )?;
    }

    // The backups' recovery key (TS-5), when the configuration names one: a key of its own, which
    // every snapshot manifest binds by its fingerprint and every restore resolves again.
    if let Some(reference) = config.backup_recovery_key() {
        generate_secret(
            &volume.secrets(config).join(reference.name()),
            reference.name(),
        )?;
    }

    // Each realm that pseudonymises from a directory gets its own key, and only those: a realm with
    // pseudonymisation off, or resolving its secrets from the environment, has nothing to generate.
    // A realm can enable it even when the server did not, so it is decided per realm.
    for realm in config.realms() {
        if !realm.audit_pseudonym_enabled() || realm.secrets_provider() != SecretProvider::Directory
        {
            continue;
        }

        let Some(reference) = realm.audit_pseudonym_key_ref() else {
            continue;
        };

        let directory = config.realm_secrets_directory(realm.name());
        create_directory(&directory)?;
        generate_secret(&directory.join(reference.name()), reference.name())?;
    }

    Ok(())
}

/// Writes the secret `reference` names into the store's directory, unless it is there, when the
/// deployment generates its own material: for a secret a structured setting names, which
/// [`prepare`] reads no configuration file to see, as the second factor's key (WP-8.1). Nothing
/// otherwise: a deployment that supplies its material is told at start what is missing.
pub fn prepare_secret(config: &Config, reference: &str) -> Result<()> {
    if !config.autogenerate() || config.secrets_provider() != SecretProvider::Directory {
        return Ok(());
    }
    let directory = config.secrets_directory();
    create_directory(&directory)?;
    generate_secret(&directory.join(reference), reference)
}

/// Writes `SECRET_BYTES` of random material to `path`, unless something is already there.
///
/// Never overwrites: a file that exists is one somebody meant to put there, and regenerating a
/// pseudonymisation key silently would break every pseudonym written under the old one.
fn generate_secret(path: &Path, reference: &str) -> Result<()> {
    if path.exists() {
        return Ok(());
    }

    // The same generator `rustls` and the key ring already use. Drawing this from a second
    // random-number implementation would mean two of them to review, two to keep patched, and two
    // chances for a platform to be supported by one and not the other — for thirty-two bytes.
    let mut material = [0_u8; SECRET_BYTES];
    SystemRandom::new()
        .fill(&mut material)
        .map_err(|_| anyhow::anyhow!("the system random number generator refused"))
        .context("drawing random bytes for a generated secret")?;

    write_private(path, hex(&material).as_bytes())?;

    info!(
        event.name = "provision.secret",
        component = COMPONENT,
        secret.reference = reference,
        path = %path.display(),
        "generated a secret"
    );

    Ok(())
}

/// Writes the certificates the configuration names and does not have.
///
/// Either every piece is generated together or none is: a server certificate signed by an authority
/// that has since been regenerated verifies against nothing, and half a set is worse than none.
fn prepare_certificates(config: &Config, volume: &Volume, attestation: bool) -> Result<()> {
    let wanted = [
        config.public_tls(),
        config.admin_tls(),
        config.telemetry_tls(),
    ];

    if wanted.iter().all(Option::is_none) && !attestation {
        return Ok(());
    }

    let tls = volume.tls();
    let authority = (tls.join("ca.pem"), tls.join("ca.key"));
    let server = (tls.join("server.pem"), tls.join("server.key"));
    let revocations = tls.join("ca.crl");

    let present = [&authority, &server]
        .iter()
        .filter(|(certificate, key)| certificate.exists() && key.exists())
        .count();

    if present == 2 {
        return Ok(());
    }

    if present > 0 {
        bail!(
            "the generated certificates under {} are incomplete: remove them and start again, \
             because a server certificate signed by an authority that is no longer there verifies \
             against nothing",
            tls.display()
        );
    }

    issue(&authority, &server, &revocations)?;

    info!(
        event.name = "provision.certificates",
        component = COMPONENT,
        path = %tls.display(),
        days = CERTIFICATE_DAYS,
        "generated a local authority, its revocation list and a server certificate for localhost"
    );

    Ok(())
}

/// The local authority's description: the same at every start, so its key read back signs as it
/// did.
fn authority_params() -> Result<rcgen::CertificateParams> {
    let mut params = rcgen::CertificateParams::new(Vec::new())
        .context("describing the local certificate authority")?;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    // What a strict verifier (RFC 5280, OpenSSL's `x509_strict`, Python 3.13's default) asks of an
    // authority: the use of its key stated, and its Subject Key Identifier, which rcgen writes for
    // every authority and which each certificate it signs names as its Authority Key Identifier.
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params.distinguished_name.push(
        rcgen::DnType::CommonName,
        "permguard local development authority",
    );
    Ok(params)
}

/// Whether provisioning signs with the volume's local authority: it holds its key, or the volume
/// holds none of the certificates it makes, so it may make them all.
fn signs_its_own(volume: &Volume) -> bool {
    let tls = volume.tls();
    tls.join("ca.key").exists()
        || !["ca.pem", "server.pem"]
            .iter()
            .any(|file| tls.join(file).exists())
}

/// Writes `space`'s attestation for `identifier`, for client and server use: a space serves with
/// it as well as it calls with it, under its DNS name beside its URI SAN, which a caller of the
/// Peer API picks it by (`req1-iam-community.md` Who the server is, APIs).
fn prepare_attestation(
    volume: &Volume,
    space: &attestation::Space,
    identifier: &str,
) -> Result<()> {
    attest(
        volume,
        space.development,
        space.kind.as_str(),
        identifier,
        &[
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        ],
        &[development_name(space.kind)],
    )
}

/// The DNS name of a space's attestation in development: `localhost`, but the Audit and the
/// Inventory Plane's, which the Peer API serves beside the Control Plane's on one listener and
/// each space that serves there has its own name (APIs), `audit-plane.localhost` and
/// `inventory-plane.localhost`, loopback names (RFC 6761).
fn development_name(kind: permguard_core::identifier::Kind) -> &'static str {
    use permguard_core::identifier::Kind;
    match kind {
        Kind::AuditPlane => "audit-plane.localhost",
        Kind::InventoryPlane => "inventory-plane.localhost",
        _ => "localhost",
    }
}

/// Writes an attestation of `identifier`, its one URI SAN, beside the DNS names `names`, signed by
/// the local authority, to `files` below the volume, for the extended key `usages`, unless both
/// files are there.
fn attest(
    volume: &Volume,
    files: (&str, &str),
    common_name: &str,
    identifier: &str,
    usages: &[rcgen::ExtendedKeyUsagePurpose],
    names: &[&str],
) -> Result<()> {
    let (certificate_path, key_path) = attestation::development_files(volume.root(), files);
    if certificate_path.exists() && key_path.exists() {
        return Ok(());
    }
    let tls = volume.tls();
    let authority_key = rcgen::KeyPair::from_pem(
        &fs::read_to_string(tls.join("ca.key"))
            .with_context(|| format!("reading {}", tls.join("ca.key").display()))?,
    )
    .context("reading the local authority's key")?;
    let authority_params = authority_params()?;
    let issuer = rcgen::Issuer::from_params(&authority_params, &authority_key);
    let mut params =
        rcgen::CertificateParams::new(Vec::new()).context("describing the attestation")?;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, common_name);
    params.subject_alt_names = vec![rcgen::SanType::URI(
        rcgen::string::Ia5String::try_from(identifier).context("the development identifier")?,
    )];
    for name in names {
        params.subject_alt_names.push(rcgen::SanType::DnsName(
            rcgen::string::Ia5String::try_from(*name).context("a development DNS name")?,
        ));
    }
    params.extended_key_usages = usages.to_vec();
    names_its_issuer(&mut params);
    let key = rcgen::KeyPair::generate().context("generating the attestation key")?;
    let certificate = params
        .signed_by(&key, &issuer)
        .context("signing the attestation")?;
    write_public(&certificate_path, certificate.pem().as_bytes())?;
    write_private(&key_path, key.serialize_pem().as_bytes())?;
    info!(
        event.name = "provision.attestation",
        component = COMPONENT,
        path = %certificate_path.display(),
        identifier,
        "generated an attestation, signed by the local authority"
    );
    Ok(())
}

/// Issues the authority, its revocation list and the server certificate it signs.
fn issue(
    authority: &(PathBuf, PathBuf),
    server: &(PathBuf, PathBuf),
    revocations: &Path,
) -> Result<()> {
    let authority_params = authority_params()?;

    let authority_key = rcgen::KeyPair::generate().context("generating the authority key")?;
    let authority_certificate = authority_params
        .self_signed(&authority_key)
        .context("signing the authority certificate")?;
    let issuer = rcgen::Issuer::from_params(&authority_params, &authority_key);

    write_public(&authority.0, authority_certificate.pem().as_bytes())?;
    write_private(&authority.1, authority_key.serialize_pem().as_bytes())?;

    // The server certificate has to name both spellings of localhost, because a client that dials
    // 127.0.0.1 and one that dials `localhost` are checking different things.
    let mut server_params = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .context("describing the server certificate")?;
    server_params
        .subject_alt_names
        .push(rcgen::SanType::IpAddress(std::net::IpAddr::from([
            127, 0, 0, 1,
        ])));
    server_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "localhost");
    names_its_issuer(&mut server_params);
    let server_key = rcgen::KeyPair::generate().context("generating the server key")?;
    let server_certificate = server_params
        .signed_by(&server_key, &issuer)
        .context("signing the server certificate")?;

    write_public(&server.0, server_certificate.pem().as_bytes())?;
    write_private(&server.1, server_key.serialize_pem().as_bytes())?;

    write_public(revocations, &empty_revocation_list(&issuer)?)?;

    Ok(())
}

/// Makes a certificate the local authority signs one a strict verifier accepts (RFC 5280,
/// section 4.2.1): it says it is no authority and carries its own Subject Key Identifier, and it
/// names its issuer's key by the Authority Key Identifier, the issuer's Subject Key Identifier.
fn names_its_issuer(params: &mut rcgen::CertificateParams) {
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.use_authority_key_identifier_extension = true;
}

/// Issues a revocation list that revokes nothing.
///
/// The local authority's CRL, which the Authority Plane keeps beside it and reads at `/token`
/// (`req1-iam-community.md` What goes away): so revoking a development certificate can be tried
/// without an operator first having to learn how to produce a list by hand. A list that revokes
/// nothing and no list at all are opposite things — one means "checked, and this certificate is
/// fine", the other "not checked" — and only the first is worth being able to try locally.
///
/// The validity window is deliberately wide and is not a security property here: this material is
/// development material, replaced whenever the authority beside it is.
fn empty_revocation_list(issuer: &rcgen::Issuer<'_, &rcgen::KeyPair>) -> Result<Vec<u8>> {
    let params = rcgen::CertificateRevocationListParams {
        this_update: rcgen::date_time_ymd(2000, 1, 1),
        next_update: rcgen::date_time_ymd(9999, 1, 1),
        crl_number: rcgen::SerialNumber::from(1_u64),
        issuing_distribution_point: None,
        revoked_certs: Vec::new(),
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    };

    let list = params
        .signed_by(issuer)
        .context("signing the revocation list")?;

    Ok(list
        .pem()
        .context("writing the revocation list")?
        .into_bytes())
}

/// Creates a directory nobody else can enter.
fn create_directory(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("creating {}", path.display()))?;
    restrict(path, 0o700)
}

/// Writes material only this user may read: whole and flushed, through the storage library
/// (WP-1.11), and readable by its owner alone.
fn write_private(path: &Path, contents: &[u8]) -> Result<()> {
    write_whole(path, contents)?;
    restrict(path, 0o600)
}

/// Writes a certificate or a revocation list: public by definition, and still kept readable by the
/// volume's owner alone, as everything on a volume `production` verifies private (WP-2.2); the
/// server reads it as that owner.
fn write_public(path: &Path, contents: &[u8]) -> Result<()> {
    write_whole(path, contents)?;
    restrict(path, 0o600)
}

/// A flushed temporary renamed into place: a crash leaves the previous file or the new one.
fn write_whole(path: &Path, contents: &[u8]) -> Result<()> {
    let (parent, name) = path
        .parent()
        .zip(path.file_name().and_then(|name| name.to_str()))
        .ok_or_else(|| anyhow::anyhow!("{} names no file", path.display()))?;
    let dir = permguard_host::storage::Dir::create_root(parent)
        .with_context(|| format!("opening {}", parent.display()))?;
    permguard_host::storage::write::replace_bytes(&dir, name, contents)
        .with_context(|| format!("writing {}", path.display()))
}

/// Makes `path` its owner's alone on every platform (`req1-iam-community.md` The key is the
/// identity, SEC-015): `mode` on Unix; on Windows, which has no mode, a protected access list
/// granting the current user alone, which a directory hands down to everything it holds
/// (`permguard-owner-only`).
fn restrict(path: &Path, mode: u32) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        fs::set_permissions(path, fs::Permissions::from_mode(mode))
            .with_context(|| format!("restricting {}", path.display()))?;
    }
    #[cfg(not(unix))]
    let _ = mode;
    permguard_owner_only::restrict_to_owner(path)
        .with_context(|| format!("restricting {} to its owner", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_is_two_characters_per_byte() {
        assert_eq!(hex(&[0x00, 0x0f, 0xff]), "000fff");
        assert_eq!(hex(&[0_u8; SECRET_BYTES]).len(), SECRET_BYTES * 2);
    }
}
