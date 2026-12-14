// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Who the Host and each Plane it runs are: the one URI SAN of the certificate of their own
//! attestation (`req1-iam-community.md` Run a Plane with its attestation). It is what a token's
//! `aud` must name for a listener to admit it, and, for the Authority Plane, everything it governs.
//!
//! | Space           | Attestation               | In development, with none configured                      |
//! | --------------- | ------------------------- | --------------------------------------------------------- |
//! | Host            | `attestation`             | `tls/host.pem`, `permguard://localhost/global/local/host/<host_id>` |
//! | Authority Plane | `authorityPlane.attestation` | `tls/authority-plane.pem`, `…/local/authority-plane`   |
//! | Control Plane   | `controlPlane.attestation`   | `tls/control-plane.pem`, `…/local/control-plane/local` |
//! | Data Plane      | `dataPlane.attestation`      | `tls/data-plane.pem`, `…/local/data-plane/local`       |
//!
//! The development attestation is written by provisioning (`permguard-std` `provision.rs`), signed
//! by the volume's local authority, only under `autogenerate` and only when none is configured.
//!
//! Beside the development Authority Plane, the same authority attests two people
//! (`req1-iam-community.md` What goes away), [`DEVELOPMENT_PEOPLE`]: identities, never spaces, so
//! their certificates authenticate a client only.
//!
//! | Person        | In development                                                                                  |
//! | ------------- | ----------------------------------------------------------------------------------------------- |
//! | Administrator | `tls/administrator.pem`, `…/local/authority-plane/tenants/administration/identity/administrator` |
//! | Developer     | `tls/developer.pem`, `…/local/authority-plane/tenants/application/identity/developer`            |

use std::path::{Path, PathBuf};

use permguard_core::Config;
use permguard_core::attestation::{Attestation, AttestationKeys};
use permguard_core::identifier::{Identifier, Kind};
use permguard_core::planes::settings::{
    AUTHORITY_ATTESTATION, CONTROL_ATTESTATION, DATA_ATTESTATION,
};
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};

/// A space's attestation warned of before it expires, a third of its validity left: recorded in
/// the Host's trail (`req1-iam-community.md` Run a Plane with its attestation, near expiry).
pub const AUDIT_ATTESTATION_EXPIRING: &str = "host.attestation_expiring";
/// A space's attestation past its `notAfter`: no new token is asked with it, and the space stops
/// once its last token has expired.
pub const AUDIT_ATTESTATION_EXPIRED: &str = "host.attestation_expired";

/// The trust domain, partition and region of every identifier provisioning gives in development.
pub const DEVELOPMENT_PREFIX: &str = "permguard://localhost/global/local";

/// One space whose identifier its attestation gives: the Host's, or a Plane's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Space {
    /// What it is, as a message names it.
    pub what: &'static str,
    /// The section of the configuration its attestation is stated in.
    pub section: &'static str,
    /// The settings of that attestation.
    pub keys: AttestationKeys,
    /// The kind its identifier is of.
    pub kind: Kind,
    /// Where provisioning writes its attestation in development, below the working directory: the
    /// certificate and the key.
    pub development: (&'static str, &'static str),
    /// Its identifier in development; `None` for the Host, whose name is its `host_id`.
    pub development_identifier: Option<&'static str>,
}

/// The Host's own space.
pub const HOST: Space = Space {
    what: "the Host",
    section: "attestation",
    keys: permguard_core::config::HOST_ATTESTATION,
    kind: Kind::Host,
    development: ("tls/host.pem", "tls/host.key"),
    development_identifier: None,
};

/// The Authority Plane's space.
pub const AUTHORITY_PLANE: Space = Space {
    what: "the Authority Plane",
    section: "authorityPlane.attestation",
    keys: AUTHORITY_ATTESTATION,
    kind: Kind::AuthorityPlane,
    development: ("tls/authority-plane.pem", "tls/authority-plane.key"),
    development_identifier: Some("permguard://localhost/global/local/authority-plane"),
};

/// The Control Plane's space.
pub const CONTROL_PLANE: Space = Space {
    what: "the Control Plane",
    section: "controlPlane.attestation",
    keys: CONTROL_ATTESTATION,
    kind: Kind::ControlPlane,
    development: ("tls/control-plane.pem", "tls/control-plane.key"),
    development_identifier: Some("permguard://localhost/global/local/control-plane/local"),
};

/// The Data Plane's space.
pub const DATA_PLANE: Space = Space {
    what: "the Data Plane",
    section: "dataPlane.attestation",
    keys: DATA_ATTESTATION,
    kind: Kind::DataPlane,
    development: ("tls/data-plane.pem", "tls/data-plane.key"),
    development_identifier: Some("permguard://localhost/global/local/data-plane/local"),
};

/// A person the local authority attests beside the development Authority Plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Person {
    /// Where provisioning writes its attestation, below the working directory: the certificate and
    /// the key.
    pub development: (&'static str, &'static str),
    /// Its identifier: an identity of a tenant of the development Authority Plane.
    pub identifier: &'static str,
}

/// The two people of development: the administrator of `administration`, given at the Authority
/// Plane's first start what `authority rights bootstrap` gives, then the developer of
/// `application`, given every zone role of its tenant.
pub const DEVELOPMENT_PEOPLE: [Person; 2] = [
    Person {
        development: ("tls/administrator.pem", "tls/administrator.key"),
        identifier: "permguard://localhost/global/local/authority-plane/tenants/administration/identity/administrator",
    },
    Person {
        development: ("tls/developer.pem", "tls/developer.key"),
        identifier: "permguard://localhost/global/local/authority-plane/tenants/application/identity/developer",
    },
];

impl Space {
    /// The space of the Plane `plane` (`authority`, `control`, `data`); `None` for another, which
    /// this release gives no identifier.
    pub fn of_plane(plane: &str) -> Option<Self> {
        match plane {
            "authority" => Some(AUTHORITY_PLANE),
            "control" => Some(CONTROL_PLANE),
            "data" => Some(DATA_PLANE),
            _ => None,
        }
    }
}

/// The identifier of `space`: the one URI SAN of its attestation's certificate, of its kind and
/// with no tenant. Without an attestation, under `autogenerate`, the one provisioning wrote; else
/// refused, naming the setting. An SVID is refused too: its identifier is what an authority's
/// mapping gives it, which this release does not read.
pub fn own_identifier(config: &Config, space: &Space) -> Result<Identifier, String> {
    let certificate = match Attestation::stated(space.keys, |key| config.setting(key))
        .map_err(|error| format!("{error:#}"))?
    {
        Some(Attestation::Files { cert, .. }) => config.resolve(&cert),
        Some(Attestation::Spiffe { .. }) => {
            return Err(format!(
                "{}'s attestation is an SVID: its identifier is what an authority's mapping gives \
                 it, which this release does not read; give it a certificate ({}.cert and .key)",
                space.what, space.section
            ));
        }
        None if config.autogenerate() => config.working_dir().join(space.development.0),
        None => {
            return Err(format!(
                "{} has no attestation: give it a certificate whose one URI SAN is its \
                 identifier, of the kind `{}` ({}.cert and .key)",
                space.what,
                space.kind.as_str(),
                space.section
            ));
        }
    };
    let identifier = identifier_of(&certificate)?;
    if identifier.kind() != space.kind || identifier.tenant().is_some() {
        return Err(format!(
            "{}: its URI SAN `{identifier}` is not the identifier of {}",
            certificate.display(),
            space.what
        ));
    }
    Ok(identifier)
}

/// [`own_identifier`] of a space that has an attestation, configured or, under `autogenerate`,
/// written by provisioning; `None` for one that has none, which answers as no identifier.
pub fn attested_identifier(config: &Config, space: &Space) -> Result<Option<Identifier>, String> {
    let configured = Attestation::stated(space.keys, |key| config.setting(key))
        .map_err(|error| format!("{error:#}"))?
        .is_some();
    let provisioned = config.autogenerate()
        && development_files(config.working_dir(), space.development)
            .0
            .exists();
    if configured || provisioned {
        own_identifier(config, space).map(Some)
    } else {
        Ok(None)
    }
}

/// Where `space`'s attestation certificate is: the configured one, or, under `autogenerate`, the
/// one provisioning wrote; `None` for a space without one, or whose attestation is an SVID, which
/// its Host reads from the Workload API.
pub fn certificate_of(config: &Config, space: &Space) -> Result<Option<PathBuf>, String> {
    match Attestation::stated(space.keys, |key| config.setting(key))
        .map_err(|error| format!("{error:#}"))?
    {
        Some(Attestation::Files { cert, .. }) => Ok(Some(config.resolve(&cert))),
        Some(Attestation::Spiffe { .. }) => Ok(None),
        None => {
            let provisioned = development_files(config.working_dir(), space.development).0;
            Ok((config.autogenerate() && provisioned.exists()).then_some(provisioned))
        }
    }
}

/// When the certificate at `path` starts and stops being valid, in seconds since the epoch.
pub fn validity_of(path: &Path) -> Result<(u64, u64), String> {
    let der = certificate_der(path)?;
    let (_, certificate) = X509Certificate::from_der(&der)
        .map_err(|error| format!("{}: the certificate does not read: {error}", path.display()))?;
    let seconds = |time: &x509_parser::time::ASN1Time| u64::try_from(time.timestamp()).unwrap_or(0);
    Ok((
        seconds(&certificate.validity().not_before),
        seconds(&certificate.validity().not_after),
    ))
}

/// The first certificate of the PEM file at `path`, in DER.
fn certificate_der(path: &Path) -> Result<Vec<u8>, String> {
    let pem = std::fs::read_to_string(path)
        .map_err(|error| format!("reading {}: {error}", path.display()))?;
    let block = x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes())
        .next()
        .ok_or_else(|| format!("{}: the PEM holds no certificate", path.display()))?
        .map_err(|error| format!("{}: the PEM does not read: {error}", path.display()))?;
    if block.label != "CERTIFICATE" {
        return Err(format!(
            "{}: a `{}` block where a certificate is expected",
            path.display(),
            block.label
        ));
    }
    Ok(block.contents)
}

/// Where a development attestation is, below `working_dir`: the certificate and the key a
/// space's or a person's `development` names.
pub fn development_files(
    working_dir: &Path,
    (certificate, key): (&str, &str),
) -> (PathBuf, PathBuf) {
    (working_dir.join(certificate), working_dir.join(key))
}

/// The identifier the certificate at `path` names: its one URI SAN, in canonical form.
pub fn identifier_of(path: &Path) -> Result<Identifier, String> {
    let der = certificate_der(path)?;
    let (_, certificate) = X509Certificate::from_der(&der)
        .map_err(|error| format!("{}: the certificate does not read: {error}", path.display()))?;
    let uris: Vec<&str> = certificate
        .subject_alternative_name()
        .map_err(|error| {
            format!(
                "{}: the subject alternative names do not read: {error}",
                path.display()
            )
        })?
        .map(|extension| {
            extension
                .value
                .general_names
                .iter()
                .filter_map(|name| match name {
                    GeneralName::URI(uri) => Some(*uri),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    let [uri] = uris.as_slice() else {
        return Err(format!(
            "{}: the certificate holds {} URI SANs: an attestation holds exactly one, the \
             workload's identifier",
            path.display(),
            uris.len()
        ));
    };
    Identifier::parse(uri).map_err(|error| format!("{}: its URI SAN {error}", path.display()))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    /// A scratch directory of its own for `tag`.
    fn scratch(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("pg-host-attestation-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    fn certificate(dir: &Path, sans: &[&str]) -> PathBuf {
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("params");
        params.subject_alt_names = sans
            .iter()
            .map(|uri| {
                rcgen::SanType::URI(rcgen::string::Ia5String::try_from(*uri).expect("a URI"))
            })
            .collect();
        let key = rcgen::KeyPair::generate().expect("a key");
        let pem = params.self_signed(&key).expect("signed").pem();
        let path = dir.join(format!("{}.pem", sans.len()));
        std::fs::write(&path, pem).expect("written");
        path
    }

    fn config_with(keys: AttestationKeys, cert: &Path) -> Config {
        Config::from_layers(
            permguard_core::BuildSettings::new("0.0.0-test", "2026", "Test Holder"),
            keys.settings().to_vec(),
            permguard_core::config::Layers {
                file: vec![
                    (keys.cert.to_owned(), cert.display().to_string()),
                    (keys.key.to_owned(), cert.display().to_string()),
                ]
                .into_iter()
                .collect(),
                ..Default::default()
            },
        )
        .expect("the test configuration builds")
    }

    #[test]
    fn an_attestation_names_exactly_one_identifier() {
        let dir = scratch("one");
        let one = certificate(
            &dir,
            &["permguard://acme.com/global/eu-west-1/control-plane/billing"],
        );
        assert_eq!(
            identifier_of(&one).expect("one").to_string(),
            "permguard://acme.com/global/eu-west-1/control-plane/billing"
        );
        for sans in [
            vec![],
            vec![
                "permguard://acme.com/global/eu-west-1/control-plane/billing",
                "permguard://acme.com/global/eu-west-1/control-plane/payments",
            ],
        ] {
            let path = certificate(&dir, &sans);
            assert!(identifier_of(&path).is_err(), "{sans:?}");
        }
        let foreign = scratch("foreign");
        let path = certificate(&foreign, &["spiffe://acme.com/ns/billing"]);
        assert!(identifier_of(&path).is_err(), "a SPIFFE ID");
    }

    /// Each person of development is an identity of its tenant under the development Authority
    /// Plane, in canonical form: the administrator's tenant `administration`, the developer's
    /// `application`.
    #[test]
    fn the_development_people_are_identities_of_the_development_authority_plane() {
        let authority_plane = AUTHORITY_PLANE
            .development_identifier
            .expect("the Authority Plane's development identifier");
        let tenants: Vec<String> = DEVELOPMENT_PEOPLE
            .iter()
            .map(|person| {
                let identifier = Identifier::parse(person.identifier).expect("canonical");
                assert_eq!(identifier.to_string(), person.identifier);
                assert_eq!(identifier.kind(), Kind::AuthorityPlane, "{identifier}");
                assert_eq!(
                    identifier.principal(),
                    Some(permguard_core::identifier::Principal::Identity),
                    "{identifier}"
                );
                assert!(
                    person
                        .identifier
                        .starts_with(&format!("{authority_plane}/tenants/")),
                    "{identifier}"
                );
                identifier.tenant().expect("a person's tenant").to_string()
            })
            .collect();
        assert_eq!(tenants, ["administration", "application"]);
    }

    #[test]
    fn a_space_takes_only_an_identifier_of_its_kind() {
        let dir = scratch("kind");
        let path = certificate(
            &dir,
            &["permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01"],
        );
        let refused = own_identifier(&config_with(CONTROL_ATTESTATION, &path), &CONTROL_PLANE)
            .expect_err("another kind");
        assert!(
            refused.contains("not the identifier of the Control Plane"),
            "{refused}"
        );
        assert_eq!(
            own_identifier(&config_with(DATA_ATTESTATION, &path), &DATA_PLANE)
                .expect("its own kind")
                .to_string(),
            "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-01"
        );
    }
}
