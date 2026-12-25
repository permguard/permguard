// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A workload's own credential: the credential the Host, and each space it runs, proves who it is
//! with, at the Authority Plane's `/token` and on mutual-TLS listeners (target).
//!
//! It is infrastructure configuration, the process's own credential, never governance: the
//! Identity Sources that vouch for workloads live in the Authority Plane's state (`permguard
//! authority identity-sources`). Two sources, one at a time:
//!
//! ```yaml
//! credential:                     # files: the certificate whose URI SAN is the identifier
//!   cert: /etc/permguard/credentials/host.pem
//!   key: /etc/permguard/credentials/host.key
//!   chain: /etc/permguard/credentials/chain.pem
//! dataPlane:
//!   credential:                   # or the one X.509-SVID the SPIFFE Workload API gives the space
//!     spiffe:
//!       socket: unix:///run/spire/sockets/agent.sock
//!       id: spiffe://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01
//! ```
//!
//! A relative path resolves against `working_dir`, as every file the configuration names
//! ([`Config::resolve`](crate::Config::resolve)).
//!
//! The private key is a file mounted `0600`, or a key the Host's key custody holds, so it is never
//! a file (`req1-iam-community.md` The key is the identity): `key` then names it as the custody's
//! reference, the one its key rings keep, behind the custody's name.
//!
//! ```yaml
//! credential:
//!   cert: /etc/permguard/credentials/host.pem
//!   key: pkcs11:credential:9h6Z6GSYVx2LF6L1AsnH9iHhVVLIvFIuxof-18TMA4I   # the token's label
//! dataPlane:
//!   credential:
//!     cert: /etc/permguard/credentials/data-plane.pem
//!     key: kms:pg-credential-4f1c…                                         # the KMS key's name
//! ```

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Result, bail};
use serde::Deserialize;

/// The longest SPIFFE ID, in bytes (SPIFFE ID standard, section 2.3).
const SPIFFE_ID_MAX_BYTES: usize = 2048;

/// The longest SPIFFE trust domain, in bytes (SPIFFE ID standard, section 2.1).
const TRUST_DOMAIN_MAX_BYTES: usize = 255;

/// The settings that state one credential: the Host's, or one space's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialKeys {
    pub cert: &'static str,
    pub key: &'static str,
    pub chain: &'static str,
    pub spiffe_socket: &'static str,
    pub spiffe_id: &'static str,
}

impl CredentialKeys {
    /// Every key, in the order a configuration writes them.
    pub const fn settings(self) -> [&'static str; 5] {
        [
            self.cert,
            self.key,
            self.chain,
            self.spiffe_socket,
            self.spiffe_id,
        ]
    }
}

/// The custody a held credential key is named in: the PKCS#11 token or the KMS the Host's key
/// rings use (`keys.pkcs11`, `keys.kms`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyCustodian {
    Pkcs11,
    Kms,
}

impl KeyCustodian {
    /// The custody's name, as `key` writes it before the reference.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pkcs11 => "pkcs11",
            Self::Kms => "kms",
        }
    }
}

/// Where a credential's private key is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialKey {
    /// A PEM file, mounted owner-only.
    File(PathBuf),
    /// A key the Host's custody holds, named by the reference that custody keeps for a ring's key:
    /// the token's label `credential:<thumbprint>`, the KMS key's name `pg-credential-<random>`.
    Held {
        custody: KeyCustodian,
        reference: String,
    },
}

/// Whether `value` names a key the Host's custody holds, `pkcs11:<label>` or `kms:<name>`, rather
/// than a file.
pub fn is_held_reference(value: &str) -> bool {
    matches!(CredentialKey::parse(value), Ok(CredentialKey::Held { .. }))
}

impl CredentialKey {
    /// The key `value` names: `pkcs11:<label>` or `kms:<name>` for a held key, a path otherwise.
    fn parse(value: &str) -> Result<Self, String> {
        for custody in [KeyCustodian::Pkcs11, KeyCustodian::Kms] {
            if let Some(reference) = value
                .strip_prefix(custody.as_str())
                .and_then(|rest| rest.strip_prefix(':'))
            {
                if reference.trim().is_empty() {
                    return Err(format!(
                        "`{value}` names the `{}` custody and no key in it",
                        custody.as_str()
                    ));
                }
                return Ok(Self::Held {
                    custody,
                    reference: reference.trim().to_owned(),
                });
            }
        }
        Ok(Self::File(PathBuf::from(value)))
    }

    /// The key file, when the key is one.
    pub fn file(&self) -> Option<&PathBuf> {
        match self {
            Self::File(path) => Some(path),
            Self::Held { .. } => None,
        }
    }
}

impl std::fmt::Display for CredentialKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(path) => write!(f, "{}", path.display()),
            Self::Held { custody, reference } => write!(f, "{}:{reference}", custody.as_str()),
        }
    }
}

/// Where a workload's credential comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credential {
    /// An X.509 certificate whose URI SAN is the workload's identifier, its private key, and the
    /// chain sent with it, read at start and again when they change.
    Files {
        cert: PathBuf,
        key: CredentialKey,
        chain: Option<PathBuf>,
    },
    /// The one X.509-SVID whose SPIFFE ID is `id`, from the Workload API at `socket`.
    Spiffe { socket: String, id: String },
}

impl Credential {
    /// The credential `keys` state, each read through `setting`; `None` when none is stated.
    /// A refusal names the settings.
    pub fn stated<'a>(
        keys: CredentialKeys,
        setting: impl Fn(&str) -> Option<&'a str>,
    ) -> Result<Option<Self>> {
        let value = |key: &str| setting(key).map(str::trim).filter(|text| !text.is_empty());
        Self::from_parts(
            [
                value(keys.cert),
                value(keys.key),
                value(keys.chain),
                value(keys.spiffe_socket),
                value(keys.spiffe_id),
            ],
            keys.settings(),
        )
    }

    /// The credential of `parts` (certificate, key, chain, socket, SPIFFE ID), each refused by
    /// the name in `names` at the same place.
    fn from_parts(parts: [Option<&str>; 5], names: [&str; 5]) -> Result<Option<Self>> {
        let [cert, key, chain, socket, id] = parts;
        let [cert_name, key_name, chain_name, socket_name, id_name] = names;
        let files = cert.is_some() || key.is_some() || chain.is_some();
        let spiffe = socket.is_some() || id.is_some();
        if files && spiffe {
            bail!(
                "{cert_name}, {key_name} and {chain_name} name files, and {socket_name} and \
                 {id_name} the SPIFFE Workload API: a credential comes from one of the two"
            );
        }
        if spiffe {
            let (Some(socket), Some(id)) = (socket, id) else {
                bail!(
                    "{socket_name} and {id_name} go together: the Workload API may give a Host \
                     several SVIDs, and each space names the one it takes"
                );
            };
            check_workload_socket(socket).map_err(|why| anyhow::anyhow!("{socket_name}: {why}"))?;
            check_spiffe_id(id).map_err(|why| anyhow::anyhow!("{id_name}: {why}"))?;
            return Ok(Some(Self::Spiffe {
                socket: socket.to_owned(),
                id: id.to_owned(),
            }));
        }
        if !files {
            return Ok(None);
        }
        let (Some(cert), Some(key)) = (cert, key) else {
            bail!(
                "{cert_name} and {key_name} go together: the certificate is proved by its private \
                 key, at `/token` and on every mutual-TLS connection"
            );
        };
        Ok(Some(Self::Files {
            cert: PathBuf::from(cert),
            key: CredentialKey::parse(key).map_err(|why| anyhow::anyhow!("{key_name}: {why}"))?,
            chain: chain.map(PathBuf::from),
        }))
    }
}

/// A `credential` block as the configuration file writes it.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CredentialSection {
    #[serde(default)]
    cert: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    chain: Option<String>,
    #[serde(default)]
    spiffe: Option<SpiffeSection>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct SpiffeSection {
    #[serde(default)]
    socket: Option<String>,
    #[serde(default)]
    id: Option<String>,
}

impl CredentialSection {
    /// What the block states, as the settings `keys` name.
    pub(crate) fn settings(&self, keys: CredentialKeys) -> Vec<(String, String)> {
        let spiffe = self.spiffe.clone().unwrap_or_default();
        [
            (keys.cert, self.cert.clone()),
            (keys.key, self.key.clone()),
            (keys.chain, self.chain.clone()),
            (keys.spiffe_socket, spiffe.socket),
            (keys.spiffe_id, spiffe.id),
        ]
        .into_iter()
        .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value)))
        .collect()
    }

    /// The credential the block states, read whole from the file; a refusal names `block`'s
    /// members.
    pub(crate) fn credential(&self, block: &str) -> Result<Option<Credential>> {
        let spiffe = self.spiffe.clone().unwrap_or_default();
        let names = [
            format!("`{block}.cert`"),
            format!("`{block}.key`"),
            format!("`{block}.chain`"),
            format!("`{block}.spiffe.socket`"),
            format!("`{block}.spiffe.id`"),
        ];
        let trimmed = |value: &Option<String>| {
            value
                .as_deref()
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .map(str::to_owned)
        };
        let parts = [
            trimmed(&self.cert),
            trimmed(&self.key),
            trimmed(&self.chain),
            trimmed(&spiffe.socket),
            trimmed(&spiffe.id),
        ];
        Credential::from_parts(
            parts.each_ref().map(Option::as_deref),
            names.each_ref().map(String::as_str),
        )
    }
}

/// Checks the address of the SPIFFE Workload API: `unix://` and an absolute path, or `tcp://` and
/// an IP address with its port (SPIFFE Workload Endpoint, section 4).
pub fn check_workload_socket(socket: &str) -> Result<(), String> {
    if let Some(path) = socket.strip_prefix("unix://") {
        if path.starts_with('/') && path.len() > 1 {
            return Ok(());
        }
        return Err(format!(
            "`{socket}` names no absolute path: `unix:///run/spire/sockets/agent.sock`"
        ));
    }
    if let Some(address) = socket.strip_prefix("tcp://") {
        return address.parse::<SocketAddr>().map(|_| ()).map_err(|_| {
            format!("`{socket}` is not an IP address and a port: `tcp://10.0.0.5:8081`")
        });
    }
    Err(format!(
        "`{socket}` is not the address of a Workload API: `unix://` and an absolute path, or \
         `tcp://` and an IP address with its port"
    ))
}

/// Checks a SPIFFE ID as the SPIFFE ID standard writes one, with the path a workload's always
/// has: `spiffe://` and a trust domain of `[a-z0-9.-_]`, then segments of `[A-Za-z0-9.-_]`, none
/// empty, `.` or `..`, no trailing `/`, no query or fragment, at most 2048 bytes.
pub fn check_spiffe_id(id: &str) -> Result<(), String> {
    if id.len() > SPIFFE_ID_MAX_BYTES {
        return Err(format!(
            "a SPIFFE ID holds at most {SPIFFE_ID_MAX_BYTES} bytes"
        ));
    }
    let Some(rest) = id.strip_prefix("spiffe://") else {
        return Err(format!(
            "`{id}` is not a SPIFFE ID: `spiffe://<trust domain>/<path>`"
        ));
    };
    let (trust_domain, path) = rest.split_once('/').unwrap_or((rest, ""));
    if trust_domain.is_empty()
        || trust_domain.len() > TRUST_DOMAIN_MAX_BYTES
        || !trust_domain.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b".-_".contains(&byte)
        })
    {
        return Err(format!(
            "`{id}` has no valid trust domain: lower-case letters, digits, `.`, `-` and `_`"
        ));
    }
    if path.is_empty() {
        return Err(format!(
            "`{id}` names a trust domain, not a workload: a workload's SPIFFE ID has a path"
        ));
    }
    for segment in path.split('/') {
        let valid = !segment.is_empty()
            && segment != "."
            && segment != ".."
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte));
        if !valid {
            return Err(format!(
                "`{id}` has a path segment that is empty, `.`, `..` or holds a character other \
                 than letters, digits, `.`, `-` and `_`"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    const KEYS: CredentialKeys = CredentialKeys {
        cert: "CERT",
        key: "KEY",
        chain: "CHAIN",
        spiffe_socket: "SOCKET",
        spiffe_id: "ID",
    };

    fn stated(pairs: &[(&str, &str)]) -> Result<Option<Credential>> {
        Credential::stated(KEYS, |key| {
            pairs
                .iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| *value)
        })
    }

    fn refusal(pairs: &[(&str, &str)]) -> String {
        format!("{:#}", stated(pairs).expect_err("refused"))
    }

    #[test]
    fn nothing_stated_is_no_credential() {
        assert_eq!(stated(&[]).expect("read"), None);
        assert_eq!(stated(&[("CERT", "  ")]).expect("read"), None);
    }

    #[test]
    fn files_are_a_certificate_and_its_key_with_an_optional_chain() {
        assert_eq!(
            stated(&[("CERT", "host.pem"), ("KEY", "host.key")]).expect("read"),
            Some(Credential::Files {
                cert: PathBuf::from("host.pem"),
                key: CredentialKey::File(PathBuf::from("host.key")),
                chain: None,
            })
        );
        assert_eq!(
            stated(&[("CERT", "a.pem"), ("KEY", "a.key"), ("CHAIN", "chain.pem")]).expect("read"),
            Some(Credential::Files {
                cert: PathBuf::from("a.pem"),
                key: CredentialKey::File(PathBuf::from("a.key")),
                chain: Some(PathBuf::from("chain.pem")),
            })
        );
    }

    /// A key the Host's custody holds is named by its custody and the reference the custody keeps,
    /// never read as a file (`req1-iam-community.md` The key is the identity).
    #[test]
    fn a_held_key_is_named_by_its_custody_and_its_reference() {
        assert_eq!(
            stated(&[("CERT", "a.pem"), ("KEY", "pkcs11:credential:9h6Z")]).expect("read"),
            Some(Credential::Files {
                cert: PathBuf::from("a.pem"),
                key: CredentialKey::Held {
                    custody: KeyCustodian::Pkcs11,
                    reference: "credential:9h6Z".to_owned(),
                },
                chain: None,
            })
        );
        let held = CredentialKey::parse("kms:pg-credential-4f1c").expect("a held key");
        assert_eq!(held.to_string(), "kms:pg-credential-4f1c");
        assert_eq!(held.file(), None);
        assert!(refusal(&[("CERT", "a.pem"), ("KEY", "pkcs11: ")]).starts_with("KEY: "));
        assert_eq!(
            CredentialKey::parse("/etc/permguard/a.key").expect("a file"),
            CredentialKey::File(PathBuf::from("/etc/permguard/a.key"))
        );
    }

    #[test]
    fn a_certificate_without_its_key_or_a_chain_alone_is_refused_by_name() {
        for pairs in [
            &[("CERT", "a.pem")][..],
            &[("KEY", "a.key")][..],
            &[("CHAIN", "chain.pem")][..],
        ] {
            let said = refusal(pairs);
            assert!(said.contains("CERT and KEY go together"), "{said}");
        }
    }

    #[test]
    fn an_svid_names_its_socket_and_its_spiffe_id() {
        assert_eq!(
            stated(&[
                ("SOCKET", "unix:///run/spire/sockets/agent.sock"),
                (
                    "ID",
                    "spiffe://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01"
                ),
            ])
            .expect("read"),
            Some(Credential::Spiffe {
                socket: "unix:///run/spire/sockets/agent.sock".to_owned(),
                id: "spiffe://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01"
                    .to_owned(),
            })
        );
        assert!(
            stated(&[
                ("SOCKET", "tcp://127.0.0.1:8081"),
                ("ID", "spiffe://acme.com/ns/checkout/sa/checkout"),
            ])
            .expect("read")
            .is_some()
        );
        assert!(refusal(&[("SOCKET", "unix:///agent.sock")]).contains("SOCKET and ID go together"));
        assert!(refusal(&[("ID", "spiffe://acme.com/a")]).contains("SOCKET and ID go together"));
    }

    #[test]
    fn files_and_an_svid_together_are_refused() {
        let said = refusal(&[
            ("CERT", "a.pem"),
            ("KEY", "a.key"),
            ("SOCKET", "unix:///agent.sock"),
            ("ID", "spiffe://acme.com/a"),
        ]);
        assert!(said.contains("one of the two"), "{said}");
    }

    #[test]
    fn a_socket_that_is_no_workload_api_address_is_refused_by_name() {
        for socket in [
            "/run/spire/sockets/agent.sock",
            "unix://relative.sock",
            "unix://",
            "tcp://spire.internal:8081",
            "tcp://127.0.0.1",
            "npipe:agent",
        ] {
            let said = refusal(&[("SOCKET", socket), ("ID", "spiffe://acme.com/a")]);
            assert!(said.starts_with("SOCKET: "), "{socket}: {said}");
        }
    }

    #[test]
    fn a_spiffe_id_outside_the_standard_is_refused_by_name() {
        for id in [
            "acme.com/a",
            "spiffe://",
            "spiffe://acme.com",
            "spiffe://acme.com/",
            "spiffe://ACME.com/a",
            "spiffe://acme.com/a/",
            "spiffe://acme.com//a",
            "spiffe://acme.com/./a",
            "spiffe://acme.com/../a",
            "spiffe://acme.com/a?x=1",
            "spiffe://acme.com/a#f",
            "spiffe://acme.com:8443/a",
        ] {
            let said = refusal(&[("SOCKET", "unix:///agent.sock"), ("ID", id)]);
            assert!(said.starts_with("ID: "), "{id}: {said}");
        }
        let long = format!("spiffe://acme.com/{}", "a".repeat(SPIFFE_ID_MAX_BYTES));
        assert!(refusal(&[("SOCKET", "unix:///agent.sock"), ("ID", &long)]).contains("2048"));
    }

    #[test]
    fn a_file_block_refuses_by_the_members_it_writes() {
        let section: CredentialSection = serde_norway::from_str("cert: a.pem\n").expect("a block");
        let said = format!(
            "{:#}",
            section
                .credential("platformPlane.credential")
                .expect_err("no key")
        );
        assert!(
            said.contains("`platformPlane.credential.cert` and `platformPlane.credential.key`"),
            "{said}"
        );
        assert!(
            serde_norway::from_str::<CredentialSection>("authorities: []\n").is_err(),
            "a block holds only the workload's own credential"
        );
        assert_eq!(
            section.settings(KEYS),
            vec![("CERT".to_owned(), "a.pem".to_owned())]
        );
    }
}
