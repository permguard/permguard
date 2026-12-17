// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a build needs to know to serve over TLS, and to demand a certificate back.
//!
//! Types only: reading a file, parsing a certificate and building a server configuration all belong
//! to whoever implements a surface. What belongs here is the shape of the answer, so a surface and
//! the configuration that drives it agree on it without either depending on a TLS implementation.
//!
//! # Why the default is 1.3
//!
//! TLS 1.2 is not broken, but its long tail is: renegotiation, CBC constructions, static RSA key
//! exchange, and a cipher-suite negotiation with room to go wrong. 1.3 removed all of it. A product
//! whose whole subject is continuity of authority should not ship a default whose weakest allowed
//! configuration is a decade old — so 1.2 is available and has to be asked for by name.
//!
//! # Why reloading lives on the material
//!
//! It is a property of *this* material rather than of the process: how often these files are
//! re-read. Carrying it here means a listener needs no extra argument to honour it, and a build that
//! assembles its own settings cannot forget to.
//!
//! # What a client certificate is for
//!
//! Only to prove a key (`req1-iam-community.md` Transport): a listener with `client_auth:
//! attestation` checks that the client signs with the certificate's key and that the certificate is
//! within its dates, and names no authority. Who the client is, and what it may do, is in its token.

use std::fmt;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::Duration;

use anyhow::{Result, bail};

/// The lowest protocol version a listener will accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum TlsVersion {
    /// Accepted, and only when a deployment names it.
    V1_2,
    /// The default.
    #[default]
    V1_3,
}

impl TlsVersion {
    /// Returns the name this version is written as.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::V1_2 => "1.2",
            Self::V1_3 => "1.3",
        }
    }

    /// Every version a configuration may name.
    pub const ALL: [Self; 2] = [Self::V1_2, Self::V1_3];
}

impl FromStr for TlsVersion {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.trim().trim_start_matches(['v', 'V']) {
            "1.2" | "1_2" | "12" => Ok(Self::V1_2),
            "1.3" | "1_3" | "13" => Ok(Self::V1_3),
            other => bail!(
                "`{other}` is not a TLS version: expected one of {}",
                Self::ALL.map(|version| version.as_str()).join(", ")
            ),
        }
    }
}

impl fmt::Display for TlsVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Everything a listener needs to serve over TLS.
///
/// `client_auth` is what turns TLS into mTLS (`req1-iam-community.md` Configure a listener):
/// `attestation` demands a client certificate and checks that the client holds its key and that
/// it is within its dates, with no authority. Who the caller is and what it may do is in its token,
/// whose chain the Authority Plane checked at `/token`: a listener names no client authority, no
/// list of who it answers and no revocation list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsSettings {
    certificate: PathBuf,
    key: PathBuf,
    /// Whether a client certificate is demanded of every connection.
    client_auth: ClientAuth,
    min_version: TlsVersion,
    reload: Option<Duration>,
}

/// How a listener treats a client's certificate (`req1-iam-community.md` Configure a listener,
/// Token profiles).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ClientAuth {
    /// TLS: no client certificate is asked; a key is proved by a DPoP proof. The default.
    #[default]
    None,
    /// mTLS: a client certificate is required, its handshake signature and dates checked with no
    /// authority; no session is resumed and no early data taken, so every connection proves the
    /// key in a full handshake.
    Attestation,
}

impl ClientAuth {
    /// The word a configuration spells.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Attestation => "attestation",
        }
    }
}

impl std::str::FromStr for ClientAuth {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> anyhow::Result<Self> {
        match value.trim() {
            "none" => Ok(Self::None),
            "attestation" => Ok(Self::Attestation),
            // Today's words are no alias of the target's: each is refused with what replaces it.
            retired @ ("required" | "optional") => anyhow::bail!(
                "`{retired}` is not a client_auth: `none` (TLS, the default) or `attestation` \
                 (mTLS: a client certificate required, its key proved, no authority); who a \
                 caller is and what it may do is in its token"
            ),
            other => anyhow::bail!(
                "`{other}` is not a client_auth: `none` (TLS, the default) or `attestation` (mTLS)"
            ),
        }
    }
}

/// What the Authority Plane's own listener verifies a presented client certificate against
/// (`req1-iam-community.md` Who can use mTLS, Trust the CA at the Authority Plane): every `x509`
/// authority it registered, the set rebuilt and swapped on each change, so the listener follows
/// without dropping a connection. An optimisation: `/token` decides, with the authorities read in
/// its own transaction.
pub trait ClientTrust: Send + Sync {
    /// Whether `chain`, the end entity first, as DER, chains to an authority held now, at `now`,
    /// seconds since the epoch; why not, otherwise, for a log and never for the client.
    fn verify(&self, chain: &[Vec<u8>], now: u64) -> Result<(), String>;
}

/// What a listener that asks a client certificate without requiring one checks of a certificate
/// shown when it names no authority: its key proved in the handshake and its dates, checked
/// before this. Who the certificate names is decided by the token bound to it, or by the one
/// route that pins it by its fingerprint: the Operations API's recovery principal, the Audit
/// Plane's for a restored Authority Plane's export.
pub struct ShownCertificate;

impl ClientTrust for ShownCertificate {
    fn verify(&self, chain: &[Vec<u8>], _now: u64) -> Result<(), String> {
        if chain.is_empty() {
            return Err("no certificate was shown".to_owned());
        }
        Ok(())
    }
}

/// Who a server must prove it is (`req1-iam-community.md` Who the server is): a Host reaches the
/// Platform Plane and the Planes it names only when each shows the attestation of the identifier
/// expected, chained to `platform.anchor`, and a peer only when it shows the identifier expected
/// under an authority the Authority Plane publishes for it. The name the caller dialled says
/// where, never who.
pub trait ServerTrust: Send + Sync {
    /// Whether `chain`, the server's end entity first, as DER, proves the identifier expected at
    /// `now`, seconds since the epoch; why not, otherwise, for a log and the caller's refusal.
    fn verify(&self, chain: &[Vec<u8>], now: u64) -> Result<(), String>;
}

/// What replaces a listener setting the target removed, `client_ca`, `allow` or `crl`
/// (`req1-iam-community.md` Configure a listener, What goes away): the configuration file and the
/// environment refuse each at start with these words, never read it as anything else.
pub fn retired_listener_setting(member: &str) -> Option<&'static str> {
    match member {
        "client_ca" => Some(
            "a listener names no client authority: `client_auth: attestation` proves the \
             caller's key on the connection, and the Authority Plane checked the certificate's \
             chain at `/token`",
        ),
        "allow" => Some(
            "a listener lists no certificate it answers: what a caller may do is only in its \
             token, `authorization_details`",
        ),
        "crl" => Some(
            "a listener holds no revocation list: each authority's CRL is kept at the Authority \
             Plane (`permguard authority attestations`)",
        ),
        _ => None,
    }
}

impl TlsSettings {
    /// Builds the settings for a listener that authenticates itself to its clients.
    pub fn new(certificate: impl Into<PathBuf>, key: impl Into<PathBuf>) -> Self {
        Self {
            certificate: certificate.into(),
            key: key.into(),
            client_auth: ClientAuth::None,
            min_version: TlsVersion::default(),
            reload: None,
        }
    }

    /// Demands a client certificate, or not.
    pub fn with_client_auth(mut self, client_auth: ClientAuth) -> Self {
        self.client_auth = client_auth;

        self
    }

    /// Whether a client certificate is demanded.
    pub fn client_auth(&self) -> ClientAuth {
        self.client_auth
    }

    /// Lowers the accepted protocol floor from the default.
    pub fn with_min_version(mut self, min_version: TlsVersion) -> Self {
        self.min_version = min_version;

        self
    }

    /// Re-reads this material every `interval`, so a renewal does not need a restart.
    pub fn with_reload(mut self, interval: Duration) -> Self {
        self.reload = Some(interval);

        self
    }

    /// Stops re-reading this material.
    pub fn without_reload(mut self) -> Self {
        self.reload = None;

        self
    }

    /// Returns the certificate chain this listener presents.
    pub fn certificate(&self) -> &Path {
        &self.certificate
    }

    /// Returns the private key belonging to that chain.
    pub fn key(&self) -> &Path {
        &self.key
    }

    /// The reference of a key the Host's custody holds, `pkcs11:<label>` or `kms:<name>`, when the
    /// key is one rather than a file: a listener serving the attestation of its Plane, whose key
    /// is held (D-961), signs its handshakes through the custody.
    pub fn held_key(&self) -> Option<&str> {
        self.key
            .to_str()
            .filter(|text| crate::attestation::is_held_reference(text))
    }

    /// Returns the lowest protocol version accepted.
    pub fn min_version(&self) -> TlsVersion {
        self.min_version
    }

    /// Returns how often this material is re-read, when it is watched at all.
    pub fn reload(&self) -> Option<Duration> {
        self.reload
    }

    /// Returns every file this material is made of, which is what a watcher watches: the key too,
    /// unless the Host's custody holds it.
    pub fn files(&self) -> impl Iterator<Item = &Path> {
        let key = self.held_key().is_none().then_some(self.key.as_path());
        std::iter::once(self.certificate.as_path()).chain(key)
    }

    /// Reports whether a client certificate is demanded: `client_auth: attestation`.
    pub fn is_mutual(&self) -> bool {
        self.client_auth == ClientAuth::Attestation
    }

    /// Checks the settings name files that exist, before a listener tries to bind.
    ///
    /// A certificate discovered to be missing at the first connection is a certificate discovered by
    /// a user; discovering it at startup is the whole point of validating configuration.
    pub fn validate(&self) -> Result<()> {
        self.validate_in(Path::new("."))
    }

    /// Returns the same settings with every relative path resolved against `working_dir`.
    ///
    /// Configuration returns settings that have already been through this, so nothing downstream has
    /// to remember to do it — and a listener that opened `tls/server.pem` relative to whatever
    /// directory the process happened to start in would find it only by accident.
    pub fn resolved_in(&self, working_dir: &Path) -> Self {
        let resolve = |path: &Path| -> PathBuf {
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                working_dir.join(path)
            }
        };

        Self {
            certificate: resolve(&self.certificate),
            // A key the Host's custody holds is named by its reference, never a path.
            key: if self.held_key().is_some() {
                self.key.clone()
            } else {
                resolve(&self.key)
            },
            client_auth: self.client_auth,
            min_version: self.min_version,
            reload: self.reload,
        }
    }

    /// Checks the settings name files that exist, resolving relative paths against `working_dir`.
    pub fn validate_in(&self, working_dir: &Path) -> Result<()> {
        for (what, path) in std::iter::once(("certificate", self.certificate.as_path())).chain(
            self.held_key()
                .is_none()
                .then_some(("private key", self.key.as_path())),
        ) {
            let resolved = if path.is_absolute() {
                path.to_path_buf()
            } else {
                working_dir.join(path)
            };

            if !resolved.is_file() {
                bail!(
                    "the TLS {what} {} is not a readable file",
                    resolved.display()
                );
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    #[test]
    fn test_the_default_floor_is_the_modern_one() {
        assert_eq!(TlsVersion::default(), TlsVersion::V1_3);
        assert_eq!(TlsSettings::new("c", "k").min_version(), TlsVersion::V1_3);
    }

    #[test]
    fn test_every_version_round_trips_through_its_name() {
        for version in TlsVersion::ALL {
            assert_eq!(
                version.as_str().parse::<TlsVersion>().expect("it parses"),
                version
            );
        }
    }

    #[test]
    fn test_the_spellings_a_configuration_file_is_likely_to_use_are_accepted() {
        for written in ["1.2", "v1.2", "1_2", "12"] {
            assert_eq!(
                written.parse::<TlsVersion>().expect("it parses"),
                TlsVersion::V1_2,
                "reading {written}"
            );
        }
    }

    #[test]
    fn test_an_unknown_version_lists_what_was_expected() {
        let error = "1.1".parse::<TlsVersion>().expect_err("1.1 is not offered");

        assert!(format!("{error}").contains("1.2, 1.3"));
    }

    /// Each removed listener setting names what replaces it; anything else is not one.
    #[test]
    fn test_every_retired_listener_setting_names_what_replaces_it() {
        assert!(
            retired_listener_setting("client_ca")
                .expect("retired")
                .contains("client_auth: attestation")
        );
        assert!(
            retired_listener_setting("allow")
                .expect("retired")
                .contains("authorization_details")
        );
        assert!(
            retired_listener_setting("crl")
                .expect("retired")
                .contains("permguard authority attestations")
        );
        assert_eq!(retired_listener_setting("cert"), None);
    }

    #[test]
    fn test_attestation_is_what_makes_it_mutual() {
        let plain = TlsSettings::new("c", "k");
        let mutual = TlsSettings::new("c", "k").with_client_auth(ClientAuth::Attestation);

        assert_eq!(plain.client_auth(), ClientAuth::None);
        assert!(!plain.is_mutual());
        assert!(mutual.is_mutual());
    }

    /// `req1-iam-community.md` Configure a listener: `none` or `attestation`, and today's
    /// `required` and `optional` refused naming them, never read as one of them.
    #[test]
    fn test_client_auth_is_none_or_attestation_and_the_retired_words_are_refused() {
        assert_eq!(
            "none".parse::<ClientAuth>().expect("none"),
            ClientAuth::None
        );
        assert_eq!(
            "attestation".parse::<ClientAuth>().expect("attestation"),
            ClientAuth::Attestation
        );
        for retired in ["required", "optional"] {
            let refused = retired
                .parse::<ClientAuth>()
                .expect_err("a retired word")
                .to_string();
            assert!(
                refused.contains("`none`") && refused.contains("`attestation`"),
                "{refused}"
            );
        }
    }

    #[test]
    fn test_settings_that_name_missing_files_are_refused_before_anything_binds() {
        let error = TlsSettings::new("/nonexistent/cert.pem", "/nonexistent/key.pem")
            .validate()
            .expect_err("the certificate is not there");

        assert!(format!("{error}").contains("/nonexistent/cert.pem"));
    }

    #[test]
    fn test_every_file_the_material_is_made_of_is_offered_to_a_watcher() {
        let settings =
            TlsSettings::new("server.pem", "server.key").with_client_auth(ClientAuth::Attestation);

        let watched: Vec<_> = settings.files().collect();

        assert_eq!(watched, [Path::new("server.pem"), Path::new("server.key")]);
    }

    #[test]
    fn test_resolving_moves_every_path_into_the_volume_and_keeps_the_policy() {
        let resolved = TlsSettings::new("server.pem", "server.key")
            .with_client_auth(ClientAuth::Attestation)
            .with_reload(Duration::from_secs(30))
            .resolved_in(Path::new("/var/lib/permguard"));

        assert_eq!(
            resolved.certificate(),
            Path::new("/var/lib/permguard/server.pem")
        );
        assert_eq!(resolved.key(), Path::new("/var/lib/permguard/server.key"));
        assert_eq!(resolved.client_auth(), ClientAuth::Attestation);
        assert_eq!(resolved.reload(), Some(Duration::from_secs(30)));
    }

    #[test]
    fn test_an_absolute_path_is_left_where_a_deployment_put_it() {
        let resolved = TlsSettings::new("/etc/permguard/server.pem", "server.key")
            .resolved_in(Path::new("/var/lib/permguard"));

        assert_eq!(
            resolved.certificate(),
            Path::new("/etc/permguard/server.pem")
        );
        assert_eq!(resolved.key(), Path::new("/var/lib/permguard/server.key"));
    }
}
