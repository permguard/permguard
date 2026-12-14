// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The attestations one listener serves, each picked by the server name its caller asks: the Peer
//! API, one listener for every space of its Host (`req1-iam-community.md` APIs).
//!
//! | Step          | Picks                   | By                                                    |
//! | ------------- | ----------------------- | ----------------------------------------------------- |
//! | TLS handshake | The attestation shown   | The server name the caller asks (SNI), one DNS name a space |
//! | Request       | The space that answers  | The token's `aud`: the identifier of the space shown, alone |
//!
//! Each space serves its attestation with `serverAuth` and its DNS name beside the URI SAN (Who the
//! server is): the DNS names of a certificate are what the handshake is picked by, so a space
//! without one cannot be reached, and two spaces with one name could not be told apart; both are
//! refused when the listener is described. A server name no space holds, or none at all, finds no
//! certificate and ends the handshake. A certificate is read again when its file changes, so the
//! next connection shows the new one (Run a Plane with its attestation, Certificate replaced).

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};

use permguard_core::identifier::Identifier;

/// The identifier of the space whose attestation a connection's handshake showed: on every
/// request of that connection, the one audience its tokens may name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownSpace(pub Identifier);

/// Where one space's attestation key is.
pub enum ServedKey {
    /// A PEM file.
    File(PathBuf),
    /// A key the Host's custody holds, which the handshake signs through.
    Held(Arc<dyn SigningKey>),
}

impl std::fmt::Debug for ServedKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::File(path) => write!(f, "File({})", path.display()),
            Self::Held(_) => f.write_str("Held"),
        }
    }
}

/// One space's attestation, as the listener serves it.
#[derive(Debug)]
pub struct ServedAttestation {
    /// The space's identifier: the attestation's one URI SAN.
    pub identifier: Identifier,
    /// The certificate, then its chain, in PEM.
    pub certificate: PathBuf,
    pub key: ServedKey,
}

/// A space's attestation as last read.
struct Read {
    modified: Option<SystemTime>,
    names: Vec<String>,
    certified: Arc<CertifiedKey>,
}

struct Space {
    served: ServedAttestation,
    read: Mutex<Read>,
}

/// The attestations a listener serves, picked by server name.
pub struct Attestations {
    spaces: Vec<Space>,
}

impl std::fmt::Debug for Attestations {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.spaces.iter().map(|space| &space.served.identifier))
            .finish()
    }
}

impl Attestations {
    /// The attestations of `spaces`, each read now: refused when one does not read, names no DNS
    /// name, or names one another space names too.
    pub fn new(spaces: Vec<ServedAttestation>) -> Result<Self> {
        if spaces.is_empty() {
            bail!("no space serves on this listener: it would show no attestation");
        }
        let mut read = Vec::with_capacity(spaces.len());
        for served in spaces {
            let now = load(&served)
                .with_context(|| format!("the attestation of `{}`", served.identifier))?;
            read.push(Space {
                served,
                read: Mutex::new(now),
            });
        }
        let attestations = Self { spaces: read };
        attestations.check_names()?;
        Ok(attestations)
    }

    /// Refuses two spaces that share a DNS name: the handshake could not tell them apart.
    fn check_names(&self) -> Result<()> {
        let mut seen: Vec<(String, &Identifier)> = Vec::new();
        for space in &self.spaces {
            let read = space.read.lock().unwrap_or_else(PoisonError::into_inner);
            for name in &read.names {
                if let Some((_, other)) = seen.iter().find(|(held, _)| held == name) {
                    bail!(
                        "`{}` and `{other}` both name `{name}`: each space that serves on this \
                         listener has a DNS name of its own, which picks its attestation",
                        space.served.identifier
                    );
                }
                seen.push((name.clone(), &space.served.identifier));
            }
        }
        Ok(())
    }

    /// The identifiers of the spaces served.
    pub fn identifiers(&self) -> Vec<Identifier> {
        self.spaces
            .iter()
            .map(|space| space.served.identifier.clone())
            .collect()
    }

    /// The space whose attestation a caller asking `server_name` is shown, and that attestation as
    /// its files hold it now: `None` when no space holds the name.
    pub fn pick(&self, server_name: &str) -> Option<(Identifier, Arc<CertifiedKey>)> {
        let wanted = server_name.trim_end_matches('.').to_ascii_lowercase();
        self.spaces.iter().find_map(|space| {
            let mut read = space.read.lock().unwrap_or_else(PoisonError::into_inner);
            // A certificate replaced on disk is what the next connection shows; one that does not
            // read keeps the one held, and says so.
            if modified(&space.served.certificate) != read.modified {
                match load(&space.served) {
                    Ok(now)
                        if now
                            .names
                            .iter()
                            .all(|name| !self.held_by_another(space, name)) =>
                    {
                        *read = now;
                    }
                    Ok(_) => tracing::warn!(
                        event.name = "transport.attestation_not_reloaded",
                        identifier = %space.served.identifier,
                        "the new certificate names a DNS name another space serves under: the \
                         one held is kept"
                    ),
                    Err(error) => tracing::warn!(
                        event.name = "transport.attestation_not_reloaded",
                        identifier = %space.served.identifier,
                        error = %format!("{error:#}"),
                        "the new certificate does not read: the one held is kept"
                    ),
                }
            }
            read.names
                .contains(&wanted)
                .then(|| (space.served.identifier.clone(), Arc::clone(&read.certified)))
        })
    }

    /// Whether a space other than `space` serves under `name`.
    fn held_by_another(&self, space: &Space, name: &str) -> bool {
        self.spaces
            .iter()
            .filter(|other| !std::ptr::eq(*other, space))
            .any(|other| {
                other
                    .read
                    .try_lock()
                    .is_ok_and(|read| read.names.iter().any(|held| held == name))
            })
    }

    /// The space a connection that asked `server_name` was shown.
    pub(crate) fn shown(&self, server_name: Option<&str>) -> Option<ShownSpace> {
        let wanted = server_name?.trim_end_matches('.').to_ascii_lowercase();
        self.spaces.iter().find_map(|space| {
            let read = space.read.lock().unwrap_or_else(PoisonError::into_inner);
            read.names
                .contains(&wanted)
                .then(|| ShownSpace(space.served.identifier.clone()))
        })
    }
}

impl ResolvesServerCert for Attestations {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name()?;
        self.pick(name).map(|(_, certified)| certified)
    }
}

/// When the file at `path` last changed; `None` when it cannot be read.
fn modified(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .ok()
}

/// Reads `served`: its chain, its key, matched to the certificate, and its DNS names.
fn load(served: &ServedAttestation) -> Result<Read> {
    let modified = modified(&served.certificate);
    let chain = crate::material::load_certificates(&served.certificate)?;
    let leaf = chain.first().context("the file holds no certificate")?;
    let (_, parsed) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|error| anyhow::anyhow!("the certificate does not read: {error}"))?;
    let mut names = Vec::new();
    let mut uris = Vec::new();
    if let Ok(Some(extension)) = parsed.subject_alternative_name() {
        for name in &extension.value.general_names {
            match name {
                GeneralName::DNSName(dns) => names.push(dns.to_ascii_lowercase()),
                GeneralName::URI(uri) => uris.push(*uri),
                _ => {}
            }
        }
    }
    let identifier = served.identifier.to_string();
    if uris != [identifier.as_str()] {
        bail!(
            "{}: its URI SANs are {uris:?}, and an attestation holds one, `{identifier}`",
            served.certificate.display()
        );
    }
    if names.is_empty() {
        bail!(
            "{}: the certificate names no DNS name, and a caller picks a space's attestation by \
             its DNS name: issue it with the space's DNS name beside its URI SAN",
            served.certificate.display()
        );
    }
    let signing: Arc<dyn SigningKey> = match &served.key {
        ServedKey::File(path) => {
            // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            provider
                .key_provider
                .load_private_key(crate::material::load_key(path)?)
                .with_context(|| format!("the key {}", path.display()))?
        }
        ServedKey::Held(key) => Arc::clone(key),
    };
    let certified = CertifiedKey::new(chain, signing);
    certified.keys_match().with_context(|| {
        format!(
            "{}: the key is not the certificate's",
            served.certificate.display()
        )
    })?;
    Ok(Read {
        modified,
        names,
        certified: Arc::new(certified),
    })
}
