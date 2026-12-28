// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The credentials one listener serves, each picked by the server name its caller asks: the Peer
//! API, one listener for every space of its Host (`req1-iam-community.md` APIs).
//!
//! | Step          | Picks                  | By                                                          |
//! | ------------- | ---------------------- | ----------------------------------------------------------- |
//! | TLS handshake | The credential shown   | The server name the caller asks (SNI), one DNS name a space |
//! | Request       | The space that answers | The token's `aud`: the identifier of the space shown, alone |
//!
//! Each space serves its credential with `serverAuth` and its DNS name beside the URI SAN (Who the
//! server is): the DNS names of a certificate are what the handshake is picked by, so a space
//! without one cannot be reached, and two spaces with one name could not be told apart; both are
//! refused when the listener is described. A server name no space holds, or none at all, finds no
//! certificate and ends the handshake. A certificate is read again when its file changes, so the
//! next connection shows the new one (Run a Plane with its credential, Certificate replaced). A
//! space proved by an X.509-SVID shows the one its Workload API gives, whose one URI SAN is its
//! SPIFFE ID, read again once the Workload API rotated it (Authority Plane and SPIFFE, One SVID per
//! space, Renewal): a handshake reads the SVID of the space whose name it asks alone, so no space
//! waits on another's, and an SVID past its `not_after` is shown to no one.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::{CertifiedKey, SigningKey};
use x509_parser::prelude::{FromDer as _, GeneralName, X509Certificate};

use permguard_core::identifier::PermguardId;

/// The identifier of the space whose credential a connection's handshake showed: on every
/// request of that connection, the one audience its tokens may name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownSpace(pub PermguardId);

/// Where one space's credential key is.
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

/// The X.509-SVID a space takes, as its Workload API gives it now: its chain and its key, PEM, the
/// same until the Workload API rotates it, and an error once it has none valid. A read made by a
/// handshake must not wait on the Workload API.
pub type SvidRead = Arc<dyn Fn() -> std::result::Result<(Vec<u8>, Vec<u8>), String> + Send + Sync>;

/// Where one space's credential is.
pub enum Served {
    /// A certificate file, in PEM, whose one URI SAN is the space's identifier, the file of the
    /// intermediates sent after it when the credential names one, and its key.
    Files {
        certificate: PathBuf,
        chain: Option<PathBuf>,
        key: ServedKey,
    },
    /// The X.509-SVID `spiffe_id` names, its one URI SAN, which the authority's published mapping
    /// turns into the space's identifier.
    Svid { spiffe_id: String, read: SvidRead },
}

impl std::fmt::Debug for Served {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Files {
                certificate,
                chain,
                key,
            } => f
                .debug_struct("Files")
                .field("certificate", certificate)
                .field("chain", chain)
                .field("key", key)
                .finish(),
            Self::Svid { spiffe_id, .. } => write!(f, "Svid({spiffe_id})"),
        }
    }
}

impl std::fmt::Display for Served {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Files { certificate, .. } => write!(f, "{}", certificate.display()),
            Self::Svid { spiffe_id, .. } => write!(f, "the SVID {spiffe_id}"),
        }
    }
}

/// One space's credential, as the listener serves it.
#[derive(Debug)]
pub struct ServedCredential {
    /// The space's identifier: the credential's one URI SAN, or the one the published Identity
    /// Sources map its SPIFFE ID, or the names of a certificate an external PKI issued, to.
    pub identifier: PermguardId,
    pub source: Served,
}

/// What tells a new credential from the one read: its files' last change, the certificate's and
/// the chain's, or the SVID's chain.
#[derive(Debug, PartialEq, Eq)]
enum Stamp {
    Modified(Option<SystemTime>, Option<SystemTime>),
    Chain(Vec<u8>),
}

/// A space's credential as last read.
struct Read {
    stamp: Stamp,
    names: Vec<String>,
    certified: Arc<CertifiedKey>,
    /// When an SVID stops being valid (seconds since the epoch): past it, it is shown to no one. A
    /// certificate file is served as before, without a validity check.
    expires: Option<u64>,
}

struct Space {
    served: ServedCredential,
    read: Mutex<Read>,
    /// Whether the log said this space's SVID is shown to no one: once, until one is shown again.
    unshown: AtomicBool,
}

/// The credentials a listener serves, picked by server name.
pub struct Credentials {
    spaces: Vec<Space>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_list()
            .entries(self.spaces.iter().map(|space| &space.served.identifier))
            .finish()
    }
}

impl Credentials {
    /// The credentials of `spaces`, each read now: refused when one does not read, names no DNS
    /// name, or names one another space names too.
    pub fn new(spaces: Vec<ServedCredential>) -> Result<Self> {
        if spaces.is_empty() {
            bail!("no space serves on this listener: it would show no credential");
        }
        let mut read = Vec::with_capacity(spaces.len());
        for served in spaces {
            let now = load(&served)
                .with_context(|| format!("the credential of `{}`", served.identifier))?;
            read.push(Space {
                served,
                read: Mutex::new(now),
                unshown: AtomicBool::new(false),
            });
        }
        let credentials = Self { spaces: read };
        credentials.check_names()?;
        Ok(credentials)
    }

    /// Refuses two spaces that share a DNS name: the handshake could not tell them apart.
    fn check_names(&self) -> Result<()> {
        let mut seen: Vec<(String, &PermguardId)> = Vec::new();
        for space in &self.spaces {
            let read = space.read.lock().unwrap_or_else(PoisonError::into_inner);
            for name in &read.names {
                if let Some((_, other)) = seen.iter().find(|(held, _)| held == name) {
                    bail!(
                        "`{}` and `{other}` both name `{name}`: each space that serves on this \
                         listener has a DNS name of its own, which picks its credential",
                        space.served.identifier
                    );
                }
                seen.push((name.clone(), &space.served.identifier));
            }
        }
        Ok(())
    }

    /// The identifiers of the spaces served.
    pub fn identifiers(&self) -> Vec<PermguardId> {
        self.spaces
            .iter()
            .map(|space| space.served.identifier.clone())
            .collect()
    }

    /// The space whose credential a caller asking `server_name` is shown, and that credential as
    /// its source holds it now: `None` when no space holds the name, or when the SVID of the space
    /// that does is past its `not_after` with no new one.
    pub fn pick(&self, server_name: &str) -> Option<(PermguardId, Arc<CertifiedKey>)> {
        let wanted = server_name.trim_end_matches('.').to_ascii_lowercase();
        self.spaces
            .iter()
            .find_map(|space| self.offered(space, &wanted, Asked::Known))
            .or_else(|| {
                // A name no space holds may be one an SVID gained at its last rotation: each SVID
                // space's SVID held is read, which never waits on its Workload API, its names
                // taken again, and the name matched again.
                self.spaces
                    .iter()
                    .find_map(|space| self.offered(space, &wanted, Asked::Unknown))
            })
    }

    /// The credential of `space` a caller asking `wanted` is shown, read again as its source holds
    /// it now: a certificate file at every handshake, an SVID when the space holds `wanted`, or,
    /// once no space holds it, every SVID.
    fn offered(
        &self,
        space: &Space,
        wanted: &str,
        asked: Asked,
    ) -> Option<(PermguardId, Arc<CertifiedKey>)> {
        let mut read = space.read.lock().unwrap_or_else(PoisonError::into_inner);
        match &space.served.source {
            Served::Files {
                certificate, chain, ..
            } => {
                // Read at the first pass already: no rotation adds a name to a file later.
                if asked == Asked::Unknown {
                    return None;
                }
                // A certificate replaced on disk is what the next connection shows.
                let now =
                    Stamp::Modified(modified(certificate), chain.as_deref().and_then(modified));
                if now != read.stamp {
                    self.reload(space, &mut read);
                }
            }
            Served::Svid { read: svid, .. } => {
                // A name the space holds reads its SVID alone, so a handshake never waits on
                // another space's.
                let holds = read.names.iter().any(|name| name == wanted);
                if asked == Asked::Known && !holds {
                    return None;
                }
                match svid() {
                    Ok((chain, _)) => {
                        if Stamp::Chain(chain) != read.stamp {
                            self.reload(space, &mut read);
                        }
                    }
                    Err(error) if holds => return space.unshown(&error),
                    Err(_) => return None,
                }
                if !read.names.iter().any(|name| name == wanted) {
                    return None;
                }
                if let Some(expires) = read
                    .expires
                    .filter(|expires| *expires <= permguard_core::time::unix_now())
                {
                    return space.unshown(&format!(
                        "{} ended at {}",
                        space.served.source,
                        permguard_core::time::to_rfc3339(i64::try_from(expires).unwrap_or(0))
                    ));
                }
                space.unshown.store(false, Ordering::Relaxed);
            }
        }
        read.names
            .iter()
            .any(|name| name == wanted)
            .then(|| (space.served.identifier.clone(), Arc::clone(&read.certified)))
    }

    /// Reads `space`'s credential again into `read`: a certificate replaced on disk, or an SVID
    /// rotated, is what the next connection shows; one that does not read keeps the one held, and
    /// says so.
    fn reload(&self, space: &Space, read: &mut Read) {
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
                event.name = "transport.credential_not_reloaded",
                identifier = %space.served.identifier,
                "the new certificate names a DNS name another space serves under: the one held \
                 is kept"
            ),
            Err(error) => tracing::warn!(
                event.name = "transport.credential_not_reloaded",
                identifier = %space.served.identifier,
                error = %format!("{error:#}"),
                "the new certificate does not read: the one held is kept"
            ),
        }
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

/// Which pass of [`Credentials::pick`] a space is asked in: the name one of the names held, or no
/// space's.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Asked {
    Known,
    Unknown,
}

impl Space {
    /// No credential shown for this space, its SVID read refused or past its end, said once until
    /// one is shown again.
    fn unshown(&self, error: &str) -> Option<(PermguardId, Arc<CertifiedKey>)> {
        if !self.unshown.swap(true, Ordering::Relaxed) {
            tracing::warn!(
                event.name = "transport.credential_unshown",
                identifier = %self.served.identifier,
                error = %error,
                "the space has no valid SVID: no caller is shown its credential until the \
                 Workload API gives a new one"
            );
        }
        None
    }
}

impl ResolvesServerCert for Credentials {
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
fn load(served: &ServedCredential) -> Result<Read> {
    use rustls::pki_types::pem::PemObject as _;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    // The chain, the key and its one URI SAN as each source states them.
    let (stamp, chain, key, uri) = match &served.source {
        Served::Files {
            certificate,
            chain: intermediates,
            key,
        } => {
            let stamp = Stamp::Modified(
                modified(certificate),
                intermediates.as_deref().and_then(modified),
            );
            let mut chain = crate::material::load_certificates(certificate)?;
            if let Some(intermediates) = intermediates {
                chain.extend(
                    crate::material::load_certificates(intermediates).with_context(|| {
                        format!("the chain {} of {}", intermediates.display(), served.source)
                    })?,
                );
            }
            let key = match key {
                ServedKey::File(path) => Key::Der(
                    crate::material::load_key(path)
                        .with_context(|| format!("the key {}", path.display()))?,
                ),
                ServedKey::Held(held) => Key::Held(Arc::clone(held)),
            };
            (stamp, chain, key, served.identifier.to_string())
        }
        Served::Svid { spiffe_id, read } => {
            let (chain_pem, key_pem) = read().map_err(|why| anyhow::anyhow!("{why}"))?;
            let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&chain_pem)
                .collect::<std::result::Result<_, _>>()
                .context("the SVID's certificates do not read")?;
            let key = Key::Der(
                PrivateKeyDer::from_pem_slice(&key_pem).context("the SVID's key does not read")?,
            );
            (Stamp::Chain(chain_pem), chain, key, spiffe_id.clone())
        }
    };
    let leaf = chain.first().context("the file holds no certificate")?;
    let (_, parsed) = X509Certificate::from_der(leaf.as_ref())
        .map_err(|error| anyhow::anyhow!("the certificate does not read: {error}"))?;
    // An SVID is never shown past its end; a certificate file is served as before.
    let expires = match &served.source {
        Served::Svid { .. } => {
            let expires = u64::try_from(parsed.validity().not_after.timestamp()).unwrap_or(0);
            if expires <= permguard_core::time::unix_now() {
                bail!(
                    "{}: it ended at {}",
                    served.source,
                    permguard_core::time::to_rfc3339(i64::try_from(expires).unwrap_or(0))
                );
            }
            Some(expires)
        }
        Served::Files { .. } => None,
    };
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
    // A certificate an external PKI names by its own names, a SAN URI or a DNS name, names no
    // Permguard ID: what the published Identity Sources map them to is the identifier the start
    // read (`req1-iam-community.md` An external PKI). Any other names the identifier as its one
    // URI SAN, an SVID its SPIFFE ID.
    let unnamed = matches!(served.source, Served::Files { .. })
        && !uris
            .iter()
            .any(|named| permguard_core::identifier::has_scheme(named));
    if !unnamed && uris != [uri.as_str()] {
        bail!(
            "{}: its URI SANs are {uris:?}, and a credential holds one, `{uri}`",
            served.source
        );
    }
    if names.is_empty() {
        bail!(
            "{}: the certificate names no DNS name, and a caller picks a space's credential by \
             its DNS name: issue it with the space's DNS name beside its URI SAN",
            served.source
        );
    }
    let signing: Arc<dyn SigningKey> = match key {
        Key::Der(der) => {
            // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
            #[allow(deprecated)]
            let provider = rustls::crypto::ring::default_provider();
            provider
                .key_provider
                .load_private_key(der)
                .with_context(|| format!("the key of {}", served.source))?
        }
        Key::Held(key) => key,
    };
    let certified = CertifiedKey::new(chain, signing);
    certified
        .keys_match()
        .with_context(|| format!("{}: the key is not the certificate's", served.source))?;
    Ok(Read {
        stamp,
        names,
        certified: Arc::new(certified),
        expires,
    })
}

/// A credential's key, read or held by the Host's custody.
enum Key {
    Der(rustls::pki_types::PrivateKeyDer<'static>),
    Held(Arc<dyn SigningKey>),
}
