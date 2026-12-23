// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The command line's one credential, and the tokens it obtains with it (`req1-iam-community.md`
//! CLI, Exchange a credential for a token, After the token).
//!
//! | Credential   | Configured by                                                         | Toward             |
//! | ------------ | --------------------------------------------------------------------- | ------------------ |
//! | access key   | `--access-key`, `--secret-key-file`, `auth.client.access_key`, `auth.client.secret_file` | TLS listeners only, a bearer |
//! | certificate  | `--credential-cert`, `--credential-key`, `credential.cert`, `credential.key`, `credential.key_ref` | the token endpoint, and the certificate on mTLS listeners |
//! | SVID         | `--credential-spiffe-socket`, `--credential-spiffe-id`, `credential.spiffe.socket`, `credential.spiffe.id`, never `SPIFFE_ENDPOINT_SOCKET` alone | as a certificate |
//! | token file   | `--token-file`, `auth.token_file`                                     | TLS listeners only, as given |
//!
//! One credential per configuration: two configured together are refused. Every token is asked
//! for the identifier of the Plane or Host a command talks to, the Authority Plane when it names
//! none, of the listener's profile, which the handshake tells: a certificate's or an SVID's
//! `x5t#S256` on mTLS, its `jkt` with a DPoP proof on TLS, an access key's a bearer. A token is
//! kept in `tokens/` beside the configuration file the command reads, `~/.permguard/cli/tokens/`
//! by default, in a file only its owner reads, keyed as the token source keys it: the Authority
//! Plane, the credential, the destination, the scope, the profile and the confirmation; and
//! reused until a minute before it expires (`Renewal::Cli`). An access key's token bound to a key
//! the source generated, as the Authority Plane requires under `regulated`, lives in the process
//! alone, with its key. Nothing here traces a secret or a token.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};

use permguard_client::credentials::{Attested, Authorizer, CredentialFiles, Listener};
use permguard_client::failure::Failure as ClientFailure;
use permguard_client::tls::{Credential, TlsOptions};
use permguard_client::token_source::{
    AuthorityPlane, Credentials, Issued, Profile, REFRESH_AHEAD, Renewal, TokenSource,
};
use zeroize::Zeroizing;

use crate::args::Globals;
use crate::failure::Failure;
use crate::settings::Store;
use crate::trace::Trace;

/// The most a secret or cache file may hold.
const FILE_MAX: u64 = 64 * 1024;

/// The one credential a run is configured with.
pub enum Configured {
    /// A service account's access key and its secret key.
    AccessKey {
        access_key: String,
        secret: Zeroizing<String>,
    },
    /// A credential: a certificate, its intermediates and its key.
    Certificate(CertificateFiles),
    /// The X.509-SVID of a Workload API.
    Svid { socket: String, id: Option<String> },
    /// A token given, sent as it is.
    TokenFile(PathBuf),
}

/// A credential kept in files: `credential.cert`, `credential.chain` when the intermediates are
/// in a file of their own, and the key `credential.key` or `credential.key_ref` names.
pub struct CertificateFiles {
    pub certificate: PathBuf,
    pub chain: Option<PathBuf>,
    pub key: KeyOf,
}

impl CertificateFiles {
    /// Shows this credential on every TLS handshake `tls` makes.
    pub fn shown_on(&self, tls: &mut permguard_client::tls::TlsOptions) {
        tls.cert_file = Some(self.certificate.clone());
        tls.chain_file.clone_from(&self.chain);
        match &self.key {
            KeyOf::File(key) => tls.key_file = Some(key.clone()),
            KeyOf::Pem(pem) => {
                tls.key_pem = Some(permguard_client::tls::Credential::new(pem.to_vec()));
            }
        }
    }
}

/// Where a credential's key is: a file, or the PEM a `credential.key_ref` variable holds.
pub enum KeyOf {
    File(PathBuf),
    Pem(Zeroizing<Vec<u8>>),
}

impl Configured {
    /// The credential as a message names it.
    pub(crate) fn named(&self) -> &'static str {
        match self {
            Self::AccessKey { .. } => "an access key",
            Self::Certificate { .. } => "a certificate",
            Self::Svid { .. } => "an SVID",
            Self::TokenFile(_) => "a token file",
        }
    }
}

/// The access key the flags or the configuration name.
fn access_key(globals: &Globals, store: &Store) -> Option<String> {
    globals
        .access_key
        .clone()
        .or_else(|| {
            crate::target::setting_value("auth.client.access_key", store).map(|(value, _)| value)
        })
        .map(|key| key.trim().to_owned())
        .filter(|key| !key.is_empty())
}

/// The credential the flags, the environment and the configuration name, when they name one:
/// refused when they name two, an access key, a certificate, an SVID or a token file, which one
/// configuration never holds together (`req1-iam-community.md` CLI). The SVID is read only when
/// its socket is named: `SPIFFE_ENDPOINT_SOCKET` alone never changes the credential.
pub fn configured(
    globals: &Globals,
    store: &Store,
    trace: &Trace,
) -> Result<Option<Configured>, Failure> {
    let mut found = Vec::new();
    let token_file = match &globals.token_file {
        Some(flag) => Some(crate::target::rooted_at(&globals.workdir, flag)),
        None => crate::target::configured("auth.token_file", store, globals),
    };
    if let Some(path) = token_file {
        found.push(Configured::TokenFile(path));
    }
    if let Some((access_key, secret)) = credentials(globals, store)? {
        found.push(Configured::AccessKey { access_key, secret });
    }
    if let Some(files) = crate::target::credential_files(globals, store, trace)? {
        found.push(Configured::Certificate(files));
    }
    let socket = globals
        .credential_spiffe_socket
        .clone()
        .or_else(|| {
            crate::target::setting_value("credential.spiffe.socket", store).map(|(value, _)| value)
        })
        .filter(|socket| !socket.trim().is_empty());
    let id = globals
        .credential_spiffe_id
        .clone()
        .or_else(|| {
            crate::target::setting_value("credential.spiffe.id", store).map(|(value, _)| value)
        })
        .filter(|id| !id.trim().is_empty());
    match (socket, id) {
        (Some(socket), id) => found.push(Configured::Svid { socket, id }),
        (None, Some(_)) => {
            return Err(Failure::usage(
                "credential.spiffe.id names an SVID, and no Workload API is named: set \
                 credential.spiffe.socket (--credential-spiffe-socket), or drop the id",
            ));
        }
        (None, None) => {}
    }
    if found.len() > 1 {
        let named: Vec<&str> = found.iter().map(Configured::named).collect();
        return Err(Failure::usage(format!(
            "one credential per configuration: {} are configured together; keep one",
            named.join(" and ")
        )));
    }
    Ok(found.pop())
}

/// The Authority Plane the Platform Plane names, and the connection to it: under
/// `auth.client.platform_anchor` its server proved to be the identifier the document names before
/// anything is sent, the credential included (`req1-iam-community.md` Who the server is,
/// Workspace remotes, Resolution); refused when the configuration names no Platform Plane.
pub fn authority_plane(
    globals: &Globals,
    store: &Store,
    trace: &Trace,
) -> Result<(permguard_core::platform::PlatformRecord, TlsOptions), Failure> {
    let (record, anchor) = crate::platform::read(globals, store, trace)?.ok_or_else(|| {
        Failure::usage(
            "the Authority Plane is the one the Platform Plane names: reach the Platform Plane at \
             --platform-endpoint or auth.client.platform_endpoint, or name it with --platform or \
             auth.client.platform",
        )
    })?;
    crate::target::proved_transport(
        globals,
        store,
        &record.authority().identifier,
        &record.authority().url,
    )?;
    let tls = crate::platform::authority_tls(globals, store, trace, &record, anchor.as_ref())?;
    trace.say(format!(
        "the Authority Plane {} at {}",
        record.authority().identifier,
        record.authority().url
    ));
    Ok((record, tls))
}

/// The scope a command's token asks: `PERMGUARD_CLIENT_SCOPE` or `auth.client.scope`, comma or
/// space separated; the rights' whole when unset.
pub(crate) fn scope(store: &Store) -> Option<String> {
    crate::target::setting_value("auth.client.scope", store)
        .map(|(value, _)| value.replace(',', " "))
        .filter(|scope| !scope.trim().is_empty())
}

/// The Authority Plane's own connection: never a Plane's server name, its own server name and its
/// own authority when one is stated (BUG-0494), and never a credential: the source presents it.
pub fn authority_tls(
    globals: &Globals,
    store: &Store,
    trace: &Trace,
) -> Result<TlsOptions, Failure> {
    let mut tls = crate::target::base_tls(globals, store, trace)?;
    tls.server_name = crate::target::server_name_of(
        (
            "--authority-tls-server-name",
            globals.authority_tls_server_name.as_ref(),
        ),
        "auth.client.tls_server_name",
        store,
    )?;
    let authority = match &globals.authority_tls_ca_file {
        Some(flag) if flag.is_absolute() => Some(flag.clone()),
        Some(flag) => Some(globals.workdir.join(flag)),
        None => crate::target::configured("auth.client.tls_ca_file", store, globals),
    };
    if let Some(authority) = authority {
        tls.ca_file = Some(authority);
    }
    Ok(tls)
}

/// The secret key a file holds: the `secret_key:` line of a key file the Authority Plane wrote,
/// or the whole file.
pub fn secret_of(text: &str) -> Option<Zeroizing<String>> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix("secret_key:"))
        .map(|secret| secret.trim().to_owned())
        .or_else(|| Some(text.trim().to_owned()))
        .filter(|secret| secret.starts_with("pgsk_"))
        .map(Zeroizing::new)
}

/// The access key a key file names, when it names one.
pub fn access_key_of(text: &str) -> Option<String> {
    text.lines()
        .find_map(|line| line.trim().strip_prefix("access_key:"))
        .map(|key| key.trim().to_owned())
        .filter(|key| key.starts_with("pgak_"))
}

/// The access key the flags or the configuration name, when there is one, and its secret key. A
/// key file names its access key itself, so `--secret-key-file` alone is enough.
pub fn credentials(
    globals: &Globals,
    store: &Store,
) -> Result<Option<(String, Zeroizing<String>)>, Failure> {
    let secret_file = match &globals.secret_key_file {
        Some(flag) if flag.is_absolute() => Some(flag.clone()),
        Some(flag) => Some(globals.workdir.join(flag)),
        None => crate::target::configured("auth.client.secret_file", store, globals),
    };
    let named = access_key(globals, store);
    if named.is_none() && secret_file.is_none() {
        return Ok(None);
    }
    let secret_file = secret_file.ok_or_else(|| {
        Failure::usage(
            "the client's secret key is read from a file only its owner reads: \
             --secret-key-file or auth.client.secret_file",
        )
    })?;
    let held = read_secret_file(&secret_file)?;
    let text = Zeroizing::new(
        String::from_utf8(held.expose().to_vec())
            .map_err(|_| Failure::usage("the secret key file is not text"))?,
    );
    let secret = secret_of(&text).ok_or_else(|| {
        Failure::usage(format!(
            "{} holds no secret key: a `secret_key: pgsk_…` line, or the key alone",
            secret_file.display()
        ))
    })?;
    let access_key = named.or_else(|| access_key_of(&text)).ok_or_else(|| {
        Failure::usage("the client names its access key: --access-key or auth.client.access_key")
    })?;
    Ok(Some((access_key, secret)))
}

/// The configured credential's token source, and what its tokens are kept under; `None` without
/// a credential that obtains tokens: none, or a token file.
pub struct Client {
    source: Arc<TokenSource>,
    /// The Authority Plane's address.
    authority: String,
    /// What a kept token's name is keyed by: an access key's secret, a credential's nothing.
    secret: Zeroizing<String>,
    scope: Option<String>,
    /// `tokens/` beside the configuration file.
    folder: Option<PathBuf>,
}

impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Client")
            .field("source", &self.source)
            .field("authority", &self.authority)
            .finish_non_exhaustive()
    }
}

/// The configured client: its credential's token source at the Authority Plane, `None` without a
/// credential that obtains tokens.
pub fn client(globals: &Globals, store: &Store, trace: &Trace) -> Result<Option<Client>, Failure> {
    let (credentials, secret) = match configured(globals, store, trace)? {
        None | Some(Configured::TokenFile(_)) => return Ok(None),
        Some(Configured::AccessKey { access_key, secret }) => {
            trace.say(format!("credential: the access key {access_key}"));
            (
                Credentials::AccessKey {
                    access_key,
                    secret_key: secret.clone(),
                },
                secret,
            )
        }
        Some(Configured::Certificate(CertificateFiles {
            certificate,
            chain,
            key,
        })) => {
            trace.say(format!(
                "credential: the certificate {}",
                certificate.display()
            ));
            let files = match key {
                KeyOf::File(key) => CredentialFiles::new(certificate, key),
                KeyOf::Pem(pem) => CredentialFiles::with_key_pem(certificate, pem),
            };
            let files = match chain {
                Some(chain) => files.with_chain(chain).map_err(Failure::usage)?,
                None => files,
            };
            // The certificate and its key are read before anything is asked of the Platform
            // Plane or the Authority Plane: a key that does not read is the operator's to fix.
            let attested = files.current().map_err(Failure::usage)?;
            if attested.not_after <= permguard_core::time::unix_now() {
                return Err(Failure::usage(format!(
                    "the credential of {} expired at {}: no new token is asked with it; renew \
                     the certificate",
                    attested.identifier,
                    permguard_core::time::to_rfc3339(
                        i64::try_from(attested.not_after).unwrap_or(0)
                    )
                )));
            }
            (
                Credentials::Certificate(files),
                Zeroizing::new(String::new()),
            )
        }
        Some(Configured::Svid { socket, id }) => {
            trace.say(format!(
                "credential: the SVID of the Workload API at {socket}"
            ));
            (
                Credentials::Certificate(
                    CredentialFiles::svid(&socket, id.as_deref()).map_err(Failure::usage)?,
                ),
                Zeroizing::new(String::new()),
            )
        }
    };
    build(credentials, secret, globals, store, trace).map(Some)
}

/// The client of `credentials` at the configured Authority Plane.
fn build(
    credentials: Credentials,
    secret: Zeroizing<String>,
    globals: &Globals,
    store: &Store,
    trace: &Trace,
) -> Result<Client, Failure> {
    let (record, tls) = authority_plane(globals, store, trace)?;
    let authority = record.authority().url.clone();
    let scope = scope(store);
    let source = TokenSource::new(
        AuthorityPlane::of_record(&record),
        credentials,
        scope.clone(),
        Renewal::Cli,
        tls,
    )
    .map_err(|failure| Failure::from_client(&failure))?;
    Ok(Client {
        source: Arc::new(source),
        authority,
        secret,
        scope,
        folder: store.path().parent().map(|folder| folder.join("tokens")),
    })
}

/// The cache files this run sent a token of: what a refusal drops.
static SENT: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

impl Client {
    /// What a connection toward `resource`, the Authority Plane when `None`, shows and sends:
    /// the credential's certificate, or none for an access key, and a token of the listener's
    /// profile, kept for the next commands.
    pub fn toward(self: &Arc<Self>, resource: Option<&str>) -> Arc<dyn Authorizer> {
        Arc::new(Kept {
            client: Arc::clone(self),
            toward: self.source.toward(resource),
            resource: resource.map(str::to_owned),
        })
    }

    /// The token toward `resource` for a listener of `listener`'s profile: kept, or obtained now
    /// and kept; and where it is kept.
    pub fn token(
        &self,
        resource: Option<&str>,
        listener: Listener,
    ) -> Result<(Issued, Option<PathBuf>), Failure> {
        let attested = self
            .source
            .attested()
            .map_err(|failure| Failure::from_client(&failure))?;
        self.ensure(resource, listener, attested.as_ref())
            .map_err(|failure| Failure::from_client(&failure))
    }

    /// A new token toward `resource`, valid at most `lifetime` seconds, kept nowhere: what
    /// `authority token` writes out. A certificate's or an SVID's is bound to it, for mTLS
    /// listeners; an access key's is a bearer.
    pub fn issue(&self, resource: Option<&str>, lifetime: Option<u64>) -> Result<Issued, Failure> {
        self.source
            .issue(resource, self.listener(), lifetime)
            .map_err(|failure| Failure::from_client(&failure))
    }

    /// The listener a token is shown for when no connection tells: an access key's TLS, a
    /// credential's mTLS, where its certificate travels beside it.
    pub fn listener(&self) -> Listener {
        if self.source.access_key().is_some() {
            Listener::Tls
        } else {
            Listener::Mtls
        }
    }

    /// The kept token toward the Authority Plane, while it has not expired, and where it is kept.
    pub fn kept(&self) -> Result<Option<(Issued, PathBuf)>, Failure> {
        let attested = self
            .source
            .attested()
            .map_err(|failure| Failure::from_client(&failure))?;
        let profile = self
            .source
            .profile(self.listener())
            .map_err(|failure| Failure::from_client(&failure))?;
        let Some(path) = self.cache(None, profile, attested.as_ref()) else {
            return Ok(None);
        };
        Ok(read_kept(&path, Some(0)).map(|issued| (issued, path)))
    }

    /// Where the token toward the Authority Plane is kept for a listener of [`Self::listener`].
    pub fn cache_toward_authority(&self) -> Result<Option<PathBuf>, Failure> {
        let attested = self
            .source
            .attested()
            .map_err(|failure| Failure::from_client(&failure))?;
        let profile = self
            .source
            .profile(self.listener())
            .map_err(|failure| Failure::from_client(&failure))?;
        Ok(self.cache(None, profile, attested.as_ref()))
    }

    /// The token toward `resource` for `listener` and `attested`: the one held or kept while it
    /// serves, else obtained now and kept.
    fn ensure(
        &self,
        resource: Option<&str>,
        listener: Listener,
        attested: Option<&Arc<Attested>>,
    ) -> Result<(Issued, Option<PathBuf>), ClientFailure> {
        let profile = self.source.profile(listener)?;
        let path = self.cache(resource, profile, attested);
        if let Some(held) = path.as_deref().and_then(read_cached) {
            self.source.hold(resource, held)?;
        }
        let issued = self.source.token(resource, listener, attested)?;
        // An access key's token bound to the key the source generated lives with that key, in
        // this process alone.
        let kept = if issued.profile == profile {
            path
        } else {
            None
        };
        if let Some(path) = &kept {
            write_cached(path, &issued);
            SENT.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(path.clone());
        }
        Ok((issued, kept))
    }

    /// The file the token toward `resource` of `profile`, bound to `attested`, is kept in.
    fn cache(
        &self,
        resource: Option<&str>,
        profile: Profile,
        attested: Option<&Arc<Attested>>,
    ) -> Option<PathBuf> {
        let folder = self.folder.as_ref()?;
        let (subject, confirmation) = match (self.source.access_key(), attested, profile) {
            (Some(access_key), ..) => (access_key.to_owned(), String::new()),
            (None, Some(attested), Profile::Dpop) => (
                attested.identifier.clone(),
                attested.proof_key.jkt().to_owned(),
            ),
            (None, Some(attested), _) => (attested.identifier.clone(), attested.x5t.clone()),
            (None, None, _) => return None,
        };
        Some(folder.join(format!(
            "{}.json",
            cache_name(
                &self.secret,
                &format!(
                    "{subject}\n{confirmation}\n{}\n{}\n{}\n{profile:?}",
                    self.authority,
                    resource.unwrap_or_default(),
                    self.scope.as_deref().unwrap_or_default()
                )
            )
        )))
    }
}

/// A client's requests toward one destination, its tokens kept for the next commands.
#[derive(Debug)]
struct Kept {
    client: Arc<Client>,
    toward: Arc<dyn Authorizer>,
    resource: Option<String>,
}

impl Kept {
    /// The profile of `listener` for this client's token. The Authority Plane's own listener asks
    /// for a client certificate without requiring one (`req1-iam-community.md` Who can use mTLS):
    /// an access key comes without one, its handshake completes, and its token is a bearer there,
    /// as on any TLS listener; any other listener that asks for a certificate is mTLS.
    fn profile_of(&self, listener: Listener) -> Listener {
        if self.resource.is_none() && self.client.source.access_key().is_some() {
            Listener::Tls
        } else {
            listener
        }
    }
}

impl Authorizer for Kept {
    fn attested(&self) -> Result<Option<Arc<Attested>>, ClientFailure> {
        self.toward.attested()
    }

    fn prepare(
        &self,
        listener: Listener,
        attested: Option<&Arc<Attested>>,
    ) -> Result<(), ClientFailure> {
        self.client
            .ensure(
                self.resource.as_deref(),
                self.profile_of(listener),
                attested,
            )
            .map(drop)
    }

    fn headers(
        &self,
        listener: Listener,
        attested: Option<&Arc<Attested>>,
        method: &str,
        url: &str,
        nonce: Option<&str>,
    ) -> Result<Vec<(&'static str, String)>, ClientFailure> {
        let listener = self.profile_of(listener);
        self.client
            .ensure(self.resource.as_deref(), listener, attested)?;
        self.toward.headers(listener, attested, method, url, nonce)
    }

    fn refused(&self) {
        forget_sent();
        self.toward.refused();
    }
}

/// Drops every token this run sent and kept: a surface refused one, revoked, suspended or
/// expired, and the next command obtains another rather than sending it again.
fn forget_sent() {
    for path in SENT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .drain(..)
    {
        let _ = std::fs::remove_file(path);
    }
}

/// Whether this run sent a token it obtained, the kind another can be obtained for: a token file
/// is sent as it is, and a refusal of it is final (BUG-0467).
pub fn sent_obtained() -> bool {
    !SENT
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .is_empty()
}

/// After a command failed: when a surface refused a token this run obtained and sent, the kept
/// copy is dropped, and the next command obtains another rather than sending it again.
pub fn forget_refused(_globals: &Globals, code: &str) {
    if code == permguard_core::codes::common::UNAUTHENTICATED {
        forget_sent();
    }
}

/// The name a token is kept under: an HMAC of what keys it, the Authority Plane, the credential,
/// the destination, the scope, the profile and the confirmation, keyed by an access key's secret
/// key, so another key file, or the same access key with another secret, never reads it, and the
/// name says nothing of the secret.
fn cache_name(secret: &str, named: &str) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    ring::hmac::sign(&key, named.as_bytes()).as_ref()[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// Why a file is refused by its owner, its mode, the reader's user and whether the path named a
/// link; `None` when it is read.
type Refusal = fn(u32, u32, u32, bool) -> Option<&'static str>;

/// The reader's own file, which nobody else reads and which is named, not linked to: the rule of
/// the token cache.
fn own_file_refusal(owner: u32, mode: u32, reader: u32, linked: bool) -> Option<&'static str> {
    if owner != reader {
        return Some("belongs to another user");
    }
    secret_file_refusal(owner, mode, reader, linked)
}

/// Why a secret key file is refused, by its owner, its mode, the reader's user and whether the path
/// named a link; `None` when it is read. As PostgreSQL decides for its key files: the reader's own
/// file, which nobody else reads and which is named, not linked to; or a file root owns that its
/// group may only read, which is how an orchestrator mounts a secret for a process that is not
/// root (a Kubernetes Secret volume under `fsGroup`, reached through the volume's own links). Only
/// root places such a file, and what is read must still be a `pgsk_` secret.
fn secret_file_refusal(owner: u32, mode: u32, reader: u32, linked: bool) -> Option<&'static str> {
    if owner == reader {
        if linked {
            return Some("is a link: name the file itself");
        }
        if mode & 0o077 != 0 {
            return Some("may be read by others than its owner: chmod 600 it");
        }
        return None;
    }
    if owner == 0 {
        if mode & 0o037 != 0 {
            return Some(
                "is root's and may be written by its group or read by others: chmod 440 it",
            );
        }
        return None;
    }
    Some("belongs to another user")
}

/// A regular file of at most [`FILE_MAX`] bytes, read as `allowed` decides by its owner, mode,
/// the reader and whether `path` is a link; the file read is the file checked, and `what` names
/// it in a refusal.
fn read_checked(path: &Path, what: &str, allowed: Refusal) -> Result<Credential, Failure> {
    use std::io::Read as _;

    let refused = |why: String| Failure::usage(format!("{what} {}: {why}", path.display()));
    let named = std::fs::symlink_metadata(path).map_err(|error| refused(error.to_string()))?;
    let linked = named.file_type().is_symlink();
    if !linked && !named.is_file() {
        return Err(refused("is not a regular file".to_owned()));
    }
    let target = std::fs::metadata(path).map_err(|error| refused(error.to_string()))?;
    let file = std::fs::File::open(path).map_err(|error| refused(error.to_string()))?;
    let opened = file
        .metadata()
        .map_err(|error| refused(error.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (opened.dev(), opened.ino()) != (target.dev(), target.ino()) {
            return Err(refused("changed while it was read".to_owned()));
        }
        let reader = rustix::process::getuid().as_raw();
        if let Some(why) = allowed(opened.uid(), opened.mode(), reader, linked) {
            return Err(refused(why.to_owned()));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (target, allowed);
        if linked {
            return Err(refused("is a link: name the file itself".to_owned()));
        }
        // An access list granting anybody else, as a mode open to others is on Unix (BUG-0325).
        if let Some(why) = crate::owner_only::open_to_others(path) {
            return Err(refused(why));
        }
    }
    if !opened.is_file() || opened.len() > FILE_MAX {
        return Err(refused("is not a file of at most 64 KiB".to_owned()));
    }
    let mut bytes = Vec::new();
    file.take(FILE_MAX + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| refused(error.to_string()))?;
    Ok(Credential::new(bytes))
}

/// A file only its owner reads, named, never linked to: the token cache's.
fn private_file(path: &Path, what: &str) -> Result<Credential, Failure> {
    read_checked(path, what, own_file_refusal)
}

/// The secret key file, read as [`secret_file_refusal`] allows.
fn read_secret_file(path: &Path) -> Result<Credential, Failure> {
    read_checked(path, "the secret key file", secret_file_refusal)
}

/// Whether `directory` is the user's own and only theirs: a cache anybody else could write or
/// read is not used.
fn private_directory(directory: &Path) -> bool {
    let Ok(held) = std::fs::symlink_metadata(directory) else {
        return false;
    };
    if !held.is_dir() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        held.uid() == rustix::process::getuid().as_raw() && held.mode() & 0o077 == 0
    }
    #[cfg(not(unix))]
    {
        crate::owner_only::open_to_others(directory).is_none()
    }
}

/// The kept token while it serves as it did when obtained: until the margin [`Renewal::Cli`]
/// gave it before its end, half a short lifetime
/// rather than a fixed minute, so a short-lived token is reused by the next commands rather than
/// obtained again for each (BUG-0466).
fn read_cached(path: &Path) -> Option<Issued> {
    read_kept(path, None)
}

/// The token kept at `path` while more than `ahead` seconds of it remain; `None` reads the margin
/// it was kept with, at most [`REFRESH_AHEAD`], which a file kept before it was recorded is.
fn read_kept(path: &Path, ahead: Option<u64>) -> Option<Issued> {
    if !path.parent().is_some_and(private_directory) {
        return None;
    }
    let held = private_file(path, "the token cache").ok()?;
    let value: serde_json::Value = serde_json::from_slice(held.expose()).ok()?;
    let token = value["token"].as_str()?;
    let expires_at = value["expires_at"].as_u64()?;
    let ahead = ahead.unwrap_or_else(|| {
        value["ahead"]
            .as_u64()
            .map_or(REFRESH_AHEAD.as_secs(), |kept| {
                kept.min(REFRESH_AHEAD.as_secs())
            })
    });
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let profile = match value["profile"].as_str() {
        None | Some("bearer") => Profile::Bearer,
        Some("dpop") => Profile::Dpop,
        Some("certificate") => Profile::Certificate,
        Some(_) => return None,
    };
    (expires_at > now + ahead).then(|| Issued {
        token: Credential::new(token.as_bytes().to_vec()),
        profile,
        expires_at,
        ahead,
    })
}

/// Keeps `issued` for the next command, in a directory and a file only their owner reads; a cache
/// that cannot be written costs the next command a request, never this one.
fn write_cached(path: &Path, issued: &Issued) {
    use std::io::Write as _;

    let Some(directory) = path.parent() else {
        return;
    };
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    let created = !directory.is_dir();
    if builder.create(directory).is_err()
        || (created && crate::owner_only::restrict(directory).is_err())
        || !private_directory(directory)
    {
        return;
    }
    let Ok(token) = std::str::from_utf8(issued.token.expose()) else {
        return;
    };
    let body = serde_json::json!({
        "token": token,
        "expires_at": issued.expires_at,
        "ahead": issued.ahead,
        "profile": match issued.profile {
            Profile::Bearer => "bearer",
            Profile::Dpop => "dpop",
            Profile::Certificate => "certificate",
        },
    })
    .to_string();
    let mut suffix = [0u8; 8];
    if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut suffix).is_err() {
        return;
    }
    let aside = directory.join(format!(
        ".{}.part",
        suffix
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    ));
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let written = options
        .open(&aside)
        .and_then(|file| {
            crate::owner_only::restrict(&aside).map_err(std::io::Error::other)?;
            Ok(file)
        })
        .and_then(|mut file| file.write_all(body.as_bytes()))
        .and_then(|()| std::fs::rename(&aside, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&aside);
    }
}

#[cfg(test)]
mod tests {
    use super::{cache_name, own_file_refusal, read_secret_file, secret_file_refusal};

    /// BUG-0466: a token kept with the margin of a short lifetime, 40 s obtained with 20 s ahead,
    /// is reused while more than that margin remains, as the client holds it within one command;
    /// a token kept before the margin was recorded keeps the minute it had.
    #[cfg(unix)]
    #[test]
    fn a_short_lived_kept_token_is_reused_until_half_its_lifetime() {
        use permguard_client::tls::Credential;
        use permguard_client::token_source::{Issued, Profile, Renewal};

        let dir = std::env::temp_dir().join(format!(
            "permguard-cli-kept-token-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("tokens").join("kept.json");
        let now = permguard_core::time::unix_now();
        let issued = Issued {
            token: Credential::new(b"header.payload.signature".to_vec()),
            profile: Profile::Bearer,
            expires_at: now + 30,
            ahead: Renewal::Cli.ahead(40),
        };
        super::write_cached(&path, &issued);
        let kept = super::read_cached(&path).expect("reused: 30 s left, 20 s ahead");
        assert_eq!((kept.expires_at, kept.ahead), (now + 30, 20));
        assert!(
            super::read_kept(&path, Some(0)).is_some(),
            "kept while it has not expired"
        );

        // As a file kept before the margin was recorded: a minute ahead, so 30 s left is not.
        std::fs::write(
            &path,
            serde_json::json!({"token": "header.payload.signature", "expires_at": now + 30})
                .to_string(),
        )
        .expect("written");
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                .expect("its owner's");
        }
        assert!(super::read_kept(&path, Some(0)).is_some(), "readable");
        assert!(super::read_cached(&path).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    const READER: u32 = 65532;

    /// The reader's own file: only its owner reads it, and it is named, never linked to.
    #[test]
    fn the_readers_own_secret_file_is_read_only_when_nobody_else_reads_it() {
        assert_eq!(secret_file_refusal(READER, 0o100600, READER, false), None);
        assert_eq!(secret_file_refusal(READER, 0o100400, READER, false), None);
        for mode in [0o100640, 0o100604, 0o100660, 0o100644] {
            assert!(
                secret_file_refusal(READER, mode, READER, false).is_some(),
                "{mode:o}"
            );
        }
        assert!(secret_file_refusal(READER, 0o100600, READER, true).is_some());
    }

    /// A file root owns, as an orchestrator mounts a secret: its group may read it, nobody may
    /// write it but root, and others may not read it, linked to or not.
    #[test]
    fn a_secret_file_root_mounts_may_be_read_by_its_group_alone() {
        for linked in [false, true] {
            assert_eq!(secret_file_refusal(0, 0o100440, READER, linked), None);
            assert_eq!(secret_file_refusal(0, 0o100400, READER, linked), None);
            assert_eq!(secret_file_refusal(0, 0o100640, READER, linked), None);
            for mode in [0o100444, 0o100460, 0o100644, 0o100470, 0o100441] {
                assert!(
                    secret_file_refusal(0, mode, READER, linked).is_some(),
                    "{mode:o} linked {linked}"
                );
            }
        }
    }

    /// Anybody else's file is never read, whatever its mode.
    #[test]
    fn a_secret_file_of_another_user_is_refused() {
        assert_eq!(
            secret_file_refusal(1000, 0o100400, READER, false),
            Some("belongs to another user")
        );
        assert!(secret_file_refusal(1000, 0o100440, READER, true).is_some());
    }

    /// The token cache is the reader's own file alone: root's group-readable file is a secret an
    /// orchestrator mounts, never a cache.
    #[test]
    fn a_cache_file_is_the_readers_own_alone() {
        assert_eq!(own_file_refusal(READER, 0o100600, READER, false), None);
        assert_eq!(
            own_file_refusal(0, 0o100440, READER, false),
            Some("belongs to another user")
        );
        assert!(own_file_refusal(READER, 0o100640, READER, false).is_some());
        assert!(own_file_refusal(READER, 0o100600, READER, true).is_some());
    }

    /// Root reading its own file is held to the owner's rule: nobody else, and no link.
    #[test]
    fn root_reading_its_own_file_follows_the_owners_rule() {
        assert_eq!(secret_file_refusal(0, 0o100600, 0, false), None);
        assert!(secret_file_refusal(0, 0o100640, 0, false).is_some());
        assert!(secret_file_refusal(0, 0o100600, 0, true).is_some());
    }

    /// On the filesystem: the reader's own key file is read when only its owner reads it, and
    /// refused when its group may read it or when the path is a link to it.
    #[cfg(unix)]
    #[test]
    fn the_reader_reads_its_own_key_file_named_and_private_only() {
        use std::os::unix::fs::PermissionsExt as _;

        let folder = std::env::temp_dir().join(format!(
            "permguard-secret-file-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_nanos())
        ));
        std::fs::create_dir_all(&folder).expect("the folder");
        let file = folder.join("secret.key");
        std::fs::write(&file, "secret_key: pgsk_test\n").expect("written");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).expect("0600");
        assert!(read_secret_file(&file).is_ok());

        let link = folder.join("linked.key");
        std::os::unix::fs::symlink(&file, &link).expect("the link");
        let refused = read_secret_file(&link).expect_err("a link to the reader's own file");
        assert!(refused.message.contains("is a link"), "{}", refused.message);

        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).expect("0640");
        let refused = read_secret_file(&file).expect_err("readable by its group");
        assert!(refused.message.contains("chmod 600"), "{}", refused.message);
        let _ = std::fs::remove_dir_all(&folder);
    }

    /// A token is kept apart for every credential, secret key, Authority Plane, destination,
    /// scope, profile and confirmation: one client's token is never another's, and the name keeps
    /// nothing of the secret.
    #[test]
    fn every_client_keeps_its_token_apart() {
        let one = cache_name("pgsk_a", "pgak_A\n\nhttps://authority:8443\n\n\nBearer");
        assert_eq!(
            one,
            cache_name("pgsk_a", "pgak_A\n\nhttps://authority:8443\n\n\nBearer")
        );
        assert_eq!(one.len(), 32);
        for other in [
            cache_name("pgsk_b", "pgak_A\n\nhttps://authority:8443\n\n\nBearer"),
            cache_name("pgsk_a", "pgak_B\n\nhttps://authority:8443\n\n\nBearer"),
            cache_name(
                "pgsk_a",
                "pgak_A\n\nhttps://authority:8443\npermguard://acme.com/global/eu-west-1/control-plane/billing\n\nBearer",
            ),
        ] {
            assert_ne!(one, other);
        }
        assert!(!one.contains("pgsk"));
    }
}
