// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The trust fetcher (`req1-iam-community.md` The bundle: an endpoint or a fixed root): the one
//! component of the Authority Plane that reads trust material over the network, a SPIFFE trust
//! domain's bundle from its endpoint and an `x509` authority's CRL from its `url`. Those addresses
//! may come from a customer, so an authority is never a way into the operator's network.
//!
//! | Control     | Rule                                                                             |
//! | ----------- | -------------------------------------------------------------------------------- |
//! | Scheme      | `https` only, but in `development`                                               |
//! | Destination | refused when an address it resolves to is loopback, private (RFC 1918, `fc00::/7`), link-local (`169.254.0.0/16`, the cloud metadata address, `fe80::/10`) or unspecified, unless `authorityPlane.egress.allow` lists it ([`Egress`]) |
//! | DNS         | resolved once, every address checked, and the connection made to the address checked |
//! | Redirects   | refused                                                                          |
//! | Limits      | [`FETCH_TIMEOUT`] a fetch, [`MAX_ANSWER_BYTES`] an answer, 100 certificates or keys a bundle |
//! | Refresh     | on the bundle's hint or before the CRL's `nextUpdate`, with backoff and jitter; one fetch at a time an authority, [`PER_OWNER`] an owner, [`PER_PLANE`] an Authority Plane ([`run`]) |
//! | Credentials | none sent: no client certificate, no token, no cookie                           |
//! | Lock        | the network fetch never runs under the tokens' revision row: storing what it read is a change of the authorities (`Authority::keep_fetched`) |
//! | Failure     | touches its own authority only: its last good material serves until `bundle.max_age` or the CRL's `nextUpdate` |
//!
//! A bundle endpoint is trusted by its profile: `https_web`, a public TLS certificate under the
//! platform's roots; `https_spiffe`, an SVID of its own trust domain, `endpoint_spiffe_id`, under
//! the bundle the authority holds.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_core::network::Network;
use permguard_host::spiffe::{self, SpiffeId};
use permguard_host::x509;

use crate::authorities::{BUNDLE_MAX_AGE, Profile, Trusted};
use crate::state::Item;

/// How long one fetch takes at most, the resolution, the connection and the answer together.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest answer read.
pub const MAX_ANSWER_BYTES: usize = 1 << 20;
/// How many fetches run at once for one owner: the platform, or a tenant.
pub const PER_OWNER: usize = 4;
/// How many fetches run at once on one Authority Plane.
pub const PER_PLANE: usize = 32;
/// How often a bundle is read again when it hints no refresh.
pub const DEFAULT_REFRESH: u64 = 300;
/// The shortest refresh a bundle's hint, or a CRL's `nextUpdate`, asks: a hint of nothing never
/// makes the fetcher read an endpoint without pause.
pub const MIN_REFRESH: u64 = 30;
/// The longest wait after failures, before jitter.
const MAX_BACKOFF: u64 = 3_600;
/// How often the authorities are looked at for material due.
const TICK: Duration = Duration::from_secs(1);

/// Why a fetch read nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The destination or the scheme is one the egress rules refuse: nothing was sent.
    Egress(String),
    /// The fetch ran and failed: no answer, a refused answer, or one past the limits.
    Failed(String),
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Egress(why) => write!(f, "refused by the egress rules: {why}"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

/// The egress rules: which scheme a fetch takes, and which addresses it may reach.
#[derive(Debug, Clone, Default)]
pub struct Egress {
    allow: Vec<Network>,
    plain: bool,
}

impl Egress {
    /// The rules of `allow`, `authorityPlane.egress.allow`; `plain` lets a fetch take `http`, in
    /// `development` only.
    pub fn new(allow: Vec<Network>, plain: bool) -> Self {
        Self { allow, plain }
    }

    /// The rules `config` states.
    pub fn of(config: &permguard_core::Config) -> anyhow::Result<Self> {
        Ok(Self::new(
            permguard_core::planes::settings::authority_egress_allow(config)?,
            config.assurance().profile()
                == permguard_core::assurance::AssuranceProfile::Development,
        ))
    }

    /// Whether a fetch may reach `address`: refused when it is loopback, private, link-local or
    /// unspecified, unless `authorityPlane.egress.allow` lists it.
    pub fn admits(&self, address: IpAddr) -> Result<(), Refused> {
        let address = address.to_canonical();
        let Some(range) = refused_range(address) else {
            return Ok(());
        };
        if self.allow.iter().any(|network| network.contains(address)) {
            return Ok(());
        }
        Err(Refused::Egress(format!(
            "{address} is {range}: list it in authorityPlane.egress.allow to reach it"
        )))
    }

    /// The parts of `url` a fetch reaches: its scheme allowed, a host, no user.
    pub fn target(&self, url: &str) -> Result<Target, Refused> {
        let (secure, rest) = match url.split_once("://") {
            Some(("https", rest)) => (true, rest),
            Some(("http", rest)) if self.plain => (false, rest),
            _ => {
                return Err(Refused::Egress(format!(
                    "`{url}` is not https: trust material is read over https only, but in \
                     development"
                )));
            }
        };
        let (authority, path) = match rest.find(['/', '?']) {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, "/"),
        };
        if authority.contains('@') || url.contains('#') {
            return Err(Refused::Egress(format!(
                "`{url}` names a user or a fragment"
            )));
        }
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => (
                host,
                port.parse::<u16>()
                    .map_err(|_| Refused::Egress(format!("`{url}` names no valid port")))?,
            ),
            _ => (authority, if secure { 443 } else { 80 }),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err(Refused::Egress(format!("`{url}` names no host")));
        }
        let path = if path.starts_with('?') {
            format!("/{path}")
        } else {
            path.to_owned()
        };
        Ok(Target {
            secure,
            host: host.to_owned(),
            authority: authority.to_owned(),
            port,
            path,
        })
    }
}

/// The range a fetch never reaches by itself that `address` is in, when it is in one.
pub fn refused_range(address: IpAddr) -> Option<&'static str> {
    match address.to_canonical() {
        IpAddr::V4(v4) if v4.is_loopback() => Some("loopback"),
        IpAddr::V4(v4) if v4.is_private() => Some("private (RFC 1918)"),
        IpAddr::V4(v4) if v4.is_link_local() => {
            Some("link-local, where the cloud metadata address is")
        }
        IpAddr::V4(v4) if v4.is_unspecified() => Some("unspecified"),
        IpAddr::V6(v6) if v6.is_loopback() => Some("loopback"),
        IpAddr::V6(v6) if v6.is_unspecified() => Some("unspecified"),
        IpAddr::V6(v6) if (v6.segments()[0] & 0xfe00) == 0xfc00 => {
            Some("a unique local address (fc00::/7)")
        }
        IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80 => Some("link-local (fe80::/10)"),
        _ => None,
    }
}

/// What a fetch reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    /// `https`, or `http` in `development`.
    pub secure: bool,
    pub host: String,
    /// The host and port as the URL writes them: the `Host` header.
    pub authority: String,
    pub port: u16,
    pub path: String,
}

/// How the endpoint a fetch reaches is trusted.
#[derive(Debug, Clone)]
pub enum Endpoint {
    /// By a public TLS certificate, under the platform's roots: `https_web`, and every CRL.
    Web,
    /// By an SVID of its trust domain, `id`, under the bundle `roots`: `https_spiffe`.
    Spiffe { id: SpiffeId, roots: Vec<Vec<u8>> },
}

/// The network a fetch reads through: one `GET` of `url`, `accept` its media type, its endpoint
/// trusted as `endpoint` says, under the egress rules and the limits above. The Plane's domain
/// opens no connection: its server package gives the fetcher (`permguard-authority-plane-server`).
pub trait Fetch: Send + Sync {
    fn get<'a>(
        &'a self,
        url: &'a str,
        accept: &'a str,
        endpoint: &'a Endpoint,
    ) -> permguard_core::BoxFuture<'a, Result<Vec<u8>, Refused>>;
}

/// What one authority's fetch reads, from where, and how its endpoint is trusted: taken from the
/// authority as it stood, so what is kept is refused when the authority changed meanwhile.
#[derive(Debug, Clone)]
pub struct Due {
    /// The authority, as it stood when the fetch was planned.
    pub authority: Trusted,
    pub url: String,
    pub kind: Material,
    pub endpoint: Endpoint,
}

/// The material a fetch reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Material {
    Bundle,
    Crl,
}

impl Material {
    /// The media type asked.
    pub fn accept(self) -> &'static str {
        match self {
            Self::Bundle => "application/json",
            Self::Crl => "application/pkix-crl",
        }
    }
}

/// What a fetch read, parsed: what `Authority::keep_fetched` stores.
#[derive(Debug, Clone)]
pub enum Read {
    Bundle(spiffe::Bundle),
    /// The CRL, DER.
    Crl(Vec<u8>),
}

impl Due {
    /// The fetch `authority` asks, when it reads material from an address: a bundle endpoint, or
    /// a CRL's `url`.
    pub fn of(authority: &Trusted) -> Result<Option<Self>, String> {
        if let Some(bundle) = authority.bundle() {
            let endpoint = match bundle.profile {
                Profile::HttpsWeb => Endpoint::Web,
                Profile::HttpsSpiffe => Endpoint::Spiffe {
                    id: SpiffeId::parse(bundle.endpoint_spiffe_id.as_deref().unwrap_or_default())?,
                    roots: authority.roots_der()?,
                },
            };
            return Ok(Some(Self {
                authority: authority.clone(),
                url: bundle.url.clone(),
                kind: Material::Bundle,
                endpoint,
            }));
        }
        Ok(authority
            .crl
            .as_ref()
            .and_then(|crl| crl.url.clone())
            .map(|url| Self {
                authority: authority.clone(),
                url,
                kind: Material::Crl,
                endpoint: Endpoint::Web,
            }))
    }

    /// Reads it through `fetcher`, and parses what it read.
    pub async fn read(&self, fetcher: &dyn Fetch) -> Result<Read, Refused> {
        let bytes = fetcher
            .get(&self.url, self.kind.accept(), &self.endpoint)
            .await?;
        match self.kind {
            Material::Bundle => spiffe::Bundle::parse(&bytes)
                .map(Read::Bundle)
                .map_err(|why| Refused::Failed(format!("{}: {why}", self.url))),
            Material::Crl => x509::crl_of(&bytes)
                .map(Read::Crl)
                .map_err(|why| Refused::Failed(format!("{}: {why}", self.url))),
        }
    }
}

/// When `authority`'s material is next read, given the last time this replica read it: at once
/// when it holds none; a bundle on its hint, between [`MIN_REFRESH`] and half its `max_age`; a
/// CRL halfway to its `nextUpdate`, at least [`MIN_REFRESH`] on.
pub fn next_read(authority: &Trusted, last_read: Option<u64>) -> u64 {
    let Some(fetched) = &authority.fetched else {
        return 0;
    };
    let last = last_read.unwrap_or(0).max(fetched.at);
    if let Some(bundle) = authority.bundle() {
        if fetched.roots.is_empty() {
            return 0;
        }
        let ceiling = (bundle.max_age.unwrap_or(BUNDLE_MAX_AGE) / 2).max(MIN_REFRESH);
        let hint = fetched
            .refresh_hint
            .unwrap_or(DEFAULT_REFRESH)
            .clamp(MIN_REFRESH, ceiling);
        return last.saturating_add(hint);
    }
    let Some(next_update) = fetched
        .crl
        .as_deref()
        .and_then(|pem| x509::pem_crl(pem).ok())
        .and_then(|der| x509::crl_times(&der))
        .and_then(|(_, next)| next)
    else {
        return 0;
    };
    last.saturating_add((next_update.saturating_sub(last) / 2).max(MIN_REFRESH))
}

/// What this replica knows of each authority's fetches: when it last read its material, and its
/// failures since.
#[derive(Debug, Default)]
pub struct Schedule {
    held: Mutex<BTreeMap<String, Attempts>>,
    running: Mutex<BTreeSet<String>>,
}

#[derive(Debug, Default, Clone, Copy)]
struct Attempts {
    read_at: Option<u64>,
    failures: u32,
    retry_at: u64,
}

impl Schedule {
    /// Whether `authority` is to be read at `now`, and none of its fetches runs.
    pub fn due(&self, authority: &Trusted, now: u64) -> bool {
        let key = authority.key();
        if self.lock_running().contains(&key) {
            return false;
        }
        let attempts = self.lock_held().get(&key).copied().unwrap_or_default();
        now >= attempts.retry_at && now >= next_read(authority, attempts.read_at)
    }

    /// Marks `key` running: `false` when it already is, so one fetch at a time an authority.
    fn start(&self, key: &str) -> bool {
        self.lock_running().insert(key.to_owned())
    }

    /// `key` read at `now`.
    fn read(&self, key: &str, now: u64) {
        self.lock_running().remove(key);
        self.lock_held().insert(
            key.to_owned(),
            Attempts {
                read_at: Some(now),
                failures: 0,
                retry_at: 0,
            },
        );
    }

    /// `key` failed at `now`: tried again after a wait that doubles with each failure, up to an
    /// hour, give or take a fifth, so authorities that fail together do not retry together.
    fn failed(&self, key: &str, now: u64) {
        self.lock_running().remove(key);
        let mut held = self.lock_held();
        let attempts = held.entry(key.to_owned()).or_default();
        attempts.failures = attempts.failures.saturating_add(1);
        let wait = MIN_REFRESH
            .saturating_mul(1 << attempts.failures.min(16))
            .min(MAX_BACKOFF);
        attempts.retry_at = now.saturating_add(jittered(wait));
    }

    fn lock_held(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Attempts>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn lock_running(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// `wait`, give or take a fifth.
fn jittered(wait: u64) -> u64 {
    use ring::rand::SecureRandom as _;
    let mut byte = [0_u8; 1];
    let _ = ring::rand::SystemRandom::new().fill(&mut byte);
    let fifth = wait / 5;
    wait - fifth + (fifth * 2 * u64::from(byte[0])) / 255
}

/// How many fetches run at once: [`PER_OWNER`] an owner, [`PER_PLANE`] in all. A fetch runs only
/// while it holds both permits, given back when it ends.
#[derive(Debug)]
pub(crate) struct Limits {
    plane: Arc<tokio::sync::Semaphore>,
    owners: BTreeMap<String, Arc<tokio::sync::Semaphore>>,
}

/// What one fetch holds while it runs: its share of the Authority Plane and of its owner.
pub(crate) type Permits = (
    tokio::sync::OwnedSemaphorePermit,
    tokio::sync::OwnedSemaphorePermit,
);

/// Why no fetch could start now.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Full {
    /// The Authority Plane runs [`PER_PLANE`] already: no other fetch starts this tick.
    Plane,
    /// This owner runs [`PER_OWNER`] already: another owner's may start.
    Owner,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            plane: Arc::new(tokio::sync::Semaphore::new(PER_PLANE)),
            owners: BTreeMap::new(),
        }
    }
}

impl Limits {
    /// The permits of one more fetch of an authority of `owner`, when both limits leave room.
    pub(crate) fn admit(&mut self, owner: &str) -> Result<Permits, Full> {
        let plane = Arc::clone(&self.plane)
            .try_acquire_owned()
            .map_err(|_| Full::Plane)?;
        let owner = self
            .owners
            .entry(owner.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::Semaphore::new(PER_OWNER)));
        let owner = Arc::clone(owner)
            .try_acquire_owned()
            .map_err(|_| Full::Owner)?;
        Ok((plane, owner))
    }
}

/// The fetcher's loop: every second, the material due of every `active` authority is read, one
/// fetch at a time an authority, [`PER_OWNER`] an owner and [`PER_PLANE`] in all; what is read is
/// stored as a change of the authorities, and a failure touches its own authority only.
pub async fn run<A>(authority: A, fetcher: Arc<dyn Fetch>)
where
    A: AsRef<crate::authority::Authority> + Clone + Send + Sync + 'static,
{
    let schedule = Arc::new(Schedule::default());
    let mut limits = Limits::default();
    loop {
        tokio::time::sleep(TICK).await;
        let planning = authority.clone();
        let due = match tokio::task::spawn_blocking(move || planning.as_ref().fetch_due()).await {
            Ok(Ok(due)) => due,
            Ok(Err(error)) => {
                tracing::warn!(
                    event.name = "authority.fetch_unplanned",
                    component = crate::COMPONENT,
                    error = %error,
                    "the authorities could not be read for the material to fetch"
                );
                continue;
            }
            Err(_) => continue,
        };
        let now = permguard_core::time::unix_now();
        for due in due {
            let key = due.authority.key();
            if !schedule.due(&due.authority, now) {
                continue;
            }
            let permits = match limits.admit(&due.authority.owner) {
                Ok(permits) => permits,
                Err(Full::Plane) => break,
                Err(Full::Owner) => continue,
            };
            if !schedule.start(&key) {
                continue;
            }
            let (authority, fetcher, schedule) = (
                authority.clone(),
                Arc::clone(&fetcher),
                Arc::clone(&schedule),
            );
            tokio::spawn(async move {
                let _permits = permits;
                let outcome = match due.read(fetcher.as_ref()).await {
                    Ok(read) => tokio::task::spawn_blocking(move || {
                        authority.as_ref().keep_fetched(&due.authority, read)
                    })
                    .await
                    .map_err(|error| error.to_string())
                    .and_then(|kept| kept),
                    Err(refused) => Err(refused.to_string()),
                };
                let now = permguard_core::time::unix_now();
                match outcome {
                    Ok(_) => schedule.read(&key, now),
                    Err(error) => {
                        tracing::warn!(
                            event.name = "authority.fetch_failed",
                            component = crate::COMPONENT,
                            authority = %key,
                            error = %error,
                            "the trust material of an authority was not read: its last good \
                             material serves until its bound, then no token is issued under it"
                        );
                        schedule.failed(&key, now);
                    }
                }
            });
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
