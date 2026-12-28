// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Platform Plane's document, and the Authority Plane's key sets, published Identity Sources
//! and status lists it names, fetched by a Host (`req1-iam-community.md` Platform Plane, Who the
//! server is; `2-security/8` Keys and lists on a Plane): tasks, never a request.
//!
//! | Rule             | Here                                                                                       |
//! | ---------------- | ------------------------------------------------------------------------------------------ |
//! | platform         | `<platform.url>/.well-known/permguard-platform` at once, then every `platform.refresh` and when an Audit or Inventory Plane refused the Host; retried from 1 s while no record is held; offered to the platform record, which follows or refuses it (`permguard_host::platform`) |
//! | key sets         | `<url>/authority/v1/keys` every `revocation.refresh`, and when a token or a list names an unknown `kid`, at most once a minute; held only bound to the Host identity held, never below the epoch held nor another set at it; a change of its keys logged |
//! | Identity Sources | `<url>/authority/v1/identity-sources` every `revocation.refresh`, under the held `trust` set, ordered by (`revision`, `issued_at`): an earlier one, or another digest at the revision held, refused and counted |
//! | lists            | `<url>/authority/v1/status-lists`, then each list, every `revocation.refresh` (`req1-iam-community.md` Revocation) |
//! | verified         | every list a signed `statuslist+jwt`, checked under the held key set and the issuer before it is held |
//! | source           | the Authority Plane the platform record names, at the address it publishes now, so a new address applies at the next round |
//! | transport        | https, the server proving the identifier expected under `platform.anchor` (`req1-iam-community.md` Who the server is), whatever name it is reached by: the Platform Plane `platform.identifier`, the Authority Plane the identifier the record names; no redirect; 5 s to connect, 15 s in all |
//! | identity         | the first Host identity the key sets are bound to trusted and recorded in the Host's trail, `attested` over a connection proved under `platform.anchor`; any other refused until an operator confirms it |
//! | size             | a key set over 256 KiB, a list over 1 MiB, a platform document over 64 KiB, refused       |
//! | failure          | counted, retried from 5 s, doubling up to `revocation.refresh`, each wait given or taken a fifth; what is held serves until a list's `exp`; the lists fetched under the held key set when a new one fails, each list on its own |
//! | reported         | every 15 s: `degraded: token-status` on the Host while a held list has expired, `degraded: revocation.stale` while one is older than `revocation.max_staleness`, the platform record's standing (`platform.unreachable`, `platform_changed`), and the metrics below |

use std::sync::Arc;
use std::time::Duration;

use permguard_authority_contract::paths;
use permguard_core::identifier::PermguardId;
use permguard_core::metrics::labels;
use permguard_host::authz::AuthorityTrust;
use permguard_host::authz::access_tokens::Trust as _;
use permguard_host::authz::authority::Contact;
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};
use permguard_host::platform::HeldPlatform;
use permguard_host::platform::document::{self, WELL_KNOWN_PATH};

/// The first retry after a failed fetch.
pub const FIRST_RETRY: Duration = Duration::from_secs(5);
/// The first retry of the platform document while no record is held: the Platform Plane may be
/// this very process, its listener about to bind.
pub const FIRST_PLATFORM_RETRY: Duration = Duration::from_secs(1);
/// How long the name's resolution may take, and then each address it resolves to to accept a
/// connection, before the next is tried (req5 P6).
pub const CONNECT_TIMEOUT: Duration = permguard_host::net::ADDRESS_BOUND;
/// How long a whole fetch may take, connection included.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
/// How often the lists' standing is reported.
pub const WATCH: Duration = Duration::from_secs(15);
/// The most bytes a key set or an index takes.
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;

/// The age of the oldest list held.
pub const LIST_AGE: permguard_core::Metric = permguard_core::Metric::gauge(
    "permguard_token_status_list_age_seconds",
    "Seconds since the oldest status list this Host holds was issued; 0 when it holds none.",
);

/// The lists held past their `exp`.
pub const LISTS_EXPIRED: permguard_core::Metric = permguard_core::Metric::gauge(
    "permguard_token_status_lists_expired",
    "Status lists held past their exp: every token they name is refused.",
);

/// Fetches that failed.
pub const REFRESH_FAILURES: permguard_core::Metric = permguard_core::Metric::counter(
    "permguard_authority_refresh_failures_total",
    "Fetches of the Authority Plane's key set or status lists that failed; what is held serves meanwhile.",
);

/// Reads of the Platform Plane's document that failed.
pub const PLATFORM_FAILURES: permguard_core::Metric = permguard_core::Metric::counter(
    "permguard_platform_refresh_failures_total",
    "Reads of the Platform Plane's document that failed or were not followed; the platform record held serves meanwhile.",
);

/// Whether the Plane runs degraded: a status list it holds is older than
/// `revocation.max_staleness`.
pub const REVOCATION_DEGRADED: permguard_core::Metric = permguard_core::Metric::gauge(
    "permguard_revocation_degraded",
    "1 while a status list this Host holds is older than revocation.max_staleness: every \
     operation but decision.evaluate refused, and decisions too under regulated; 0 otherwise.",
);

/// Whether the Platform Plane answers.
pub const PLATFORM_UNREACHABLE: permguard_core::Metric = permguard_core::Metric::gauge(
    "permguard_platform_unreachable",
    "1 while the Platform Plane did not answer the last read: the platform record held serves; \
     0 otherwise.",
);

/// Whether the Platform Plane publishes a document the Host does not follow.
pub const PLATFORM_CHANGED: permguard_core::Metric = permguard_core::Metric::gauge(
    "permguard_platform_changed",
    "1 while the Platform Plane publishes a document this Host does not follow \
     (platform_changed): the record held serves; 0 otherwise.",
);

/// The capability the Host reports degraded while a status list it holds is past
/// `revocation.max_staleness`.
pub const STALE: &str = "revocation.stale";

/// The key sets and published Identity Sources refused, by reason.
pub const PUBLISHED_REFUSED: permguard_core::Metric = permguard_core::Metric::counter(
    "permguard_authority_published_rejected_total",
    "Key sets and published Identity Sources of the Authority Plane this Host refused, by reason: \
     keys, signature, malformed, expired, elsewhere, rollback, conflict.",
);

/// The list tokens refused, by reason.
pub const LISTS_REFUSED: permguard_core::Metric = permguard_core::Metric::counter(
    "permguard_token_status_list_rejected_total",
    "Status list tokens this Host refused, by reason: signature, rollback, expired, size.",
);

/// Where the Platform Plane is, and how often what it names is read.
#[derive(Debug, Clone)]
pub struct Source {
    /// The platform record the documents read are offered to, and the Authority Plane's address
    /// is read from at every round.
    pub platform: Arc<HeldPlatform>,
    /// `platform.url`, without a trailing slash.
    pub url: String,
    /// `platform.anchor`: what proves the Platform Plane and the Authority Plane.
    pub anchor: Arc<PlatformAnchor>,
    /// `platform.refresh`: how often the document is read again.
    pub platform_refresh: Duration,
    /// `revocation.refresh`: how often the key set and the status lists are read.
    pub refresh: Duration,
    /// Whether the Authority Plane's key sets and lists are fetched: not when it runs in this
    /// process, which hands them over.
    pub fetch_authority: bool,
}

/// Where one round reaches the Authority Plane: the address the record publishes now, proved to be
/// the identifier it names.
struct Reach {
    url: String,
    tls: tokio_rustls::TlsConnector,
}

impl Reach {
    /// The Authority Plane the record held now names; refused while none is held.
    fn of(source: &Source) -> Result<Self, String> {
        let record = source
            .platform
            .current()
            .ok_or("no platform record is held yet: the Authority Plane is unknown")?;
        let authority = record.authority();
        Ok(Self {
            url: authority.url.trim_end_matches('/').to_owned(),
            tls: under_anchor(UnderAnchor::new(
                Arc::clone(&source.anchor),
                authority.identifier.clone(),
            ))?,
        })
    }
}

/// Where the standing is reported.
#[derive(Clone)]
pub struct Observing {
    pub health: permguard_core::server::Health,
    pub metrics: permguard_core::Metrics,
    pub time: Arc<permguard_host::time::TimeGuard>,
}

/// The running tasks; dropping them stops them.
pub struct Refreshing(Vec<tokio::task::JoinHandle<()>>);

impl Drop for Refreshing {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Starts the read of the Platform Plane's document into the platform record, the fetch of the
/// Authority Plane's key sets and lists into `trust` when `source` asks it, and the report of what
/// both hold.
pub fn drive(
    trust: Arc<AuthorityTrust>,
    source: Source,
    observing: Observing,
) -> anyhow::Result<Refreshing> {
    if !source.url.starts_with("https://") {
        anyhow::bail!(
            "`{}`: the Platform Plane is reached over https, where its credential proves who \
             answers",
            source.url
        );
    }
    let mut tasks = vec![tokio::spawn(read_platform(
        source.clone(),
        observing.clone(),
    ))];
    if source.fetch_authority {
        tasks.push(tokio::spawn(run(
            Arc::clone(&trust),
            source.clone(),
            observing.metrics.clone(),
            Arc::clone(&observing.time),
        )));
    }
    tasks.push(tokio::spawn(async move {
        let mut interval = tokio::time::interval(WATCH);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            report(&trust, &observing);
            report_platform(&source.platform, &observing);
        }
    }));
    Ok(Refreshing(tasks))
}

/// Reads the Platform Plane's document once, the server proved to be `platform` under `anchor`:
/// what a Host offers its platform record, and what a client reads the Authority Plane from.
pub async fn fetch_platform(
    url: &str,
    platform: &PermguardId,
    anchor: Arc<PlatformAnchor>,
) -> Result<permguard_core::platform::PlatformRecord, String> {
    let tls = under_anchor(UnderAnchor::new(anchor, platform.clone()))?;
    let at = format!("{}{WELL_KNOWN_PATH}", url.trim_end_matches('/'));
    let bytes = get(&at, &tls, document::MAX_DOCUMENT_BYTES).await?;
    document::decode(&bytes).map_err(|why| format!("{at}: {why}"))
}

/// The pause after the Platform Plane's document could not be read, and the retry after it:
/// `retry` while no platform record is held, at least [`FIRST_RETRY`] while one serves, doubled up
/// to `platform_refresh`. Given or taken a fifth, so Hosts that failed together do not retry
/// together (req5 P7).
fn platform_retry(retry: Duration, held: bool, platform_refresh: Duration) -> (Duration, Duration) {
    let pause = if held { retry.max(FIRST_RETRY) } else { retry };
    (
        permguard_host::jitter::jittered_duration(pause),
        (retry * 2).min(platform_refresh),
    )
}

/// The pause after a round that could not fetch the Authority Plane's keys or lists, and the retry
/// after it, doubled up to `refresh`. Given or taken a fifth, so Hosts that failed together do not
/// retry together (req5 P7); the cadence after a fetch stays `revocation.refresh` exactly.
fn refresh_retry(retry: Duration, refresh: Duration) -> (Duration, Duration) {
    (
        permguard_host::jitter::jittered_duration(retry),
        (retry * 2).min(refresh),
    )
}

/// The Platform Plane's document, read at once, then every `platform.refresh`, and again when an
/// Audit or Inventory Plane refused this Host; retried quickly while none is held.
async fn read_platform(source: Source, observing: Observing) {
    let mut retry = FIRST_PLATFORM_RETRY;
    loop {
        let read = fetch_platform(
            &source.url,
            source.platform.platform(),
            Arc::clone(&source.anchor),
        )
        .await;
        let next = match read {
            Ok(record) => {
                if let permguard_host::platform::Offered::Refused(_) = source.platform.offer(record)
                {
                    observing.metrics.count(&PLATFORM_FAILURES, &[]);
                }
                retry = FIRST_PLATFORM_RETRY;
                source.platform_refresh
            }
            Err(reason) => {
                tracing::warn!(
                    event.name = "host.platform_unreachable",
                    component = "server",
                    url = %source.url,
                    reason = %reason,
                    "the Platform Plane's document could not be read: the platform record held \
                     serves"
                );
                source.platform.unreachable(reason);
                observing.metrics.count(&PLATFORM_FAILURES, &[]);
                let (pause, next_retry) = platform_retry(
                    retry,
                    source.platform.current().is_some(),
                    source.platform_refresh,
                );
                retry = next_retry;
                pause
            }
        };
        report_platform(&source.platform, &observing);
        let until = std::time::Instant::now() + next;
        while std::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if source.platform.take_wanted() {
                break;
            }
        }
    }
}

/// Reports how the Host stands toward its Platform Plane: on its health, and as the gauges
/// [`PLATFORM_UNREACHABLE`] and [`PLATFORM_CHANGED`].
pub fn report_platform(platform: &HeldPlatform, observing: &Observing) {
    platform.report(observing.health.lifecycle());
    observing.metrics.set(
        &PLATFORM_UNREACHABLE,
        &[],
        f64::from(u8::from(platform.is_unreachable())),
    );
    observing.metrics.set(
        &PLATFORM_CHANGED,
        &[],
        f64::from(u8::from(platform.is_changed())),
    );
}

/// Reports the held lists once: the metrics, `degraded: token-status` on the Host while a held
/// list has expired, and `degraded: revocation.stale` while one is older than
/// `revocation.max_staleness` (`req1-iam-community.md` Revocation, the degraded mode).
pub fn report(trust: &AuthorityTrust, observing: &Observing) {
    let now = observing.time.now_secs();
    let standing = trust.standing(now);
    let stale = trust.stale(now);
    observing
        .metrics
        .set(&REVOCATION_DEGRADED, &[], f64::from(u8::from(stale)));
    observing
        .metrics
        .set(&LIST_AGE, &[], standing.oldest_age.unwrap_or(0) as f64);
    observing
        .metrics
        .set(&LISTS_EXPIRED, &[], standing.expired.len() as f64);
    for (reason, count) in trust.take_refused() {
        observing
            .metrics
            .add(&LISTS_REFUSED, &[(labels::REASON, reason)], count as f64);
    }
    for (reason, count) in trust.take_published_refused() {
        observing.metrics.add(
            &PUBLISHED_REFUSED,
            &[(labels::REASON, reason)],
            count as f64,
        );
    }
    let lifecycle = observing.health.lifecycle();
    if stale {
        lifecycle.degrade(
            permguard_core::lifecycle::HOST,
            STALE,
            format!(
                "a status list of the Authority Plane is {} s old, past revocation.max_staleness: \
                 every operation but decision.evaluate is refused, and decisions too under \
                 regulated, until a fresh one is read",
                standing.oldest_age.unwrap_or(0)
            ),
        );
    } else {
        lifecycle.restore(permguard_core::lifecycle::HOST, STALE);
    }
    if standing.expired.is_empty() {
        lifecycle.restore(
            permguard_core::lifecycle::HOST,
            permguard_host::authz::authority::CAPABILITY,
        );
    } else {
        lifecycle.degrade(
            permguard_core::lifecycle::HOST,
            permguard_host::authz::authority::CAPABILITY,
            format!(
                "{} status list(s) of the Authority Plane expired: every token they name is \
                 refused until a fresh one is fetched",
                standing.expired.len()
            ),
        );
    }
}

async fn run(
    trust: Arc<AuthorityTrust>,
    source: Source,
    metrics: permguard_core::Metrics,
    time: Arc<permguard_host::time::TimeGuard>,
) {
    let mut keys_due = std::time::Instant::now();
    let mut retry = FIRST_RETRY;
    loop {
        let known = source.platform.current().is_some();
        let outcome = async {
            let reach = Reach::of(&source)?;
            let keys = if trust.key_sets().is_none()
                || trust.take_keys_wanted()
                || std::time::Instant::now() >= keys_due
            {
                let fetched = fetch_keys(&trust, &reach, time.now_secs()).await;
                if fetched.is_ok() {
                    keys_due = std::time::Instant::now() + source.refresh;
                }
                fetched
            } else {
                Ok(())
            };
            // The lists are fetched under the key set held even when a new one could not be:
            // a revocation still reaches this Host while the key set's endpoint fails.
            if trust.key_sets().is_none() {
                return keys.and(Err("no key set is held to verify the lists with".to_owned()));
            }
            let identity_sources = fetch_identity_sources(&trust, &reach, time.now_secs()).await;
            let lists = fetch_lists(&trust, &reach, time.now_secs()).await;
            keys.and(identity_sources)
                .and(lists)
                .map(|()| source.refresh)
        }
        .await;
        let pause = match outcome {
            Ok(cadence) => {
                tracing::debug!(
                    event.name = "authz.authority_refreshed",
                    component = "server",
                    keys = trust.anchor().map_or(0, |anchor| anchor.keys.len()),
                    next_in_ms = u64::try_from(cadence.as_millis()).unwrap_or(u64::MAX),
                    "the Authority Plane's keys and lists are fetched"
                );
                retry = FIRST_RETRY;
                cadence
            }
            Err(reason) => {
                tracing::warn!(
                    event.name = "authz.authority_refresh_failed",
                    component = "server",
                    reason = %reason,
                    "the Authority Plane's keys or lists could not be fetched: what is held serves"
                );
                metrics.count(&REFRESH_FAILURES, &[]);
                let (pause, next_retry) = refresh_retry(retry, source.refresh);
                retry = next_retry;
                pause
            }
        };
        // A token naming a key the set lacks, or a list none of which is held, wakes the next
        // round early, within a quarter of a second (BUG-0336); so does the first platform record
        // after a round that had none, which names the Authority Plane to fetch from: every peer
        // this Host proves waits on the Identity Sources it publishes.
        let until = std::time::Instant::now() + pause;
        while std::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(250)).await;
            if !known && source.platform.current().is_some() {
                break;
            }
            if trust.anchor().is_some() && trust.take_keys_wanted() {
                keys_due = std::time::Instant::now();
                break;
            }
            if trust.anchor().is_some() && trust.take_lists_wanted() {
                tracing::debug!(
                    event.name = "authz.authority_refresh_woken",
                    component = "server",
                    "a token names a status list not held: the lists are fetched now"
                );
                break;
            }
        }
    }
}

/// Fetches the key sets and holds them, verified at `now`.
async fn fetch_keys(trust: &AuthorityTrust, reach: &Reach, now: u64) -> Result<(), String> {
    let url = format!("{}{}", reach.url, paths::KEYS);
    let document = get(&url, &reach.tls, MAX_DOCUMENT_BYTES).await?;
    let jwks: serde_json::Value = serde_json::from_slice(&document)
        .map_err(|error| format!("the key set at {url} is not JSON: {error}"))?;
    let before: std::collections::BTreeSet<String> =
        trust.keys().into_iter().map(|key| key.kid).collect();
    let held = trust
        .accept_keys(&jwks, now, Contact::Attested)
        .map_err(|reason| format!("the key set at {url}: {reason}"))?;
    let after: std::collections::BTreeSet<String> =
        trust.keys().into_iter().map(|key| key.kid).collect();
    if before == after {
        tracing::debug!(
            event.name = "authz.authority_keys",
            component = "server",
            keys = held,
            "the Authority Plane's key set is held"
        );
    } else {
        // A key added or retired is a rotation, and worth a line: a token or a list signed by a
        // key this Host lacks is refused until it is held.
        let named = |kids: Vec<&String>| {
            kids.into_iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        };
        tracing::info!(
            event.name = "authz.authority_keys_changed",
            component = "server",
            keys = held,
            added = %named(after.difference(&before).collect()),
            removed = %named(before.difference(&after).collect()),
            "the Authority Plane's key set changed"
        );
    }
    Ok(())
}

/// Fetches the published Identity Sources and holds them when they verify under the held `trust`
/// set and come after the ones held: a refusal is the round's failure, the held ones kept.
async fn fetch_identity_sources(
    trust: &AuthorityTrust,
    reach: &Reach,
    now: u64,
) -> Result<(), String> {
    let url = format!("{}{}", reach.url, paths::IDENTITY_SOURCES);
    let max = permguard_host::authz::published::MAX_DOCUMENT_BYTES;
    let document = get(&url, &reach.tls, max).await?;
    let document = String::from_utf8(document)
        .map_err(|_| format!("the Identity Sources at {url} are not text"))?;
    match trust.accept_identity_sources(document.trim(), now) {
        Ok(true) => {
            tracing::debug!(
                event.name = "authz.identity_sources_held",
                component = "server",
                "the Authority Plane's published Identity Sources are held"
            );
            Ok(())
        }
        Ok(false) => Ok(()),
        Err(refusal) => Err(format!("the Identity Sources at {url}: {refusal}")),
    }
}

/// Fetches the index, then every list it names, and holds each one that verifies.
async fn fetch_lists(trust: &AuthorityTrust, reach: &Reach, now: u64) -> Result<(), String> {
    let url = format!("{}{}", reach.url, paths::STATUS_LISTS);
    let document = get(&url, &reach.tls, MAX_DOCUMENT_BYTES).await?;
    let index: serde_json::Value = serde_json::from_slice(&document)
        .map_err(|error| format!("the list index at {url} is not JSON: {error}"))?;
    let ids: Vec<String> = index
        .get("lists")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| format!("the list index at {url} names no lists"))?
        .iter()
        .filter_map(|id| id.as_str().map(str::to_owned))
        .filter(|id| is_list_id(id))
        .take(permguard_host::authz::status_lists::MAX_LISTS)
        .collect();
    // Each list on its own: one that cannot be fetched leaves the others fetched, and is said.
    let mut unfetched: Vec<String> = Vec::new();
    for id in &ids {
        let list_url = format!("{url}/{id}");
        let token = match get(
            &list_url,
            &reach.tls,
            permguard_host::authz::status_lists::MAX_LIST_TOKEN_BYTES,
        )
        .await
        .and_then(|token| {
            String::from_utf8(token).map_err(|_| format!("the list at {list_url} is not text"))
        }) {
            Ok(token) => token,
            Err(reason) => {
                tracing::warn!(
                    event.name = "authz.status_list_unfetched",
                    component = "server",
                    list = %id,
                    reason = %reason,
                    "a status list of the Authority Plane could not be fetched: the one held stays in use"
                );
                unfetched.push(reason);
                continue;
            }
        };
        match trust.accept_list(token.trim(), now) {
            Ok(_) => {}
            Err(refusal) => {
                // Signed by a key this Host does not hold: the Authority Plane may have rotated,
                // so the key set is fetched again, as for a token (`2-security/8`).
                if let Some(kid) = permguard_host::authz::access_tokens::key_id_of(token.trim())
                    && !trust.keys().iter().any(|key| key.kid == kid)
                {
                    permguard_host::authz::access_tokens::Trust::unknown_key(trust, &kid);
                }
                tracing::warn!(
                    event.name = "authz.status_list_refused",
                    component = "server",
                    list = %id,
                    reason = refusal.signal(),
                    detail = %refusal,
                    "a status list of the Authority Plane was refused: the one held stays in use"
                );
            }
        }
    }
    trust.keep_named(&ids);
    if let Some(first) = unfetched.first() {
        return Err(format!(
            "{} of {} status lists could not be fetched, the first: {first}",
            unfetched.len(),
            ids.len()
        ));
    }
    for list in trust.standing(now).aging {
        tracing::debug!(
            event.name = "authz.status_list_aging",
            component = "server",
            list = %list,
            "a status list is past half its lifetime"
        );
    }
    Ok(())
}

/// A list id as the Authority Plane names one: a UUID's text, no path in it.
fn is_list_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// The TLS client of a server proved to be `expected`'s identifier under `platform.anchor`, whatever
/// name it is reached by (`req1-iam-community.md` Who the server is).
fn under_anchor(expected: UnderAnchor) -> Result<tokio_rustls::TlsConnector, String> {
    connector(Arc::new(expected))
}

/// The TLS client of a server `trust` proves.
fn connector(
    trust: Arc<dyn permguard_core::tls::ServerTrust>,
) -> Result<tokio_rustls::TlsConnector, String> {
    // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
    #[allow(deprecated)]
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| format!("the TLS versions: {error}"))?
    .dangerous()
    .with_custom_certificate_verifier(permguard_tls::TrustedServer::new(trust))
    .with_no_client_auth();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// The Authority Plane's published Identity Sources, read once by a client that proves who
/// answers at `url` with `trust` (`req1-iam-community.md` Workspace remotes, Resolution): the key
/// sets, bound to the Host identity they present, then the Identity Sources verified under their
/// `trust` set at `now`, over https, with the bounds of every fetch here. On a runtime of its own: what a command
/// line calls, outside any.
pub fn published(
    url: &str,
    trust: Arc<dyn permguard_core::tls::ServerTrust>,
    now: u64,
) -> Result<permguard_host::authz::published::PublishedDocument, String> {
    on_a_runtime(fetch_published(url, trust, now))
}

fn on_a_runtime<T>(
    work: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("starting the runtime: {error}"))?
        .block_on(work)
}

async fn fetch_published(
    url: &str,
    trust: Arc<dyn permguard_core::tls::ServerTrust>,
    now: u64,
) -> Result<permguard_host::authz::published::PublishedDocument, String> {
    use permguard_host::authz::published::{verify_document, verify_key_sets};
    if !url.starts_with("https://") {
        return Err(format!(
            "`{url}`: the Authority Plane is reached over https, where its credential proves who \
             answers"
        ));
    }
    let reach = Reach {
        url: url.trim_end_matches('/').to_owned(),
        tls: connector(trust)?,
    };
    let at = format!("{}{}", reach.url, paths::KEYS);
    let keys: serde_json::Value =
        serde_json::from_slice(&get(&at, &reach.tls, MAX_DOCUMENT_BYTES).await?)
            .map_err(|error| format!("the key set at {at} is not JSON: {error}"))?;
    let keys =
        verify_key_sets(&keys, now).map_err(|reason| format!("the key set at {at}: {reason}"))?;
    let at = format!("{}{}", reach.url, paths::IDENTITY_SOURCES);
    let document = String::from_utf8(
        get(
            &at,
            &reach.tls,
            permguard_host::authz::published::MAX_DOCUMENT_BYTES,
        )
        .await?,
    )
    .map_err(|_| format!("the Identity Sources at {at} are not text"))?;
    let document = verify_document(document.trim(), &keys.trust.keys, now)
        .map_err(|refusal| format!("the Identity Sources at {at}: {refusal}"))?;
    if !document.in_force(now) {
        return Err(format!(
            "the Identity Sources at {at} are past their expiry"
        ));
    }
    Ok(document)
}

/// One `GET` over https, bounded: no redirect followed, 200 only, at most `max` bytes.
async fn get(url: &str, tls: &tokio_rustls::TlsConnector, max: usize) -> Result<Vec<u8>, String> {
    permguard_core::authz::check_service_url(url, false)?;
    permguard_core::egress::check(permguard_core::egress::Target::Authority)
        .map_err(|refused| refused.to_string())?;
    let uri: http::Uri = url
        .parse()
        .map_err(|error| format!("`{url}` is not a URL: {error}"))?;
    let host = uri.host().ok_or_else(|| format!("`{url}` names no host"))?;
    let port = uri.port_u16().unwrap_or(443);
    let authority = uri.authority().map_or_else(
        || host.to_owned(),
        |authority| authority.as_str().to_owned(),
    );
    let path = uri
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    let request = http::Request::builder()
        .method(http::Method::GET)
        .uri(path)
        .header(http::header::HOST, authority)
        .header(
            http::header::USER_AGENT,
            // The version this binary reports, the release tag when stamped (BUG-0220).
            format!("permguard/{}", permguard_core::build::VERSION),
        )
        .body(http_body_util::Empty::<bytes::Bytes>::new())
        .map_err(|error| error.to_string())?;
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let exchange = async {
        // The name within its own bound; then each address it resolves to within
        // `CONNECT_TIMEOUT`, the next tried when one does not connect (req5 P6).
        let addresses =
            tokio::time::timeout(CONNECT_TIMEOUT, crate::resolve::addresses(&host, port))
                .await
                .map_err(|_| {
                    format!(
                        "resolving {url}: no answer within {}s",
                        CONNECT_TIMEOUT.as_secs()
                    )
                })?
                .map_err(|error| format!("resolving {url}: {error}"))?;
        let tcp = permguard_host::net::connect_within(&addresses, CONNECT_TIMEOUT)
            .await
            .map_err(|error| format!("connecting to {url}: {error}"))?;
        let name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|error| format!("the host name of {url}: {error}"))?;
        let stream = tls
            .connect(name, tcp)
            .await
            .map_err(|error| format!("the TLS handshake with {url}: {error}"))?;
        let response = send(hyper_util::rt::TokioIo::new(stream), request).await?;
        let status = response.status();
        if status.is_redirection() {
            return Err(format!(
                "{url} answered {status}: redirects are not followed; configure the final URL"
            ));
        }
        if status != http::StatusCode::OK {
            return Err(format!("{url} answered {status}"));
        }
        use http_body_util::BodyExt as _;
        let bytes = http_body_util::Limited::new(response.into_body(), max)
            .collect()
            .await
            .map_err(|error| format!("reading {url}: {error}"))?
            .to_bytes();
        Ok(bytes.to_vec())
    };
    tokio::time::timeout(FETCH_TIMEOUT, exchange)
        .await
        .map_err(|_| {
            format!(
                "{url}: no complete answer within {}s",
                FETCH_TIMEOUT.as_secs()
            )
        })?
}

async fn send<S>(
    stream: S,
    request: http::Request<http_body_util::Empty<bytes::Bytes>>,
) -> Result<http::Response<hyper::body::Incoming>, String>
where
    S: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(stream)
        .await
        .map_err(|error| format!("the connection: {error}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    sender
        .send_request(request)
        .await
        .map_err(|error| format!("the request: {error}"))
}

#[cfg(test)]
mod spread {
    use super::*;

    /// The pauses `pause` gives over many draws: each within a fifth of `base`, and spread across
    /// it rather than one value.
    fn assert_spread(base: Duration, mut pause: impl FnMut() -> Duration) {
        let drawn: Vec<Duration> = (0..1_000).map(|_| pause()).collect();
        let (low, high) = (base * 4 / 5, base * 6 / 5);
        assert!(
            drawn.iter().all(|wait| (low..=high).contains(wait)),
            "within a fifth of {base:?}"
        );
        let min = drawn.iter().min().copied().unwrap_or_default();
        let max = drawn.iter().max().copied().unwrap_or_default();
        assert!(
            min < base * 21 / 25 && max > base * 29 / 25,
            "spread {min:?}..{max:?} around {base:?}"
        );
    }

    /// req5 P7: the refresh's `run` pauses a jittered `retry` after a failed round and doubles the
    /// retry up to `revocation.refresh`.
    #[test]
    fn the_refresh_retries_are_spread_and_doubled_up_to_the_cadence() {
        let refresh = Duration::from_secs(60);
        assert_spread(FIRST_RETRY, || refresh_retry(FIRST_RETRY, refresh).0);
        assert_spread(Duration::from_secs(40), || {
            refresh_retry(Duration::from_secs(40), refresh).0
        });
        assert_eq!(refresh_retry(FIRST_RETRY, refresh).1, FIRST_RETRY * 2);
        assert_eq!(refresh_retry(Duration::from_secs(40), refresh).1, refresh);
    }

    /// req5 P7: `read_platform` pauses a jittered `retry` while no record is held, at least
    /// `FIRST_RETRY` while one serves, and doubles the retry up to `platform.refresh`.
    #[test]
    fn the_platform_retries_are_spread_and_doubled_up_to_the_cadence() {
        let platform_refresh = Duration::from_secs(30);
        assert_spread(FIRST_PLATFORM_RETRY, || {
            platform_retry(FIRST_PLATFORM_RETRY, false, platform_refresh).0
        });
        assert_spread(FIRST_RETRY, || {
            platform_retry(FIRST_PLATFORM_RETRY, true, platform_refresh).0
        });
        assert_eq!(
            platform_retry(FIRST_PLATFORM_RETRY, false, platform_refresh).1,
            FIRST_PLATFORM_RETRY * 2
        );
        assert_eq!(
            platform_retry(Duration::from_secs(20), true, platform_refresh).1,
            platform_refresh
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_authority_contract::paths;
    use permguard_core::authz::{Actor, Authenticator as _, ListenerProfile, Presented};
    use permguard_core::identifier::PermguardId;
    use permguard_core::platform::{AuthorityPlane, PlatformRecord, SharedPlane};
    use permguard_host::authz::access_tokens::{TokenAuthenticator, Trust};
    use permguard_host::authz::testing::{
        AUTHORITY_PLANE, ISSUER, LIST_ID, TestAuthority, authority_plane,
    };
    use permguard_host::x509::testing::Ca;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    const PLATFORM_PLANE: &str = "permguard://acme.com/global/eu-west-1/platform/platform-plane";

    /// `token`, on a TLS listener answering as `audiences`.
    /// `token` presented on an mTLS listener of `audiences`, with the test certificate it is bound
    /// to.
    fn presented<'a>(token: &'a str, audiences: &'a [PermguardId]) -> Presented<'a> {
        static SHOWN: std::sync::LazyLock<permguard_core::PeerIdentity> =
            std::sync::LazyLock::new(permguard_host::authz::testing::certificate);
        Presented::new(Some(&SHOWN), Some(token)).on(ListenerProfile::Credential, audiences)
    }

    /// The TLS configuration of a server showing the credential `der`, its key `key`.
    #[allow(deprecated)]
    fn serving_config(der: Vec<u8>, key: &rcgen::KeyPair) -> Arc<rustls::ServerConfig> {
        Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![der.into()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
            .expect("the server's credential"),
        )
    }

    /// A server proved as `identifier` under `ca`, for `localhost`.
    fn server(ca: &Ca, identifier: &str) -> Arc<rustls::ServerConfig> {
        let (der, key) = ca.issue_server(identifier, &["localhost"]);
        serving_config(der, &key)
    }

    /// The platform record a Platform Plane publishes naming the Authority Plane `authority` at
    /// `url`, issuing as [`ISSUER`].
    fn record(authority: &str, url: &str) -> PlatformRecord {
        let id = |text: &str| PermguardId::parse(text).expect("an identifier");
        let shared = |text: &str| SharedPlane {
            identifier: id(text),
            peer: "https://peer.acme.internal:5445".to_owned(),
            url: "https://read.acme.com".to_owned(),
            history: Vec::new(),
        };
        permguard_host::platform::document::sealed(
            id(PLATFORM_PLANE),
            permguard_core::platform::development_infrastructure(),
            AuthorityPlane {
                identifier: id(authority),
                url: url.to_owned(),
                issuer: ISSUER.to_owned(),
            },
            shared("permguard://acme.com/global/eu-west-1/platform/audit-plane/default"),
            shared("permguard://acme.com/global/eu-west-1/platform/inventory-plane/default"),
        )
        .expect("a platform record")
    }

    /// What the test server answers: the Authority Plane's documents, the Platform Plane's, and
    /// one route that redirects.
    #[derive(Clone)]
    struct Answers {
        authority: Arc<TestAuthority>,
        platform: Arc<std::sync::Mutex<Option<Vec<u8>>>>,
        seen: Arc<std::sync::Mutex<Vec<(String, std::time::Instant)>>>,
    }

    /// Serves `answers` over HTTPS on a loopback port, with the credential `config` shows.
    /// Dialled at `127.0.0.1`, where it listens: `localhost` resolves to `::1` first on Windows,
    /// whose refusal comes after two seconds of retries.
    async fn serve(answers: Answers, config: Arc<rustls::ServerConfig>) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("a port");
        let port = listener.local_addr().expect("bound").port();
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                let answers = answers.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    let mut byte = [0u8; 1];
                    while !head.ends_with(b"\r\n\r\n") {
                        match stream.read(&mut byte).await {
                            Ok(1) => head.push(byte[0]),
                            _ => return,
                        }
                    }
                    let head = String::from_utf8_lossy(&head);
                    let path = head.split_whitespace().nth(1).unwrap_or("/").to_owned();
                    answers
                        .seen
                        .lock()
                        .expect("the record")
                        .push((path.clone(), std::time::Instant::now()));
                    let authority = &answers.authority;
                    let platform = answers.platform.lock().expect("the document").clone();
                    let (status, body) = if path == paths::KEYS {
                        ("200 OK", authority.key_set().to_string().into_bytes())
                    } else if path == paths::IDENTITY_SOURCES {
                        (
                            "200 OK",
                            authority.published_identity_sources().into_bytes(),
                        )
                    } else if path == paths::STATUS_LISTS {
                        (
                            "200 OK",
                            serde_json::json!({"lists": [LIST_ID]})
                                .to_string()
                                .into_bytes(),
                        )
                    } else if path == format!("{}/{LIST_ID}", paths::STATUS_LISTS) {
                        ("200 OK", authority.list_token().into_bytes())
                    } else if path == WELL_KNOWN_PATH
                        && let Some(document) = platform
                    {
                        ("200 OK", document)
                    } else if path.starts_with("/moved") {
                        ("302 Found", Vec::new())
                    } else {
                        ("404 Not Found", Vec::new())
                    };
                    let answer = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nLocation: {}\r\n\
                         Connection: close\r\n\r\n",
                        body.len(),
                        paths::KEYS
                    );
                    let _ = stream.write_all(answer.as_bytes()).await;
                    let _ = stream.write_all(&body).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        port
    }

    /// An Authority Plane proved as [`AUTHORITY_PLANE`] under a test CA, serving `authority`'s
    /// documents, and a Host's platform record naming it at its address.
    struct Fixture {
        port: u16,
        anchor: Arc<PlatformAnchor>,
        platform: Arc<HeldPlatform>,
    }

    impl Fixture {
        async fn serving(authority: Arc<TestAuthority>) -> Self {
            Self::seen(authority, Arc::default()).await
        }

        async fn seen(
            authority: Arc<TestAuthority>,
            seen: Arc<std::sync::Mutex<Vec<(String, std::time::Instant)>>>,
        ) -> Self {
            let ca = Ca::new("acme credential CA", None);
            let anchor = Arc::new(PlatformAnchor::from_pem(&ca.pem()).expect("the anchor"));
            let answers = Answers {
                authority,
                platform: Arc::default(),
                seen,
            };
            let port = serve(answers, server(&ca, AUTHORITY_PLANE)).await;
            let platform = Arc::new(HeldPlatform::in_memory(
                PermguardId::parse(PLATFORM_PLANE).expect("an identifier"),
            ));
            platform.offer(record(
                AUTHORITY_PLANE,
                &format!("https://127.0.0.1:{port}"),
            ));
            Self {
                port,
                anchor,
                platform,
            }
        }

        fn source(&self, refresh: Duration) -> Source {
            Source {
                platform: Arc::clone(&self.platform),
                url: "https://platform.acme.internal:11443".to_owned(),
                anchor: Arc::clone(&self.anchor),
                platform_refresh: Duration::from_secs(300),
                refresh,
                fetch_authority: true,
            }
        }
    }

    /// `2-security/8` Keys and lists on a Plane: a Host with nothing held fetches the key set and
    /// every list over HTTPS from the Authority Plane the platform record names, proved under
    /// `platform.anchor`, and then verifies the Authority Plane's tokens; a token revoked there
    /// is refused here once the lists are fetched again.
    #[tokio::test]
    async fn the_keys_and_the_lists_are_fetched_from_the_authority_plane_the_record_names() {
        let authority = Arc::new(TestAuthority::new());
        let fixture = Fixture::serving(Arc::clone(&authority)).await;
        let source = fixture.source(Duration::from_secs(30));
        let tls = Reach::of(&source).expect("the Authority Plane");

        let trust =
            Arc::new(AuthorityTrust::in_memory(Some(ISSUER)).authority_plane(authority_plane()));
        assert!(trust.anchor().is_none(), "nothing held before the fetch");
        fetch_keys(&trust, &tls, permguard_core::time::unix_now())
            .await
            .expect("the key set");
        assert!(trust.anchor().is_some(), "the key set is held");
        fetch_lists(&trust, &tls, permguard_core::time::unix_now())
            .await
            .expect("the lists");
        assert!(
            trust
                .standing(permguard_core::time::unix_now())
                .expired
                .is_empty()
        );

        let audiences = [permguard_host::authz::testing::audience()];
        let authenticator = TokenAuthenticator {
            dpop: std::sync::Arc::new(permguard_host::authz::dpop::Replica::new(
                Default::default(),
                permguard_core::Metrics::none(),
                0,
            )),
            trust: Arc::clone(&trust) as Arc<dyn Trust>,
            inner: Arc::new(permguard_host::authz::PrincipalMapper::empty()),
            time: Arc::new(permguard_host::time::TimeGuard::system(
                permguard_core::config::DEFAULT_TIME_MAX_CLOCK_SKEW,
            )),
        };
        let (token, index) =
            authority.token_with_index("billing", &[(&["decision.evaluate"], "plane/data/*")]);
        assert!(matches!(
            authenticator.authenticate(&presented(&token, &audiences)),
            Ok(Actor::Authenticated(_))
        ));
        authority.revoke(index);
        fetch_lists(&trust, &tls, permguard_core::time::unix_now())
            .await
            .expect("the lists again");
        assert!(
            authenticator
                .authenticate(&presented(&token, &audiences))
                .is_err(),
            "the revoked token is refused once the new list is held"
        );
    }

    /// req5 P6: an Authority Plane whose name resolves first to an address that drops packets is
    /// reached at its next one, the first costing its own [`CONNECT_TIMEOUT`] and no more, so
    /// the key set is still fetched.
    #[tokio::test]
    #[cfg_attr(
        windows,
        ignore = "no loopback address drops a connection on Windows: it refuses one after its SYN \
                  retries, about 2 s, under the 5 s bound this proves (net::testing::Blackhole)"
    )]
    async fn a_first_address_that_drops_packets_costs_its_bound_and_the_next_is_used() {
        let authority = Arc::new(TestAuthority::new());
        let fixture = Fixture::serving(Arc::clone(&authority)).await;
        let blackhole = permguard_host::net::testing::Blackhole::new().expect("a blackhole");
        let name = "p6-authority.test";
        permguard_core::resolve::testing::pin(
            name,
            vec![
                blackhole.address(),
                std::net::SocketAddr::from(([127, 0, 0, 1], fixture.port)),
            ],
        );
        fixture.platform.offer(record(
            AUTHORITY_PLANE,
            &format!("https://{name}:{}", fixture.port),
        ));
        let source = fixture.source(Duration::from_secs(30));
        let reach = Reach::of(&source).expect("the Authority Plane");
        assert_eq!(reach.url, format!("https://{name}:{}", fixture.port));

        let trust =
            Arc::new(AuthorityTrust::in_memory(Some(ISSUER)).authority_plane(authority_plane()));
        let asked = std::time::Instant::now();
        fetch_keys(&trust, &reach, permguard_core::time::unix_now())
            .await
            .expect("the next address answers");
        let took = asked.elapsed();
        assert!(trust.anchor().is_some(), "the key set is held");
        assert!(
            took >= CONNECT_TIMEOUT && took < CONNECT_TIMEOUT + Duration::from_secs(2),
            "the first address cost its own bound, {CONNECT_TIMEOUT:?}, and no more: {took:?}"
        );
    }

    /// `revocation.refresh` paces both reads (`req1-iam-community.md` Revocation; D-100): with
    /// nothing asked early, the key set and the status lists are each fetched once a round, a
    /// round every `revocation.refresh`, never sooner and the one no less often than the other.
    #[tokio::test]
    async fn the_keys_and_the_lists_are_read_every_revocation_refresh() {
        let authority = Arc::new(TestAuthority::new());
        let seen: Arc<std::sync::Mutex<Vec<(String, std::time::Instant)>>> = Arc::default();
        let fixture = Fixture::seen(Arc::clone(&authority), Arc::clone(&seen)).await;
        let refresh = Duration::from_secs(1);
        let source = fixture.source(refresh);
        let trust =
            Arc::new(AuthorityTrust::in_memory(Some(ISSUER)).authority_plane(authority_plane()));
        let running = tokio::spawn(run(
            Arc::clone(&trust),
            source,
            permguard_core::Metrics::none(),
            Arc::new(permguard_host::time::TimeGuard::system(
                permguard_core::config::DEFAULT_TIME_MAX_CLOCK_SKEW,
            )),
        ));
        let asked = |path: &str| -> Vec<std::time::Instant> {
            seen.lock()
                .expect("the record")
                .iter()
                .filter(|(asked, _)| asked == path)
                .map(|(_, at)| *at)
                .collect()
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while asked(paths::KEYS).len() < 4 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        running.abort();
        let keys = asked(paths::KEYS);
        let lists = asked(paths::STATUS_LISTS);
        assert!(
            keys.len() >= 4,
            "four rounds within the deadline: {}",
            keys.len()
        );
        // A round every `revocation.refresh`: never sooner, the wake granularity, a quarter of a
        // second, aside.
        for pair in keys.windows(2) {
            let between = pair[1].duration_since(pair[0]);
            assert!(
                between + Duration::from_millis(300) >= refresh,
                "the key set read again after {between:?}"
            );
        }
        // The lists in each round the key set is read in, the same pace.
        assert!(
            lists.len() + 1 >= keys.len() && lists.len() <= keys.len() + 1,
            "{} key reads, {} list reads",
            keys.len(),
            lists.len()
        );
        assert!(trust.anchor().is_some(), "the key set is held");
    }

    /// A Host that starts before it holds its platform record fetches the Authority Plane's keys
    /// as soon as the record arrives, within the quarter of a second a round's pause wakes at, not
    /// at the retry after a failed fetch: the Identity Sources every peer is proved under come
    /// with them.
    #[tokio::test]
    async fn the_first_platform_record_wakes_the_fetch_at_once() {
        let authority = Arc::new(TestAuthority::new());
        let seen: Arc<std::sync::Mutex<Vec<(String, std::time::Instant)>>> = Arc::default();
        let fixture = Fixture::seen(Arc::clone(&authority), Arc::clone(&seen)).await;
        let platform = Arc::new(HeldPlatform::in_memory(
            PermguardId::parse(PLATFORM_PLANE).expect("an identifier"),
        ));
        let source = Source {
            platform: Arc::clone(&platform),
            ..fixture.source(Duration::from_secs(30))
        };
        let trust =
            Arc::new(AuthorityTrust::in_memory(Some(ISSUER)).authority_plane(authority_plane()));
        let running = tokio::spawn(run(
            Arc::clone(&trust),
            source,
            permguard_core::Metrics::none(),
            Arc::new(permguard_host::time::TimeGuard::system(
                permguard_core::config::DEFAULT_TIME_MAX_CLOCK_SKEW,
            )),
        ));
        // The first round finds no record and fails; the record arrives during its pause.
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(trust.anchor().is_none(), "nothing fetched without a record");
        assert!(seen.lock().expect("the record").is_empty());
        let offered = std::time::Instant::now();
        platform.offer(record(
            AUTHORITY_PLANE,
            &format!("https://127.0.0.1:{}", fixture.port),
        ));
        let deadline = offered + FIRST_RETRY;
        while trust.anchor().is_none() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        running.abort();
        assert!(trust.anchor().is_some(), "the key set is held");
        let fetched = seen
            .lock()
            .expect("the record")
            .iter()
            .find(|(path, _)| path == paths::KEYS)
            .map(|(_, at)| at.duration_since(offered))
            .expect("the key set asked");
        assert!(
            fetched < Duration::from_secs(1),
            "the key set asked {fetched:?} after the record"
        );
    }

    /// SEC-013 at a Host elsewhere: the key sets and the published Identity Sources are fetched
    /// over HTTPS and held only as they come after the ones held: a later revision is held, an
    /// earlier one, or another digest at the revision held, refused and the held one kept; a key
    /// set rotated in is held at its next epoch.
    #[tokio::test]
    async fn sec_013_the_published_identity_sources_and_key_sets_are_fetched_and_never_go_back() {
        use permguard_host::authz::published::DocumentRefusal;
        use permguard_host::authz::testing::identity_source;

        let publisher = Arc::new(TestAuthority::new());
        let fixture = Fixture::serving(Arc::clone(&publisher)).await;
        let source = fixture.source(Duration::from_secs(30));
        let tls = Reach::of(&source).expect("the Authority Plane");
        let now = permguard_core::time::unix_now();
        let trust = AuthorityTrust::in_memory(Some(ISSUER)).authority_plane(authority_plane());
        fetch_keys(&trust, &tls, now).await.expect("the key sets");
        let acme = vec![identity_source(
            "acme-ca",
            "permguard://acme.com/global/eu-west-1/",
        )];
        publisher.publish_identity_sources(2, now - 10, acme.clone());
        fetch_identity_sources(&trust, &tls, now)
            .await
            .expect("the Identity Sources");
        let held = trust.identity_sources(now).expect("held");
        assert_eq!(held.claims.revision, 2);
        assert_eq!(held.claims.identity_sources, acme);

        // An earlier revision, then another digest at the revision held: refused, held kept.
        publisher.publish_identity_sources(1, now, acme.clone());
        let refused = fetch_identity_sources(&trust, &tls, now)
            .await
            .expect_err("an earlier revision");
        assert!(refused.contains("rollback"), "{refused}");
        publisher.publish_identity_sources(
            2,
            now,
            vec![identity_source("evil-ca", "permguard://acme.com/")],
        );
        let refused = fetch_identity_sources(&trust, &tls, now)
            .await
            .expect_err("another digest at the revision");
        assert!(refused.contains("conflict"), "{refused}");
        assert_eq!(trust.identity_sources(now).expect("held").token, held.token);
        assert!(matches!(
            trust.accept_identity_sources(&publisher.published_identity_sources(), now),
            Err(DocumentRefusal::Conflict { revision: 2 })
        ));
        let counted = trust.take_published_refused();
        assert!(counted.contains(&("conflict", 2)), "{counted:?}");

        // A rotation: the `tokens` set at its next epoch, held at the next fetch.
        let before = trust.key_sets().expect("held").tokens.epoch;
        publisher.rotate();
        fetch_keys(&trust, &tls, now)
            .await
            .expect("the rotated set");
        assert_eq!(trust.key_sets().expect("held").tokens.epoch, before + 1);
    }

    /// BUG-0451: after the Authority Plane rotates and revokes its active key, a remote Host's
    /// first token of the new key is not judged until the fetch it asks for, never refused as
    /// not valid, and is served within the boundary's wait; a token naming an unknown key a
    /// moment before does not hold that fetch back, and is itself refused once fetched.
    #[tokio::test]
    async fn a_token_of_a_key_rotated_in_is_served_once_its_key_set_is_fetched() {
        let authority = Arc::new(TestAuthority::new());
        let fixture = Fixture::serving(Arc::clone(&authority)).await;
        let source = fixture.source(Duration::from_secs(30));
        let trust =
            Arc::new(AuthorityTrust::in_memory(Some(ISSUER)).authority_plane(authority_plane()));
        let refreshing = tokio::spawn(run(
            Arc::clone(&trust),
            source,
            permguard_core::Metrics::default(),
            Arc::new(permguard_host::time::TimeGuard::system(
                permguard_core::config::DEFAULT_TIME_MAX_CLOCK_SKEW,
            )),
        ));
        let audiences = [permguard_host::authz::testing::audience()];
        let authenticator = TokenAuthenticator {
            dpop: std::sync::Arc::new(permguard_host::authz::dpop::Replica::new(
                Default::default(),
                permguard_core::Metrics::none(),
                0,
            )),
            trust: Arc::clone(&trust) as Arc<dyn Trust>,
            inner: Arc::new(permguard_host::authz::PrincipalMapper::empty()),
            time: Arc::new(permguard_host::time::TimeGuard::system(
                permguard_core::config::DEFAULT_TIME_MAX_CLOCK_SKEW,
            )),
        };
        // What the boundary does with a token not judged yet: asks again for two seconds.
        let settle = |token: String| {
            let authenticator = &authenticator;
            let audiences = &audiences;
            async move {
                let mut answer = authenticator.authenticate(&presented(&token, audiences));
                for _ in 0..20 {
                    if !answer.as_ref().is_err_and(|denial| denial.is_pending()) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    answer = authenticator.authenticate(&presented(&token, audiences));
                }
                answer
            }
        };
        let scopes: &[(&[&str], &str)] = &[(&["decision.evaluate"], "plane/data/*")];
        assert!(matches!(
            settle(authority.token("billing", scopes)).await,
            Ok(Actor::Authenticated(_))
        ));

        // A token of a key the Authority Plane does not publish: not judged until the fetch it
        // asked for, then refused as not valid.
        // `{"typ":"at+jwt","alg":"EdDSA","kid":"authority.tokens:unknown"}.{"sub":"sa:x"}`.
        let forged = "eyJ0eXAiOiJhdCtqd3QiLCJhbGciOiJFZERTQSIsImtpZCI6ImF1dGhvcml0eS50b2tlbnM6dW5rbm93biJ9.eyJzdWIiOiJzYTp4In0.AAAA".to_owned();
        let refused = settle(forged).await.expect_err("an unknown key");
        assert_eq!(refused.http_status(), 401, "{refused}");

        authority.rotate();
        let token = authority.token("billing", scopes);
        let first = authenticator
            .authenticate(&presented(&token, &audiences))
            .expect_err("the new key is not held yet");
        assert!(first.is_pending(), "never `401`: {first}");
        assert!(
            matches!(settle(token).await, Ok(Actor::Authenticated(_))),
            "served once the key set is fetched, a minute after another unknown key or not"
        );
        refreshing.abort();
    }

    /// A fetch the transport rules refuse holds nothing: a redirect, and a platform record naming
    /// the Authority Plane over plain HTTP.
    #[tokio::test]
    async fn a_fetch_the_transport_refuses_holds_nothing() {
        let fixture = Fixture::serving(Arc::new(TestAuthority::new())).await;
        let trust = AuthorityTrust::in_memory(Some(ISSUER)).authority_plane(authority_plane());
        let reach = Reach::of(&fixture.source(Duration::from_secs(30))).expect("reached");

        // A redirect is never followed.
        let moved = Reach {
            url: format!("https://127.0.0.1:{}/moved", fixture.port),
            tls: reach.tls.clone(),
        };
        let refused = fetch_keys(&trust, &moved, permguard_core::time::unix_now())
            .await
            .expect_err("a redirect");
        assert!(refused.contains("redirects are not followed"), "{refused}");

        // Plain HTTP: no credential proves who answers.
        let clear = Reach {
            url: format!("http://127.0.0.1:{}", fixture.port),
            tls: reach.tls,
        };
        assert!(
            fetch_keys(&trust, &clear, permguard_core::time::unix_now())
                .await
                .is_err()
        );
        assert!(trust.anchor().is_none(), "nothing refused is held");
    }

    /// What a test Host's trail records of its first contacts.
    #[derive(Default)]
    struct Contacts(std::sync::Mutex<Vec<(String, Contact)>>);

    impl permguard_host::authz::authority::IdentityRecorder for Contacts {
        fn first_contact(
            &self,
            identity: &str,
            _issuer: &str,
            contact: Contact,
        ) -> Result<(), String> {
            self.0
                .lock()
                .expect("the record")
                .push((identity.to_owned(), contact));
            Ok(())
        }
    }

    /// SEC-047, the Authority Plane reached only under `platform.anchor` (`req1-iam-community.md`
    /// Who the server is, Reach; Platform Plane): the Host reaches the Authority Plane the
    /// platform record names at the address it publishes, and takes its key sets only when its
    /// server proves that identifier under the anchor, whatever name it answers to; its Host
    /// identity is then trusted at an attested first contact. A server proved as another
    /// identifier, one proved under another authority than the anchor, and a record naming another
    /// Authority Plane than the one answering are refused at the handshake, and nothing is held. A
    /// new address of the same Authority Plane applies at the next round.
    #[tokio::test]
    async fn sec_047_the_authority_plane_is_reached_only_under_the_platform_anchor() {
        let ca = Ca::new("acme credential CA", None);
        let anchor = Arc::new(PlatformAnchor::from_pem(&ca.pem()).expect("the anchor"));
        let publisher = Arc::new(TestAuthority::new());
        let answers = || Answers {
            authority: Arc::clone(&publisher),
            platform: Arc::default(),
            seen: Arc::default(),
        };
        let now = permguard_core::time::unix_now();
        let trust = |record: &PlatformRecord, contacts: &Arc<Contacts>| {
            AuthorityTrust::in_memory(Some(&record.authority().issuer))
                .authority_plane(record.authority().identifier.clone())
                .recording(Arc::clone(contacts)
                    as Arc<dyn permguard_host::authz::authority::IdentityRecorder>)
        };
        let held_with = |record: PlatformRecord| {
            let platform = Arc::new(HeldPlatform::in_memory(
                PermguardId::parse(PLATFORM_PLANE).expect("an identifier"),
            ));
            platform.offer(record);
            Source {
                platform,
                url: "https://platform.acme.internal:11443".to_owned(),
                anchor: Arc::clone(&anchor),
                platform_refresh: Duration::from_secs(300),
                refresh: Duration::from_secs(30),
                fetch_authority: true,
            }
        };

        // The Authority Plane the record names, proved as named under the anchor: held.
        let port = serve(answers(), server(&ca, AUTHORITY_PLANE)).await;
        let named = record(AUTHORITY_PLANE, &format!("https://127.0.0.1:{port}"));
        let source = held_with(named.clone());
        let contacts = Arc::new(Contacts::default());
        let held = trust(&named, &contacts);
        let reach = Reach::of(&source).expect("reached");
        fetch_keys(&held, &reach, now).await.expect("the key sets");
        fetch_identity_sources(&held, &reach, now)
            .await
            .expect("the Identity Sources");
        let identity = held.identity().expect("trusted at first contact");
        assert_eq!(
            contacts.0.lock().expect("the record").as_slice(),
            &[(identity, Contact::Attested)]
        );
        assert_eq!(
            held.anchor().expect("an anchor").authority.to_string(),
            AUTHORITY_PLANE
        );

        // A new address of the same Authority Plane, followed by the record: the next round
        // reaches it there.
        let moved_to = serve(answers(), server(&ca, AUTHORITY_PLANE)).await;
        let moved = record(AUTHORITY_PLANE, &format!("https://127.0.0.1:{moved_to}"));
        assert!(matches!(
            source.platform.offer(moved),
            permguard_host::platform::Offered::Held(_)
        ));
        let reach = Reach::of(&source).expect("reached");
        assert_eq!(reach.url, format!("https://127.0.0.1:{moved_to}"));
        fetch_keys(&held, &reach, now)
            .await
            .expect("the same key sets at the new address");

        // Refused at the handshake, nothing held: a server proved as another identifier, one
        // proved under another CA, and a record naming another Authority Plane.
        let other_ca = Ca::new("another CA", None);
        let impostor = serve(
            answers(),
            server(
                &ca,
                "permguard://acme.com/global/eu-west-1/platform/control-plane/billing",
            ),
        )
        .await;
        let foreign = serve(answers(), server(&other_ca, AUTHORITY_PLANE)).await;
        for (record, why) in [
            (
                record(AUTHORITY_PLANE, &format!("https://127.0.0.1:{impostor}")),
                "another identifier answers",
            ),
            (
                record(AUTHORITY_PLANE, &format!("https://127.0.0.1:{foreign}")),
                "another CA issued it",
            ),
            (
                record(
                    "permguard://acme.com/global/us-east-1/platform/authority-plane",
                    &format!("https://127.0.0.1:{port}"),
                ),
                "the record names another Authority Plane",
            ),
        ] {
            let contacts = Arc::new(Contacts::default());
            let fresh = trust(&record, &contacts);
            let reach = Reach::of(&held_with(record)).expect("reached");
            let refused = fetch_keys(&fresh, &reach, now).await.expect_err(why);
            assert!(refused.contains("TLS handshake"), "{why}: {refused}");
            assert!(
                refused.contains("the server's credential"),
                "{why}: {refused}"
            );
            assert!(fresh.key_sets().is_none(), "{why}");
            assert!(fresh.identity().is_none(), "{why}");
            assert!(contacts.0.lock().expect("the record").is_empty(), "{why}");
        }

        // No record held: the Authority Plane is unknown, nothing is reached.
        let none = Source {
            platform: Arc::new(HeldPlatform::in_memory(
                PermguardId::parse(PLATFORM_PLANE).expect("an identifier"),
            )),
            ..source
        };
        assert!(Reach::of(&none).is_err());
    }

    /// SEC-047 and ARCH-009, the Platform Plane read by a Host: its document is read only from a
    /// server proved to be `platform.identifier` under `platform.anchor`, then held; another
    /// identifier answering is refused; with the Platform Plane stopped, the Host keeps the record
    /// it holds, reported unreachable, and stays ready.
    #[tokio::test]
    async fn sec_047_arch_009_the_platform_plane_is_read_proved_and_the_record_outlives_it() {
        let ca = Ca::new("acme credential CA", None);
        let anchor = Arc::new(PlatformAnchor::from_pem(&ca.pem()).expect("the anchor"));
        let platform = PermguardId::parse(PLATFORM_PLANE).expect("an identifier");
        let published = record(AUTHORITY_PLANE, "https://ap.acme.com:8443");
        let answers = Answers {
            authority: Arc::new(TestAuthority::new()),
            platform: Arc::new(std::sync::Mutex::new(Some(
                permguard_host::platform::document::encode(&published).expect("encoded"),
            ))),
            seen: Arc::default(),
        };
        let port = serve(answers.clone(), server(&ca, PLATFORM_PLANE)).await;
        let url = format!("https://127.0.0.1:{port}");
        let read = fetch_platform(&url, &platform, Arc::clone(&anchor))
            .await
            .expect("the document");
        assert_eq!(read, published);

        // Another identifier answers at the address: refused at the handshake.
        let impostor = serve(
            answers,
            server(
                &ca,
                "permguard://acme.com/global/eu-west-1/platform/authority-plane",
            ),
        )
        .await;
        let refused = fetch_platform(
            &format!("https://127.0.0.1:{impostor}"),
            &platform,
            Arc::clone(&anchor),
        )
        .await
        .expect_err("another identifier");
        assert!(refused.contains("TLS handshake"), "{refused}");

        // The Host holds the document; then the Platform Plane stops answering.
        let held = Arc::new(HeldPlatform::in_memory(platform));
        let health = permguard_core::server::Health::new();
        health.lifecycle().enter(
            permguard_core::lifecycle::HOST,
            permguard_core::lifecycle::Kind::Host,
            true,
            permguard_core::lifecycle::Phase::Ready,
        );
        let observing = Observing {
            health: health.clone(),
            metrics: permguard_core::Metrics::none(),
            time: Arc::new(permguard_host::time::TimeGuard::system(
                permguard_core::config::DEFAULT_TIME_MAX_CLOCK_SKEW,
            )),
        };
        let source = |url: String| Source {
            platform: Arc::clone(&held),
            url,
            anchor: Arc::clone(&anchor),
            platform_refresh: Duration::from_millis(300),
            refresh: Duration::from_secs(30),
            fetch_authority: false,
        };
        let reading = tokio::spawn(read_platform(source(url), observing.clone()));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while held.current().is_none() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        reading.abort();
        assert_eq!(held.current(), Some(published.clone()));
        assert!(health.lifecycle().ready(), "a record held: ready");

        let stopped = tokio::spawn(read_platform(
            source("https://127.0.0.1:1".to_owned()),
            observing,
        ));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let unreachable = || {
            health
                .lifecycle()
                .component(permguard_core::lifecycle::HOST)
                .is_some_and(|host| {
                    host.degraded.iter().any(|degraded| {
                        degraded.capability == permguard_host::platform::UNREACHABLE
                    })
                })
        };
        while !unreachable() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        stopped.abort();
        assert!(unreachable(), "the Platform Plane reported unreachable");
        assert_eq!(held.current(), Some(published), "the record held serves");
        assert!(health.lifecycle().ready(), "and the Host stays ready");
    }

    /// The last value of each gauge recorded, by its name.
    #[derive(Debug, Default)]
    struct Gauges(std::sync::Mutex<std::collections::HashMap<&'static str, f64>>);

    impl permguard_core::Recorder for Gauges {
        fn record(
            &self,
            metric: &permguard_core::Metric,
            _labels: &[permguard_core::Label<'_>],
            value: f64,
        ) {
            self.0
                .lock()
                .expect("the gauges")
                .insert(metric.name(), value);
        }

        fn snapshot(&self) -> Vec<permguard_core::Sample> {
            Vec::new()
        }
    }

    impl Gauges {
        fn of(&self, metric: &permguard_core::Metric) -> Option<f64> {
            self.0
                .lock()
                .expect("the gauges")
                .get(metric.name())
                .copied()
        }

        /// Waits until `metric` reads `value`, at most ten seconds.
        async fn reach(&self, metric: &permguard_core::Metric, value: f64, what: &str) {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while self.of(metric) != Some(value) && std::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(self.of(metric), Some(value), "{what}");
        }
    }

    fn observing_into(gauges: &Arc<Gauges>) -> Observing {
        Observing {
            health: permguard_core::server::Health::new(),
            metrics: permguard_core::Metrics::new(Arc::clone(gauges) as _),
            time: Arc::new(permguard_host::time::TimeGuard::system(
                permguard_core::config::DEFAULT_TIME_MAX_CLOCK_SKEW,
            )),
        }
    }

    /// `req1-iam-community.md` CL Configuration (Metrics and degraded states), Platform Plane
    /// (Unreachable, `platform_changed`), D-954: `permguard_platform_unreachable` reads 1 while
    /// the Platform Plane does not answer and 0 once it answers again; `permguard_platform_changed`
    /// reads 1 while it publishes a document this Host does not follow, a new Authority Plane, and
    /// 0 once it publishes the one held again.
    #[tokio::test]
    async fn the_platform_gauges_read_unreachable_and_changed_while_they_last() {
        let ca = Ca::new("acme credential CA", None);
        let anchor = Arc::new(PlatformAnchor::from_pem(&ca.pem()).expect("the anchor"));
        let published = record(AUTHORITY_PLANE, "https://ap.acme.com:8443");
        let encoded = |record: &PlatformRecord| {
            permguard_host::platform::document::encode(record).expect("encoded")
        };
        let answers = Answers {
            authority: Arc::new(TestAuthority::new()),
            platform: Arc::new(std::sync::Mutex::new(Some(encoded(&published)))),
            seen: Arc::default(),
        };
        let port = serve(answers.clone(), server(&ca, PLATFORM_PLANE)).await;
        let held = Arc::new(HeldPlatform::in_memory(
            PermguardId::parse(PLATFORM_PLANE).expect("an identifier"),
        ));
        let gauges = Arc::new(Gauges::default());
        let reading = tokio::spawn(read_platform(
            Source {
                platform: Arc::clone(&held),
                url: format!("https://127.0.0.1:{port}"),
                anchor,
                platform_refresh: Duration::from_millis(200),
                refresh: Duration::from_secs(30),
                fetch_authority: false,
            },
            observing_into(&gauges),
        ));
        gauges
            .reach(&PLATFORM_UNREACHABLE, 0.0, "the Platform Plane answers")
            .await;
        gauges
            .reach(&PLATFORM_CHANGED, 0.0, "its document followed")
            .await;
        assert_eq!(held.current(), Some(published.clone()));

        // Another Authority Plane: never followed, `platform_changed`, the record held serving.
        let moved = record(
            "permguard://acme.com/global/us-east-1/platform/authority-plane",
            "https://ap.elsewhere.com:8443",
        );
        *answers.platform.lock().expect("the document") = Some(encoded(&moved));
        gauges
            .reach(
                &PLATFORM_CHANGED,
                1.0,
                "a new Authority Plane is never followed",
            )
            .await;
        assert_eq!(held.current(), Some(published.clone()), "the record held");
        *answers.platform.lock().expect("the document") = Some(encoded(&published));
        gauges
            .reach(
                &PLATFORM_CHANGED,
                0.0,
                "the document held is published again",
            )
            .await;

        // No document served: unreachable while it lasts, then answering again.
        *answers.platform.lock().expect("the document") = None;
        gauges
            .reach(
                &PLATFORM_UNREACHABLE,
                1.0,
                "the Platform Plane serves nothing",
            )
            .await;
        assert_eq!(held.current(), Some(published.clone()), "the record held");
        *answers.platform.lock().expect("the document") = Some(encoded(&published));
        gauges
            .reach(
                &PLATFORM_UNREACHABLE,
                0.0,
                "the Platform Plane answers again",
            )
            .await;
        reading.abort();
    }

    /// `req1-iam-community.md` Revocation (the bounds: past `revocation.max_staleness` the Plane
    /// runs degraded), CL Configuration (Metrics and degraded states), D-954:
    /// `permguard_revocation_degraded` reads 0 while the status list held is within
    /// `revocation.max_staleness`, 1 once it is older, with the Host degraded
    /// `revocation.stale`, and 0 again once a fresh list is read from the Authority Plane.
    #[tokio::test]
    async fn the_revocation_gauge_reads_degraded_while_the_lists_are_stale() {
        let authority = Arc::new(TestAuthority::new());
        let fixture = Fixture::serving(Arc::clone(&authority)).await;
        let reach = Reach::of(&fixture.source(Duration::from_secs(30))).expect("reached");
        let trust = Arc::new(
            AuthorityTrust::in_memory(Some(ISSUER))
                .authority_plane(authority_plane())
                .max_staleness(Duration::from_secs(2)),
        );
        let gauges = Arc::new(Gauges::default());
        let observing = observing_into(&gauges);
        observing.health.lifecycle().enter(
            permguard_core::lifecycle::HOST,
            permguard_core::lifecycle::Kind::Host,
            true,
            permguard_core::lifecycle::Phase::Ready,
        );
        let stale = || {
            observing
                .health
                .lifecycle()
                .component(permguard_core::lifecycle::HOST)
                .is_some_and(|host| host.degraded.iter().any(|held| held.capability == STALE))
        };
        let fetch = || async {
            authority.publish_now();
            fetch_keys(&trust, &reach, permguard_core::time::unix_now())
                .await
                .expect("the key set");
            fetch_lists(&trust, &reach, permguard_core::time::unix_now())
                .await
                .expect("the lists");
        };

        fetch().await;
        report(&trust, &observing);
        assert_eq!(gauges.of(&REVOCATION_DEGRADED), Some(0.0), "a fresh list");
        assert!(!stale());

        tokio::time::sleep(Duration::from_millis(3_500)).await;
        report(&trust, &observing);
        assert_eq!(
            gauges.of(&REVOCATION_DEGRADED),
            Some(1.0),
            "the list held is older than revocation.max_staleness"
        );
        assert!(stale(), "the Host says it on its health");

        fetch().await;
        report(&trust, &observing);
        assert_eq!(
            gauges.of(&REVOCATION_DEGRADED),
            Some(0.0),
            "a fresh list read again"
        );
        assert!(!stale());
    }

    #[test]
    fn a_list_id_names_no_path() {
        assert!(is_list_id("0198f2aa-0000-7000-8000-000000000003"));
        for refused in ["", "../keys", "a/b", "a?b", &"a".repeat(65)] {
            assert!(!is_list_id(refused), "{refused}");
        }
    }
}
