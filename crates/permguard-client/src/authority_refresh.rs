// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's key sets, published authorities and status lists, fetched by a Host that
//! verifies its tokens from another process (`2-security/8` Keys and lists on a Plane;
//! `req1-iam-community.md` Who the server is): one task, never a request.
//!
//! | Rule        | Here                                                                                       |
//! | ----------- | ------------------------------------------------------------------------------------------ |
//! | key sets    | `<url>/authority/v1/keys` every `revocation.refresh`, and when a token or a list names an unknown `kid`, at most once a minute; held only bound to the Host identity held, never below the epoch held nor another set at it; a change of its keys logged |
//! | authorities | `<url>/authority/v1/authorities` every `revocation.refresh`, under the held `trust` set, ordered by (`revision`, `issued_at`): an earlier one, or another digest at the revision held, refused and counted |
//! | lists       | `<url>/authority/v1/status-lists`, then each list, every `revocation.refresh` (`req1-iam-community.md` Revocation) |
//! | verified    | every list a signed `statuslist+jwt`, checked under the held key set and the issuer before it is held |
//! | source      | the Authority Plane the platform record names, at the address it publishes ([`Source::of_record`]); until the Platform Plane names it (WP-42), `authority.endpoint`, else `authority.url`: REST at `https://`, `TokenService` over gRPC at `grpcs://` (owner decision of 2026-11-15), the same bounds on either |
//! | transport   | from the record, TLS whose server proves the Authority Plane's identifier under `platform.anchor` (`req1-iam-community.md` Who the server is), whatever name it is reached by; from `authority.url`, TLS with the system's authorities and `authority.tls.ca`, in the clear only under `development`; no redirect; 5 s to connect, 15 s in all |
//! | identity    | the first Host identity the key sets are bound to trusted and recorded in the Host's trail, `attested` over a connection proved under `platform.anchor`; any other refused until an operator confirms it |
//! | size        | a key set over 256 KiB, a list over 1 MiB, refused                                         |
//! | failure     | counted, retried from 5 s, doubling up to `revocation.refresh`; what is held serves until a list's `exp`; the lists fetched under the held key set when a new one fails, each list on its own |
//! | reported    | every 15 s: `degraded: token-status` on the Host while a held list has expired, and the metrics below |

use std::sync::Arc;
use std::time::Duration;

use permguard_core::identifier::Identifier;
use permguard_core::metrics::labels;
use permguard_core::platform::PlatformRecord;
use permguard_host::authz::AuthorityTrust;
use permguard_host::authz::access_tokens::Trust as _;
use permguard_host::authz::authority::Contact;
use permguard_host::authz::server::{PlatformAnchor, UnderAnchor};

/// The first retry after a failed fetch.
pub const FIRST_RETRY: Duration = Duration::from_secs(5);
/// How long a connection may take.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a whole fetch may take, connection included.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
/// How often the lists' standing is reported.
pub const WATCH: Duration = Duration::from_secs(15);
/// The most bytes a key set or an index takes.
pub const MAX_DOCUMENT_BYTES: usize = 256 * 1024;

/// Where the Authority Plane's documents are under its URL.
pub const KEYS_PATH: &str = "/authority/v1/keys";
pub const AUTHORITIES_PATH: &str = "/authority/v1/authorities";
pub const LISTS_PATH: &str = "/authority/v1/status-lists";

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

/// The key sets and published authorities refused, by reason.
pub const PUBLISHED_REFUSED: permguard_core::Metric = permguard_core::Metric::counter(
    "permguard_authority_published_rejected_total",
    "Key sets and published authorities of the Authority Plane this Host refused, by reason: \
     keys, signature, malformed, expired, elsewhere, rollback, conflict.",
);

/// The list tokens refused, by reason.
pub const LISTS_REFUSED: permguard_core::Metric = permguard_core::Metric::counter(
    "permguard_token_status_list_rejected_total",
    "Status list tokens this Host refused, by reason: signature, rollback, expired, size.",
);

/// Where the Authority Plane is.
#[derive(Debug, Clone)]
pub struct Source {
    /// The address the platform record publishes, or `authority.endpoint`, else `authority.url`,
    /// without a trailing slash: `https://` or `grpcs://`, and their clear forms under
    /// `development` from `authority.url` only.
    pub url: String,
    /// `authority.tls.ca`, beside the system's authorities, when no `reach` proves who answers.
    pub ca: Option<std::path::PathBuf>,
    pub allow_http: bool,
    /// `revocation.refresh`: how often the key set and the status lists are read.
    pub refresh: Duration,
    /// Who must answer at `url`, proved under `platform.anchor`: the Authority Plane the platform
    /// record names. `None` only on `authority.url`, until the Platform Plane names it (WP-42).
    pub reach: Option<UnderAnchor>,
}

impl Source {
    /// The Authority Plane `record` names, reached at the address it publishes, its attestation
    /// the identifier it names under `anchor` (`req1-iam-community.md` Who the server is, Reach).
    pub fn of_record(
        record: &PlatformRecord,
        anchor: Arc<PlatformAnchor>,
        refresh: Duration,
    ) -> Self {
        let authority = record.authority();
        Self {
            url: authority.url.trim_end_matches('/').to_owned(),
            ca: None,
            allow_http: false,
            refresh,
            reach: Some(UnderAnchor::new(anchor, authority.identifier.clone())),
        }
    }

    /// The identifier the Authority Plane must prove, when the source names one.
    pub fn expected(&self) -> Option<&Identifier> {
        self.reach.as_ref().map(UnderAnchor::expected)
    }

    /// How the Host comes to see the Authority Plane's Host identity through this source.
    fn contact(&self) -> Contact {
        if self.reach.is_some() {
            Contact::Attested
        } else {
            Contact::Unattested
        }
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

/// Starts the fetch of `source` into `trust`, and the report of what it holds.
pub fn drive(
    trust: Arc<AuthorityTrust>,
    source: Source,
    observing: Observing,
) -> anyhow::Result<Refreshing> {
    let tls = Fetcher::of(&source).map_err(anyhow::Error::msg)?;
    let fetching = tokio::spawn(run(
        Arc::clone(&trust),
        source,
        tls,
        observing.metrics.clone(),
        Arc::clone(&observing.time),
    ));
    let reporting = tokio::spawn(async move {
        let mut interval = tokio::time::interval(WATCH);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            report(&trust, &observing);
        }
    });
    Ok(Refreshing(vec![fetching, reporting]))
}

/// Reports the held lists once: the metrics, and `degraded: token-status` on the Host while a
/// held list has expired.
pub fn report(trust: &AuthorityTrust, observing: &Observing) {
    let standing = trust.standing(observing.time.now_secs());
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
    tls: Fetcher,
    metrics: permguard_core::Metrics,
    time: Arc<permguard_host::time::TimeGuard>,
) {
    let mut keys_due = std::time::Instant::now();
    let mut retry = FIRST_RETRY;
    loop {
        let outcome = async {
            let keys = if trust.key_sets().is_none()
                || trust.take_keys_wanted()
                || std::time::Instant::now() >= keys_due
            {
                let fetched = fetch_keys(&trust, &source, &tls, time.now_secs()).await;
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
            let authorities = fetch_authorities(&trust, &source, &tls, time.now_secs()).await;
            let lists = fetch_lists(&trust, &source, &tls, time.now_secs()).await;
            keys.and(authorities).and(lists).map(|()| source.refresh)
        }
        .await;
        let pause = match outcome {
            Ok(cadence) => {
                tracing::debug!(
                    event.name = "authz.authority_refreshed",
                    component = "server",
                    url = %source.url,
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
                    url = %source.url,
                    reason = %reason,
                    "the Authority Plane's keys or lists could not be fetched: what is held serves"
                );
                metrics.count(&REFRESH_FAILURES, &[]);
                let pause = retry;
                retry = (retry * 2).min(source.refresh);
                pause
            }
        };
        // A token naming a key the set lacks, or a list none of which is held, wakes the next
        // round early, within a quarter of a second (BUG-0336).
        let until = std::time::Instant::now() + pause;
        while std::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(250)).await;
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

/// How the keys and lists are fetched: REST over HTTP(S), or the Authority Plane's `TokenService`
/// over gRPC, the scheme of the source deciding (owner decision of 2026-11-15). Both keep the same
/// rules: TLS under the system's authorities and `authority.tls.ca`, the clear only under
/// `development`, the egress gate, the time and size bounds.
pub enum Fetcher {
    Rest(tokio_rustls::TlsConnector),
    Grpc(tokio_rustls::TlsConnector),
}

impl Fetcher {
    /// The fetcher `source`'s scheme names.
    pub fn of(source: &Source) -> Result<Self, String> {
        if source.reach.is_some() && !source.url.starts_with("https://") {
            return Err(format!(
                "`{}`: the Authority Plane the platform record names is reached over https, where \
                 its attestation proves who answers",
                source.url
            ));
        }
        if source.url.starts_with("grpc://") || source.url.starts_with("grpcs://") {
            // HTTP/2, negotiated by ALPN, as gRPC over TLS is.
            Ok(Self::Grpc(connector(source, &[b"h2"])?))
        } else {
            Ok(Self::Rest(connector(source, &[])?))
        }
    }

    /// Where a read is made, as a message says it.
    fn at(&self, source: &Source, rest: &str, rpc: &str) -> String {
        match self {
            Self::Rest(_) => format!("{}{rest}", source.url),
            Self::Grpc(_) => format!("{} TokenService/{rpc}", source.url),
        }
    }

    /// The key set, as the JSON the Authority Plane publishes.
    async fn keys(&self, source: &Source) -> Result<Vec<u8>, String> {
        match self {
            Self::Rest(tls) => {
                get(
                    &format!("{}{KEYS_PATH}", source.url),
                    tls,
                    source.allow_http,
                    MAX_DOCUMENT_BYTES,
                )
                .await
            }
            Self::Grpc(tls) => {
                let answer = grpc(
                    source,
                    tls,
                    MAX_DOCUMENT_BYTES,
                    "GetKeys",
                    |mut client| async move {
                        client
                            .get_keys(crate::authority_v1::GetKeysRequest {})
                            .await
                            .map(|answer| answer.into_inner().jwks_json.into_bytes())
                    },
                )
                .await?;
                bounded(
                    answer,
                    MAX_DOCUMENT_BYTES,
                    &self.at(source, KEYS_PATH, "GetKeys"),
                )
            }
        }
    }

    /// The published authorities, the compact `authorities+jwt`.
    async fn authorities(&self, source: &Source) -> Result<Vec<u8>, String> {
        let max = permguard_host::authz::published::MAX_DOCUMENT_BYTES;
        match self {
            Self::Rest(tls) => {
                get(
                    &format!("{}{AUTHORITIES_PATH}", source.url),
                    tls,
                    source.allow_http,
                    max,
                )
                .await
            }
            Self::Grpc(tls) => {
                let document = grpc(
                    source,
                    tls,
                    max,
                    "GetAuthorities",
                    |mut client| async move {
                        client
                            .get_authorities(crate::authority_v1::GetAuthoritiesRequest {})
                            .await
                            .map(|answer| answer.into_inner().document.into_bytes())
                    },
                )
                .await?;
                bounded(
                    document,
                    max,
                    &self.at(source, AUTHORITIES_PATH, "GetAuthorities"),
                )
            }
        }
    }

    /// The list index, as the JSON the Authority Plane publishes: `{"lists": [...]}`.
    async fn index(&self, source: &Source) -> Result<Vec<u8>, String> {
        match self {
            Self::Rest(tls) => {
                get(
                    &format!("{}{LISTS_PATH}", source.url),
                    tls,
                    source.allow_http,
                    MAX_DOCUMENT_BYTES,
                )
                .await
            }
            Self::Grpc(tls) => {
                let lists = grpc(
                    source,
                    tls,
                    MAX_DOCUMENT_BYTES,
                    "ListStatusLists",
                    |mut client| async move {
                        client
                            .list_status_lists(crate::authority_v1::ListStatusListsRequest {})
                            .await
                            .map(|answer| answer.into_inner().lists)
                    },
                )
                .await?;
                let document = serde_json::to_vec(&serde_json::json!({ "lists": lists }))
                    .map_err(|error| error.to_string())?;
                bounded(
                    document,
                    MAX_DOCUMENT_BYTES,
                    &self.at(source, LISTS_PATH, "ListStatusLists"),
                )
            }
        }
    }

    /// One list, the compact `statuslist+jwt`.
    async fn list(&self, source: &Source, id: &str) -> Result<Vec<u8>, String> {
        let max = permguard_host::authz::status_lists::MAX_LIST_TOKEN_BYTES;
        match self {
            Self::Rest(tls) => {
                get(
                    &format!("{}{LISTS_PATH}/{id}", source.url),
                    tls,
                    source.allow_http,
                    max,
                )
                .await
            }
            Self::Grpc(tls) => {
                let id = id.to_owned();
                let token = grpc(source, tls, max, "GetStatusList", |mut client| async move {
                    client
                        .get_status_list(crate::authority_v1::GetStatusListRequest { id })
                        .await
                        .map(|answer| answer.into_inner().token.into_bytes())
                })
                .await?;
                bounded(token, max, &self.at(source, LISTS_PATH, "GetStatusList"))
            }
        }
    }
}

/// `bytes`, refused when over `max`.
fn bounded(bytes: Vec<u8>, max: usize, at: &str) -> Result<Vec<u8>, String> {
    if bytes.len() > max {
        return Err(format!(
            "{at}: {} bytes, over the {max} allowed",
            bytes.len()
        ));
    }
    Ok(bytes)
}

/// One `TokenService` call over gRPC, bounded: TLS unless `allow_http`, the egress gate, the
/// connection and the whole call within their limits, an answer of at most `max` bytes.
async fn grpc<T, F, Fut>(
    source: &Source,
    tls: &tokio_rustls::TlsConnector,
    max: usize,
    rpc: &str,
    call: F,
) -> Result<T, String>
where
    F: FnOnce(
        crate::authority_v1::token_service_client::TokenServiceClient<tonic::transport::Channel>,
    ) -> Fut,
    Fut: std::future::Future<Output = Result<T, tonic::Status>>,
{
    let at = format!("{} TokenService/{rpc}", source.url);
    permguard_core::authz::check_authority_endpoint(&source.url, source.allow_http)?;
    permguard_core::egress::check(permguard_core::egress::Target::Authority)
        .map_err(|refused| refused.to_string())?;
    let (scheme, rest) = source
        .url
        .split_once("://")
        .ok_or_else(|| format!("`{}` is not a URL", source.url))?;
    let address = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let uri: http::Uri = format!("http://{address}")
        .parse()
        .map_err(|error| format!("`{}` is not a URL: {error}", source.url))?;
    let secure = scheme == "grpcs";
    let host = uri
        .host()
        .ok_or_else(|| format!("`{}` names no host", source.url))?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
    let exchange = async {
        let endpoint = tonic::transport::Endpoint::from_shared(format!("http://{address}"))
            .map_err(|error| format!("`{}`: {error}", source.url))?
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(FETCH_TIMEOUT);
        let channel = if secure {
            let tls = tls.clone();
            endpoint
                .connect_with_connector(tower::service_fn(move |_: http::Uri| {
                    let (tls, host) = (tls.clone(), host.clone());
                    async move {
                        let tcp = tokio::net::TcpStream::connect((host.as_str(), port)).await?;
                        let name = rustls::pki_types::ServerName::try_from(host)
                            .map_err(std::io::Error::other)?;
                        let stream = tls.connect(name, tcp).await?;
                        Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
                    }
                }))
                .await
        } else {
            endpoint.connect().await
        }
        .map_err(|error| format!("connecting to {}: {error}", source.url))?;
        // The answer's bound, with room for the message's own framing.
        let client = crate::authority_v1::token_service_client::TokenServiceClient::new(channel)
            .max_decoding_message_size(max + 1024);
        call(client)
            .await
            .map_err(|status| format!("{at} answered {:?}: {}", status.code(), status.message()))
    };
    tokio::time::timeout(FETCH_TIMEOUT, exchange)
        .await
        .map_err(|_| {
            format!(
                "{at}: no complete answer within {}s",
                FETCH_TIMEOUT.as_secs()
            )
        })?
}

/// Fetches the key sets and holds them, verified at `now`.
async fn fetch_keys(
    trust: &AuthorityTrust,
    source: &Source,
    tls: &Fetcher,
    now: u64,
) -> Result<(), String> {
    let url = tls.at(source, KEYS_PATH, "GetKeys");
    let document = tls.keys(source).await?;
    let jwks: serde_json::Value = serde_json::from_slice(&document)
        .map_err(|error| format!("the key set at {url} is not JSON: {error}"))?;
    let before: std::collections::BTreeSet<String> =
        trust.keys().into_iter().map(|key| key.kid).collect();
    let held = trust
        .accept_keys(&jwks, now, source.contact())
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

/// Fetches the published authorities and holds them when they verify under the held `trust`
/// set and come after the ones held: a refusal is the round's failure, the held ones kept.
async fn fetch_authorities(
    trust: &AuthorityTrust,
    source: &Source,
    tls: &Fetcher,
    now: u64,
) -> Result<(), String> {
    let url = tls.at(source, AUTHORITIES_PATH, "GetAuthorities");
    let document = tls.authorities(source).await?;
    let document = String::from_utf8(document)
        .map_err(|_| format!("the authorities at {url} are not text"))?;
    match trust.accept_authorities(document.trim(), now) {
        Ok(true) => {
            tracing::debug!(
                event.name = "authz.authorities_held",
                component = "server",
                "the Authority Plane's published authorities are held"
            );
            Ok(())
        }
        Ok(false) => Ok(()),
        Err(refusal) => Err(format!("the authorities at {url}: {refusal}")),
    }
}

/// Fetches the index, then every list it names, and holds each one that verifies. Answers when
/// the next round is due: half the shortest `ttl` held, within the bounds.
async fn fetch_lists(
    trust: &AuthorityTrust,
    source: &Source,
    tls: &Fetcher,
    now: u64,
) -> Result<(), String> {
    let url = tls.at(source, LISTS_PATH, "ListStatusLists");
    let document = tls.index(source).await?;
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
        let list_url = format!("{} {id}", tls.at(source, LISTS_PATH, "GetStatusList"));
        let token = match tls.list(source, id).await.and_then(|token| {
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

/// The TLS client of `source`: its server proved to be the Authority Plane the platform record
/// names under `platform.anchor`, whatever name it is reached by; or, on `authority.url`, its DNS
/// name under the system's authorities and `authority.tls.ca`.
fn connector(source: &Source, alpn: &[&[u8]]) -> Result<tokio_rustls::TlsConnector, String> {
    // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
    #[allow(deprecated)]
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| format!("the TLS versions: {error}"))?;
    let mut config = match &source.reach {
        Some(reach) => builder
            .dangerous()
            .with_custom_certificate_verifier(permguard_tls::AttestedServer::new(Arc::new(
                reach.clone(),
            )))
            .with_no_client_auth(),
        None => builder
            .with_root_certificates(roots(source.ca.as_deref())?)
            .with_no_client_auth(),
    };
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// The Authority Plane's published authorities, read once by a client that names no Authority
/// Plane of its own but proves who answers at `url` with `trust` (`req1-iam-community.md`
/// Workspace remotes, Resolution): the key sets, bound to the Host identity they present, then the
/// authorities verified under their `trust` set at `now`, over REST at `https://` or the
/// `TokenService` at `grpcs://`, with the bounds of every fetch here. On a runtime of its own:
/// what a command line calls, outside any.
pub fn published(
    url: &str,
    trust: Arc<dyn permguard_core::tls::ServerTrust>,
    now: u64,
) -> Result<permguard_host::authz::published::PublishedDocument, String> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|error| format!("starting the runtime: {error}"))?
        .block_on(fetch_published(url, trust, now))
}

async fn fetch_published(
    url: &str,
    trust: Arc<dyn permguard_core::tls::ServerTrust>,
    now: u64,
) -> Result<permguard_host::authz::published::PublishedDocument, String> {
    use permguard_host::authz::published::{verify_document, verify_key_sets};
    let source = Source {
        url: url.trim_end_matches('/').to_owned(),
        ca: None,
        allow_http: false,
        refresh: FIRST_RETRY,
        reach: None,
    };
    let attested = |alpn: &[&[u8]]| -> Result<tokio_rustls::TlsConnector, String> {
        // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
        #[allow(deprecated)]
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|error| format!("the TLS versions: {error}"))?
        .dangerous()
        .with_custom_certificate_verifier(permguard_tls::AttestedServer::new(Arc::clone(&trust)))
        .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
    };
    let fetcher = if source.url.starts_with("grpcs://") {
        Fetcher::Grpc(attested(&[b"h2"])?)
    } else if source.url.starts_with("https://") {
        Fetcher::Rest(attested(&[])?)
    } else {
        return Err(format!(
            "`{url}`: the Authority Plane is reached over https or grpcs, where its attestation \
             proves who answers"
        ));
    };
    let at = fetcher.at(&source, KEYS_PATH, "GetKeys");
    let keys: serde_json::Value = serde_json::from_slice(&fetcher.keys(&source).await?)
        .map_err(|error| format!("the key set at {at} is not JSON: {error}"))?;
    let keys =
        verify_key_sets(&keys, now).map_err(|reason| format!("the key set at {at}: {reason}"))?;
    let at = fetcher.at(&source, AUTHORITIES_PATH, "GetAuthorities");
    let document = String::from_utf8(fetcher.authorities(&source).await?)
        .map_err(|_| format!("the authorities at {at} are not text"))?;
    let document = verify_document(document.trim(), &keys.trust.keys, now)
        .map_err(|refusal| format!("the authorities at {at}: {refusal}"))?;
    if !document.in_force(now) {
        return Err(format!("the authorities at {at} are past their expiry"));
    }
    Ok(document)
}

/// The system's authorities, and `ca`'s certificates beside them.
fn roots(ca: Option<&std::path::Path>) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    for certificate in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(certificate);
    }
    if let Some(path) = ca {
        use rustls::pki_types::pem::PemObject as _;
        let pem =
            std::fs::read(path).map_err(|error| format!("reading {}: {error}", path.display()))?;
        for certificate in rustls::pki_types::CertificateDer::pem_slice_iter(&pem) {
            let certificate =
                certificate.map_err(|error| format!("reading {}: {error:?}", path.display()))?;
            roots
                .add(certificate)
                .map_err(|error| format!("adding {}: {error}", path.display()))?;
        }
    }
    Ok(roots)
}

/// One `GET`, bounded: HTTPS unless `allow_http`, no redirect followed, 200 only, at most `max`
/// bytes.
async fn get(
    url: &str,
    tls: &tokio_rustls::TlsConnector,
    allow_http: bool,
    max: usize,
) -> Result<Vec<u8>, String> {
    permguard_core::authz::check_service_url(url, allow_http)?;
    permguard_core::egress::check(permguard_core::egress::Target::Authority)
        .map_err(|refused| refused.to_string())?;
    let uri: http::Uri = url
        .parse()
        .map_err(|error| format!("`{url}` is not a URL: {error}"))?;
    let secure = uri.scheme_str() == Some("https");
    let host = uri.host().ok_or_else(|| format!("`{url}` names no host"))?;
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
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
        let tcp = tokio::time::timeout(
            CONNECT_TIMEOUT,
            tokio::net::TcpStream::connect((host.as_str(), port)),
        )
        .await
        .map_err(|_| {
            format!(
                "connecting to {url}: no answer within {}s",
                CONNECT_TIMEOUT.as_secs()
            )
        })?
        .map_err(|error| format!("connecting to {url}: {error}"))?;
        let response = if secure {
            let name = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|error| format!("the host name of {url}: {error}"))?;
            let stream = tls
                .connect(name, tcp)
                .await
                .map_err(|error| format!("the TLS handshake with {url}: {error}"))?;
            send(hyper_util::rt::TokioIo::new(stream), request).await?
        } else {
            send(hyper_util::rt::TokioIo::new(tcp), request).await?
        };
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
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use permguard_core::authz::{Actor, Authenticator as _, ListenerProfile, Presented};
    use permguard_core::identifier::Identifier;
    use permguard_host::authz::access_tokens::{TokenAuthenticator, Trust};
    use permguard_host::authz::authority::DEFAULT_AUDIENCE;
    use permguard_host::authz::testing::{ISSUER, LIST_ID, TestAuthority, authority_plane};

    /// `token`, on a TLS listener answering as `audiences`.
    fn presented<'a>(token: &'a str, audiences: &'a [Identifier]) -> Presented<'a> {
        Presented::new(None, Some(token)).on(ListenerProfile::Tls, audiences)
    }
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// A private authority and a server certificate it issued for `localhost`: the authority's
    /// PEM, written into `directory`, and the server's TLS configuration.
    #[allow(deprecated)]
    fn pki(directory: &std::path::Path) -> (std::path::PathBuf, Arc<rustls::ServerConfig>) {
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("parameters");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let authority_key = rcgen::KeyPair::generate().expect("a key");
        let authority = params.self_signed(&authority_key).expect("self-signed");
        let issuer = rcgen::Issuer::from_params(&params, &authority_key);
        let server_key = rcgen::KeyPair::generate().expect("a key");
        let server = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
            .expect("parameters")
            .signed_by(&server_key, &issuer)
            .expect("signed");
        let ca = directory.join("ca.pem");
        std::fs::write(&ca, authority.pem()).expect("written");
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![server.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(server_key.serialize_der().into()),
        )
        .expect("the server's certificate");
        (ca, Arc::new(config))
    }

    /// Serves `authority`'s documents over HTTPS on a loopback port, as the Authority Plane's
    /// listener does: the key set, the list index and the list, and one route that redirects.
    async fn serve(authority: Arc<TestAuthority>, config: Arc<rustls::ServerConfig>) -> u16 {
        serve_seen(authority, config, Arc::default()).await
    }

    /// [`serve`], recording in `seen` each path asked and when.
    async fn serve_seen(
        authority: Arc<TestAuthority>,
        config: Arc<rustls::ServerConfig>,
        seen: Arc<std::sync::Mutex<Vec<(String, std::time::Instant)>>>,
    ) -> u16 {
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
                let authority = Arc::clone(&authority);
                let seen = Arc::clone(&seen);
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
                    seen.lock()
                        .expect("the record")
                        .push((path.clone(), std::time::Instant::now()));
                    let (status, body) = if path == KEYS_PATH {
                        ("200 OK", authority.key_set().to_string())
                    } else if path == AUTHORITIES_PATH {
                        ("200 OK", authority.published_authorities())
                    } else if path == LISTS_PATH {
                        (
                            "200 OK",
                            serde_json::json!({"lists": [LIST_ID]}).to_string(),
                        )
                    } else if path == format!("{LISTS_PATH}/{LIST_ID}") {
                        ("200 OK", authority.list_token())
                    } else if path.starts_with("/moved") {
                        ("302 Found", String::new())
                    } else {
                        ("404 Not Found", String::new())
                    };
                    let answer = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nLocation: {KEYS_PATH}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(answer.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        port
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "permguard-authority-refresh-{name}-{}-{}",
            std::process::id(),
            permguard_core::time::unix_now()
        ));
        std::fs::create_dir_all(&directory).expect("the scratch directory");
        directory
    }

    /// `2-security/8` Keys and lists on a Plane: a Host with nothing held fetches the key set and
    /// every list over HTTPS, under the authority `authority.tls.ca` names, and then verifies the
    /// Authority Plane's tokens; a token revoked there is refused here once the lists are fetched
    /// again.
    #[tokio::test]
    async fn the_keys_and_the_lists_are_fetched_over_https_and_a_revocation_reaches_the_host() {
        let directory = scratch("fetch");
        let (ca, config) = pki(&directory);
        let authority = Arc::new(TestAuthority::new());
        let port = serve(Arc::clone(&authority), config).await;
        let source = Source {
            url: format!("https://localhost:{port}"),
            ca: Some(ca.clone()),
            allow_http: false,
            refresh: Duration::from_secs(30),
            reach: None,
        };
        let tls = Fetcher::of(&source).expect("the fetcher");

        let trust = Arc::new(
            AuthorityTrust::in_memory(Some(ISSUER), DEFAULT_AUDIENCE)
                .authority_plane(authority_plane()),
        );
        assert!(trust.anchor().is_none(), "nothing held before the fetch");
        fetch_keys(&trust, &source, &tls, permguard_core::time::unix_now())
            .await
            .expect("the key set");
        assert!(trust.anchor().is_some(), "the key set is held");
        fetch_lists(&trust, &source, &tls, permguard_core::time::unix_now())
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
        fetch_lists(&trust, &source, &tls, permguard_core::time::unix_now())
            .await
            .expect("the lists again");
        assert!(
            authenticator
                .authenticate(&presented(&token, &audiences))
                .is_err(),
            "the revoked token is refused once the new list is held"
        );
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// `revocation.refresh` paces both reads (`req1-iam-community.md` Revocation; D-100): with
    /// nothing asked early, the key set and the status lists are each fetched once a round, a
    /// round every `revocation.refresh`, never sooner and the one no less often than the other.
    #[tokio::test]
    async fn the_keys_and_the_lists_are_read_every_revocation_refresh() {
        let directory = scratch("paced");
        let (ca, config) = pki(&directory);
        let authority = Arc::new(TestAuthority::new());
        let seen: Arc<std::sync::Mutex<Vec<(String, std::time::Instant)>>> = Arc::default();
        let port = serve_seen(Arc::clone(&authority), config, Arc::clone(&seen)).await;
        let refresh = Duration::from_secs(1);
        let source = Source {
            url: format!("https://localhost:{port}"),
            ca: Some(ca),
            allow_http: false,
            refresh,
            reach: None,
        };
        let tls = Fetcher::of(&source).expect("the fetcher");
        let trust = Arc::new(
            AuthorityTrust::in_memory(Some(ISSUER), DEFAULT_AUDIENCE)
                .authority_plane(authority_plane()),
        );
        let running = tokio::spawn(run(
            Arc::clone(&trust),
            source,
            tls,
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
        while asked(KEYS_PATH).len() < 4 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        running.abort();
        let keys = asked(KEYS_PATH);
        let lists = asked(LISTS_PATH);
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
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// SEC-013 at a Host elsewhere: the key sets and the published authorities are fetched over
    /// HTTPS and held only as they come after the ones held: a later revision is held, an
    /// earlier one, or another digest at the revision held, refused and the held one kept; a key
    /// set rotated in is held at its next epoch.
    #[tokio::test]
    async fn sec_013_the_published_authorities_and_key_sets_are_fetched_and_never_go_back() {
        use permguard_host::authz::published::DocumentRefusal;
        use permguard_host::authz::testing::authority;

        let directory = scratch("published");
        let (ca, config) = pki(&directory);
        let publisher = Arc::new(TestAuthority::new());
        let port = serve(Arc::clone(&publisher), config).await;
        let source = Source {
            url: format!("https://localhost:{port}"),
            ca: Some(ca),
            allow_http: false,
            refresh: Duration::from_secs(30),
            reach: None,
        };
        let tls = Fetcher::of(&source).expect("the fetcher");
        let now = permguard_core::time::unix_now();
        let trust = AuthorityTrust::in_memory(Some(ISSUER), DEFAULT_AUDIENCE)
            .authority_plane(authority_plane());
        fetch_keys(&trust, &source, &tls, now)
            .await
            .expect("the key sets");
        let acme = vec![authority(
            "acme-ca",
            "permguard://acme.com/global/eu-west-1/",
        )];
        publisher.publish_authorities(2, now - 10, acme.clone());
        fetch_authorities(&trust, &source, &tls, now)
            .await
            .expect("the authorities");
        let held = trust.authorities(now).expect("held");
        assert_eq!(held.authorities.revision, 2);
        assert_eq!(held.authorities.authorities, acme);

        // An earlier revision, then another digest at the revision held: refused, held kept.
        publisher.publish_authorities(1, now, acme.clone());
        let refused = fetch_authorities(&trust, &source, &tls, now)
            .await
            .expect_err("an earlier revision");
        assert!(refused.contains("rollback"), "{refused}");
        publisher.publish_authorities(2, now, vec![authority("evil-ca", "permguard://acme.com/")]);
        let refused = fetch_authorities(&trust, &source, &tls, now)
            .await
            .expect_err("another digest at the revision");
        assert!(refused.contains("conflict"), "{refused}");
        assert_eq!(trust.authorities(now).expect("held").token, held.token);
        assert!(matches!(
            trust.accept_authorities(&publisher.published_authorities(), now),
            Err(DocumentRefusal::Conflict { revision: 2 })
        ));
        let counted = trust.take_published_refused();
        assert!(counted.contains(&("conflict", 2)), "{counted:?}");

        // A rotation: the `tokens` set at its next epoch, held at the next fetch.
        let before = trust.key_sets().expect("held").tokens.epoch;
        publisher.rotate();
        fetch_keys(&trust, &source, &tls, now)
            .await
            .expect("the rotated set");
        assert_eq!(trust.key_sets().expect("held").tokens.epoch, before + 1);
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// BUG-0451: after the Authority Plane rotates and revokes its active key, a remote Host's
    /// first token of the new key is not judged until the fetch it asks for, never refused as
    /// not valid, and is served within the boundary's wait; a token naming an unknown key a
    /// moment before does not hold that fetch back, and is itself refused once fetched.
    #[tokio::test]
    async fn a_token_of_a_key_rotated_in_is_served_once_its_key_set_is_fetched() {
        let directory = scratch("rotate");
        let (ca, config) = pki(&directory);
        let authority = Arc::new(TestAuthority::new());
        let port = serve(Arc::clone(&authority), config).await;
        let source = Source {
            url: format!("https://localhost:{port}"),
            ca: Some(ca),
            allow_http: false,
            refresh: Duration::from_secs(30),
            reach: None,
        };
        let tls = Fetcher::of(&source).expect("the fetcher");
        let trust = Arc::new(
            AuthorityTrust::in_memory(Some(ISSUER), DEFAULT_AUDIENCE)
                .authority_plane(authority_plane()),
        );
        let refreshing = tokio::spawn(run(
            Arc::clone(&trust),
            source,
            tls,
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
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// A fetch the transport rules refuse holds nothing: an authority the Host does not trust, a
    /// redirect, and plain HTTP outside `development`.
    #[tokio::test]
    async fn a_fetch_the_transport_refuses_holds_nothing() {
        let directory = scratch("refused");
        let (ca, config) = pki(&directory);
        let authority = Arc::new(TestAuthority::new());
        let port = serve(authority, config).await;
        let trust = AuthorityTrust::in_memory(Some(ISSUER), DEFAULT_AUDIENCE)
            .authority_plane(authority_plane());
        let https = |path: &str| Source {
            url: format!("https://localhost:{port}{path}"),
            ca: Some(ca.clone()),
            allow_http: false,
            refresh: Duration::from_secs(30),
            reach: None,
        };

        // Another authority: the handshake fails, whatever the server answers.
        let elsewhere = scratch("elsewhere");
        let (other, _) = pki(&elsewhere);
        let untrusted = Fetcher::Rest(
            connector(
                &Source {
                    ca: Some(other.clone()),
                    ..https("")
                },
                &[],
            )
            .expect("the connector"),
        );
        let refused = fetch_keys(
            &trust,
            &https(""),
            &untrusted,
            permguard_core::time::unix_now(),
        )
        .await
        .expect_err("an untrusted certificate");
        assert!(refused.contains("TLS handshake"), "{refused}");

        // A redirect is never followed.
        let tls = Fetcher::Rest(connector(&https(""), &[]).expect("the connector"));
        let refused = fetch_keys(
            &trust,
            &https("/moved"),
            &tls,
            permguard_core::time::unix_now(),
        )
        .await
        .expect_err("a redirect");
        assert!(refused.contains("redirects are not followed"), "{refused}");

        // Plain HTTP, outside `development`.
        let clear = Source {
            url: format!("http://localhost:{port}"),
            ca: None,
            allow_http: false,
            refresh: Duration::from_secs(30),
            reach: None,
        };
        assert!(
            fetch_keys(&trust, &clear, &tls, permguard_core::time::unix_now())
                .await
                .is_err()
        );
        assert!(trust.anchor().is_none(), "nothing refused is held");
        let _ = std::fs::remove_dir_all(&directory);
        let _ = std::fs::remove_dir_all(&elsewhere);
    }

    /// The Authority Plane's `TokenService`, answering the three reads from `authority` and
    /// refusing the rest, as a fake of what its gRPC listener serves.
    struct Tokens(Arc<TestAuthority>);

    type Answer<T> = Result<tonic::Response<T>, tonic::Status>;

    #[tonic::async_trait]
    impl crate::authority_v1::token_service_server::TokenService for Tokens {
        async fn get_metadata(
            &self,
            _: tonic::Request<crate::authority_v1::GetMetadataRequest>,
        ) -> Answer<crate::authority_v1::GetMetadataResponse> {
            Err(tonic::Status::unimplemented("not here"))
        }

        async fn issue_token(
            &self,
            _: tonic::Request<crate::authority_v1::IssueTokenRequest>,
        ) -> Answer<crate::authority_v1::IssueTokenResponse> {
            Err(tonic::Status::unimplemented("not here"))
        }

        async fn get_keys(
            &self,
            _: tonic::Request<crate::authority_v1::GetKeysRequest>,
        ) -> Answer<crate::authority_v1::GetKeysResponse> {
            Ok(tonic::Response::new(crate::authority_v1::GetKeysResponse {
                jwks_json: self.0.key_set().to_string(),
            }))
        }

        async fn get_authorities(
            &self,
            _: tonic::Request<crate::authority_v1::GetAuthoritiesRequest>,
        ) -> Answer<crate::authority_v1::GetAuthoritiesResponse> {
            Ok(tonic::Response::new(
                crate::authority_v1::GetAuthoritiesResponse {
                    document: self.0.published_authorities(),
                },
            ))
        }

        async fn list_status_lists(
            &self,
            _: tonic::Request<crate::authority_v1::ListStatusListsRequest>,
        ) -> Answer<crate::authority_v1::ListStatusListsResponse> {
            Ok(tonic::Response::new(
                crate::authority_v1::ListStatusListsResponse {
                    lists: vec![LIST_ID.to_owned()],
                },
            ))
        }

        async fn get_status_list(
            &self,
            request: tonic::Request<crate::authority_v1::GetStatusListRequest>,
        ) -> Answer<crate::authority_v1::GetStatusListResponse> {
            if request.get_ref().id != LIST_ID {
                return Err(tonic::Status::not_found("no such list"));
            }
            Ok(tonic::Response::new(
                crate::authority_v1::GetStatusListResponse {
                    token: self.0.list_token(),
                },
            ))
        }

        async fn list_tokens(
            &self,
            _: tonic::Request<crate::authority_v1::ListTokensRequest>,
        ) -> Answer<crate::authority_v1::ListTokensResponse> {
            Err(tonic::Status::unimplemented("not here"))
        }

        async fn revoke_token(
            &self,
            _: tonic::Request<crate::authority_v1::RevokeTokenRequest>,
        ) -> Answer<crate::authority_v1::RevokeTokenResponse> {
            Err(tonic::Status::unimplemented("not here"))
        }
    }

    /// Serves `authority`'s `TokenService` over TLS with HTTP/2 on a loopback port, as the
    /// Authority Plane's gRPC listener does.
    fn serve_grpc(authority: Arc<TestAuthority>, config: Arc<rustls::ServerConfig>) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("bound").port();
        listener.set_nonblocking(true).expect("non-blocking");
        let mut config = (*config).clone();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let rustls = axum_server::tls_rustls::RustlsConfig::from_config(Arc::new(config));
        let routes = tonic::service::Routes::new(
            crate::authority_v1::token_service_server::TokenServiceServer::new(Tokens(authority)),
        )
        .into_axum_router();
        let server = axum_server::from_tcp_rustls(listener, rustls).expect("the TLS server");
        tokio::spawn(server.serve(routes.into_make_service()));
        port
    }

    /// Owner decision of 2026-11-15: the same keys and lists, the same verification and the same
    /// revocation, fetched from the Authority Plane's `TokenService` over gRPC with TLS, under the
    /// authority `authority.tls.ca` names; and in the clear only under `development`.
    #[tokio::test]
    async fn the_keys_and_the_lists_are_fetched_over_grpc_and_a_revocation_reaches_the_host() {
        let directory = scratch("grpc");
        let (ca, config) = pki(&directory);
        let authority = Arc::new(TestAuthority::new());
        let port = serve_grpc(Arc::clone(&authority), config);
        let source = Source {
            url: format!("grpcs://localhost:{port}"),
            ca: Some(ca.clone()),
            allow_http: false,
            refresh: Duration::from_secs(30),
            reach: None,
        };
        let tls = Fetcher::of(&source).expect("the fetcher");
        assert!(matches!(tls, Fetcher::Grpc(_)));

        let trust = Arc::new(
            AuthorityTrust::in_memory(Some(ISSUER), DEFAULT_AUDIENCE)
                .authority_plane(authority_plane()),
        );
        fetch_keys(&trust, &source, &tls, permguard_core::time::unix_now())
            .await
            .expect("the key set over gRPC");
        assert!(trust.anchor().is_some(), "the key set is held");
        fetch_authorities(&trust, &source, &tls, permguard_core::time::unix_now())
            .await
            .expect("the authorities over gRPC");
        assert!(
            trust
                .authorities(permguard_core::time::unix_now())
                .is_some()
        );
        fetch_lists(&trust, &source, &tls, permguard_core::time::unix_now())
            .await
            .expect("the lists over gRPC");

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
        fetch_lists(&trust, &source, &tls, permguard_core::time::unix_now())
            .await
            .expect("the lists again");
        assert!(
            authenticator
                .authenticate(&presented(&token, &audiences))
                .is_err(),
            "the revoked token is refused once the new list is held"
        );

        // Another authority: the handshake fails, and nothing more is held.
        let elsewhere = scratch("grpc-elsewhere");
        let (other, _) = pki(&elsewhere);
        let untrusted = Source {
            ca: Some(other),
            ..source.clone()
        };
        let fresh = AuthorityTrust::in_memory(Some(ISSUER), DEFAULT_AUDIENCE)
            .authority_plane(authority_plane());
        let refused = fetch_keys(
            &fresh,
            &untrusted,
            &Fetcher::of(&untrusted).expect("a fetcher"),
            permguard_core::time::unix_now(),
        )
        .await
        .expect_err("an untrusted certificate");
        assert!(refused.contains("connecting"), "{refused}");
        assert!(fresh.anchor().is_none());
        // In the clear, outside `development`: refused before anything is sent.
        let clear = Source {
            url: format!("grpc://localhost:{port}"),
            ca: None,
            allow_http: false,
            refresh: Duration::from_secs(30),
            reach: None,
        };
        let refused = fetch_keys(
            &fresh,
            &clear,
            &Fetcher::of(&clear).expect("a fetcher"),
            permguard_core::time::unix_now(),
        )
        .await
        .expect_err("in the clear");
        assert!(refused.contains("development"), "{refused}");
        let _ = std::fs::remove_dir_all(&directory);
        let _ = std::fs::remove_dir_all(&elsewhere);
    }

    /// The TLS configuration of a server showing the attestation `der`, its key `key`.
    #[allow(deprecated)]
    fn attested_config(der: Vec<u8>, key: &rcgen::KeyPair) -> Arc<rustls::ServerConfig> {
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
            .expect("the server's attestation"),
        )
    }

    /// A platform record naming the Authority Plane `authority` at `url`, issuing as [`ISSUER`].
    fn record(authority: &str, url: &str) -> PlatformRecord {
        use permguard_core::platform::{AuthorityPlane, SharedPlane};
        let id = |text: &str| Identifier::parse(text).expect("an identifier");
        let shared = |text: &str| SharedPlane {
            identifier: id(text),
            peer: "https://peer.acme.internal:5445".to_owned(),
            url: "https://read.acme.com".to_owned(),
            history: Vec::new(),
        };
        PlatformRecord::new(
            PlatformRecord::VERSION,
            id("permguard://acme.com/global/eu-west-1/platform-plane"),
            AuthorityPlane {
                identifier: id(authority),
                url: url.to_owned(),
                issuer: ISSUER.to_owned(),
            },
            shared("permguard://acme.com/global/eu-west-1/audit-plane"),
            shared("permguard://acme.com/global/eu-west-1/inventory-plane"),
            format!("sha256:{}", "0".repeat(64)),
        )
        .expect("a platform record")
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

    /// SEC-047, the Authority Plane reached only under `platform.anchor`, tested against
    /// `PlatformRecord` values (`req1-iam-community.md` Who the server is, Reach; Platform Plane):
    /// the Host reaches the Authority Plane the record names at the address it publishes, and
    /// takes its key sets only when its server proves that identifier under the anchor, whatever
    /// name it answers to; its Host identity is then trusted at an attested first contact. A
    /// server attested as another identifier, one attested by another authority than the anchor,
    /// and a record naming another Authority Plane than the one answering are refused at the
    /// handshake, and nothing is held.
    #[tokio::test]
    async fn sec_047_the_authority_plane_is_reached_only_under_the_platform_anchor() {
        use permguard_host::authz::testing::AUTHORITY_PLANE;
        use permguard_host::x509::testing::Ca;

        let ca = Ca::new("acme attestation CA", None);
        let anchor = Arc::new(PlatformAnchor::from_pem(&ca.pem()).expect("the anchor"));
        let publisher = Arc::new(TestAuthority::new());
        let server = |ca: &Ca, identifier: &str| {
            let (der, key) = ca.attest_server(identifier, &["localhost"]);
            attested_config(der, &key)
        };
        let now = permguard_core::time::unix_now();
        let trust = |record: &PlatformRecord, contacts: &Arc<Contacts>| {
            AuthorityTrust::in_memory(Some(&record.authority().issuer), DEFAULT_AUDIENCE)
                .authority_plane(record.authority().identifier.clone())
                .recording(Arc::clone(contacts)
                    as Arc<dyn permguard_host::authz::authority::IdentityRecorder>)
        };

        // The Authority Plane the record names, attested as named under the anchor: held.
        let port = serve(Arc::clone(&publisher), server(&ca, AUTHORITY_PLANE)).await;
        let named = record(AUTHORITY_PLANE, &format!("https://localhost:{port}"));
        let source = Source::of_record(&named, Arc::clone(&anchor), Duration::from_secs(30));
        assert_eq!(source.expected(), Some(&named.authority().identifier));
        let contacts = Arc::new(Contacts::default());
        let held = trust(&named, &contacts);
        let tls = Fetcher::of(&source).expect("the fetcher");
        fetch_keys(&held, &source, &tls, now)
            .await
            .expect("the key sets");
        fetch_authorities(&held, &source, &tls, now)
            .await
            .expect("the authorities");
        let identity = held.identity().expect("trusted at first contact");
        assert_eq!(
            contacts.0.lock().expect("the record").as_slice(),
            &[(identity, Contact::Attested)]
        );
        assert_eq!(
            held.anchor().expect("an anchor").authority.to_string(),
            AUTHORITY_PLANE
        );

        // Refused at the handshake, nothing held: a server attested as another identifier, one
        // attested by another CA, and a record naming another Authority Plane.
        let other_ca = Ca::new("another CA", None);
        let impostor = serve(
            Arc::clone(&publisher),
            server(
                &ca,
                "permguard://acme.com/global/eu-west-1/control-plane/billing",
            ),
        )
        .await;
        let foreign = serve(Arc::clone(&publisher), server(&other_ca, AUTHORITY_PLANE)).await;
        for (record, why) in [
            (
                record(AUTHORITY_PLANE, &format!("https://localhost:{impostor}")),
                "another identifier answers",
            ),
            (
                record(AUTHORITY_PLANE, &format!("https://localhost:{foreign}")),
                "another CA attests it",
            ),
            (
                record(
                    "permguard://acme.com/global/us-east-1/authority-plane",
                    &format!("https://localhost:{port}"),
                ),
                "the record names another Authority Plane",
            ),
        ] {
            let source = Source::of_record(&record, Arc::clone(&anchor), Duration::from_secs(30));
            let contacts = Arc::new(Contacts::default());
            let fresh = trust(&record, &contacts);
            let refused = fetch_keys(
                &fresh,
                &source,
                &Fetcher::of(&source).expect("the fetcher"),
                now,
            )
            .await
            .expect_err(why);
            assert!(refused.contains("TLS handshake"), "{why}: {refused}");
            assert!(
                refused.contains("the server's attestation"),
                "{why}: {refused}"
            );
            assert!(fresh.key_sets().is_none(), "{why}");
            assert!(fresh.identity().is_none(), "{why}");
            assert!(contacts.0.lock().expect("the record").is_empty(), "{why}");
        }

        // Over anything but https, where no attestation proves who answers: refused at once.
        let clear = Source::of_record(
            &record(AUTHORITY_PLANE, &format!("http://localhost:{port}")),
            anchor,
            Duration::from_secs(30),
        );
        assert!(Fetcher::of(&clear).is_err());
    }

    #[test]
    fn a_list_id_names_no_path() {
        assert!(is_list_id("0198f2aa-0000-7000-8000-000000000003"));
        for refused in ["", "../keys", "a/b", "a?b", &"a".repeat(65)] {
            assert!(!is_list_id(refused), "{refused}");
        }
    }
}
