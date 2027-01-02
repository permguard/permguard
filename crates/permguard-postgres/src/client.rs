// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! One connection to PostgreSQL, driven by the thread that asks something of it.
//!
//! The store contracts are synchronous, so each connection has a runtime of its own on the asking
//! thread, which drives `tokio-postgres` until what was asked is answered. The `postgres` crate
//! does the same and is not used: it builds its runtime inside its `connect` and blocks there, and
//! the limit it offers, `connect_timeout`, is the TCP connection's alone. A database that accepts
//! and then does not answer held the caller without end, its keepalives answered by the other
//! side's kernel, or by a proxy. Here the whole opening, the name, every address, TLS, the startup
//! and what the server is asked of the connection, is one future, dropped with its socket when its
//! time is over.
//!
//! | What                                                | Its bound                                          |
//! | --------------------------------------------------- | -------------------------------------------------- |
//! | the opening, from the name to [`watched`]           | the connection's wait, for all of it together      |
//! | a statement of this crate's own ([`Bound::Beyond`]) | the connection's wait, past what it may wait for   |
//! | a caller's statement ([`Bound::Server`])            | the server's: `statement_timeout`, when one is set |
//! | the goodbye of a connection closed                  | the connection's wait                              |
//!
//! A connection that ran past a bound is closed: what it was asked is still unanswered on it.
//! Nothing outlives an opening given up but the system's resolver, which cannot be interrupted:
//! its thread ends when the resolver does, within the resolver's own timeouts.

use std::cell::Cell;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::runtime::{Builder, Runtime};
use tokio::time::{Instant, timeout};
use tokio_postgres::config::SslMode;
use tokio_postgres::error::Severity;
use tokio_postgres::tls::MakeTlsConnect;
use tokio_postgres::{AsyncMessage, Error, NoTls, Socket};
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::database::{Config, DbError, SqlError, Tls};

/// The oldest server the Planes are served on: their statements and their tables use what
/// PostgreSQL 13 brought, and the tests of the backend are run on it (`.github/workflows/ci.yml`).
pub const OLDEST_SERVER: u32 = 13;
/// How long a connection is silent before its first keepalive (WP-29.1).
const KEEPALIVE_IDLE: Duration = Duration::from_secs(10);
/// Between two unanswered keepalives.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(5);
/// Unanswered keepalives after which the connection is closed.
const KEEPALIVE_RETRIES: u32 = 3;
/// How long what was sent may stay unacknowledged before the connection is closed.
const TCP_USER_TIMEOUT: Duration = Duration::from_secs(30);
/// How often a statement waiting on the server checks its client is still connected.
const CONNECTION_CHECK: Duration = Duration::from_secs(5);
/// The first server version, as `server_version_num`, that checks it: PostgreSQL 14.
const CONNECTION_CHECK_SINCE: i32 = 140_000;

/// How long an answer is waited for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Bound {
    /// As long as the server takes: the statement is a caller's, and its `statement_timeout`, when
    /// a request set one, is the server's to keep.
    Server,
    /// The connection's wait, past what the statement may itself wait for, a lock say.
    Beyond(Duration),
}

/// The bound of a statement the server answers at once.
pub(crate) const AT_ONCE: Bound = Bound::Beyond(Duration::ZERO);

/// The connection's own side, asked for the next message that answers no statement.
type Wire = Box<dyn FnMut(&mut Context<'_>) -> Poll<Option<Result<AsyncMessage, Error>>> + Send>;

/// The wire of a connection, and what came on it unasked.
struct Driven {
    wire: Wire,
    /// What was notified and not heard yet.
    notified: VecDeque<String>,
}

impl Driven {
    /// Moves what is to be sent and what arrived, until neither moves; whether the connection
    /// ended.
    fn run(&mut self, context: &mut Context<'_>) -> Result<bool, Error> {
        loop {
            match (self.wire)(context) {
                Poll::Ready(Some(Ok(AsyncMessage::Notification(notification)))) => {
                    self.notified.push_back(notification.payload().to_owned());
                }
                Poll::Ready(Some(Ok(AsyncMessage::Notice(notice)))) => {
                    tracing::info!(
                        event.name = "storage.database_notice",
                        component = "host",
                        severity = notice.severity(),
                        code = notice.code().code(),
                        "the database says: {}",
                        notice.message()
                    );
                }
                Poll::Ready(Some(Ok(_))) => {}
                Poll::Ready(Some(Err(error))) => return Err(error),
                Poll::Ready(None) => return Ok(true),
                Poll::Pending => return Ok(false),
            }
        }
    }

    /// What `work`, asked on this connection, is answered.
    async fn until<T>(&mut self, work: impl Future<Output = Result<T, Error>>) -> Result<T, Error> {
        let mut work = pin!(work);
        poll_fn(|context| {
            let moved = self.run(context);
            // The statement's answer comes before the connection's end, which may have arrived
            // with it: a server that ends a connection says why, or that it did the work.
            match (work.as_mut().poll(context), moved) {
                (Poll::Pending, Err(ended)) => Poll::Ready(Err(ended)),
                (answered, _) => answered,
            }
        })
        .await
    }
}

/// Whether `error` is the server's word that it ends the connection, as it does when it is shut
/// down: whatever it was asked, it answers nothing more on it.
pub(crate) fn ends_the_connection(error: &Error) -> bool {
    error.as_db_error().is_some_and(|said| {
        matches!(
            said.parsed_severity(),
            Some(Severity::Fatal | Severity::Panic)
        )
    })
}

/// An open connection. It blocks the thread that calls it, which may not be one that drives
/// asynchronous tasks; so does dropping it.
pub(crate) struct Client {
    /// `None` only while the connection closes.
    asking: Option<tokio_postgres::Client>,
    driven: Driven,
    /// `None` only while the connection closes.
    runtime: Option<Runtime>,
    /// How long an answer given at once is waited for.
    wait: Duration,
    /// Whether an answer did not come within its bound, or was that the server ends the connection:
    /// nothing else is asked on it.
    over: bool,
}

impl Client {
    /// Opens a connection to the database `config` names, within its wait.
    pub(crate) fn open(config: &Config) -> Result<Self, DbError> {
        let runtime = Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| DbError::Unavailable(format!("a connection's runtime: {error}")))?;
        match runtime.block_on(opened(config)) {
            Ok((asking, driven)) => Ok(Self {
                asking: Some(asking),
                driven,
                runtime: Some(runtime),
                wait: config.wait,
                over: false,
            }),
            Err(error) => {
                // Not waited for: the resolver may still be asking, and a runtime dropped waits
                // for it.
                runtime.shutdown_background();
                Err(error)
            }
        }
    }

    /// Whether nothing more can be asked on the connection.
    pub(crate) fn is_closed(&self) -> bool {
        self.over
            || self
                .asking
                .as_ref()
                .is_none_or(tokio_postgres::Client::is_closed)
    }

    /// What `work` asks, answered within `bound`.
    pub(crate) fn ask<T>(
        &mut self,
        bound: Bound,
        work: impl AsyncFnOnce(&tokio_postgres::Client) -> Result<T, Error>,
    ) -> Result<T, SqlError> {
        let (false, Some(asking), Some(runtime)) = (self.over, &self.asking, &self.runtime) else {
            return Err(SqlError::Closed);
        };
        let answer = self.driven.until(work(asking));
        let answered = match bound {
            Bound::Server => runtime.block_on(answer),
            Bound::Beyond(own) => {
                let bound = own.saturating_add(self.wait);
                match runtime.block_on(async { timeout(bound, answer).await }) {
                    Ok(answered) => answered,
                    Err(_) => {
                        self.over = true;
                        return Err(SqlError::Silent(bound));
                    }
                }
            }
        };
        self.over |= answered.as_ref().is_err_and(ends_the_connection);
        answered.map_err(SqlError::Db)
    }

    /// The payload of the next notification, or `None` when none came within `wait`.
    pub(crate) fn notified(&mut self, wait: Duration) -> Result<Option<String>, SqlError> {
        let Some(runtime) = &self.runtime else {
            return Err(SqlError::Closed);
        };
        let driven = &mut self.driven;
        let next = poll_fn(|context| {
            let ended = driven.run(context).map_err(SqlError::Db)?;
            match driven.notified.pop_front() {
                Some(payload) => Poll::Ready(Ok(Some(payload))),
                None if ended => Poll::Ready(Err(SqlError::Closed)),
                None => Poll::Pending,
            }
        });
        runtime
            .block_on(async { timeout(wait, next).await })
            .unwrap_or(Ok(None))
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        // With nobody left to ask, the connection says goodbye to the server and ends. One that
        // stopped answering would say it after the answer it still waits for, and one the server
        // ends has nobody to say it to: each is closed as is.
        self.asking = None;
        let Some(runtime) = self.runtime.take() else {
            return;
        };
        if !self.over {
            let driven = &mut self.driven;
            let goodbye = poll_fn(|context| match driven.run(context) {
                Ok(false) => Poll::Pending,
                Ok(true) | Err(_) => Poll::Ready(()),
            });
            let _ = runtime.block_on(async { timeout(self.wait, goodbye).await });
        }
        runtime.shutdown_background();
    }
}

/// The connection `config` names, opened within its wait.
async fn opened(config: &Config) -> Result<(tokio_postgres::Client, Driven), DbError> {
    let settings = settings(config);
    let tls = match &config.tls {
        Tls::Disabled => None,
        Tls::Verified(roots) => Some(verified(roots)?),
    };
    in_turn(
        &config.host,
        config.wait,
        addresses(config),
        async |address, share| {
            let mut settings = settings.clone();
            // The name too, which TLS checks the server by.
            settings
                .host(&config.host)
                .hostaddr(address.ip())
                .port(address.port());
            match &tls {
                None => attempt(&settings, NoTls, share).await,
                Some(tls) => attempt(&settings, tls.clone(), share).await,
            }
        },
    )
    .await
    .map_err(|why| DbError::Unavailable(format!("connecting: {why}")))
}

/// What `attempt` opens at an address of `host`, within `wait`: the name resolved, then each of its
/// addresses tried in turn, each given an equal share of the time left, so one that does not answer
/// leaves the next its own; or why none was opened. When the name took more than half of the wait,
/// that is why, and no address is said not to have answered in the rest.
async fn in_turn<T>(
    host: &str,
    wait: Duration,
    resolved: impl Future<Output = Result<Vec<SocketAddr>, String>>,
    attempt: impl AsyncFn(SocketAddr, Duration) -> Result<T, Unopened>,
) -> Result<T, String> {
    let started = Instant::now();
    let until = started + wait;
    let addresses = match timeout(wait, resolved).await {
        Ok(addresses) => addresses?,
        Err(_) => return Err(format!("the name `{host}` was not resolved in {wait:?}")),
    };
    let resolving = started.elapsed();
    let mut tried = Vec::with_capacity(addresses.len());
    for (at, address) in addresses.iter().enumerate() {
        let others = u32::try_from(addresses.len() - at).unwrap_or(u32::MAX);
        let share = until.saturating_duration_since(Instant::now()) / others;
        match attempt(*address, share).await {
            Ok(opened) => return Ok(opened),
            Err(why) => tried.push((address, why)),
        }
    }
    let (refused, untold): (Vec<_>, Vec<_>) = tried
        .iter()
        .partition(|(_, why)| matches!(why, Unopened::Refused(_)));
    if resolving > wait / 2 && !untold.is_empty() {
        let refused: String = refused
            .iter()
            .map(|(address, why)| format!("; {address} {why}"))
            .collect();
        return Err(format!(
            "the name `{host}` took {:?} of the {wait:?} to be resolved, and no session was opened \
             in the {:?} left{refused}",
            in_millis(resolving),
            in_millis(wait.saturating_sub(resolving)),
        ));
    }
    Err(match tried.as_slice() {
        [] => format!("the name `{host}` has no address"),
        [(_, Unopened::Refused(why))] => why.clone(),
        [(_, why)] => format!("the database {why} in {wait:?}"),
        several => {
            let several: Vec<String> = several
                .iter()
                .map(|(address, why)| format!("{address} {why}"))
                .collect();
            format!(
                "no address of `{host}` gave a session within {wait:?}: {}",
                several.join("; ")
            )
        }
    })
}

/// `time` as it is told: to the millisecond.
fn in_millis(time: Duration) -> Duration {
    Duration::from_millis(u64::try_from(time.as_millis()).unwrap_or(u64::MAX))
}

/// The addresses of the host, asked of the system on a thread the opening does not wait for past
/// its bound.
async fn addresses(config: &Config) -> Result<Vec<SocketAddr>, String> {
    let (host, port) = (config.host.clone(), config.port);
    tokio::task::spawn_blocking(move || permguard_core::resolve::addresses(&host, port))
        .await
        .map_err(|error| format!("resolving the host: {error}"))?
        .map_err(|error| format!("resolving the host: {error}"))
}

/// What a connection states, whatever address it is made to.
fn settings(config: &Config) -> tokio_postgres::Config {
    let mut settings = tokio_postgres::Config::new();
    settings
        .dbname(&config.database)
        .user(&config.user)
        .application_name("permguard")
        // Never the driver's default, which goes on in the clear when the server answers that it
        // speaks no TLS: whoever answers could be anyone on the way, and the startup that follows
        // names the user and proves the password.
        .ssl_mode(match config.tls {
            Tls::Disabled => SslMode::Disable,
            Tls::Verified(_) => SslMode::Require,
        })
        // A database the network no longer reaches is told within a bound, not by the system's
        // own TCP timeouts, minutes later: what was sent and not acknowledged in
        // TCP_USER_TIMEOUT, or a connection silent and unanswering to its keepalives, is closed,
        // and the unit of work on it fails (iteration 03, WP-29.1).
        .keepalives(true)
        .keepalives_idle(KEEPALIVE_IDLE)
        .keepalives_interval(KEEPALIVE_INTERVAL)
        .keepalives_retries(KEEPALIVE_RETRIES)
        .tcp_user_timeout(TCP_USER_TIMEOUT);
    if let Some(password) = &config.password {
        settings.password(password);
    }
    if let Some(schema) = &config.schema {
        settings.options(format!("-c search_path={schema}"));
    }
    settings
}

/// TLS that takes a server whose certificate `roots` vouch for, and no other.
fn verified(roots: &Arc<rustls::RootCertStore>) -> Result<MakeRustlsConnect, DbError> {
    // rustls 0.23.48 deprecates the ring provider; kept until a provider is chosen again.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(MakeRustlsConnect::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|error| DbError::Unavailable(format!("the TLS versions: {error}")))?
            .with_root_certificates(Arc::clone(roots))
            .with_no_client_auth(),
    ))
}

/// Why an address gave no session.
enum Unopened {
    /// It did not take the connection in its time.
    Unreached,
    /// It took the connection and did not answer in its time.
    Silent,
    /// It said why, or the connection to it failed.
    Refused(String),
}

impl std::fmt::Display for Unopened {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreached => formatter.write_str("did not accept the connection"),
            Self::Silent => formatter.write_str("accepted the connection and did not answer"),
            Self::Refused(why) => write!(formatter, "refused it: {why}"),
        }
    }
}

/// Why a server that says it is `version`, `12.22 (Debian 12.22-1.pgdg120+1)` or `17beta1`, is not
/// used: it is older than [`OLDEST_SERVER`]. One that says no number is not judged.
fn too_old(version: &str) -> Option<String> {
    let major: u32 = version
        .split(|character: char| !character.is_ascii_digit())
        .next()?
        .parse()
        .ok()?;
    (major < OLDEST_SERVER).then(|| {
        format!(
            "the database is PostgreSQL {version}, and this build needs PostgreSQL \
             {OLDEST_SERVER} or later: upgrade the server"
        )
    })
}

/// What the server is asked of each connection: to watch the client as the client watches the
/// server. What a connection holds, a turn, a row, a scope, is given back when the server ends it,
/// and a server left to the system's own keepalives learns that a host died two hours later on
/// Linux; asked this, it learns it within half a minute, whether the host died between two
/// statements, while one waited, or with an answer not yet acknowledged (iteration 03, X171;
/// iteration 05, C12).
fn watched() -> String {
    format!(
        "SET tcp_keepalives_idle = {}; SET tcp_keepalives_interval = {}; \
         SET tcp_keepalives_count = {KEEPALIVE_RETRIES}; SET tcp_user_timeout = {}; \
         SELECT set_config('client_connection_check_interval', '{}', false) \
         WHERE current_setting('server_version_num')::int >= {CONNECTION_CHECK_SINCE}",
        KEEPALIVE_IDLE.as_secs(),
        KEEPALIVE_INTERVAL.as_secs(),
        TCP_USER_TIMEOUT.as_millis(),
        CONNECTION_CHECK.as_millis(),
    )
}

/// One address tried, `settings` naming it, within `share`.
async fn attempt<T>(
    settings: &tokio_postgres::Config,
    tls: T,
    share: Duration,
) -> Result<(tokio_postgres::Client, Driven), Unopened>
where
    T: MakeTlsConnect<Socket>,
    T::Stream: Send + 'static,
{
    let accepted = Cell::new(false);
    let tls = Accepted {
        tls,
        accepted: &accepted,
    };
    let refused = |error| Unopened::Refused(SqlError::Db(error).to_string());
    let opened = async {
        let (asking, mut connection) = settings.connect(tls).await.map_err(refused)?;
        // Before the first statement, one of which an older server does not know.
        if let Some(why) = connection.parameter("server_version").and_then(too_old) {
            return Err(Unopened::Refused(why));
        }
        let mut driven = Driven {
            wire: Box::new(move |context| connection.poll_message(context)),
            notified: VecDeque::new(),
        };
        driven
            .until(asking.batch_execute(&watched()))
            .await
            .map_err(refused)?;
        Ok((asking, driven))
    };
    match timeout(share, opened).await {
        Ok(opened) => opened,
        Err(_) if accepted.get() => Err(Unopened::Silent),
        Err(_) => Err(Unopened::Unreached),
    }
}

/// `tls`, telling when it is asked for: the driver asks once the address took the connection and
/// before anything is said on it, with TLS or without.
struct Accepted<'a, T> {
    tls: T,
    accepted: &'a Cell<bool>,
}

impl<T: MakeTlsConnect<Socket>> MakeTlsConnect<Socket> for Accepted<'_, T> {
    type Stream = T::Stream;
    type TlsConnect = T::TlsConnect;
    type Error = T::Error;

    fn make_tls_connect(&mut self, domain: &str) -> Result<Self::TlsConnect, Self::Error> {
        self.accepted.set(true);
        self.tls.make_tls_connect(domain)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    const WAIT: Duration = Duration::from_secs(12);

    /// A server older than the oldest the Planes are served on is refused by its own version, when
    /// a connection opens, and not by a function it lacks half way through a migration.
    #[test]
    fn a_server_older_than_the_oldest_is_refused_by_its_version() {
        let refused = too_old("12.22 (Debian 12.22-1.pgdg120+1)").expect("refused");
        assert!(
            refused.contains("PostgreSQL 12.22 (Debian 12.22-1.pgdg120+1)")
                && refused.contains("PostgreSQL 13 or later"),
            "{refused}"
        );
        assert!(too_old("9.6.24").is_some());
        for taken in [
            "13.0",
            "13.23 (Debian 13.23-1.pgdg130+1)",
            "17beta1",
            "18",
            "",
            "next",
        ] {
            assert_eq!(too_old(taken), None, "{taken}");
        }
    }

    fn address(last: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, last], 5432))
    }

    /// The opening over `said`, what each address says at once or `None` for one that never does,
    /// its name resolved in `resolving`: its end, the share each address was given, and how long it
    /// all took.
    async fn opening(
        resolving: Duration,
        said: &[Option<Result<(), &str>>],
    ) -> (Result<(), String>, Vec<Duration>, Duration) {
        let started = Instant::now();
        let shares = RefCell::new(Vec::new());
        let addresses: Vec<SocketAddr> = (1..).take(said.len()).map(address).collect();
        let resolved = async {
            tokio::time::sleep(resolving).await;
            Ok(addresses.clone())
        };
        let ended = in_turn("db.test", WAIT, resolved, async |address, share| {
            shares.borrow_mut().push(share);
            let at = addresses.iter().position(|one| *one == address);
            match said[at.expect("an address of the name")] {
                Some(said) => said.map_err(|why| Unopened::Refused(why.to_owned())),
                None => {
                    tokio::time::sleep(share).await;
                    Err(Unopened::Silent)
                }
            }
        })
        .await;
        (ended, shares.into_inner(), started.elapsed())
    }

    /// The wait is the whole opening's, whatever the addresses are and do: on a clock that only
    /// these waits move, so a full machine changes nothing.
    #[tokio::test(start_paused = true)]
    async fn every_address_of_the_host_shares_the_one_wait() {
        let secs = Duration::from_secs;
        let at_once = Duration::ZERO;

        // None answers: a third each, and the wait in all.
        let (ended, shares, took) = opening(at_once, &[None, None, None]).await;
        ended.expect_err("none answers");
        assert_eq!((shares, took), (vec![secs(4); 3], WAIT));

        // One that refuses at once leaves its time to the others.
        let (ended, shares, took) = opening(at_once, &[Some(Err("no")), None, None]).await;
        ended.expect_err("none answers");
        assert_eq!((shares, took), (vec![secs(4), secs(6), secs(6)], WAIT));

        // One that does not answer leaves the next its own.
        let (ended, shares, took) = opening(at_once, &[None, Some(Ok(()))]).await;
        ended.expect("the next answers");
        assert_eq!((shares, took), (vec![secs(6); 2], secs(6)));

        // The time the name took is no longer the addresses'.
        let (ended, shares, took) = opening(secs(4), &[None, None]).await;
        ended.expect_err("none answers");
        assert_eq!((shares, took), (vec![secs(4); 2], WAIT));
    }

    /// Addresses that had next to no time are not told as ones that did not answer in it: the name
    /// took it. What a server said is told whatever the name took.
    #[tokio::test(start_paused = true)]
    async fn a_name_slow_to_resolve_is_told_in_the_place_of_its_addresses() {
        let (resolving, left) = (Duration::from_secs(11), Duration::from_secs(1));
        for said in [vec![None], vec![None, None]] {
            let (ended, _, took) = opening(resolving, &said).await;
            assert_eq!(
                ended.expect_err("no time left"),
                "the name `db.test` took 11s of the 12s to be resolved, and no session was opened \
                 in the 1s left"
            );
            assert_eq!(took, resolving + left);
        }
        let (ended, _, _) = opening(resolving, &[Some(Err("no such user"))]).await;
        assert_eq!(ended.expect_err("refused"), "no such user");
        let (ended, _, _) = opening(resolving, &[Some(Err("no such user")), None]).await;
        assert_eq!(
            ended.expect_err("refused, then no time left"),
            "the name `db.test` took 11s of the 12s to be resolved, and no session was opened in \
             the 1s left; 192.0.2.1:5432 refused it: no such user"
        );

        // Most of the time was the address's.
        let (ended, _, _) = opening(left, &[None]).await;
        assert_eq!(
            ended.expect_err("silent"),
            "the database accepted the connection and did not answer in 12s"
        );
    }
}
