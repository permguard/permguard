// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The Authority Plane's revocations, read by a coordinating Plane of this process with its own
//! token, every `revocation.refresh` (`req1-iam-community.md` Revocation: Host compromised, Key of
//! a replica revoked; the bounds `revocation.refresh` and `revocation.max_staleness`).
//!
//! ```text
//! every revocation.refresh, the coordinating Plane's own token toward the Authority Plane:
//!   the calls made, again at each tick until they are (the anchor, the platform record)
//!   GET /authority/v1/revocations, every page ─▶ the Hosts and the keys revoked
//!   the Plane applies them, and records the read ─▶ fresh for revocation.max_staleness
//! a tick that fails ─▶ logged; past revocation.max_staleness the Plane is degraded and refuses
//!                      every write it cannot prove is not a revoked Host's or key's
//! ```
//!
//! One pass for every coordinator that reads the list: the Audit Plane, the Inventory Plane, a
//! Control Plane. What it does with what it read is the Plane's ([`Learning`]); the rule that
//! bounds how long it may go without is `permguard_host`'s
//! (`membership::registration::revocations`). A coordinator that holds registrations, the Audit
//! Plane and a Control Plane, reports a revoked Host's keys through [`Reporting`] (CL Memberships:
//! "Control and Audit Planes report a revoked Host's keys with `keys.report`").

use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use permguard_authority_contract::paths::{REVOCATIONS, REVOKED_KEYS};
use permguard_authority_contract::revocations::{HOST, KEY, RevocationList};
use permguard_core::authz::Principal;
use permguard_core::identifier::PermguardId;
use permguard_core::{BoxFuture, codes};
use permguard_host::membership::registration::report::{KeyReport, KeyReports};
use permguard_host::membership::registration::revocations::Revoked;
use permguard_host::session::Refusal;

use super::in_process::{Authority, Parts, Registrants};

/// Whether a coordinating Plane runs degraded: no read of the revocations since its start, or
/// none within `revocation.max_staleness`.
pub const DEGRADED: permguard_core::Metric = permguard_core::Metric::gauge(
    "permguard_revocations_degraded",
    "1 while a coordinating Plane has not read the Authority Plane's revocations since its start \
     or within revocation.max_staleness, refusing every write a revocation would refuse; 0 \
     otherwise. By the Plane's kind.",
);

/// The capability a coordinating Plane reports degraded meanwhile.
pub const CAPABILITY: &str = "revocations";

/// The most revocations one page asks for: a page of revocations each as long as the contract
/// bounds every member of one, with its answer's head, still fits the 1 MiB a background answer
/// may carry (req5 P3).
const PAGE: usize = 250;

/// What the answer's status line and headers may take of the 1 MiB beside the page: the Authority
/// Plane writes them in a few hundred bytes.
const ANSWER_HEAD: usize = 16 * 1024;

const _: () = assert!(
    permguard_authority_contract::revocations::page_longest(PAGE) + ANSWER_HEAD
        <= permguard_peer_client::MAX_BACKGROUND_RESPONSE_BYTES as usize,
    "a page of revocations fits the answer of a background exchange"
);

/// The Authority Plane, as a coordinator reports a revoked Host's keys to it, with its own token
/// (`key-reporter@plane/authority`): `POST /authority/v1/revocations/keys`, until acknowledged.
pub struct Reporting<'a>(pub &'a Authority);

impl KeyReports for Reporting<'_> {
    fn report<'a>(&'a self, report: &'a KeyReport) -> BoxFuture<'a, Result<(), Refusal>> {
        Box::pin(async move {
            let unavailable = |reason: String| Refusal {
                code: codes::common::UNAVAILABLE,
                reason,
            };
            let body =
                serde_json::to_string(report).map_err(|error| unavailable(error.to_string()))?;
            // The same report sent again is the same change: its key is its digest, so a retry
            // after a lost answer is answered with the first result.
            let key = permguard_core::encoding::hex(
                ring::digest::digest(&ring::digest::SHA256, body.as_bytes()).as_ref(),
            );
            let answer = self
                .0
                .client
                .request_keyed(&self.0.endpoint, "POST", REVOKED_KEYS, Some(&body), &key)
                .map_err(|error| unavailable(error.to_string()))?;
            if answer.status == 200 {
                Ok(())
            } else {
                Err(unavailable(format!(
                    "the Authority Plane answered {}: {}",
                    answer.status, answer.body
                )))
            }
        })
    }
}

/// Every page of the revocations `authority` lists to the caller: the Hosts revoked and, when the
/// caller reads them, the keys. An item that does not read fails the read, so nothing is taken as
/// known that was not.
pub fn read(authority: &Authority) -> Result<Revoked, String> {
    let mut revoked = Revoked::default();
    let mut page_token = String::new();
    loop {
        let path = if page_token.is_empty() {
            format!("{REVOCATIONS}?page_size={PAGE}")
        } else {
            format!("{REVOCATIONS}?page_size={PAGE}&page_token={page_token}")
        };
        let answer = authority
            .client
            .get(&authority.endpoint, &path)
            .map_err(|error| error.to_string())?;
        if answer.status != 200 {
            return Err(format!(
                "the Authority Plane answered {}: {}",
                answer.status, answer.body
            ));
        }
        match absorb(&answer.body, &mut revoked)? {
            Some(next) if next != page_token => page_token = next,
            _ => return Ok(revoked),
        }
    }
}

/// Adds the revocations of one page, `body`, to `revoked`, and answers the next page's token,
/// `None` on the last page. An item that does not read fails the page, and with it the whole read.
fn absorb(body: &str, revoked: &mut Revoked) -> Result<Option<String>, String> {
    let page: RevocationList = serde_json::from_str(body)
        .map_err(|error| format!("the revocations do not read: {error}"))?;
    for revocation in page.revocations {
        match revocation.revoked.as_str() {
            HOST => {
                let identifier = revocation
                    .identifier
                    .ok_or("a Host revoked names no identifier")?;
                revoked
                    .hosts
                    .push(PermguardId::parse(&identifier).map_err(|error| {
                        format!("a Host revoked, `{identifier}`, does not read: {error}")
                    })?);
            }
            KEY => revoked.keys.push(
                revocation
                    .thumbprint
                    .ok_or("a key revoked names no thumbprint")?,
            ),
            other => return Err(format!("a revocation of no kind read here: {other:?}")),
        }
    }
    Ok(Some(page.next_page_token).filter(|next| !next.is_empty()))
}

/// What a coordinating Plane does with the revocations it read.
pub trait Learning: Send + Sync + 'static {
    /// The Plane's own identifier: what it reads as.
    fn identifier(&self) -> &PermguardId;

    /// Applies `revoked`, read whole now from `authority`, as `initiator`, on `runtime`: answers
    /// what changed, for the log, `None` when nothing did.
    fn learn(
        &self,
        revoked: &Revoked,
        authority: &Authority,
        initiator: &Principal,
        runtime: &tokio::runtime::Handle,
    ) -> Result<Option<String>, String>;

    /// Whether the Plane is degraded now, its revocations read too long ago.
    fn degraded(&self) -> bool;
}

/// Where a coordinating Plane says how it stands toward the revocations: its health, degraded
/// [`CAPABILITY`] meanwhile, and the gauge [`DEGRADED`].
pub struct Observed {
    pub health: permguard_core::plane::PlaneHealth,
    pub metrics: permguard_core::Metrics,
}

impl Observed {
    /// What the Plane under `context` reports through.
    pub fn of(context: &permguard_core::plane::PlaneContext<'_>) -> Self {
        Self {
            health: context.health(),
            metrics: context.metrics().clone(),
        }
    }

    /// Reports the Plane `identifier`, `degraded` or not.
    fn report(&self, identifier: &PermguardId, degraded: bool) {
        self.metrics.set(
            &DEGRADED,
            &[(
                permguard_core::metrics::labels::SPACE,
                identifier.kind().as_str(),
            )],
            f64::from(u8::from(degraded)),
        );
        if degraded {
            self.health.degrade(
                CAPABILITY,
                "the Authority Plane's revocations have not been read since start, or within \
                 revocation.max_staleness: every write a revocation would refuse is refused \
                 until a read succeeds",
            );
        } else {
            self.health.restore(CAPABILITY);
        }
    }
}

/// One tick: the calls made, if not yet, the revocations read and applied.
fn tick(
    parts: &Parts,
    registrants: &Mutex<Option<Registrants>>,
    plane: &dyn Learning,
    runtime: &tokio::runtime::Handle,
) -> Result<Option<String>, String> {
    let mut made = registrants.lock().unwrap_or_else(PoisonError::into_inner);
    if made.is_none() {
        *made = Some(Registrants::made(parts)?);
    }
    let Some(registrants) = made.as_ref() else {
        return Err("the calls toward the Authority Plane are not made".to_owned());
    };
    let authority = registrants.authority(plane.identifier())?;
    let revoked = read(&authority)?;
    // The Plane acts as itself, vouched for by the Authority Plane it reads.
    let initiator =
        Principal::identified(authority.identifier.to_string(), plane.identifier().clone());
    plane.learn(&revoked, &authority, &initiator, runtime)
}

/// The pass of `plane`, every `every`, its calls made from `parts`: stopped when dropped.
pub struct Watching(tokio::task::JoinHandle<()>);

impl Drop for Watching {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Starts the pass: at once, then every `every`, each tick in its own blocking task; `component`
/// names it in the log.
pub fn watch(
    parts: Parts,
    plane: Arc<dyn Learning>,
    every: Duration,
    component: &'static str,
    observed: Observed,
) -> Watching {
    let registrants = Arc::new(Mutex::new(None));
    let parts = Arc::new(parts);
    Watching(tokio::spawn(async move {
        let mut ticks = tokio::time::interval(every);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            let (parts, registrants, learning) = (
                Arc::clone(&parts),
                Arc::clone(&registrants),
                Arc::clone(&plane),
            );
            let runtime = tokio::runtime::Handle::current();
            let ticked = tokio::task::spawn_blocking(move || {
                let answer = tick(&parts, &registrants, learning.as_ref(), &runtime);
                (answer, learning.degraded())
            })
            .await;
            if let Ok((_, degraded)) = &ticked {
                observed.report(plane.identifier(), *degraded);
            }
            match ticked {
                Ok((Ok(None), _)) => {}
                Ok((Ok(Some(learnt)), _)) => tracing::info!(
                    event.name = "revocations.learnt",
                    component,
                    learnt = %learnt,
                    "revocations learnt from the Authority Plane"
                ),
                Ok((Err(error), true)) => tracing::error!(
                    event.name = "revocations.degraded",
                    component,
                    error = %error,
                    "the Authority Plane's revocations have not been read since start, or within \
                     revocation.max_staleness: degraded, every write refused until a read succeeds"
                ),
                Ok((Err(error), false)) => tracing::warn!(
                    event.name = "revocations.unread",
                    component,
                    error = %error,
                    "the Authority Plane's revocations were not read: the next tick reads them \
                     again"
                ),
                Err(error) => tracing::warn!(
                    event.name = "revocations.unread",
                    component,
                    error = %error,
                    "the revocations' pass stopped: the next tick runs it again"
                ),
            }
        }
    }))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    use super::*;

    const HOST: &str =
        "permguard://acme.com/global/eu-west-1/platform/host/01a26437-4af8-7cdf-a862-9ef8d58f9abf";

    /// The last value of each gauge recorded, by its name.
    #[derive(Debug, Default)]
    struct Gauges(Mutex<std::collections::HashMap<&'static str, (String, f64)>>);

    impl permguard_core::Recorder for Gauges {
        fn record(
            &self,
            metric: &permguard_core::Metric,
            labels: &[permguard_core::Label<'_>],
            value: f64,
        ) {
            let labelled = labels
                .iter()
                .map(|(name, value)| format!("{}={value}", name.as_str()))
                .collect::<Vec<_>>()
                .join(",");
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(metric.name(), (labelled, value));
        }

        fn snapshot(&self) -> Vec<permguard_core::Sample> {
            Vec::new()
        }
    }

    /// `req1-iam-community.md` Revocation (the degraded mode); D-684: a coordinating Plane that has
    /// not read the revocations within `revocation.max_staleness` says so on its health, the
    /// capability `revocations` degraded, and in the gauge `permguard_revocations_degraded` by its
    /// kind; once it reads them again, neither.
    #[test]
    fn sec_008_a_coordinator_past_max_staleness_is_degraded_in_its_health_and_its_gauge() {
        let health = permguard_core::server::Health::new();
        health.lifecycle().enter(
            "audit",
            permguard_core::lifecycle::Kind::Plane,
            true,
            permguard_core::lifecycle::Phase::Serving,
        );
        let gauges = Arc::new(Gauges::default());
        let observed = Observed {
            health: permguard_core::plane::PlaneHealth::new(health.clone(), "audit"),
            metrics: permguard_core::Metrics::new(gauges.clone()),
        };
        let audit = PermguardId::parse(
            "permguard://acme.com/global/eu-west-1/platform/audit-plane/default",
        )
        .expect("the Audit Plane");
        let degraded = |component: &permguard_core::lifecycle::Component| {
            component
                .degraded
                .iter()
                .any(|degraded| degraded.capability == CAPABILITY)
        };
        observed.report(&audit, true);
        assert!(degraded(
            &health.lifecycle().component("audit").expect("the Plane")
        ));
        assert_eq!(
            gauges
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(DEGRADED.name()),
            Some(&("space=audit-plane".to_owned(), 1.0))
        );
        observed.report(&audit, false);
        assert!(!degraded(
            &health.lifecycle().component("audit").expect("the Plane")
        ));
        assert_eq!(
            gauges
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(DEGRADED.name()),
            Some(&("space=audit-plane".to_owned(), 0.0))
        );
    }

    /// `req1-iam-community.md` Revocation (the degraded mode), CL Configuration (Metrics and
    /// degraded states), D-954: the gauge `permguard_revocations_degraded` as the pass reports it,
    /// read from the coordinator's own rule (`Freshness`): 1 from its start until the revocations
    /// are read whole from the Authority Plane, 0 once they are, and 1 again once that read is
    /// older than `revocation.max_staleness`.
    #[test]
    fn sec_008_the_gauge_follows_the_revocations_read_and_their_staleness() {
        use permguard_host::membership::registration::revocations::Freshness;
        let health = permguard_core::server::Health::new();
        health.lifecycle().enter(
            "inventory",
            permguard_core::lifecycle::Kind::Plane,
            true,
            permguard_core::lifecycle::Phase::Serving,
        );
        let gauges = Arc::new(Gauges::default());
        let observed = Observed {
            health: permguard_core::plane::PlaneHealth::new(health, "inventory"),
            metrics: permguard_core::Metrics::new(gauges.clone()),
        };
        let inventory = PermguardId::parse(
            "permguard://acme.com/global/eu-west-1/platform/inventory-plane/default",
        )
        .expect("the Inventory Plane");
        let gauge = || {
            gauges
                .0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(DEGRADED.name())
                .map(|(_, value)| *value)
        };
        let freshness = Freshness::new(Duration::from_secs(60));
        let started = permguard_core::time::unix_now();
        observed.report(&inventory, freshness.degraded(started));
        assert_eq!(gauge(), Some(1.0), "nothing read since its start");

        let authority = authority_answering(vec![page(
            &format!(
                r#"{{"revoked":"host","identifier":"{HOST}","revoked_at":"2026-12-23T10:00:00Z"}}"#
            ),
            "",
        )]);
        read(&authority).expect("the revocations read whole");
        freshness.read(started);
        observed.report(&inventory, freshness.degraded(started + 30));
        assert_eq!(gauge(), Some(0.0), "read within revocation.max_staleness");

        observed.report(&inventory, freshness.degraded(started + 61));
        assert_eq!(
            gauge(),
            Some(1.0),
            "the read is older than revocation.max_staleness"
        );
    }

    /// An Authority Plane that answers each request with the next of `pages`, in order, over plain
    /// HTTP on the loopback: the path the reader asks names the page token it was given.
    fn authority_answering(pages: Vec<String>) -> Authority {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let port = listener.local_addr().expect("its address").port();
        std::thread::spawn(move || {
            for body in pages {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                let mut reader = BufReader::new(stream.try_clone().expect("the stream"));
                let mut line = String::new();
                while reader.read_line(&mut line).is_ok_and(|read| read > 2) {
                    line.clear();
                }
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
                     connection: close\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Authority {
            identifier: PermguardId::parse(
                "permguard://acme.com/global/eu-west-1/platform/authority-plane",
            )
            .expect("an identifier"),
            // The client `Registrants::authority` makes, over plain HTTP.
            client: permguard_peer_client::http::Client::background(
                Duration::from_secs(5),
                permguard_peer_client::tls::TlsOptions::default(),
                false,
            )
            .expect("a client"),
            endpoint: permguard_peer_client::Endpoint::parse(&format!("http://127.0.0.1:{port}"))
                .expect("an endpoint"),
        }
    }

    /// `count` revocations, each with every member as long as the contract bounds it: more than
    /// any one carries, a key's read by its thumbprint alone.
    fn longest(count: usize) -> String {
        use permguard_authority_contract::revocations as contract;
        let view = |index: usize| {
            serde_json::json!({
                "revoked": "key",
                "identifier": "a".repeat(contract::IDENTIFIER_LONGEST),
                "thumbprint": format!("{index:0width$}", width = contract::THUMBPRINT_LONGEST),
                "identity_source": "s".repeat(contract::IDENTITY_SOURCE_LONGEST),
                "serial": "f".repeat(contract::SERIAL_LONGEST),
                "revoked_at": "9".repeat(contract::REVOKED_AT_LONGEST),
            })
            .to_string()
        };
        (0..count).map(view).collect::<Vec<_>>().join(",")
    }

    /// req5 P3: a page of the 250 revocations the watch asks for, each as long as one may be, and
    /// the longest next page token, is read whole through the background client's 1 MiB.
    #[test]
    fn a_page_of_the_longest_revocations_is_read_through_the_background_client() {
        let token = format!(
            "host/{}",
            "a".repeat(permguard_authority_contract::revocations::IDENTIFIER_LONGEST)
        );
        let first = format!(
            r#"{{"revision":{},"revocations":[{}],"next_page_token":"{token}"}}"#,
            u64::MAX,
            longest(PAGE)
        );
        assert!(
            first.len() <= permguard_authority_contract::revocations::page_longest(PAGE),
            "{} bytes",
            first.len()
        );
        let authority = authority_answering(vec![first, page("", "")]);
        let revoked = read(&authority).expect("read whole");
        assert_eq!(revoked.keys.len(), PAGE);
    }

    /// req5 P3: a page past the 1 MiB a background answer carries fails the read: the Plane
    /// degrades rather than read an answer of any size.
    #[test]
    fn a_page_past_one_mib_fails_the_read() {
        let authority = authority_answering(vec![page(&longest(2 * PAGE), "")]);
        let failed = read(&authority).expect_err("refused past its bound");
        assert!(failed.contains("exceeds 1048576 bytes"), "{failed}");
    }

    fn page(items: &str, next: &str) -> String {
        format!(r#"{{"revision":1,"revocations":[{items}],"next_page_token":"{next}"}}"#)
    }

    /// Every page is read, the Hosts and the keys of each taken.
    #[test]
    fn the_revocations_are_read_page_by_page_hosts_and_keys() {
        let authority = authority_answering(vec![
            page(
                &format!(
                    r#"{{"revoked":"host","identifier":"{HOST}","revoked_at":"2026-12-23T10:00:00Z"}}"#
                ),
                "2",
            ),
            page(
                r#"{"revoked":"key","thumbprint":"pjWakjxuKS","revoked_at":"2026-12-23T10:00:00Z"}"#,
                "",
            ),
        ]);
        let revoked = read(&authority).expect("read whole");
        assert_eq!(
            revoked,
            Revoked {
                hosts: vec![PermguardId::parse(HOST).expect("an identifier")],
                keys: vec!["pjWakjxuKS".to_owned()],
            }
        );
    }

    /// D-587: an item that does not read fails the whole read, even after pages that did, so the
    /// coordinator never takes a partial list as the revocations and degrades instead of skipping
    /// a revocation (Revocation, Host compromised: "At the next call").
    #[test]
    fn an_item_that_does_not_read_fails_the_whole_read() {
        let good = page(
            &format!(
                r#"{{"revoked":"host","identifier":"{HOST}","revoked_at":"2026-12-23T10:00:00Z"}}"#
            ),
            "2",
        );
        for bad in [
            r#"{"revoked":"host","identifier":"permguard://acme.com/global/eu-west-1/platform/host/not-a-uuid!","revoked_at":"2026-12-23T10:00:00Z"}"#,
            r#"{"revoked":"host","revoked_at":"2026-12-23T10:00:00Z"}"#,
            r#"{"revoked":"key","revoked_at":"2026-12-23T10:00:00Z"}"#,
            r#"{"revoked":"certificate","thumbprint":"x","revoked_at":"2026-12-23T10:00:00Z"}"#,
            r#"{"identifier":"x","revoked_at":"2026-12-23T10:00:00Z"}"#,
            r#"{"revoked":"key","thumbprint":"x"}"#,
        ] {
            let authority = authority_answering(vec![good.clone(), page(bad, "")]);
            let error = read(&authority).expect_err(bad);
            assert!(!error.is_empty(), "{bad}");
        }
        let authority = authority_answering(vec![good, "not json".to_owned()]);
        read(&authority).expect_err("a page that does not read");
    }
}
