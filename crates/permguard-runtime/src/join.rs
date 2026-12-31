// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A Data Plane's Host joining, by itself and at start, the Control Plane each of its Data Planes
//! follows (`req1-iam-community.md` Memberships, step 2; Example: `billing-dp-01` joins its
//! Control Plane, "nothing to run, their Hosts join at start"): the coordinator is the Control
//! Plane `dataPlane.control` names, reached with that space's token, and the space gets one
//! membership under each grant there that admits it. A join is asked again every minute, sooner
//! while no grant admits the space, so a grant made after the start, or an approval, reaches the
//! space without a restart; a membership approved at once, or by an operator since, is synced at
//! each round. The Host reports `join` degraded while a space it runs follows a Control Plane and
//! holds no membership there.
//!
//! A Control Plane opens no session to a space it holds no registration of (SEC-002; Key
//! registration, step 3: `members.join` after the space registration), so the first join waits, at
//! most [`REGISTRATION_WAIT`], for the registering pass to have registered at the Control Planes
//! this Host follows.

use std::sync::Arc;
use std::time::Duration;

use permguard_core::Health;
use permguard_host::api::HostApi;
use permguard_host_core::ids::PlaneId;

/// What the Host reports while a space that follows a Control Plane holds no membership there.
const CAPABILITY: &str = "join";
/// How often a joined space asks again: the grants made since, the decisions taken since.
const ROUND: Duration = Duration::from_secs(60);
/// The first wait while the coordinator does not answer, doubled up to [`ROUND`].
const FIRST_RETRY: Duration = Duration::from_secs(1);
/// The longest the first join waits for its space's registration at the Control Plane it
/// follows: past it, the join is made all the same, and refused by name if nothing registered.
const REGISTRATION_WAIT: Duration = Duration::from_secs(60);

/// The running joins; dropping it stops them with the server.
pub struct Joining(Vec<tokio::task::JoinHandle<()>>);

impl Drop for Joining {
    fn drop(&mut self) {
        for join in &self.0 {
            join.abort();
        }
    }
}

/// Starts the join of every Data Plane space of this Host that follows a Control Plane; `None`
/// when none does. A Host that cannot reach a coordinator at all, with no client to dial with, is
/// refused at start rather than retried for ever. `registered`, when this Host runs the registering
/// pass, carries the count of spaces it last registered at the Control Planes this Host follows.
pub fn drive(
    api: Arc<HostApi>,
    health: Health,
    registered: Option<tokio::sync::watch::Receiver<usize>>,
) -> anyhow::Result<Option<Joining>> {
    let following = api.following();
    if following.is_empty() {
        return Ok(None);
    }
    if let Err(refusal) = api.can_join() {
        anyhow::bail!(
            "dataPlane.control: this Host cannot reach the Control Plane its Data Plane follows: \
             {}",
            refusal.error().map(ToString::to_string).unwrap_or_default()
        );
    }
    let joined = Arc::new(std::sync::Mutex::new(std::collections::BTreeMap::new()));
    Ok(Some(Joining(
        following
            .into_iter()
            .map(|space| {
                let (api, health, joined, registered) = (
                    Arc::clone(&api),
                    health.clone(),
                    Arc::clone(&joined),
                    registered.clone(),
                );
                tokio::spawn(async move {
                    if let Some(registered) = registered {
                        await_registration(registered, space).await;
                    }
                    join_for_ever(&api, space, &health, &joined).await;
                })
            })
            .collect(),
    )))
}

/// Waits, at most [`REGISTRATION_WAIT`], until the registering pass has registered at the Control
/// Planes this Host follows; past it, says so and lets the join go on, refused by name if the space
/// is still not registered.
async fn await_registration(mut registered: tokio::sync::watch::Receiver<usize>, space: PlaneId) {
    let waited =
        tokio::time::timeout(REGISTRATION_WAIT, registered.wait_for(|count| *count > 0)).await;
    if !matches!(waited, Ok(Ok(_))) {
        tracing::warn!(
            event.name = "host.join_unregistered",
            component = "host",
            space = %space,
            "no space of this Host registered at the Control Plane it follows in time: the join \
             is made all the same"
        );
    }
}

/// Whether each space joined holds a membership now, by space: what `join` reports.
type Joined = Arc<std::sync::Mutex<std::collections::BTreeMap<PlaneId, Result<(), String>>>>;

/// Says on the Host's readiness which spaces hold no membership at the Control Plane they follow,
/// and logs a space's change between holding one and holding none.
fn report(health: &Health, joined: &Joined, space: PlaneId, outcome: Result<(), String>) {
    let mut joined = joined
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let holds = outcome.is_ok();
    if joined.get(&space).map(Result::is_ok) != Some(holds) {
        tracing::info!(
            event.name = "host.join_state",
            component = "host",
            space = %space,
            holds,
            reason = outcome.as_ref().err().map_or("", String::as_str),
            "a space this Host runs holds a membership at the Control Plane it follows, or holds \
             none any more"
        );
    }
    joined.insert(space, outcome);
    let missing: Vec<String> = joined
        .iter()
        .filter_map(|(space, outcome)| outcome.as_ref().err().map(|why| format!("{space}: {why}")))
        .collect();
    if missing.is_empty() {
        health
            .lifecycle()
            .restore(permguard_core::lifecycle::HOST, CAPABILITY);
    } else {
        health.lifecycle().degrade(
            permguard_core::lifecycle::HOST,
            CAPABILITY,
            format!(
                "a space holds no membership at the Control Plane it follows: {}",
                missing.join("; ")
            ),
        );
    }
}

/// Joins `space`'s Control Plane, then asks again every [`ROUND`], and syncs every membership the
/// join answered that this side still holds `pending`.
async fn join_for_ever(api: &HostApi, space: PlaneId, health: &Health, joined: &Joined) {
    let mut wait = FIRST_RETRY;
    loop {
        // Joined, the round's pace exactly; otherwise each wait is spread (`after_round`).
        let mut steady = false;
        match api.join_followed(space).await {
            Ok(views) => {
                let live = views
                    .iter()
                    .filter(|view| {
                        matches!(view.status.as_str(), "pending" | "active" | "suspended")
                    })
                    .count();
                tracing::debug!(
                    event.name = "host.join_answered",
                    component = "host",
                    space = %space,
                    memberships = views.len(),
                    "the Control Plane the space follows answered its join"
                );
                // Admitted, the join is asked again at the round's pace; not yet, sooner, so a
                // grant made just after the start is joined at once.
                let outcome = if live == 0 {
                    Err("no grant there admits it".to_owned())
                } else {
                    wait = ROUND;
                    steady = true;
                    Ok(())
                };
                report(health, joined, space, outcome);
                for view in views.iter().filter(|view| view.status == "pending") {
                    match api.sync_joined(&view.membership_id).await {
                        Ok(synced) if synced.status != "pending" => tracing::info!(
                            event.name = "host.join_decided",
                            component = "host",
                            membership = %synced.membership_id,
                            status = %synced.status,
                            "the coordinator decided the membership this space joined"
                        ),
                        Ok(_) => {}
                        Err(refusal) => tracing::warn!(
                            event.name = "host.join_sync_failed",
                            component = "host",
                            membership = %view.membership_id,
                            reason = %refusal.error().map(ToString::to_string).unwrap_or_default(),
                            "the joined membership could not be synced: trying again"
                        ),
                    }
                }
            }
            Err(refusal) => {
                let retryable = permguard_host::api::members::retryable(&refusal);
                let (reason, detail) = refusal.error().map_or_else(
                    || {
                        (
                            "refused by this Host's authorization".to_owned(),
                            String::new(),
                        )
                    },
                    |error| {
                        (
                            error.to_string(),
                            error.internal_detail().unwrap_or_default().to_owned(),
                        )
                    },
                );
                tracing::warn!(
                    event.name = if retryable { "host.join_retry" } else { "host.join_refused" },
                    component = "host",
                    space = %space,
                    reason = %reason,
                    // What the transport or the coordinator said: the operator's to diagnose
                    // with, never a token or a secret.
                    detail = %detail,
                    // Which side does not trust the other's certificate, and what to change
                    // (BUG-0337); empty for any other failure.
                    hint = trust_hint(&detail).unwrap_or_default(),
                    after_seconds = wait.as_secs(),
                    "the Control Plane the space follows did not take its join: asking again"
                );
                report(health, joined, space, Err(reason));
                // A refusal is asked again too, at the round's pace: permissions and grants change at
                // the Authority Plane and the Control Plane, never here.
                if !retryable {
                    wait = ROUND;
                }
            }
        }
        let (pause, next_wait) = after_round(wait, steady);
        tokio::time::sleep(pause).await;
        wait = next_wait;
    }
}

/// The sleep after a join round, and the wait after it, doubled up to [`ROUND`]: joined, `wait`
/// exactly, the round's pace; otherwise given or taken a fifth, so Hosts that restarted together
/// do not ask together (req5 P7).
fn after_round(wait: Duration, steady: bool) -> (Duration, Duration) {
    let pause = if steady {
        wait
    } else {
        permguard_host::jitter::jittered_duration(wait)
    };
    (pause, (wait * 2).min(ROUND))
}

/// What to change when the join failed on the two Hosts' certificates (BUG-0337): each proves its
/// key with a certificate within its dates that allows its end of the connection, and neither names
/// an authority (`req1-iam-community.md` Configure a listener); `None` for any other failure.
fn trust_hint(detail: &str) -> Option<&'static str> {
    if detail.contains("invalid peer certificate") {
        return Some(
            "the coordinator's certificate is past its dates or does not allow server \
             authentication: it is renewed on the coordinator's Host",
        );
    }
    let refused_ours = [
        "received fatal alert: DecryptError",
        "received fatal alert: BadCertificate",
        "received fatal alert: CertificateExpired",
        "received fatal alert: UnsupportedCertificate",
        "received fatal alert: CertificateUnknown",
    ];
    if refused_ours.iter().any(|alert| detail.contains(alert)) {
        return Some(
            "the coordinator refused this Host's certificate: renew this Host's admin.tls.cert, \
             within its dates and allowing client authentication",
        );
    }
    // The coordinator closed the session's connection under it, which is how a refused client
    // certificate often reaches this side: under TLS 1.3 the coordinator checks this Host's
    // certificate after this side's handshake is done, so the refusal arrives as a channel that
    // cannot come back, a broken pipe, or a request cancelled by the connection closing beneath it
    // (BUG-0337), and there is no alert to read.
    let closed_under = [
        "the peer channel never reconnects",
        "broken pipe",
        "connection closed",
    ];
    if closed_under.iter().any(|closed| detail.contains(closed)) {
        return Some(
            "the coordinator closed the connection during the join, as it does when it refuses \
             this Host's certificate: check that admin.tls.cert is within its dates and allows \
             client authentication, and that the coordinator's listener is `client_auth: \
             credential`",
        );
    }
    None
}

#[cfg(test)]
mod trust {
    use super::trust_hint;

    /// BUG-0337: a join refused on the Hosts' certificates says which side and what to renew; any
    /// other failure says nothing more.
    #[test]
    fn a_trust_failure_names_the_side_and_the_setting() {
        assert!(
            trust_hint("unavailable: invalid peer certificate: Expired")
                .is_some_and(|hint| hint.contains("the coordinator's certificate"))
        );
        assert!(
            trust_hint("received fatal alert: CertificateExpired")
                .is_some_and(|hint| hint.contains("this Host's admin.tls.cert"))
        );
        assert!(
            trust_hint("the peer channel never reconnects")
                .is_some_and(|hint| hint.contains("client_auth: credential"))
        );
        // The detail the I-49 retest logged with no hint.
        assert!(
            trust_hint(
                "`unavailable`: code: 'The operation was cancelled', message: \"operation was \
                 canceled\", source: tonic::transport::Error(Transport, hyper::Error(Canceled, \
                 \"connection closed\"))"
            )
            .is_some_and(|hint| hint.contains("admin.tls.cert"))
        );
        assert_eq!(trust_hint("connection refused"), None);
    }
}

#[cfg(test)]
mod pace {
    use super::*;

    /// req5 P7: a join that is not yet taken sleeps its wait given or taken a fifth, spread across
    /// it; a joined space sleeps the round exactly; the wait doubles up to the round.
    #[test]
    fn the_join_loop_spreads_its_retries_and_keeps_the_round_exact() {
        for base in [FIRST_RETRY, ROUND] {
            let drawn: Vec<Duration> = (0..1_000).map(|_| after_round(base, false).0).collect();
            assert!(
                drawn
                    .iter()
                    .all(|wait| (base * 4 / 5..=base * 6 / 5).contains(wait)),
                "within a fifth of {base:?}"
            );
            let min = drawn.iter().min().copied().unwrap_or_default();
            let max = drawn.iter().max().copied().unwrap_or_default();
            assert!(
                min < base * 21 / 25 && max > base * 29 / 25,
                "spread {min:?}..{max:?} around {base:?}"
            );
        }
        assert_eq!(after_round(ROUND, true), (ROUND, ROUND));
        assert_eq!(after_round(FIRST_RETRY, false).1, FIRST_RETRY * 2);
        assert_eq!(after_round(Duration::from_secs(40), false).1, ROUND);
    }
}
