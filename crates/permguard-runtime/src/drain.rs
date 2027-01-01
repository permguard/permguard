// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What a Host does of its evidence as it stops: its parts ship what they owe, and a recovery
//! drain that completed prints its receipt (WP-5.8, TD-2).

use std::future::{Future, poll_fn};
use std::task::Poll;
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail};
use permguard_core::Drained;
use permguard_host::api::HostApi;
use permguard_host::composition::DrivenPart;

/// The component the drain logs as.
const COMPONENT: &str = "host";

/// How long past the drain deadline a part that cuts its own work is waited for, so that it says
/// what it left: within what the host waits a service for.
const PART_CUT_MARGIN: Duration = Duration::from_millis(250);

/// Prints the drain receipt of a recovery drain that completed (TD-2): one JSON line on standard
/// output, `{"drain_receipt": {"receipt", "bundle"}}`, which the drain controller reads from the
/// Job's log. A receipt the Host refuses to issue (a stream still behind) fails the drain, so the
/// Job never ends in success without one.
pub fn print_receipt(api: &HostApi) -> Result<()> {
    use std::io::Write as _;

    let export = api
        .drain_receipt()
        .map_err(|error| anyhow!("issuing the drain receipt: {error}"))?;
    let line = serde_json::json!({ "drain_receipt": export });
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}").map_err(|error| anyhow!("printing the drain receipt: {error}"))?;
    out.flush()
        .map_err(|error| anyhow!("printing the drain receipt: {error}"))?;
    tracing::info!(
        event.name = "host.drain_receipt",
        component = COMPONENT,
        "the drain completed and its signed receipt is printed"
    );
    Ok(())
}

/// What the parts of a Host run, each by its name, which its services alone reach as it stops,
/// `ServerContext::host_handles`.
pub struct DrivenParts(Vec<(&'static str, Box<dyn DrivenPart>)>);

impl DrivenParts {
    pub(crate) fn new(parts: Vec<(&'static str, Box<dyn DrivenPart>)>) -> Self {
        Self(parts)
    }

    /// Each of them, in the order they run.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &dyn DrivenPart> {
        self.0.iter().map(|(_, part)| part.as_ref())
    }

    /// Ships what each owes, all at once until `deadline`, so none takes the time of another: one
    /// that did not finish by then is cut. The stop says every error and everything left behind.
    pub async fn drain(&self, deadline: Instant) -> Result<Drained> {
        let cut = tokio::time::Instant::now()
            + deadline.saturating_duration_since(Instant::now())
            + PART_CUT_MARGIN;
        let parts = self.0.iter().map(|(name, part)| async move {
            match tokio::time::timeout_at(cut, part.drain(deadline)).await {
                Ok(drained) => drained.map_err(|error| anyhow!("{name}: {error:#}")),
                Err(_) => Err(anyhow!(
                    "{name}: the drain deadline passed before it finished"
                )),
            }
        });

        together(all(parts).await)
    }
}

/// What several drains left, in one: an error when one failed, which says what the others left too.
pub fn together(drained: impl IntoIterator<Item = Result<Drained>>) -> Result<Drained> {
    let mut failed = false;
    let mut left = Vec::new();
    for one in drained {
        match one {
            Ok(Drained::Complete) => {}
            Ok(Drained::Incomplete(why)) => left.push(why),
            Err(error) => {
                failed = true;
                left.push(format!("{error:#}"));
            }
        }
    }
    if failed {
        bail!(left.join("; "));
    }
    Ok(if left.is_empty() {
        Drained::Complete
    } else {
        Drained::Incomplete(left.join("; "))
    })
}

/// What each of `work` answers, in their order, all of it run at once.
async fn all<T>(work: impl Iterator<Item = impl Future<Output = T>>) -> Vec<T> {
    let mut running: Vec<_> = work.map(|one| (Box::pin(one), None)).collect();
    poll_fn(|context| {
        let mut pending = false;
        for (one, answer) in &mut running {
            if answer.is_none() {
                match one.as_mut().poll(context) {
                    Poll::Ready(answered) => *answer = Some(answered),
                    Poll::Pending => pending = true,
                }
            }
        }
        if pending {
            Poll::Pending
        } else {
            Poll::Ready(())
        }
    })
    .await;

    running
        .into_iter()
        .filter_map(|(_, answer)| answer)
        .collect()
}

/// The evidence drained at shutdown for a Host with no listener: the producers ship to their
/// required subscriptions before the deadline, and a stream left behind makes the drain
/// incomplete, marked `unshipped` and resumed at the next start.
///
/// A served Host does this in its Operations API's service, after its requests. A Host embedded in
/// an application has no such service, and would otherwise stop with decisions it owes a
/// coordinator and say nothing: a composition that makes it a member registers this.
#[derive(Debug, Default)]
pub struct EvidenceDrain;

impl permguard_core::Service for EvidenceDrain {
    fn name(&self) -> &'static str {
        "evidence-drain"
    }

    /// Nothing starts: the periodic passes are the composition's, and this is their last one.
    fn start<'a>(
        &'a self,
        _context: &'a permguard_core::ServerContext<'a>,
    ) -> permguard_core::BoxFuture<'a, Result<()>> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn drain<'a>(
        &'a self,
        context: &'a permguard_core::ServerContext<'a>,
        deadline: Instant,
    ) -> permguard_core::BoxFuture<'a, Result<Drained>> {
        Box::pin(async move {
            match context.host_handles::<DrivenParts>() {
                // Nothing runs beside the server, so nothing is owed anybody.
                None => Ok(Drained::Complete),
                Some(parts) => parts.drain(deadline).await,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use permguard_core::BoxFuture;
    use permguard_host::composition::{Handover, HostState, PartDriving};

    use super::*;

    /// How a part ends as it is asked to ship what it owes.
    #[derive(Clone, Copy)]
    enum Ends {
        /// With everything shipped, after `.0`.
        Shipped(Duration),
        Left(&'static str),
        Failed(&'static str),
        Never,
    }

    impl DrivenPart for Ends {
        fn drive<'a>(
            &'a self,
            _: &'a HostState<'a>,
            _: PartDriving<'a>,
        ) -> BoxFuture<'a, Result<Handover>> {
            Box::pin(async { Ok(Box::new(Ok) as Handover) })
        }

        fn drain(&self, _: Instant) -> BoxFuture<'_, Result<Drained>> {
            Box::pin(async {
                match *self {
                    Self::Shipped(after) => {
                        tokio::time::sleep(after).await;
                        Ok(Drained::Complete)
                    }
                    Self::Left(what) => Ok(Drained::Incomplete(what.to_owned())),
                    Self::Failed(why) => bail!(why),
                    Self::Never => std::future::pending().await,
                }
            })
        }
    }

    const BUDGET: Duration = Duration::from_secs(10);

    /// What the stop of a Host whose parts end as `parts` says, and how long it took.
    async fn stopped(parts: &[(&'static str, Ends)]) -> (Result<Drained>, Duration) {
        let parts = parts
            .iter()
            .map(|(name, ends)| (*name, Box::new(*ends) as Box<dyn DrivenPart>))
            .collect();
        let from = tokio::time::Instant::now();
        let drained = tokio::time::timeout(
            BUDGET * 2,
            DrivenParts::new(parts).drain(Instant::now() + BUDGET),
        )
        .await
        .expect("no part holds the stop");
        (drained, from.elapsed())
    }

    /// The stop of a Host is complete once every part shipped what it owed, and names what each
    /// left otherwise.
    #[tokio::test(start_paused = true)]
    async fn the_stop_is_complete_when_every_part_is() {
        let shipped = Ends::Shipped(Duration::ZERO);
        for (parts, expected) in [
            (vec![], Drained::Complete),
            (vec![("one", shipped), ("two", shipped)], Drained::Complete),
            (
                vec![
                    ("one", Ends::Left("a stream")),
                    ("two", shipped),
                    ("three", Ends::Left("a report")),
                ],
                Drained::Incomplete("a stream; a report".to_owned()),
            ),
        ] {
            assert_eq!(stopped(&parts).await.0.expect("drained"), expected);
        }
    }

    /// A part that fails and one that hangs take nothing from the others: each drains in its own
    /// bound, and the stop says every error and everything left behind.
    #[tokio::test(start_paused = true)]
    async fn every_part_drains_whatever_another_does() {
        let (drained, took) = stopped(&[
            ("failing", Ends::Failed("its store is gone")),
            ("hanging", Ends::Never),
            ("slow", Ends::Shipped(BUDGET - Duration::from_secs(1))),
            ("behind", Ends::Left("a stream")),
        ])
        .await;

        let said = format!("{:#}", drained.expect_err("one failed"));
        assert_eq!(
            said,
            "failing: its store is gone; hanging: the drain deadline passed before it finished; \
             a stream"
        );
        assert!(
            (BUDGET..BUDGET + Duration::from_millis(500)).contains(&took),
            "{took:?}"
        );
    }
}
