// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The last phase of a start: the server host runs until it is asked to stop or fails, then
//! everything beside it ends within one budget.

use anyhow::{Result, bail};
use permguard_core::{BoxFuture, Config};

use super::Composition;
use super::planes::Registered;

impl Composition {
    /// Serves what `registered` holds until `shutdown` resolves, the run fails, or the Host is
    /// refused by the infrastructure it reads.
    pub(super) async fn run(
        &self,
        shutdown: BoxFuture<'static, ()>,
        config: &Config,
        mut registered: Registered<'_>,
    ) -> Result<()> {
        let prepared = &mut registered.prepared;

        // A graceful stop ships what its Audit Plane has not acknowledged and ends this boot's
        // `audit.ship` sessions first, while the Planes still serve, an Audit Plane of this process
        // among them, so the next boot registers at once and the Host is behind on nothing; a crash
        // says nothing and keeps the clone window (D-941).
        // A Host stops, too, when the first document it reads names no source of a credential it
        // holds (SEC-054): it refuses to start, saying why.
        let mut infrastructure_refused = prepared.context.authority.refused.clone();
        let asked = std::sync::OnceLock::new();
        // The stop signal alone: the host marks itself not ready the moment it resolves, before
        // the close below waits on any other process, and bounds that close (req5 P2).
        let shutdown = Box::pin(async {
            let refused = async {
                // No credential is checked on this Host when nothing can send: it never stops so.
                if infrastructure_refused
                    .wait_for(|refused| *refused)
                    .await
                    .is_err()
                {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                () = shutdown => {}
                () = refused => {}
            }
            let _ = asked.set(tokio::time::Instant::now());
        }) as BoxFuture<'_, ()>;
        let registering = prepared.registering.take();
        let closing = Box::pin(async move {
            if let Some(registering) = registering {
                registering.close(config.shutdown_closing_timeout()).await;
            }
        }) as BoxFuture<'_, ()>;
        let outcome = self
            .server
            .run_closing(&prepared.context.server, shutdown, closing)
            .await;
        // A stop asked has one budget for all of it. A start that failed has used its own to
        // release what it started: what is left of it here is the least a release is given.
        let deadline = match asked.get() {
            Some(asked) => *asked + config.shutdown_timeout(),
            None => tokio::time::Instant::now() + permguard_core::config::MIN_SHUTDOWN_RELEASE,
        };
        let outcome = ended(outcome, registered.prepared.tasks.finish(deadline).await);
        if let Some(reason) = registered
            .prepared
            .context
            .authority
            .platform
            .as_ref()
            .and_then(|platform| platform.stop_reason())
        {
            outcome?;
            bail!("{reason}");
        }

        outcome
    }
}

/// How a run that answered `outcome` ended, once `left`, the tasks still running at the end of its
/// budget, are told: a stop that left one is incomplete, and a failure stays the failure it was.
fn ended(outcome: Result<()>, left: Vec<&'static str>) -> Result<()> {
    if left.is_empty() {
        return outcome;
    }
    tracing::warn!(
        event.name = "server.tasks_left",
        component = "server",
        tasks = %left.join("; "),
        "what runs beside the server did not end within the shutdown budget"
    );
    outcome?;
    Err(anyhow::Error::new(permguard_core::IncompleteDrain {
        unfinished: left
            .into_iter()
            .map(|task| format!("{task}: still running when the shutdown budget ran out"))
            .collect(),
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use std::sync::Arc;

    use permguard_core::{ServerContext, ServerHost};
    use permguard_host::composition::Declaration;
    use tokio::sync::Notify;

    use super::super::testing::TestHost;
    use super::*;

    /// A server host that says when it runs, and returns when it is asked to stop or at once,
    /// failing.
    struct Runs {
        running: Arc<Notify>,
        fails: bool,
    }

    impl ServerHost for Runs {
        fn name(&self) -> &'static str {
            "runs"
        }

        fn run<'a>(
            &'a self,
            _context: &'a ServerContext<'a>,
            shutdown: BoxFuture<'a, ()>,
        ) -> BoxFuture<'a, Result<()>> {
            Box::pin(async move {
                self.running.notify_one();
                if self.fails {
                    bail!("no port");
                }
                shutdown.await;
                Ok(())
            })
        }
    }

    /// ISO-014: a run asked to stop, and one that fails, leave nothing running and nothing of the
    /// volume open, which the process may claim again, and the same process serves the Host next.
    /// What reads the Platform Plane does so for as long as the Host serves.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn iso_014_a_run_that_ended_leaves_nothing_running() {
        let host = TestHost::new("run-ends");
        host.signing();
        host.administered();
        let (running, stop) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let (asked, reading) = (Arc::clone(&stop), Arc::new(()));
        let reads = Arc::clone(&reading);
        let mut composition = host
            .with_data_plane(Declaration::receives_imports)
            .with_keys_factory(permguard_offline::factories::key_manager_for)
            .with_authority_refresh(move |_, _, _| {
                Ok(Box::new(Arc::clone(&reads)) as Box<dyn std::any::Any + Send>)
            })
            .with_shutdown_signal(move || {
                let asked = Arc::clone(&asked);
                Box::pin(async move { asked.notified().await })
            });
        let config = host.data_plane(&composition, "default", &[]);
        let file = host.file();
        let tasks = tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks();

        for (turn, fails) in [
            ("stopped", false),
            ("failed", true),
            ("stopped again", false),
        ] {
            composition.server = Box::new(Runs {
                running: Arc::clone(&running),
                fails,
            });
            let mut out = std::io::sink();
            let served = composition.serve(&config, &file, &mut out);
            let watched = async {
                running.notified().await;
                if !fails {
                    assert_eq!(Arc::strong_count(&reading), 3, "nothing reads the record");
                    assert!(host.claimed().is_err(), "the volume is not claimed");
                    stop.notify_one();
                }
            };

            let (outcome, ()) = tokio::join!(served, watched);

            match outcome {
                Ok(()) => assert!(!fails, "{turn}"),
                Err(error) => assert!(fails && error.to_string() == "no port", "{error:#}"),
            }
            assert_eq!(Arc::strong_count(&reading), 2, "{turn}: the record is read");
            host.left_nothing(tasks, &[], turn).await;
            drop(host.claimed().expect(turn));
        }
    }

    /// A task left running makes a clean stop incomplete, which exits 75, and names it; a failure
    /// stays the one it was.
    #[test]
    fn iso_014_a_task_left_running_is_an_incomplete_stop() {
        ended(Ok(()), Vec::new()).expect("nothing left");
        let left = ended(Ok(()), vec!["the audit sweep"]).expect_err("one is left");
        assert_eq!(
            left.downcast_ref::<permguard_core::IncompleteDrain>(),
            Some(&permguard_core::IncompleteDrain {
                unfinished: vec![
                    "the audit sweep: still running when the shutdown budget ran out".to_owned()
                ],
            })
        );
        let failed = ended(Err(anyhow::anyhow!("no port")), vec!["the audit sweep"]);
        assert_eq!(failed.expect_err("it failed").to_string(), "no port");
    }
}
