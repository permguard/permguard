// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The audit sweep (WP-3.7, owner decisions of 2026-10-11): at start and every
//! `audit.checkpoint_interval`, one hour by default, every trail is checkpointed, a trail with
//! nothing recorded since its newest checkpoint with a silent one, so no trail is ever silent
//! (`req1-iam-community.md` Audit Plane, Never silent); the sealed days past their retention are
//! deleted, and a registered witness is asked for the co-signatures still missing. A sweep runs on
//! a blocking thread: it reads day files, signs and may wait on the witness.

use std::sync::Arc;
use std::time::Duration;

use permguard_host::audit::Engine;

/// The single job the sweep is (WP-28.2).
pub const JOB: &str = "audit/sweep";

/// How often the sweep at a first start looks whether the ring has its first key.
const FIRST_KEY_POLL: Duration = Duration::from_millis(50);

/// The periodic sweep, stopped when this is dropped.
pub struct Sweeping(tokio::task::JoinHandle<()>);

impl Drop for Sweeping {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Sweeps `engine` now and every `every`, `audit.checkpoint_interval`, until the handle is
/// dropped.
pub fn sweep(engine: Arc<Engine>, jobs: permguard_host::jobs::Jobs, every: Duration) -> Sweeping {
    Sweeping(tokio::spawn(async move {
        // A first start: the ring that seals the trails gets its first key from the key service's
        // startup pass, which runs once the composition serves. The sweep at start waits for it
        // rather than fail a seal no key could make; a ring still without a key an interval later
        // is the sweep's failure to report.
        let started = tokio::time::Instant::now();
        while engine.awaits_first_key() && started.elapsed() < every {
            tokio::time::sleep(FIRST_KEY_POLL).await;
        }
        let mut interval = tokio::time::interval(every);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            let (engine, jobs) = (Arc::clone(&engine), jobs.clone());
            // One instance sweeps the trails an interval: the job's lease (WP-28.2).
            match tokio::task::spawn_blocking(move || {
                let mut swept = Ok(Vec::new());
                jobs.run(JOB, every, &mut || {
                    swept = engine.sweep();
                    swept.is_ok()
                });
                swept
            })
            .await
            {
                Ok(Ok(written)) if !written.is_empty() => tracing::info!(
                    event.name = "audit.swept",
                    component = "host",
                    checkpoints = written.len(),
                    "audit checkpoints sealed"
                ),
                Ok(Ok(_)) => {}
                Ok(Err(error)) => tracing::error!(
                    event.name = "audit.sweep_failed",
                    component = "host",
                    error = %error,
                    "the audit sweep failed; it runs again at the next interval"
                ),
                Err(error) => tracing::error!(
                    event.name = "audit.sweep_failed",
                    component = "host",
                    error = %error,
                    "the audit sweep stopped; it runs again at the next interval"
                ),
            }
        }
    }))
}

/// What `audit verify --directory <dir> [--keys <file>] [--checkpoint <file>]` prints for the
/// Host's trails: the report when every trail verifies, an error carrying it when one does not.
pub fn verify(
    directory: &std::path::Path,
    keys: Option<&std::path::Path>,
    checkpoint: Option<&std::path::Path>,
) -> anyhow::Result<String> {
    let report = permguard_host::audit::verify::verify_directory(directory, keys, checkpoint)
        .map_err(anyhow::Error::msg)?;
    if report.sound() {
        Ok(report.render())
    } else {
        anyhow::bail!("{}", report.render())
    }
}
