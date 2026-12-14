// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The attestations of the Host and of its spaces, watched (`req1-iam-community.md` Run a Plane
//! with its attestation).
//!
//! | Event                   | What the Host does                                                     |
//! | ----------------------- | ---------------------------------------------------------------------- |
//! | Certificate near expiry | Warns, and records it in its trail, once per certificate               |
//! | Certificate expired     | Says so, and records it: no new token is asked with it, and the space  |
//! |                         | stops when its last token expires (the client's token source refuses)  |
//! | Certificate replaced    | Nothing to record: the next connection reads it, with a new token      |
//!
//! Near expiry is a third of the certificate's validity left, as a workload's token is renewed
//! with a third of its lifetime left: a certificate renewed on that schedule is never warned of.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use permguard_core::Subject;
use permguard_core::lifecycle::HOST;
use permguard_core::server::AuditRecorder;
use permguard_host::attestation::{AUDIT_ATTESTATION_EXPIRED, AUDIT_ATTESTATION_EXPIRING};
use permguard_host::time::TimeGuard;

/// How often the certificates are read.
const EVERY: Duration = Duration::from_secs(60);

/// Where a certificate stands at an instant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    Valid,
    /// A third of its validity left, or less.
    Expiring,
    Expired,
}

impl Standing {
    /// The standing of a certificate valid from `not_before` to `not_after` at `now`.
    pub fn of(not_before: u64, not_after: u64, now: u64) -> Self {
        if now >= not_after {
            Self::Expired
        } else if not_after - now <= not_after.saturating_sub(not_before) / 3 {
            Self::Expiring
        } else {
            Self::Valid
        }
    }
}

/// The attestation certificates of a Host and its spaces, each named by what it attests, and the
/// standing last recorded of each.
pub struct Attestations {
    certificates: Vec<(&'static str, PathBuf)>,
    recorded: std::sync::Mutex<HashMap<PathBuf, (u64, Standing)>>,
}

impl Attestations {
    /// Watches `certificates`.
    pub fn new(certificates: Vec<(&'static str, PathBuf)>) -> Self {
        Self {
            certificates,
            recorded: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Reads every certificate at `now`: what is newly near its end or past it, each once per
    /// certificate, as `(action, target)` for the Host's trail, also said in the log.
    pub fn check(&self, now: u64) -> Vec<(&'static str, String)> {
        let mut found = Vec::new();
        let mut recorded = self
            .recorded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (what, path) in &self.certificates {
            let (not_before, not_after) = match permguard_host::attestation::validity_of(path) {
                Ok(validity) => validity,
                Err(error) => {
                    tracing::warn!(
                        event.name = "host.attestation_unreadable",
                        component = HOST,
                        space = *what,
                        error = %error,
                        "an attestation's certificate does not read"
                    );
                    continue;
                }
            };
            let standing = Standing::of(not_before, not_after, now);
            if standing == Standing::Valid || recorded.get(path) == Some(&(not_after, standing)) {
                continue;
            }
            recorded.insert(path.clone(), (not_after, standing));
            let ends = permguard_core::time::to_rfc3339(i64::try_from(not_after).unwrap_or(0));
            let target = format!(
                "space={what} certificate={} not_after={ends}",
                path.display()
            );
            if standing == Standing::Expired {
                tracing::error!(
                    event.name = AUDIT_ATTESTATION_EXPIRED,
                    component = HOST,
                    space = *what,
                    not_after = %ends,
                    "an attestation expired: no new token is asked with it, and its space stops \
                     when its last token expires; renew the certificate"
                );
                found.push((AUDIT_ATTESTATION_EXPIRED, target));
            } else {
                tracing::warn!(
                    event.name = AUDIT_ATTESTATION_EXPIRING,
                    component = HOST,
                    space = *what,
                    not_after = %ends,
                    "an attestation is near its end: renew the certificate"
                );
                found.push((AUDIT_ATTESTATION_EXPIRING, target));
            }
        }
        found
    }
}

/// The periodic reading, stopped when this is dropped.
pub struct Watching(tokio::task::JoinHandle<()>);

impl Drop for Watching {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Reads `attestations` every [`EVERY`], recording what it finds through `recorder`.
pub fn watch(
    attestations: Attestations,
    recorder: AuditRecorder,
    time: Arc<TimeGuard>,
) -> Watching {
    Watching(tokio::spawn(async move {
        let mut interval = tokio::time::interval(EVERY);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            for (action, target) in attestations.check(time.now_secs()) {
                if let Err(error) = recorder
                    .record_on(action, Subject::System(HOST), &target)
                    .await
                {
                    tracing::error!(
                        event.name = "host.attestation_unrecorded",
                        component = HOST,
                        action,
                        error = %error,
                        "an attestation's standing could not be recorded"
                    );
                }
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    const DAY: u64 = 86_400;

    /// A certificate warned of with a third of its validity left, recorded as expired from its
    /// `notAfter`.
    #[test]
    fn a_certificate_is_near_its_end_with_a_third_of_its_validity_left() {
        let (start, end) = (1_800_000_000, 1_800_000_000 + 30 * DAY);
        assert_eq!(Standing::of(start, end, start), Standing::Valid);
        assert_eq!(
            Standing::of(start, end, end - 10 * DAY - 1),
            Standing::Valid
        );
        assert_eq!(Standing::of(start, end, end - 10 * DAY), Standing::Expiring);
        assert_eq!(Standing::of(start, end, end - 1), Standing::Expiring);
        assert_eq!(Standing::of(start, end, end), Standing::Expired);
    }

    /// `req1-iam-community.md` Run a Plane with its attestation: a certificate near its end is
    /// warned of and recorded once, then once more when it has expired; a new certificate in its
    /// place is read as its own.
    #[test]
    fn near_expiry_and_expiry_are_recorded_once_each() {
        let dir =
            std::env::temp_dir().join(format!("pg-runtime-attestation-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        let path = dir.join("data-plane.pem");
        let write = |days: u64| {
            let mut params = rcgen::CertificateParams::new(Vec::new()).expect("params");
            let start = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
            params.not_before = start.into();
            params.not_after = (start + Duration::from_secs(days * DAY)).into();
            let key = rcgen::KeyPair::generate().expect("a key");
            std::fs::write(&path, params.self_signed(&key).expect("signed").pem())
                .expect("written");
        };
        write(30);
        let watched = Attestations::new(vec![("data-plane", path.clone())]);
        let start = 1_800_000_000;
        assert!(watched.check(start).is_empty());
        let near = watched.check(start + 21 * DAY);
        assert_eq!(near.len(), 1);
        assert_eq!(near[0].0, AUDIT_ATTESTATION_EXPIRING);
        assert!(near[0].1.contains("space=data-plane"), "{}", near[0].1);
        assert!(watched.check(start + 22 * DAY).is_empty(), "recorded once");
        let expired = watched.check(start + 30 * DAY);
        assert_eq!(
            expired
                .iter()
                .map(|(action, _)| *action)
                .collect::<Vec<_>>(),
            [AUDIT_ATTESTATION_EXPIRED]
        );
        assert!(watched.check(start + 31 * DAY).is_empty(), "recorded once");
        // Renewed: valid again, nothing to record; near its own end, recorded again.
        write(90);
        assert!(watched.check(start + 31 * DAY).is_empty());
        assert_eq!(watched.check(start + 61 * DAY).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
