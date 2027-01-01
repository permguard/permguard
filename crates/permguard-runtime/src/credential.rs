// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The credentials of the Host and of its spaces, watched (`req1-iam-community.md` Run a Plane
//! with its credential).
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
//! An X.509-SVID is watched the same way, read from the Workload API, which renews it with half of
//! its validity left: one warned of is one the Workload API stopped renewing.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use crate::composition::SvidClient;
use std::time::Duration;

use permguard_core::lifecycle::HOST;
use permguard_core::metrics::labels;
use permguard_core::server::AuditRecorder;
use permguard_core::{Metric, Metrics, Subject};
use permguard_host::credential::{AUDIT_CREDENTIAL_EXPIRED, AUDIT_CREDENTIAL_EXPIRING};
use permguard_host::time::TimeGuard;

/// How often the certificates are read.
const EVERY: Duration = Duration::from_secs(60);

/// When each credential stops being valid, by the kind of the space it proves: what an alert
/// reads, ahead of the warning the Host writes in its trail.
///
/// ```promql
/// (permguard_credential_expiry_timestamp_seconds - time()) / 86400 < 10
/// ```
pub const EXPIRY: Metric = Metric::gauge(
    "permguard_credential_expiry_timestamp_seconds",
    "When the credential of the Host or of one of its spaces stops being valid, in seconds since \
     the epoch, by the space's kind.",
);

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

/// Where a credential watched is read.
pub enum Watched {
    /// A certificate file.
    Certificate(PathBuf),
    /// The X.509-SVID `id` the Workload API at `socket` gives.
    Svid { socket: String, id: String },
}

impl Watched {
    /// What names it in a record: the file, or the SVID.
    fn named(&self) -> String {
        match self {
            Self::Certificate(path) => format!("certificate={}", path.display()),
            Self::Svid { id, .. } => format!("svid={id}"),
        }
    }
}

/// The credentials of a Host and its spaces, each named by the kind of the space it proves, and
/// the standing last recorded of each.
pub struct Credentials {
    watched: Vec<(&'static str, Watched)>,
    svids: Option<Arc<dyn SvidClient>>,
    recorded: std::sync::Mutex<HashMap<String, (u64, Standing)>>,
    metrics: Metrics,
}

impl Credentials {
    /// Watches `watched`, an SVID read through `svids`.
    pub fn new(watched: Vec<(&'static str, Watched)>, svids: Option<Arc<dyn SvidClient>>) -> Self {
        Self {
            watched,
            svids,
            recorded: std::sync::Mutex::new(HashMap::new()),
            metrics: Metrics::none(),
        }
    }

    /// The same, recording when each credential ends in `metrics` ([`EXPIRY`]).
    pub fn metered(mut self, metrics: Metrics) -> Self {
        self.metrics = metrics;
        self
    }

    /// When `watched` starts and stops being valid.
    fn validity(&self, watched: &Watched) -> Result<(u64, u64), String> {
        match watched {
            Watched::Certificate(path) => permguard_host::credential::validity_of(path),
            Watched::Svid { socket, id } => {
                let client = self.svids.as_ref().ok_or("no SVID client")?;
                let chain = off_the_runtime(|| client.svid(socket, id))?;
                let leaf = chain
                    .first()
                    .ok_or("the Workload API gave no certificate")?;
                permguard_host::credential::validity_of_der(leaf)
            }
        }
    }

    /// Reads every credential at `now`: what is newly near its end or past it, each once per
    /// certificate, as `(action, target)` for the Host's trail, also said in the log.
    pub fn check(&self, now: u64) -> Vec<(&'static str, String)> {
        let mut found = Vec::new();
        let mut recorded = self
            .recorded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (what, watched) in &self.watched {
            let (not_before, not_after) = match self.validity(watched) {
                Ok(validity) => validity,
                Err(error) => {
                    tracing::warn!(
                        event.name = "host.credential_unreadable",
                        component = HOST,
                        space = *what,
                        error = %error,
                        "a credential's certificate does not read"
                    );
                    continue;
                }
            };
            self.metrics
                .set(&EXPIRY, &[(labels::SPACE, *what)], not_after as f64);
            let standing = Standing::of(not_before, not_after, now);
            let named = watched.named();
            if standing == Standing::Valid || recorded.get(&named) == Some(&(not_after, standing)) {
                continue;
            }
            recorded.insert(named.clone(), (not_after, standing));
            let ends = permguard_core::time::to_rfc3339(i64::try_from(not_after).unwrap_or(0));
            let target = format!("space={what} {named} not_after={ends}");
            if standing == Standing::Expired {
                tracing::error!(
                    event.name = AUDIT_CREDENTIAL_EXPIRED,
                    component = HOST,
                    space = *what,
                    not_after = %ends,
                    "a credential expired: no new token is asked with it, and its space stops \
                     when its last token expires; renew the certificate"
                );
                found.push((AUDIT_CREDENTIAL_EXPIRED, target));
            } else {
                tracing::warn!(
                    event.name = AUDIT_CREDENTIAL_EXPIRING,
                    component = HOST,
                    space = *what,
                    not_after = %ends,
                    "a credential is near its end: renew the certificate"
                );
                found.push((AUDIT_CREDENTIAL_EXPIRING, target));
            }
        }
        found
    }
}

/// Reads `credentials` every [`EVERY`], for as long as it is polled, recording what it finds through
/// `recorder`.
pub async fn watch(credentials: Credentials, recorder: AuditRecorder, time: Arc<TimeGuard>) {
    let mut interval = tokio::time::interval(EVERY);
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        for (action, target) in credentials.check(time.now_secs()) {
            if let Err(error) = recorder
                .record_on(action, Subject::System(HOST), &target)
                .await
            {
                tracing::error!(
                    event.name = "host.credential_unrecorded",
                    component = HOST,
                    action,
                    error = %error,
                    "a credential's standing could not be recorded"
                );
            }
        }
    }
}

/// Runs `work`, which blocks on a runtime of its own, on a thread outside the one the caller runs
/// on: a runtime is never started inside another.
pub(crate) fn off_the_runtime<T: Send>(
    work: impl FnOnce() -> Result<T, String> + Send,
) -> Result<T, String> {
    std::thread::scope(|scope| {
        scope
            .spawn(work)
            .join()
            .unwrap_or_else(|_| Err("the read stopped unexpectedly".to_owned()))
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;
    use crate::composition::Published;

    const DAY: u64 = 86_400;

    /// The last value of each gauge, by its name and its `space`.
    #[derive(Debug, Default)]
    struct Gauges(std::sync::Mutex<HashMap<(&'static str, String), f64>>);

    impl permguard_core::Recorder for Gauges {
        fn record(&self, metric: &Metric, labels: &[permguard_core::Label<'_>], value: f64) {
            let space = labels
                .iter()
                .find(|(name, _)| name.as_str() == "space")
                .map(|(_, value)| (*value).to_owned())
                .unwrap_or_default();
            self.0
                .lock()
                .expect("the gauges")
                .insert((metric.name(), space), value);
        }

        fn snapshot(&self) -> Vec<permguard_core::Sample> {
            Vec::new()
        }
    }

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

    /// `req1-iam-community.md` Run a Plane with its credential: a certificate near its end is
    /// warned of and recorded once, then once more when it has expired; a new certificate in its
    /// place is read as its own.
    #[test]
    fn near_expiry_and_expiry_are_recorded_once_each() {
        let dir =
            std::env::temp_dir().join(format!("pg-runtime-credential-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        let path = dir.join("data-plane.pem");
        let write = |days: u64| {
            let mut params = rcgen::CertificateParams::new(Vec::new()).expect("params");
            let start = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
            params.not_before = start.into();
            params.not_after = (start + Duration::from_secs(days * DAY)).into();
            let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
            std::fs::write(&path, params.self_signed(&key).expect("signed").pem())
                .expect("written");
        };
        write(30);
        let watched = Credentials::new(
            vec![("data-plane", Watched::Certificate(path.clone()))],
            None,
        );
        let start = 1_800_000_000;
        assert!(watched.check(start).is_empty());
        let near = watched.check(start + 21 * DAY);
        assert_eq!(near.len(), 1);
        assert_eq!(near[0].0, AUDIT_CREDENTIAL_EXPIRING);
        assert!(near[0].1.contains("space=data-plane"), "{}", near[0].1);
        assert!(watched.check(start + 22 * DAY).is_empty(), "recorded once");
        let expired = watched.check(start + 30 * DAY);
        assert_eq!(
            expired
                .iter()
                .map(|(action, _)| *action)
                .collect::<Vec<_>>(),
            [AUDIT_CREDENTIAL_EXPIRED]
        );
        assert!(watched.check(start + 31 * DAY).is_empty(), "recorded once");
        // Each reading says when it ends, by the space's kind.
        let gauges = Arc::new(Gauges::default());
        let metered = Credentials::new(
            vec![("data-plane", Watched::Certificate(path.clone()))],
            None,
        )
        .metered(Metrics::new(gauges.clone()));
        let _ = metered.check(start);
        assert_eq!(
            gauges
                .0
                .lock()
                .expect("the gauges")
                .get(&(EXPIRY.name(), "data-plane".to_owned())),
            Some(&((start + 30 * DAY) as f64))
        );
        // Renewed: valid again, nothing to record; near its own end, recorded again.
        write(90);
        assert!(watched.check(start + 31 * DAY).is_empty());
        assert_eq!(watched.check(start + 61 * DAY).len(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The Workload API of a test: one SVID, valid an hour from `start`.
    struct OneSvid {
        der: Vec<u8>,
    }

    impl permguard_host::first_contact::SvidKeys for OneSvid {
        fn read(
            &self,
            _socket: &str,
            _id: &str,
        ) -> Result<(Vec<u8>, permguard_host::first_contact::Zeroizing<Vec<u8>>), String> {
            Err("no key is read here".to_owned())
        }
    }

    impl SvidClient for OneSvid {
        fn svid(&self, _socket: &str, _id: &str) -> Result<Vec<Vec<u8>>, String> {
            Ok(vec![self.der.clone()])
        }

        fn published(
            &self,
            _url: &str,
            _platform: &permguard_core::identifier::PermguardId,
            _anchor: Arc<permguard_host::authz::server::PlatformAnchor>,
            _record: Option<&permguard_core::platform::PlatformRecord>,
            _now: u64,
        ) -> Result<Published, String> {
            Err("not read here".to_owned())
        }
    }

    /// Run a Plane with its credential (Certificate near expiry), for a space proved by an
    /// X.509-SVID: the SVID the Workload API gives is watched as a certificate is, warned of with a
    /// third of its validity left, once, then recorded once expired, named by its SPIFFE ID.
    #[test]
    fn an_svid_near_its_end_is_warned_of_and_recorded_as_a_certificate_is() {
        let id = "spiffe://acme.com/global/eu-west-1/platform/data-plane/payments-dp-01";
        let start = 1_800_000_000;
        let mut params = rcgen::CertificateParams::new(Vec::new()).expect("params");
        params.subject_alt_names = vec![rcgen::SanType::URI(
            rcgen::string::Ia5String::try_from(id).expect("a URI"),
        )];
        let begins = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(start);
        params.not_before = begins.into();
        params.not_after = (begins + Duration::from_secs(3_600)).into();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("a key");
        let der = params.self_signed(&key).expect("signed").der().to_vec();
        let watched = Credentials::new(
            vec![(
                "data-plane",
                Watched::Svid {
                    socket: "unix:///run/spire/sockets/agent.sock".to_owned(),
                    id: id.to_owned(),
                },
            )],
            Some(Arc::new(OneSvid { der })),
        );
        assert!(watched.check(start + 1_800).is_empty(), "renewed at half");
        let near = watched.check(start + 2_500);
        assert_eq!(near.len(), 1);
        assert_eq!(near[0].0, AUDIT_CREDENTIAL_EXPIRING);
        assert!(near[0].1.contains(&format!("svid={id}")), "{}", near[0].1);
        assert!(watched.check(start + 2_600).is_empty(), "recorded once");
        let expired = watched.check(start + 3_600);
        assert_eq!(expired.len(), 1);
        assert_eq!(expired[0].0, AUDIT_CREDENTIAL_EXPIRED);
    }
}
