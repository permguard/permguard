// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! What shipping a stream's batches over a task is held to: the smallest message a ship task must
//! allow, and the pace its signed rate sets.

use std::time::Duration;

use permguard_host_core::manifest::MAX_BOUND;

/// What a ship message carries beside its batch's records and the member's ring statement: the
/// batch's envelope and signature, and the message's framing.
pub const SHIP_OVERHEAD_BYTES: usize = 4096;

/// The smallest `max_body_bytes` with which a ship task carries every batch its member seals for
/// it (BUG-0441); `None` for a task that ships no stream.
///
/// A batch holds one record at least, and travels with the member's ring statement. The floor is
/// therefore the largest ring statement a coordinator accepts, [`MAX_KEYS`] keys of the profile's
/// largest public key and a binding envelope at its bound; [`SHIP_OVERHEAD_BYTES`] for the batch's
/// envelope, signature and framing; and one record at the bound the task's stream enforces, as a
/// sealed batch carries it, base64url and quoted. Below it a member may seal a batch no message
/// of the task carries, and stops the subscription `unshippable`; at or above it every batch of
/// one record ships. It is conservative: smaller records ship under a smaller bound, which the
/// task cannot promise.
///
/// [`MAX_KEYS`]: permguard_host_core::statement::MAX_KEYS
pub fn ship_floor(task: permguard_host_core::manifest::TaskType) -> Option<u64> {
    use permguard_host_core::manifest::TaskType;
    let record = match task {
        TaskType::DECISIONS_SHIP => permguard_core::config::DECISIONS_STREAM_MAX_RECORD_BYTES,
        TaskType::EVENTS_SHIP => permguard_core::config::EVENTS_STREAM_MAX_RECORD_BYTES,
        _ => return None,
    };
    let record = record.div_ceil(3).saturating_mul(4).saturating_add(3);
    let overhead = u64::try_from(SHIP_OVERHEAD_BYTES).unwrap_or(u64::MAX);
    Some(
        largest_statement_bytes()
            .saturating_add(overhead)
            .saturating_add(record),
    )
}

/// The encoded size of the largest ring statement a ship task's batch travels with: the member's
/// `data.attest` ring at the highest epoch a record carries, [`MAX_KEYS`] keys of whichever suite
/// spells the longest, and a binding envelope at its bound.
///
/// [`MAX_KEYS`]: permguard_host_core::statement::MAX_KEYS
fn largest_statement_bytes() -> u64 {
    use base64::Engine as _;
    use permguard_objects::crypto::suite::Suite;

    // A thumbprint is a SHA-256 digest, base64url: every kid of the ring is this long.
    let thumbprint = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0u8; 32]);
    // A space's set is named by its plane id: the longest name a ring of a space takes.
    let ring = permguard_host_core::rings::in_space(
        permguard_host_core::ids::PlaneId::from_bytes([0xff; 16]),
        permguard_host_core::rings::DATA_ATTEST,
    );
    let kid = permguard_objects::crypto::thumbprint::kid(ring, &thumbprint);
    Suite::ALL
        .into_iter()
        .filter_map(|suite| {
            let public = permguard_host_core::keys::PublicKey {
                suite,
                bytes: vec![0xff; suite.public_key_len()],
            };
            let jwk = serde_json::to_string(&crate::keys::ring::jwk_of(&kid, &public)).ok()?;
            let statement = permguard_host_core::statement::RingStatement {
                ring: ring.to_owned(),
                epoch: MAX_BOUND,
                suite,
                keys: vec![jwk; permguard_host_core::statement::MAX_KEYS],
                binding: vec![0xff; permguard_host_core::statement::MAX_BINDING_ENVELOPE_BYTES],
            };
            statement.encode().ok().map(|bytes| bytes.len() as u64)
        })
        .max()
        .unwrap_or(u64::MAX)
}

/// How long a `rate_limited` answer empties the bucket: the bucket and the coordinator disagree.
pub const RATE_LIMITED_WAIT: Duration = Duration::from_secs(1);

/// A task's token bucket: `max_rate_per_minute` messages a minute, at most a second's worth at
/// once, and never fewer than one.
#[derive(Debug, Clone, PartialEq)]
pub struct Bucket {
    rate_per_minute: u64,
    tokens: f64,
    at: Duration,
}

impl Bucket {
    /// A full bucket at `now`.
    pub fn new(rate_per_minute: u64, now: Duration) -> Self {
        let mut bucket = Self {
            rate_per_minute,
            tokens: 0.0,
            at: now,
        };
        bucket.tokens = bucket.capacity();
        bucket
    }

    fn capacity(&self) -> f64 {
        (self.rate_per_minute as f64 / 60.0).ceil().max(1.0)
    }

    fn refill(&mut self, now: Duration) {
        let elapsed = now.saturating_sub(self.at).as_secs_f64();
        self.tokens =
            (self.tokens + elapsed * self.rate_per_minute as f64 / 60.0).min(self.capacity());
        self.at = now;
    }

    /// The rate changed with a manifest revision: kept from now on.
    pub fn rate(&mut self, rate_per_minute: u64, now: Duration) {
        if rate_per_minute != self.rate_per_minute {
            self.refill(now);
            self.rate_per_minute = rate_per_minute;
            self.tokens = self.tokens.min(self.capacity());
        }
    }

    /// Takes a token at `now`: whether one was there.
    pub fn take(&mut self, now: Duration) -> bool {
        self.refill(now);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// How long from `now` until a token is there; zero when one is.
    pub fn wait(&self, now: Duration) -> Duration {
        let mut bucket = self.clone();
        bucket.refill(now);
        if bucket.tokens >= 1.0 || self.rate_per_minute == 0 {
            return Duration::ZERO;
        }
        Duration::from_secs_f64((1.0 - bucket.tokens) * 60.0 / self.rate_per_minute as f64)
    }

    /// Empties the bucket for `wait` from `now`: a `rate_limited` answer.
    pub fn empty_for(&mut self, wait: Duration, now: Duration) {
        self.refill(now);
        self.tokens = -(wait.as_secs_f64() * self.rate_per_minute as f64 / 60.0);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// `1-architecture/6` Shipping, the lease's limits: a task's rate is a token bucket, a
    /// second's worth at once, refilled at the signed rate.
    #[test]
    fn a_tasks_bucket_holds_a_seconds_worth_and_refills_at_its_rate() {
        let mut bucket = Bucket::new(600, ms(0));
        for n in 0..10 {
            assert!(bucket.take(ms(0)), "token {n} of the first second's ten");
        }
        assert!(!bucket.take(ms(0)), "an eleventh at once is over the rate");
        assert_eq!(
            bucket.wait(ms(0)),
            ms(100),
            "one token every 100 ms at 600 a minute"
        );
        assert!(!bucket.take(ms(50)));
        assert!(bucket.take(ms(100)), "refilled after 100 ms");
        assert!(bucket.take(ms(5_000)));
        assert!(bucket.take(ms(5_000)));
        let mut taken = 2;
        while bucket.take(ms(5_000)) {
            taken += 1;
        }
        assert_eq!(
            taken, 10,
            "an idle bucket refills to a second's worth, not more"
        );
    }

    /// A slow rate still lets one message through, and a rate below one a second waits its turn.
    #[test]
    fn a_slow_rate_keeps_one_token_and_waits_for_the_next() {
        let mut bucket = Bucket::new(6, ms(0));
        assert!(bucket.take(ms(0)));
        assert!(!bucket.take(ms(0)));
        assert_eq!(bucket.wait(ms(0)), Duration::from_secs(10));
        assert!(bucket.take(Duration::from_secs(10)));
    }

    /// `rate_limited`: the bucket is emptied for a second, whatever it held.
    #[test]
    fn a_rate_limited_answer_empties_the_bucket_for_a_second() {
        let mut bucket = Bucket::new(600, ms(0));
        bucket.empty_for(RATE_LIMITED_WAIT, ms(0));
        assert!(!bucket.take(ms(900)));
        assert!(bucket.take(ms(1_100)));
    }

    /// A manifest revision changes the rate from then on, never granting what the lower rate
    /// would not have.
    #[test]
    fn a_new_rate_applies_from_its_revision() {
        let mut bucket = Bucket::new(600, ms(0));
        bucket.rate(60, ms(0));
        assert!(bucket.take(ms(0)));
        assert!(
            !bucket.take(ms(0)),
            "a second's worth at 60 a minute is one"
        );
    }

    /// BUG-0441: the floor of a ship task, as the contract and the refusal state it, is the
    /// largest ring statement, the batch's envelope, signature and framing, and one record at
    /// the stream's 256 KiB bound, base64url and quoted; it fits in one peer frame.
    #[test]
    fn a_ship_tasks_floor_is_the_one_the_contract_states() {
        use permguard_host_core::manifest::TaskType;
        let record = (256 * 1024_u64).div_ceil(3) * 4 + 3;
        let floor = ship_floor(TaskType::DECISIONS_SHIP).expect("a floor");
        assert_eq!(floor, ship_floor(TaskType::EVENTS_SHIP).expect("a floor"));
        assert_eq!(
            floor - record - SHIP_OVERHEAD_BYTES as u64,
            largest_statement_bytes()
        );
        assert_eq!(floor, 374_643, "the documented floor");
        assert!(floor <= crate::tasks::MAX_BODY_BYTES as u64);
    }
}
