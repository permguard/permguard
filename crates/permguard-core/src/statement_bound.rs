// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! How long a request's store statements may run (`req5-startup-and-lab-robustness.md`, P12).
//!
//! A request is answered within `limits.request_timeout`; past it no caller waits for what its
//! store calls return. A statement stuck behind a lock another session holds would otherwise keep
//! its thread and its connection long after that answer. So the pool a surface runs a request's
//! store calls in sets the request's bound on its thread for as long as the work runs, and a
//! backend reads it when one of its units of work begins: PostgreSQL makes it the unit's
//! `statement_timeout`.
//!
//! Only a request sets one. Background work, migrations and the offline commands run on threads
//! that never pass through such a pool, so their units of work have none and wait as any
//! statement does. The bound is the thread's, set and taken back around one piece of work, as
//! [`crate::egress`] marks the decision path: a pool's threads are reused, and one left bound
//! would bound the next work it runs.

use std::cell::Cell;
use std::time::Duration;

thread_local! {
    /// The bound of the request whose work this thread runs, if it runs one.
    static BOUND: Cell<Option<Duration>> = const { Cell::new(None) };
}

/// Puts the bound back as it was when dropped, even when the work it covers unwinds.
struct Restore(Option<Duration>);

impl Drop for Restore {
    fn drop(&mut self) {
        BOUND.with(|bound| bound.set(self.0));
    }
}

/// Runs `work` with its store statements bounded by `bound`: the request's own timeout.
pub fn within<T>(bound: Duration, work: impl FnOnce() -> T) -> T {
    let _restore = Restore(BOUND.with(|current| current.replace(Some(bound))));
    work()
}

/// The bound of the request whose work this thread runs; `None` outside a request.
pub fn current() -> Option<Duration> {
    BOUND.with(Cell::get)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bound holds for the work it covers and nowhere else: not before, not after, and not
    /// after work that unwound, since the thread runs other work next.
    #[test]
    fn a_bound_holds_for_its_work_alone() {
        assert_eq!(current(), None);
        let seen = within(Duration::from_secs(30), current);
        assert_eq!(seen, Some(Duration::from_secs(30)));
        assert_eq!(current(), None);

        let nested = within(Duration::from_secs(30), || {
            within(Duration::from_secs(5), current)
        });
        assert_eq!(nested, Some(Duration::from_secs(5)));

        let unwound = std::panic::catch_unwind(|| {
            within(Duration::from_secs(1), || panic!("the work unwinds"))
        });
        assert!(unwound.is_err());
        assert_eq!(current(), None, "an unwound work leaves no bound behind");
    }
}
