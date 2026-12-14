// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! The order a space's security records leave the Host in (`req1-iam-community.md` Restore and
//! clone): across its trails, in `security_seq` order, so the Audit Plane never holds a number
//! without the numbers before it.
//!
//! A batch may carry the security record numbered k only when every number below k is
//! acknowledged by the Audit Plane, or earlier in the same batch. Numbers are ordered by epoch,
//! then by number, so a record of a new epoch waits for every number of the epochs before it that
//! is still to be acknowledged: `restore reconcile` crosses from one epoch to the next at the
//! number the new epoch's first record names, and a number missing before it is a gap. The batch
//! is cut before the first security record that fails this, and the ordinary records after the
//! cut wait with it. The lowest number not yet acknowledged can always be sent, so no trail waits
//! forever.
//!
//! ```text
//! not acknowledged: 4, 5, 6         trail A batch: r, s4, r, s6, r       trail B batch: s5, r
//! trail A ships:    r, s4, r        cut before s6: 5 is neither acknowledged nor earlier
//! trail B ships:    nothing         until 4 is acknowledged; then s5, r, and A's s6 after it
//! ```

use std::collections::BTreeSet;

use permguard_core::security::SecuritySeq;

/// How many records of `batch`, one trail's records in order, may be sent now: each record's
/// `security_seq` when it is a security record, `None` when it is an ordinary one. `pending` holds
/// every number of the space written and not yet acknowledged, in any of its trails.
pub fn shippable(batch: &[Option<SecuritySeq>], pending: &BTreeSet<SecuritySeq>) -> usize {
    let mut earlier: BTreeSet<SecuritySeq> = BTreeSet::new();
    for (at, record) in batch.iter().enumerate() {
        let Some(number) = record else {
            continue;
        };
        let waiting = pending
            .range(..*number)
            .any(|below| !earlier.contains(below));
        if waiting {
            return at;
        }
        earlier.insert(*number);
    }
    batch.len()
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]

    use super::*;

    fn seq(number: u64) -> Option<SecuritySeq> {
        SecuritySeq::new(0, number)
    }

    fn pending(numbers: &[u64]) -> BTreeSet<SecuritySeq> {
        numbers.iter().filter_map(|number| seq(*number)).collect()
    }

    #[test]
    fn sec_027_a_batch_is_cut_before_a_security_record_whose_lower_numbers_are_not_acknowledged() {
        let waiting = pending(&[4, 5, 6]);
        // Trail A holds 4 and 6, trail B holds 5: A ships up to 4 and the ordinary records
        // before 6; 6 and the ordinary record after it wait with the cut.
        let trail_a = [None, seq(4), None, seq(6), None];
        assert_eq!(shippable(&trail_a, &waiting), 3);
        // B's 5 has 4 below it, not acknowledged and in no earlier place of B's batch: it waits.
        let trail_b = [seq(5), None];
        assert_eq!(shippable(&trail_b, &waiting), 0);
        // Once 4 is acknowledged, 5 leaves; once 5 is, 6 does.
        assert_eq!(shippable(&trail_b, &pending(&[5, 6])), 2);
        assert_eq!(shippable(&[seq(6), None], &pending(&[6])), 2);
    }

    #[test]
    fn the_lowest_number_not_acknowledged_always_leaves_and_carries_the_next_in_its_batch() {
        let waiting = pending(&[1, 2, 3]);
        assert_eq!(shippable(&[seq(1), seq(2), seq(3)], &waiting), 3);
        assert_eq!(
            shippable(&[None, None], &waiting),
            2,
            "ordinary records alone"
        );
        assert_eq!(
            shippable(&[seq(2), seq(1)], &waiting),
            0,
            "never out of order"
        );
    }

    #[test]
    fn sec_027_a_record_of_a_new_epoch_waits_for_the_numbers_of_the_epoch_before_it() {
        let next_epoch = SecuritySeq::new(1, 1);
        let waiting: BTreeSet<SecuritySeq> = [seq(7), next_epoch].into_iter().flatten().collect();
        assert_eq!(
            shippable(&[next_epoch, None], &waiting),
            0,
            "7 of the epoch before is below the new epoch's first number and not acknowledged"
        );
        assert_eq!(
            shippable(&[seq(7), next_epoch, None], &waiting),
            3,
            "7 earlier in the same batch lets the new epoch follow it"
        );
        let acknowledged: BTreeSet<SecuritySeq> = next_epoch.into_iter().collect();
        assert_eq!(
            shippable(&[next_epoch], &acknowledged),
            1,
            "once 7 is acknowledged the new epoch leaves"
        );
    }
}
