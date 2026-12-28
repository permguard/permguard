// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! A wait given or taken a fifth at random, so Hosts that failed together do not retry together
//! (req5 P7): the trust fetcher's retries, the Authority refresh's and the join's.

/// `wait`, give or take a fifth, in whatever unit it is given; drawn from the system's CSPRNG,
/// and `wait` itself when that gives nothing.
pub fn jittered(wait: u64) -> u64 {
    use ring::rand::SecureRandom as _;
    let mut byte = [0_u8; 1];
    if ring::rand::SystemRandom::new().fill(&mut byte).is_err() {
        return wait;
    }
    spread(wait, byte[0])
}

/// `wait` moved by `draw` across a fifth either side: 0 the earliest, 255 the latest.
fn spread(wait: u64, draw: u8) -> u64 {
    let fifth = wait / 5;
    wait - fifth + (fifth * 2 * u64::from(draw)) / 255
}

/// [`jittered`] on a [`std::time::Duration`], to the millisecond.
pub fn jittered_duration(wait: std::time::Duration) -> std::time::Duration {
    std::time::Duration::from_millis(jittered(
        u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wait_is_moved_a_fifth_either_way_at_most() {
        assert_eq!(spread(1_000, 0), 800);
        assert_eq!(spread(1_000, 255), 1_200);
        assert_eq!(spread(1_000, 128), 1_000);
        for _ in 0..1_000 {
            let drawn = jittered(5_000);
            assert!((4_000..=6_000).contains(&drawn), "{drawn}");
        }
    }

    /// The waits of many Hosts are spread across the fifth either side, not one value.
    #[test]
    fn the_waits_of_many_are_spread() {
        let drawn: Vec<u64> = (0..1_000).map(|_| jittered(10_000)).collect();
        let (low, high) = (
            drawn.iter().min().copied().unwrap_or_default(),
            drawn.iter().max().copied().unwrap_or_default(),
        );
        assert!(low < 8_400 && high > 11_600, "spread {low}..{high}");
        assert!(drawn.iter().filter(|wait| **wait < 10_000).count() > 300);
        assert!(drawn.iter().filter(|wait| **wait > 10_000).count() > 300);
    }
}
