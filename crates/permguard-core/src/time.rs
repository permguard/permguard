// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//! Turning a Unix timestamp into a date, and back.
//!
//! Three things in Permguard need a calendar: an audit trail, which wants a file name that groups
//! records by day and a timestamp inside each record a human can read, any report that has to
//! say when it looked, and the temporal protocol, whose instants are compared as seconds. All are
//! calendar arithmetic on UTC, which is a closed-form problem with a published solution — Howard
//! Hinnant's `civil_from_days`, exact for every date the type can hold and with no table to get
//! wrong.
//!
//! It lives here, with the contracts, because a timestamp is part of what those records and reports
//! *are*, and because two implementations of a calendar is one too many: the leap-century rule is
//! the classic bug, and it should be got right once. Nothing here allocates a dependency — it is
//! integer arithmetic — so it costs the contracts crate nothing.
//!
//! Everything here is UTC. An audit trail whose day boundary moves twice a year is an audit trail
//! with two hours that appear twice and one that never happened.

/// Where "now" comes from, so that a test can move it.
///
/// A component that reads the time through a `Clock` can be shown what happens when the wall clock
/// jumps forward past an expiry, or backward behind a sequence it already issued: hand it a
/// [`ManualClock`] and [`ManualClock::jump`] it. Production hands it [`SystemClock`].
pub trait Clock: Send + Sync {
    /// Seconds since the Unix epoch, UTC.
    fn now(&self) -> i64;
}

/// The operating system's wall clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
            })
    }
}

/// A clock that moves only when told to, in either direction.
#[derive(Debug)]
pub struct ManualClock(std::sync::atomic::AtomicI64);

impl ManualClock {
    /// A clock that reads `seconds` until moved.
    pub fn at(seconds: i64) -> Self {
        Self(std::sync::atomic::AtomicI64::new(seconds))
    }

    /// Sets the time.
    pub fn set(&self, seconds: i64) {
        self.0.store(seconds, std::sync::atomic::Ordering::SeqCst);
    }

    /// Moves the time by `seconds`: forward when positive, backward when negative — the jump an
    /// NTP step or an operator's `date -s` makes.
    pub fn jump(&self, seconds: i64) {
        self.0
            .fetch_add(seconds, std::sync::atomic::Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> i64 {
        self.0.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// How many seconds there are in a day.
const DAY: i64 = 86_400;

/// The day number of the Unix epoch in the algorithm's shifted era.
const EPOCH_SHIFT: i64 = 719_468;

/// A date, with no time and no zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    /// The year.
    pub year: i64,
    /// The month, from 1.
    pub month: u32,
    /// The day, from 1.
    pub day: u32,
}

impl Date {
    /// Returns the date as `YYYY-MM-DD`.
    pub fn to_iso(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }

    /// Reads a date written as `YYYY-MM-DD`, or nothing when it is not one.
    pub fn from_iso(text: &str) -> Option<Self> {
        let mut parts = text.split('-');
        let year = digits(parts.next()?, 4)?;
        let month = u32::try_from(digits(parts.next()?, 2)?).ok()?;
        let day = u32::try_from(digits(parts.next()?, 2)?).ok()?;

        if parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return None;
        }

        Some(Self { year, month, day })
    }
}

/// The number `text` spells in exactly `width` digits: RFC 3339 gives each field a width, and a
/// sign or a digit more is another spelling.
fn digits(text: &str, width: usize) -> Option<i64> {
    (text.len() == width && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// Seconds since the Unix epoch, now: what every record and token is stamped and checked with.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Returns which day a timestamp falls on, counting from the Unix epoch.
///
/// Floor division, so timestamps before the epoch land on the day they belong to rather than the one
/// after it.
pub fn day_of(seconds: i64) -> i64 {
    seconds.div_euclid(DAY)
}

/// Returns the date of a day number.
pub fn date_of(days: i64) -> Date {
    // Howard Hinnant, "chrono-Compatible Low-Level Date Algorithms". The era is a 400-year cycle,
    // which is the period after which the Gregorian calendar repeats exactly.
    let shifted = days + EPOCH_SHIFT;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    // March-based months, which is what makes the leap day the last day of the year and the whole
    // thing branchless.
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * shifted_month + 2) / 5 + 1) as u32;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    } as u32;

    Date {
        year: if month <= 2 { year + 1 } else { year },
        month,
        day,
    }
}

/// Returns the day number of a date.
pub fn days_of(date: Date) -> i64 {
    let year = if date.month <= 2 {
        date.year - 1
    } else {
        date.year
    };
    let era = if year >= 0 { year } else { year - 399 } / 400;
    let year_of_era = year - era * 400;
    let shifted_month = if date.month > 2 {
        i64::from(date.month) - 3
    } else {
        i64::from(date.month) + 9
    };
    let day_of_year = (153 * shifted_month + 2) / 5 + i64::from(date.day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;

    era * 146_097 + day_of_era - EPOCH_SHIFT
}

/// Returns a timestamp as RFC 3339 in UTC, which is what a record carries.
pub fn to_rfc3339(seconds: i64) -> String {
    let date = date_of(day_of(seconds));
    let time = seconds.rem_euclid(DAY);

    format!(
        "{}T{:02}:{:02}:{:02}Z",
        date.to_iso(),
        time / 3600,
        (time % 3600) / 60,
        time % 60
    )
}

/// Milliseconds since the Unix epoch as RFC 3339 in UTC, always with three digits of a second:
/// `2026-08-01T00:00:00.250Z`.
pub fn to_rfc3339_millis(millis: i64) -> String {
    with_fraction(
        to_rfc3339(millis.div_euclid(1_000)),
        format_args!("{:03}", millis.rem_euclid(1_000)),
    )
}

/// Nanoseconds since the Unix epoch as RFC 3339 in UTC, always with nine digits of a second:
/// `2026-08-01T00:00:00.250000000Z`. `i128`, as 64 bits of nanoseconds end in 2262; seconds past
/// what [`to_rfc3339`] takes are written as the last it does.
pub fn to_rfc3339_nanos(nanos: i128) -> String {
    let seconds = nanos.div_euclid(NANOS);
    let seconds = i64::try_from(seconds).unwrap_or(if seconds < 0 { i64::MIN } else { i64::MAX });
    with_fraction(
        to_rfc3339(seconds),
        format_args!("{:09}", nanos.rem_euclid(NANOS)),
    )
}

/// How many nanoseconds there are in a second.
const NANOS: i128 = 1_000_000_000;

/// `instant`, whole seconds with their `Z`, with `fraction` before it.
fn with_fraction(mut instant: String, fraction: std::fmt::Arguments<'_>) -> String {
    instant.pop();
    format!("{instant}.{fraction}Z")
}

/// Reads a timestamp written as RFC 3339, to the second — or nothing when it is not one.
///
/// `2026-08-01T00:00:00Z`, a lowercase `t` or `z`, a fraction of a second (dropped) and a numeric
/// offset (`+02:00`, applied) are all accepted. A bare date, a bare number and a clock with no zone
/// are refused. It exists so a filter typed at a terminal can be checked before it is compared:
/// two timestamps compare correctly as text only when both are in this module's canonical form,
/// and an input that is not a timestamp at all has to be a refusal — not a filter that quietly
/// matches everything, or nothing.
pub fn from_rfc3339(text: &str) -> Option<i64> {
    instant(text).map(|instant| instant.seconds)
}

/// Reads a timestamp as [`from_rfc3339`] does, to the millisecond: digits past the third are
/// dropped, never rounded, so an instant before the epoch is moved to the millisecond it is in.
pub fn from_rfc3339_millis(text: &str) -> Option<i64> {
    instant(text).map(|instant| instant.seconds * 1_000 + i64::from(instant.nanos / 1_000_000))
}

/// Reads a timestamp as [`from_rfc3339`] does, to the nanosecond: digits past the ninth are
/// dropped, never rounded.
pub fn from_rfc3339_nanos(text: &str) -> Option<i128> {
    instant(text).map(|instant| i128::from(instant.seconds) * NANOS + i128::from(instant.nanos))
}

/// Reads the canonical instant of the temporal protocol, [`to_rfc3339`]'s own text and nothing
/// else, as seconds since the epoch: a fraction, an offset, a leap second and a date the calendar
/// does not have are refused.
///
/// Dogwood's windows are closed intervals over signed epoch seconds, so an instant with no exact
/// second would land on one side or the other of a boundary depending on how it was rounded. And
/// one instant has one spelling, so a record keeps the text the index and the engine read.
pub fn from_canonical(text: &str) -> Option<i64> {
    from_rfc3339(text).filter(|seconds| to_canonical(*seconds).as_deref() == Some(text))
}

/// The text [`from_canonical`] reads back as `seconds`, or `None` outside the years 0000 to 9999,
/// whose text is not the four-digit one.
pub fn to_canonical(seconds: i64) -> Option<String> {
    (0..=9999)
        .contains(&date_of(day_of(seconds)).year)
        .then(|| to_rfc3339(seconds))
}

/// An instant as it was read: whole seconds since the epoch, floored, and what follows them.
struct Instant {
    seconds: i64,
    nanos: u32,
}

/// The one reader of RFC 3339, which every precision above takes its part of. A leap second,
/// `23:59:60`, is the first second of the next minute, which is what Unix time calls it.
fn instant(text: &str) -> Option<Instant> {
    let text = text.trim();
    let (date, rest) = text.split_at_checked(10)?;
    let date = Date::from_iso(date)?;
    // `from_iso` checks the ranges a month cannot exceed; the round trip checks the one it can.
    if date_of(days_of(date)) != date {
        return None;
    }
    let rest = rest.strip_prefix(['T', 't'])?;

    let (clock, rest) = rest.split_at_checked(8)?;
    let mut parts = clock.split(':');
    let hour = digits(parts.next()?, 2)?;
    let minute = digits(parts.next()?, 2)?;
    let second = digits(parts.next()?, 2)?;
    if parts.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    let (nanos, rest) = match rest.strip_prefix('.') {
        Some(fraction) => {
            let digits = fraction
                .find(|character: char| !character.is_ascii_digit())
                .unwrap_or(fraction.len());
            if digits == 0 {
                return None;
            }
            let (digits, rest) = fraction.split_at(digits);
            // Nine digits are a nanosecond: fewer are padded, those past the ninth dropped.
            let nanos = digits
                .bytes()
                .chain(std::iter::repeat(b'0'))
                .take(9)
                .fold(0, |nanos, digit| nanos * 10 + u32::from(digit - b'0'));
            (nanos, rest)
        }
        None => (0, rest),
    };

    let offset = match rest {
        "Z" | "z" => 0,
        signed => {
            let sign = match signed.chars().next()? {
                '+' => 1,
                '-' => -1,
                _ => return None,
            };
            let (hours, minutes) = signed.get(1..)?.split_once(':')?;
            let hours = digits(hours, 2)?;
            let minutes = digits(minutes, 2)?;
            if hours > 23 || minutes > 59 {
                return None;
            }

            sign * (hours * 3600 + minutes * 60)
        }
    };

    let seconds = days_of(date) * DAY + hour * 3600 + minute * 60 + second - offset;
    // Only an instant whose canonical text is fixed-width, years 0000 to 9999, compares as text
    // with the others: an offset or a leap second that carries it past either end is refused,
    // as `10000-01-01T00:00:00Z` written so already is (BUG-0350).
    let first = days_of(Date {
        year: 0,
        month: 1,
        day: 1,
    }) * DAY;
    let last = days_of(Date {
        year: 9999,
        month: 12,
        day: 31,
    }) * DAY
        + DAY
        - 1;
    (first..=last)
        .contains(&seconds)
        .then_some(Instant { seconds, nanos })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// BUG-0350: an instant valid as written whose offset or leap second carries it past year
    /// 9999, or before year 0000, is refused, as its five-digit or signed canonical text would
    /// compare wrong; the two ends themselves are read.
    #[test]
    fn an_instant_past_the_four_digit_years_is_refused() {
        for refused in [
            "9999-12-31T23:59:60Z",
            "9999-12-31T23:00:00-02:00",
            "9999-12-31T22:00:00-02:00",
            "0000-01-01T00:00:00+00:01",
        ] {
            assert_eq!(from_rfc3339(refused), None, "{refused}");
        }
        for read in [
            "9999-12-31T23:59:59Z",
            "0000-01-01T00:00:00Z",
            "9999-12-31T23:59:59+00:00",
        ] {
            let seconds = from_rfc3339(read);
            assert!(seconds.is_some(), "{read}");
            let canonical = seconds.map(to_rfc3339).unwrap_or_default();
            assert_eq!(from_rfc3339(&canonical), seconds, "{read}");
            assert_eq!(canonical.len(), 20, "{read}");
        }
    }

    /// Every precision reads the same instants, each to its own unit: a fraction of any length, an
    /// offset, an instant before the epoch, a leap second.
    #[test]
    fn one_instant_is_read_at_three_precisions() {
        for (text, seconds, millis, nanos) in [
            ("1970-01-01T00:00:00Z", 0, 0, 0),
            ("1970-01-01T00:00:00.5Z", 0, 500, 500_000_000),
            ("1970-01-01T00:00:00.000000001Z", 0, 0, 1),
            ("1969-12-31T23:59:59Z", -1, -1_000, -1_000_000_000),
            ("1969-12-31T23:59:59.5Z", -1, -500, -500_000_000),
            ("1969-12-31T23:59:59.9999Z", -1, -1, -100_000),
            (
                "2024-02-29t23:59:59.123456789123z",
                1_709_251_199,
                1_709_251_199_123,
                1_709_251_199_123_456_789,
            ),
            (
                "2026-12-29T09:30:00.5-00:30",
                1_798_538_400,
                1_798_538_400_500,
                1_798_538_400_500_000_000,
            ),
            (
                "2026-12-29T10:30:00.9999999999+01:00",
                1_798_536_600,
                1_798_536_600_999,
                1_798_536_600_999_999_999,
            ),
            (
                "2016-12-31T23:59:60Z",
                1_483_228_800,
                1_483_228_800_000,
                1_483_228_800_000_000_000,
            ),
            (
                "2016-12-31T23:59:60.25Z",
                1_483_228_800,
                1_483_228_800_250,
                1_483_228_800_250_000_000,
            ),
        ] {
            assert_eq!(from_rfc3339(text), Some(seconds), "{text}");
            assert_eq!(from_rfc3339_millis(text), Some(millis), "{text}");
            assert_eq!(from_rfc3339_nanos(text), Some(nanos), "{text}");
        }
        for refused in [
            "2026-08-01T00:00:00.Z",
            "2026-08-01T00:00:00.5",
            "2026-08-01T00:00:00,5Z",
            "2026-08-01T00:00:00.5 Z",
            "2026-02-29T00:00:00.5Z",
            "9999-12-31T23:59:60.5Z",
            "0000-01-01T00:00:00.5+00:01",
            // Each field has its width, and no sign of its own.
            "2026-12-29T+9:30:00Z",
            "2026-12-29T9:030:00Z",
            "2026-12-29T09:30:-0Z",
            "2026-12-29T09:30:00++1:+1",
            "2026-1-029T09:30:00Z",
            "+026-12-29T09:30:00Z",
        ] {
            assert_eq!(from_rfc3339(refused), None, "{refused}");
            assert_eq!(from_rfc3339_millis(refused), None, "{refused}");
            assert_eq!(from_rfc3339_nanos(refused), None, "{refused}");
        }
    }

    /// A fraction is written with a fixed number of digits, before the epoch too, and read back
    /// as what it was written from, at both ends of the range.
    #[test]
    fn a_fraction_is_written_whole_and_read_back() {
        assert_eq!(to_rfc3339_millis(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(to_rfc3339_millis(7), "1970-01-01T00:00:00.007Z");
        assert_eq!(to_rfc3339_millis(-1), "1969-12-31T23:59:59.999Z");
        assert_eq!(to_rfc3339_nanos(0), "1970-01-01T00:00:00.000000000Z");
        assert_eq!(to_rfc3339_nanos(7), "1970-01-01T00:00:00.000000007Z");
        assert_eq!(to_rfc3339_nanos(-1), "1969-12-31T23:59:59.999999999Z");

        let (first, last) = (
            from_rfc3339("0000-01-01T00:00:00Z").unwrap_or_default(),
            from_rfc3339("9999-12-31T23:59:59Z").unwrap_or_default(),
        );
        assert_eq!(to_rfc3339_millis(first * 1_000), "0000-01-01T00:00:00.000Z");
        assert_eq!(
            to_rfc3339_millis(last * 1_000 + 999),
            "9999-12-31T23:59:59.999Z"
        );
        assert_eq!(
            to_rfc3339_nanos(i128::from(last) * NANOS + 999_999_999),
            "9999-12-31T23:59:59.999999999Z"
        );
        for seconds in [first, -1, 0, 1_798_536_600, last] {
            for part in [0, 1, 250, 999] {
                let millis = seconds * 1_000 + part;
                let text = to_rfc3339_millis(millis);
                assert_eq!(text.len(), 24, "{text}");
                assert_eq!(from_rfc3339_millis(&text), Some(millis), "{text}");
            }
            for part in [0, 1, 250_000_000, 999_999_999] {
                let nanos = i128::from(seconds) * NANOS + part;
                let text = to_rfc3339_nanos(nanos);
                assert_eq!(text.len(), 30, "{text}");
                assert_eq!(from_rfc3339_nanos(&text), Some(nanos), "{text}");
            }
        }
        // Past any calendar a value is still written, never a panic.
        for extreme in [i64::MIN, i64::MAX] {
            assert!(to_rfc3339_millis(extreme).ends_with('Z'));
        }
        for extreme in [i128::MIN, i128::MAX] {
            assert!(to_rfc3339_nanos(extreme).ends_with('Z'));
        }
    }

    #[test]
    fn test_the_epoch_is_the_day_it_is_named_after() {
        assert_eq!(date_of(0).to_iso(), "1970-01-01");
        assert_eq!(to_rfc3339(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn test_the_dates_everybody_checks_a_calendar_against() {
        for (seconds, expected) in [
            // A leap day in a year divisible by four.
            (951_782_400, "2000-02-29T00:00:00Z"),
            // The last second of a year.
            (1_609_459_199, "2020-12-31T23:59:59Z"),
            // The first second of the next one.
            (1_609_459_200, "2021-01-01T00:00:00Z"),
            // A leap day in a year divisible by four but not a century.
            (1_709_164_800, "2024-02-29T00:00:00Z"),
            // The day this was written.
            (1_754_697_600, "2025-08-09T00:00:00Z"),
        ] {
            assert_eq!(to_rfc3339(seconds), expected, "for {seconds}");
        }
    }

    #[test]
    fn test_a_century_that_is_not_a_leap_year_is_not_treated_as_one() {
        // 1900 was not a leap year; 2000 was. Getting this wrong is the classic calendar bug.
        assert_eq!(
            days_of(Date {
                year: 1900,
                month: 3,
                day: 1
            }) - days_of(Date {
                year: 1900,
                month: 2,
                day: 28
            }),
            1
        );
        assert_eq!(
            days_of(Date {
                year: 2000,
                month: 3,
                day: 1
            }) - days_of(Date {
                year: 2000,
                month: 2,
                day: 28
            }),
            2
        );
    }

    #[test]
    fn test_a_date_round_trips_through_its_day_number_and_its_text() {
        // Every day for a decade around now, which covers every month length and every leap rule
        // that can fire in the range a deployment will ever hold records for.
        for day in 18_000..21_650 {
            let date = date_of(day);

            assert_eq!(days_of(date), day, "day number of {}", date.to_iso());
            assert_eq!(Date::from_iso(&date.to_iso()), Some(date));
        }
    }

    #[test]
    fn test_something_that_is_not_a_date_is_refused() {
        for written in [
            "",
            "2026",
            "2026-08",
            "2026-13-01",
            "2026-08-32",
            "2026-08-09-1",
            "x-y-z",
        ] {
            assert!(Date::from_iso(written).is_none(), "reading {written:?}");
        }
    }

    #[test]
    fn test_a_timestamp_before_the_epoch_lands_on_the_day_it_belongs_to() {
        assert_eq!(to_rfc3339(-1), "1969-12-31T23:59:59Z");
    }

    #[test]
    fn test_a_timestamp_reads_back_to_the_seconds_it_was_written_from() {
        for seconds in [0, 951_782_400, 1_609_459_199, 1_754_697_600, 1_789_997_319] {
            assert_eq!(from_rfc3339(&to_rfc3339(seconds)), Some(seconds));
        }
    }

    #[test]
    fn test_the_forms_rfc3339_allows_are_all_read_as_the_same_instant() {
        let canonical = from_rfc3339("2026-08-01T00:00:00Z");
        assert!(canonical.is_some());
        for written in [
            "2026-08-01t00:00:00z",
            "2026-08-01T00:00:00.250Z",
            "2026-08-01T02:00:00+02:00",
            "2026-07-31T22:30:00-01:30",
            " 2026-08-01T00:00:00Z ",
        ] {
            assert_eq!(from_rfc3339(written), canonical, "reading {written:?}");
        }
    }

    #[test]
    fn test_something_that_is_not_a_timestamp_is_refused() {
        for written in [
            "",
            "1789981824",
            "not-a-date",
            "2026-08-01",
            "2026-08-01T00:00:00",
            "2026-08-01T24:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-08-01T00:00:00.Z",
            "2026-08-01T00:00:00+2:00",
            "2026-08-01 00:00:00Z",
        ] {
            assert!(from_rfc3339(written).is_none(), "reading {written:?}");
        }
    }

    #[test]
    fn test_a_manual_clock_jumps_both_ways_and_the_system_clock_reads_the_epoch_forward() {
        let clock = ManualClock::at(1_000);
        clock.jump(3_600);
        assert_eq!(clock.now(), 4_600);
        clock.jump(-7_200);
        assert_eq!(clock.now(), -2_600, "a backward step may cross the epoch");
        clock.set(42);
        assert_eq!(clock.now(), 42);
        assert!(
            SystemClock.now() > 0,
            "the wall clock reads after the epoch"
        );
    }

    /// A date the calendar does not have is refused, not moved to one that exists.
    ///
    /// # Why this needs a test of its own
    ///
    /// Each field passes on its own: `02` is a month and `29` is inside `1..=31`. What fails is the
    /// combination, and the civil-days arithmetic has no opinion about it — it converts
    /// `2025-02-29` into the instant the algebra says, which is `2025-03-01`. That put two
    /// spellings on one instant: the audit record kept the date the caller sent while the index and
    /// the engine used another, three days apart at the extreme. A leap year off by one is an
    /// ordinary client bug, so this is an input that really arrives.
    #[test]
    fn a_date_the_calendar_does_not_have_is_refused_rather_than_moved() {
        for absent in [
            // February, in years that have no twenty-ninth.
            "2025-02-29T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2100-02-29T00:00:00Z",
            // February never has these at all.
            "2024-02-30T00:00:00Z",
            "2026-02-31T00:00:00Z",
            // The thirty-day months have no thirty-first.
            "2026-04-31T00:00:00Z",
            "2026-06-31T00:00:00Z",
            "2026-09-31T00:00:00Z",
            "2026-11-31T00:00:00Z",
        ] {
            assert_eq!(
                from_canonical(absent),
                None,
                "`{absent}` is not a date, and accepting it would record an instant days from the \
                 one it spells"
            );
        }
    }

    /// The dates that do exist still convert, including the awkward ones.
    #[test]
    fn the_calendar_dates_that_do_exist_are_accepted() {
        for present in [
            // Leap days, by each of the rules that decide them.
            "2024-02-29T00:00:00Z",
            "2000-02-29T00:00:00Z",
            // The last day of each length of month.
            "2026-01-31T00:00:00Z",
            "2026-02-28T00:00:00Z",
            "2026-04-30T00:00:00Z",
            // Either side of a year boundary.
            "2026-12-31T23:59:59Z",
            "2027-01-01T00:00:00Z",
        ] {
            assert!(
                from_canonical(present).is_some(),
                "`{present}` is a date this system must keep accepting"
            );
        }
    }

    /// Parsing and rendering are inverse, which is what makes the spelling one.
    #[test]
    fn a_canonical_instant_survives_a_round_trip() {
        let mut at = 0i64;
        // Steps of a second, a minute, an hour, a day, a year and a leap cycle: the walk crosses
        // month ends, leap days and the epoch without enumerating a century.
        for step in [1i64, 59, 3_600, 86_400, 86_400 * 365, 86_400 * 1_461] {
            for _ in 0..64 {
                let text = to_canonical(at).unwrap_or_default();
                assert_eq!(
                    from_canonical(&text),
                    Some(at),
                    "`{text}` must read back as the second it was written from"
                );
                at = at.saturating_add(step);
            }
        }
    }

    #[test]
    fn a_canonical_instant_converts_exactly_and_anything_else_is_refused() {
        assert_eq!(from_canonical("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(from_canonical("2026-08-28T10:15:30Z"), Some(1_787_912_130));

        for refused in [
            "2026-08-28T10:15:30.500Z",  // a fraction has no exact epoch second
            "2026-08-28T10:15:30+02:00", // a non-UTC offset is not canonical here
            "2026-08-28T10:15:60Z",      // a leap second has no epoch second of its own
            "2026-08-28 10:15:30Z",      // not RFC 3339
            "2026-13-01T00:00:00Z",      // not a month
            "2026-08-28t10:15:30Z",      // another spelling of the same instant
            " 2026-08-28T10:15:30Z",
            "",
        ] {
            assert_eq!(from_canonical(refused), None, "{refused}");
        }
    }

    /// Outside the four-digit years an instant has no canonical text.
    #[test]
    fn an_instant_past_the_four_digit_years_has_no_canonical_text() {
        let last = from_canonical("9999-12-31T23:59:59Z").unwrap_or_default();
        assert_eq!(to_canonical(last).as_deref(), Some("9999-12-31T23:59:59Z"));
        assert_eq!(to_canonical(last + 1), None);
        let first = from_canonical("0000-01-01T00:00:00Z").unwrap_or_default();
        assert_eq!(to_canonical(first).as_deref(), Some("0000-01-01T00:00:00Z"));
        assert_eq!(to_canonical(first - 1), None);
        assert_eq!(to_canonical(i64::MIN), None);
        assert_eq!(to_canonical(i64::MAX), None);
    }
}
