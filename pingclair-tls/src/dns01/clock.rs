// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Dorian Verlaine

//! 🕰️ UTC timestamps for request signing, without a date crate.
//!
//! 📌 Both providers have to put the current time in a request and both APIs
//! want a different spelling of it: Alibaba Cloud takes
//! `2019-08-23T12:46:24Z`, Tencent Cloud takes the same instant as epoch
//! seconds and derives `2019-02-25` for the credential scope. The conversion
//! is Howard Hinnant's `civil_from_days`, exact for every timestamp this
//! code can produce, and shared here so the two signatures cannot disagree
//! about what day it is — the failure mode the Tencent document calls out,
//! where a request works all day and then fails between midnight and 08:00
//! local time.

use std::time::{SystemTime, UNIX_EPOCH};

/// 🕰️ Seconds since the Unix epoch.
pub(super) fn now_unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// 📅 `YYYY-MM-DDTHH:MM:SSZ`, the spelling Alibaba Cloud requires.
pub(super) fn iso8601(unix_seconds: u64) -> String {
    let parts = utc_parts(unix_seconds);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        parts.year, parts.month, parts.day, parts.hour, parts.minute, parts.second
    )
}

/// 📅 `YYYYMMDDTHHMMSSZ`, the ISO 8601 basic format AWS SigV4 requires.
pub(super) fn amz_date(unix_seconds: u64) -> String {
    let parts = utc_parts(unix_seconds);
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        parts.year, parts.month, parts.day, parts.hour, parts.minute, parts.second
    )
}

/// 📅 `YYYY-MM-DD`, the UTC date Tencent Cloud's credential scope names.
pub(super) fn date_utc(unix_seconds: u64) -> String {
    let parts = utc_parts(unix_seconds);
    format!("{:04}-{:02}-{:02}", parts.year, parts.month, parts.day)
}

/// 🧩 One instant, broken into Gregorian fields.
struct UtcParts {
    year: i64,
    month: i64,
    day: i64,
    hour: u64,
    minute: u64,
    second: u64,
}

/// 📅 Splits epoch seconds into UTC fields.
fn utc_parts(unix_seconds: u64) -> UtcParts {
    let days = (unix_seconds / 86_400) as i64;
    let seconds_of_day = unix_seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    UtcParts {
        year,
        month,
        day,
        hour: seconds_of_day / 3_600,
        minute: (seconds_of_day % 3_600) / 60,
        second: seconds_of_day % 60,
    }
}

/// 📅 Days since the epoch to a proleptic Gregorian date.
fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let shifted = days + 719_468;
    let era = if shifted >= 0 {
        shifted
    } else {
        shifted - 146_096
    } / 146_097;
    let day_of_era = shifted - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    (year + i64::from(month <= 2), month, day)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 🕰️ UTC, exact across leap years and the end of a century.
    #[test]
    fn timestamps_are_utc_and_exact() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso8601(1_551_113_065), "2019-02-25T16:44:25Z");
        assert_eq!(iso8601(1_735_689_599), "2024-12-31T23:59:59Z");
        assert_eq!(iso8601(4_102_444_800), "2100-01-01T00:00:00Z");
        assert_eq!(date_utc(1_551_113_065), "2019-02-25");
        assert_eq!(date_utc(1_735_689_599), "2024-12-31");
    }
}
