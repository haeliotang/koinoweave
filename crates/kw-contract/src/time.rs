// SPDX-FileCopyrightText: 2026 Inceptless <support@inceptless.com>
// SPDX-License-Identifier: Apache-2.0

//! Protocol timestamps and time-confidence vocabulary.
//!
//! Offline devices cannot rely on their wall clock. The protocol therefore
//! separates an *instant string* (a claim made on the wire) from *local time
//! confidence* (how well this device knows the current time). The kernel, not
//! this crate, decides whether an authorization window can be evaluated.
//! See `docs/architecture/overview.md` and the G1 acceptance plan.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::hash::{Hash, Hasher};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

/// A validated RFC 3339 UTC timestamp ending in `Z`.
///
/// Fractional seconds of 1–9 digits are accepted. Non-UTC offsets are rejected
/// by protocol: the schema pattern only allows the `Z` form, and accepting an
/// offset would make the canonical wire form ambiguous.
#[derive(Clone)]
pub struct Timestamp {
    raw: String,
    at: OffsetDateTime,
}

impl Timestamp {
    /// Parse and validate an RFC 3339 UTC timestamp.
    pub fn parse(raw: &str) -> Result<Self, TimestampError> {
        validate_shape(raw)?;
        let at = OffsetDateTime::parse(raw, &Rfc3339)
            .map_err(|_| TimestampError::new("timestamp is not a valid calendar date/time"))?;
        if at.offset() != UtcOffset::UTC {
            return Err(TimestampError::new("timestamp must be UTC (trailing `Z`)"));
        }
        Ok(Self {
            raw: raw.to_owned(),
            at,
        })
    }

    /// Return this timestamp with a fixed instant, rendered with `Z`.
    ///
    /// Used by kernels that record local time at a known confidence; the
    /// resulting string is always in the accepted wire form.
    pub fn from_datetime_utc(at: OffsetDateTime) -> Self {
        let at = at.to_offset(UtcOffset::UTC);
        Self {
            raw: format_rfc3339_utc(at),
            at,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    pub fn datetime(&self) -> OffsetDateTime {
        self.at
    }

    pub fn unix_seconds(&self) -> i64 {
        self.at.unix_timestamp()
    }

    /// Nanoseconds since the Unix epoch, useful for ordering regardless of
    /// sub-second precision. Compare instants with this: `Ord` also orders two
    /// spellings of the same instant.
    pub fn unix_nanos(&self) -> i128 {
        self.at.unix_timestamp_nanos()
    }
}

fn format_rfc3339_utc(at: OffsetDateTime) -> String {
    let base = format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        at.year(),
        at.month() as u8,
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    );
    let nanos = at.nanosecond();
    if nanos == 0 {
        base
    } else {
        let mut frac = format!("{nanos:09}");
        while frac.ends_with('0') {
            frac.pop();
        }
        format!("{}.{}Z", &base[..19], frac)
    }
}

fn validate_shape(raw: &str) -> Result<(), TimestampError> {
    let b = raw.as_bytes();
    if b.len() < 20 {
        return Err(TimestampError::new("timestamp is too short"));
    }
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return Err(TimestampError::new(
            "timestamp must look like YYYY-MM-DDTHH:MM:SS[.frac]Z",
        ));
    }
    for &pos in &[0usize, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18] {
        if !b[pos].is_ascii_digit() {
            return Err(TimestampError::new(
                "timestamp contains a non-digit date/time field",
            ));
        }
    }
    if &b[..4] == b"0000" {
        return Err(TimestampError::new("year 0000 is not accepted"));
    }
    // KW-VALIDATION excludes RFC 3339 leap seconds: the Python and Rust
    // validators must agree, and leap-second handling differs across database
    // and datetime libraries. Producers must not emit `:60`.
    if &raw[17..19] == "60" {
        return Err(TimestampError::new(
            "leap seconds (:60) are not accepted by KW-VALIDATION",
        ));
    }
    match b[19] {
        b'Z' => {
            if b.len() != 20 {
                return Err(TimestampError::new("trailing data after UTC `Z`"));
            }
        }
        b'.' => {
            // 1..=9 fractional digits, then `Z`.
            if b.len() < 22 || b.len() > 30 || b[b.len() - 1] != b'Z' {
                return Err(TimestampError::new("invalid fractional-seconds form"));
            }
            let digits = &b[20..b.len() - 1];
            if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                return Err(TimestampError::new("invalid fractional-second digits"));
            }
        }
        _ => return Err(TimestampError::new("timestamp must end with `Z`")),
    }
    Ok(())
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.raw)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        Self::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl PartialEq for Timestamp {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl Eq for Timestamp {}

impl PartialOrd for Timestamp {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Timestamp {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.at
            .cmp(&other.at)
            .then_with(|| self.raw.cmp(&other.raw))
    }
}

impl Hash for Timestamp {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.raw)
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Timestamp({})", self.raw)
    }
}

/// Why a timestamp string was rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid timestamp: {reason}")]
pub struct TimestampError {
    reason: &'static str,
}

impl TimestampError {
    const fn new(reason: &'static str) -> Self {
        Self { reason }
    }

    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

/// How well this device knows the current time when it acts.
///
/// - `TRUSTED_ANCHOR`: a recent, verified time anchor plus a bounded drift
///   estimate supports the decision.
/// - `DEGRADED`: only a bounded interval (e.g. last anchor + monotonic
///   uptime + drift) is known; boundary decisions may be uncertain.
/// - `UNVERIFIED`: no anchor is available; only low-risk, non-expiring
///   operations may proceed.
///
/// A higher-confidence label is a claim about *time knowledge*, not about
/// authorization. Kernels record the label they actually had.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TimeConfidence {
    TrustedAnchor,
    Degraded,
    Unverified,
}

impl TimeConfidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrustedAnchor => "TRUSTED_ANCHOR",
            Self::Degraded => "DEGRADED",
            Self::Unverified => "UNVERIFIED",
        }
    }

    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::TrustedAnchor)
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "TRUSTED_ANCHOR" => Some(Self::TrustedAnchor),
            "DEGRADED" => Some(Self::Degraded),
            "UNVERIFIED" => Some(Self::Unverified),
            _ => None,
        }
    }
}

impl fmt::Display for TimeConfidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_utc_timestamps() {
        for ok in [
            "2026-11-07T00:00:00Z",
            "2026-11-07T23:59:59Z",
            "2028-02-29T12:00:00Z", // leap year
            "2026-11-07T00:00:00.1Z",
            "2026-11-07T00:00:00.123456789Z",
        ] {
            assert!(Timestamp::parse(ok).is_ok(), "should accept {ok}");
        }
    }

    #[test]
    fn rejects_bad_shapes_and_calendars() {
        for bad in [
            "2026-11-07T00:00:00",
            "2026-11-07T00:00:00+00:00",
            "2026-11-07t00:00:00Z",
            "2026-11-07T00:00:00z",
            "2026-13-07T00:00:00Z",
            "2026-02-30T00:00:00Z",
            "2026-02-29T12:00:00Z", // not a leap year
            "2026-11-07T24:00:00Z",
            "2026-11-07T00:00:60Z",
            "2026-11-07T23:59:60Z",
            "2026-11-07T00:00:00.Z",
            "2026-11-07T00:00:00.1234567890Z",
            " 2026-11-07T00:00:00Z",
            "2026-11-07T00:00:00Z\n",
            "0000-01-01T00:00:00Z",
        ] {
            assert!(Timestamp::parse(bad).is_err(), "should reject {bad}");
        }
    }

    #[test]
    fn ordering_uses_instants() {
        let a = Timestamp::parse("2026-11-07T00:00:00Z").unwrap();
        let b = Timestamp::parse("2026-11-07T00:00:00.5Z").unwrap();
        assert!(a < b);
        assert_eq!(a.unix_seconds(), b.unix_seconds());
        assert!(a.unix_nanos() < b.unix_nanos());
    }

    #[test]
    fn serde_roundtrip_preserves_text() {
        let ts = Timestamp::parse("2026-11-07T00:00:00.010Z").unwrap();
        let v = serde_json::to_value(&ts).unwrap();
        assert_eq!(v, serde_json::json!("2026-11-07T00:00:00.010Z"));
        let back: Timestamp = serde_json::from_value(v).unwrap();
        assert_eq!(back, ts);
    }

    #[test]
    fn datetime_ctor_is_wire_valid() {
        let at = OffsetDateTime::parse("2026-11-07T12:34:56.120Z", &Rfc3339).unwrap();
        let ts = Timestamp::from_datetime_utc(at);
        assert_eq!(ts.as_str(), "2026-11-07T12:34:56.12Z");
        assert!(Timestamp::parse(ts.as_str()).is_ok());
    }

    #[test]
    fn time_confidence_strings_roundtrip() {
        for c in [
            TimeConfidence::TrustedAnchor,
            TimeConfidence::Degraded,
            TimeConfidence::Unverified,
        ] {
            assert_eq!(TimeConfidence::parse(c.as_str()), Some(c));
            let json = serde_json::to_string(&c).unwrap();
            assert_eq!(json, format!("\"{}\"", c.as_str()));
        }
        assert_eq!(TimeConfidence::parse("TRUSTED"), None);
    }
}
