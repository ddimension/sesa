//! Grant durations and renewal intervals.

use std::fmt;
use std::str::FromStr;

use crate::{MAX_RENEW_SECS, MIN_RENEW_SECS, serde_via_str};

/// How long a grant is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GrantDuration {
    /// Valid for a single access.
    Once,
    /// Valid for the given number of seconds (> 0).
    For(u64),
    /// Never expires.
    Unlimited,
}

/// Error parsing a duration.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DurationError {
    /// Text that is not a duration.
    #[error("invalid duration `{0}` (use once, unlimited or <n>[smhd])")]
    Invalid(String),
    /// A duration of zero.
    #[error("duration must be greater than zero")]
    Zero,
    /// Renewal interval outside the global bounds.
    #[error("renewal interval must be between {MIN_RENEW_SECS}s and {MAX_RENEW_SECS}s")]
    OutOfBounds,
}

/// Parses `<n>[smhd]` into seconds.
///
/// # Errors
///
/// Not `<n>[smhd]`, zero or overflowing.
pub fn parse_secs(s: &str) -> Result<u64, DurationError> {
    let s = s.trim();
    let bad = || DurationError::Invalid(s.to_owned());
    let unit = s.chars().last().ok_or_else(bad)?;
    let mult = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86_400,
        _ => return Err(bad()),
    };
    let n: u64 = s[..s.len() - 1].parse().map_err(|_| bad())?;
    if n == 0 {
        return Err(DurationError::Zero);
    }
    n.checked_mul(mult).ok_or_else(bad)
}

/// Like [`parse_secs`] for settings where zero switches something off (`0`, `0s`, `0m`, ...).
///
/// # Errors
/// As [`parse_secs`], except that zero is accepted.
pub fn parse_secs_or_zero(s: &str) -> Result<u64, DurationError> {
    match s.trim() {
        "0" | "0s" | "0m" | "0h" => Ok(0),
        other => parse_secs(other),
    }
}

/// Formats seconds with the largest unit that divides evenly.
#[must_use]
pub fn format_secs(secs: u64) -> String {
    for (unit, m) in [('d', 86_400), ('h', 3600), ('m', 60)] {
        if secs >= m && secs.is_multiple_of(m) {
            return format!("{}{unit}", secs / m);
        }
    }
    format!("{secs}s")
}

/// Parses a renewal interval and checks the global bounds (1 min to 30 days).
///
/// # Errors
///
/// Unparsable or outside the bounds.
pub fn parse_renew(s: &str) -> Result<u64, DurationError> {
    check_renew(parse_secs(s)?)
}

/// Checks a renewal interval against the global bounds.
///
/// # Errors
///
/// Outside the bounds.
pub fn check_renew(secs: u64) -> Result<u64, DurationError> {
    if (MIN_RENEW_SECS..=MAX_RENEW_SECS).contains(&secs) {
        Ok(secs)
    } else {
        Err(DurationError::OutOfBounds)
    }
}

impl GrantDuration {
    /// Seconds for `For`, otherwise `None`.
    #[must_use]
    pub const fn secs(&self) -> Option<u64> {
        match self {
            Self::For(s) => Some(*s),
            _ => None,
        }
    }
}

impl fmt::Display for GrantDuration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Once => f.write_str("once"),
            Self::Unlimited => f.write_str("unlimited"),
            Self::For(s) => f.write_str(&format_secs(*s)),
        }
    }
}

impl FromStr for GrantDuration {
    type Err = DurationError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim() {
            "once" => Ok(Self::Once),
            "unlimited" => Ok(Self::Unlimited),
            other => parse_secs(other).map(Self::For),
        }
    }
}

serde_via_str!(GrantDuration);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_table() {
        for (s, d) in [
            ("once", GrantDuration::Once),
            ("unlimited", GrantDuration::Unlimited),
            ("15m", GrantDuration::For(900)),
            ("1h", GrantDuration::For(3600)),
            ("8h", GrantDuration::For(28_800)),
            ("1d", GrantDuration::For(86_400)),
            ("7d", GrantDuration::For(604_800)),
            ("30d", GrantDuration::For(2_592_000)),
            ("90s", GrantDuration::For(90)),
            (" 2h ", GrantDuration::For(7200)),
        ] {
            assert_eq!(s.parse::<GrantDuration>().unwrap(), d, "{s}");
        }
        for bad in ["", "h", "5", "0m", "-1h", "1.5h", "1w", "once!", "99999999999999999999d"] {
            assert!(bad.parse::<GrantDuration>().is_err(), "{bad}");
        }
    }

    #[test]
    fn display_roundtrip() {
        for d in [
            GrantDuration::Once,
            GrantDuration::Unlimited,
            GrantDuration::For(90),
            GrantDuration::For(5400),
            GrantDuration::For(172_800),
        ] {
            assert_eq!(d.to_string().parse::<GrantDuration>().unwrap(), d);
        }
        assert_eq!(GrantDuration::For(5400).to_string(), "90m");
        assert_eq!(GrantDuration::For(86_400).to_string(), "1d");
    }

    #[test]
    fn renew_bounds() {
        assert_eq!(parse_renew("1h").unwrap(), 3600);
        assert_eq!(parse_renew("60s").unwrap(), 60);
        assert_eq!(parse_renew("30d").unwrap(), MAX_RENEW_SECS);
        assert_eq!(parse_renew("59s"), Err(DurationError::OutOfBounds));
        assert_eq!(parse_renew("31d"), Err(DurationError::OutOfBounds));
    }

    #[test]
    fn serde_string() {
        assert_eq!(serde_json::to_string(&GrantDuration::For(900)).unwrap(), "\"15m\"");
        assert_eq!(serde_json::from_str::<GrantDuration>("\"once\"").unwrap(), GrantDuration::Once);
    }
}
