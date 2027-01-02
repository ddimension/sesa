//! Version strings (`0.0.1` or `0.0.1+<git id>`) and their comparison.

use std::cmp::Ordering;

/// A parsed `X.Y.Z+build` version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// Numeric components.
    nums: Vec<u64>,
    /// Build metadata after `+`.
    build: Option<String>,
}

/// How a remote version relates to the version we would install.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Relation {
    /// Equal version and build.
    Same,
    /// The remote is older: upgrade.
    Older,
    /// The remote is newer than the installable one: leave it alone.
    Newer,
    /// Same release number, different build: treated as an upgrade (builds are not ordered).
    Differs,
}

impl Relation {
    /// True when copying our binaries makes sense.
    pub const fn needs_upgrade(self) -> bool {
        matches!(self, Self::Older | Self::Differs)
    }
}

impl Version {
    /// Parses `0.0.1`, `0.0.1+abc` and the `sesa 0.0.1+abc` output of `--version`.
    pub fn parse(s: &str) -> Option<Self> {
        let tok = s.split_whitespace().last()?;
        let (num, build) = match tok.split_once('+') {
            Some((n, b)) => (n, Some(b.to_owned()).filter(|b| !b.is_empty())),
            None => (tok, None),
        };
        let nums: Option<Vec<u64>> = num.split('.').map(|p| p.parse().ok()).collect();
        let nums = nums.filter(|n| !n.is_empty())?;
        Some(Self { nums, build })
    }

    /// True for a higher release number (builds are not ordered).
    pub fn newer_than(&self, other: &Self) -> bool {
        self.nums > other.nums
    }

    /// How this version relates to the one that could be installed.
    pub fn compare_to(&self, installable: &Self) -> Relation {
        match self.nums.cmp(&installable.nums) {
            Ordering::Less => Relation::Older,
            Ordering::Greater => Relation::Newer,
            Ordering::Equal if self.build == installable.build => Relation::Same,
            Ordering::Equal => Relation::Differs,
        }
    }
}

/// Relation of the remote version text to the installable one; `None` remote = not installed
/// (or unparsable), which counts as `Older`.
pub fn relation(remote: Option<&str>, installable: &str) -> Relation {
    let Some(i) = Version::parse(installable) else {
        return Relation::Same;
    };
    match remote.and_then(Version::parse) {
        Some(r) => r.compare_to(&i),
        None => Relation::Older,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_forms() {
        assert!(Version::parse("sesad 0.0.1+abc123").is_some());
        assert_eq!(Version::parse("0.0.1").unwrap().build, None);
        assert!(Version::parse("garbage").is_none());
        assert!(Version::parse("").is_none());
    }

    #[test]
    fn relations() {
        assert_eq!(relation(Some("0.0.1+a"), "0.0.1+a"), Relation::Same);
        assert_eq!(relation(Some("0.0.1+a"), "0.0.1+b"), Relation::Differs);
        assert_eq!(relation(Some("0.0.1"), "0.0.1+b"), Relation::Differs);
        assert_eq!(relation(Some("0.0.9+a"), "0.1.0+a"), Relation::Older);
        assert_eq!(relation(Some("0.10.0"), "0.9.0"), Relation::Newer);
        assert_eq!(relation(None, "0.0.1"), Relation::Older);
        assert!(relation(Some("x"), "0.0.1").needs_upgrade());
        assert!(!relation(Some("0.2.0"), "0.1.0").needs_upgrade());
    }
}
