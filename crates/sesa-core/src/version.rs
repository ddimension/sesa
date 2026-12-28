//! Build version of sesa (`0.0.1` or `0.0.1+<git id>`), compared between daemon and clients.

/// Test hook: overrides the reported version (daemon and client side). Not for production use.
pub const ENV_TEST_VERSION: &str = "SESA_TEST_VERSION";

/// Version of this build: the crate version plus the git id if `SESA_BUILD_ID` was set at
/// build time (`scripts/build.sh` does).
pub fn build_version() -> String {
    match option_env!("SESA_BUILD_ID") {
        Some(id) if !id.is_empty() => format!("{}+{id}", env!("CARGO_PKG_VERSION")),
        _ => env!("CARGO_PKG_VERSION").to_owned(),
    }
}

/// [`build_version`], or the value of `SESA_TEST_VERSION` when set (tests only).
pub fn current() -> String {
    std::env::var(ENV_TEST_VERSION)
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(build_version)
}

/// Numeric `x.y.z` of a release (optional `v`, build metadata ignored) and whether it is final;
/// `None` for anything else.
pub fn release_key(version: &str) -> Option<([u64; 3], bool)> {
    let v = version.strip_prefix('v').unwrap_or(version);
    let v = v.split_once('+').map_or(v, |(v, _)| v);
    let (core, pre) = v.split_once('-').map_or((v, None), |(c, p)| (c, Some(p)));
    if pre.is_some_and(|p| {
        p.is_empty()
            || !p
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    }) {
        return None;
    }
    let mut parts = core.split('.').map(|p| {
        p.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| p.parse::<u64>().ok())
            .flatten()
    });
    let key = [parts.next()??, parts.next()??, parts.next()??];
    parts.next().is_none().then_some((key, pre.is_none()))
}

/// Whether the release `latest` is newer than `current`; `false` if either cannot be read.
pub fn is_newer(latest: &str, current: &str) -> bool {
    matches!((release_key(latest), release_key(current)), (Some(l), Some(c)) if l > c)
}

/// Warning for a daemon whose version differs from `own`; `None` when they match.
pub fn mismatch_warning(daemon: Option<&str>, own: &str) -> Option<String> {
    match daemon {
        Some(d) if d == own => None,
        Some(d) => Some(format!(
            "sesad {d} is running, installed is {own} - restart it with `sesa daemon restart`"
        )),
        None => Some(format!(
            "sesad of an unknown (older) version is running, installed is {own} - restart it with `sesa daemon restart`"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn newer_releases() {
        assert!(is_newer("0.4.1", "0.4.0+abc123"));
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(is_newer("0.5.0", "0.5.0-rc1"));
        assert!(!is_newer("0.4.0", "0.4.0+abc"));
        assert!(!is_newer("0.3.9", "0.4.0"));
        for bad in [
            "", "1.2", "1.2.3.4", "1.2.x", "1.2.3/..", "1.2.3- x", "+1.2.3",
        ] {
            assert!(!is_newer(bad, "0.0.1"), "{bad}");
        }
    }

    #[test]
    fn warning() {
        assert_eq!(mismatch_warning(Some("1+a"), "1+a"), None);
        let w = mismatch_warning(Some("0.0.1+abc"), "0.0.1+def").unwrap();
        assert!(w.contains("0.0.1+abc") && w.contains("0.0.1+def") && w.contains("daemon restart"));
        assert!(mismatch_warning(None, "1").unwrap().contains("unknown"));
    }
}
