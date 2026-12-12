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
    fn warning() {
        assert_eq!(mismatch_warning(Some("1+a"), "1+a"), None);
        let w = mismatch_warning(Some("0.0.1+abc"), "0.0.1+def").unwrap();
        assert!(w.contains("0.0.1+abc") && w.contains("0.0.1+def") && w.contains("daemon restart"));
        assert!(mismatch_warning(None, "1").unwrap().contains("unknown"));
    }
}
