//! Standard directories of sesa.
//!
//! * Unix (XDG): configuration `$XDG_CONFIG_HOME/sesa` (default `~/.config/sesa`), state
//!   `$XDG_STATE_HOME/sesa` (default `~/.local/state/sesa`), runtime `$XDG_RUNTIME_DIR/sesa`
//!   (default `<state>/run`), temporary = runtime. Linux: when `XDG_RUNTIME_DIR` is unset
//!   (programs started with a minimal environment), `/run/user/<uid>` is used if it is a private
//!   directory of this user, so that clients and daemon agree on the sockets.
//! * Windows (ADR 0040 point 5): configuration `%APPDATA%\sesa`, state `%LOCALAPPDATA%\sesa`,
//!   runtime `<state>\run`, temporary `<state>\tmp`. `%USERPROFILE%` is the fallback.
//!
//! Relative values of the variables are ignored.

use std::path::{Path, PathBuf};

/// Size of `sockaddr_un.sun_path` on this system, including the terminating NUL: 104 bytes on
/// macOS (and other Apple systems), 108 on Linux.
pub const SUN_PATH_LEN: usize = if cfg!(target_vendor = "apple") { 104 } else { 108 };

/// Why `path` cannot be the address of a Unix socket on a system whose `sun_path` holds
/// `sun_path_len` bytes (normally [`SUN_PATH_LEN`]); `None` if it fits.
#[must_use]
pub fn socket_path_error(path: &Path, sun_path_len: usize) -> Option<String> {
    let len = path.as_os_str().len();
    (len >= sun_path_len).then(|| {
        format!(
            "the socket path {} is {len} bytes long, but a Unix socket address takes at most {}; \
             set a shorter one (`[paths] socket`, SESA_SOCKET or XDG_RUNTIME_DIR)",
            path.display(),
            sun_path_len - 1
        )
    })
}

/// The resolved directories (not created).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandardDirs {
    /// Settings of the user.
    pub config_dir: PathBuf,
    /// Data that persists across sessions.
    pub state_dir: PathBuf,
    /// Sockets and other data of the running session.
    pub runtime_dir: PathBuf,
    /// Short-lived files.
    pub temp_dir: PathBuf,
}

/// Whether a directory may serve as the runtime directory of user `uid` although no variable
/// names it: a real directory (not a link), owned by the user, writable by nobody else.
#[must_use]
pub const fn runtime_dir_usable(is_dir: bool, owner: u32, mode: u32, uid: u32) -> bool {
    is_dir && owner == uid && mode & 0o022 == 0
}

/// Linux: `/run/user/<uid>` of the current user if [`runtime_dir_usable`]; the replacement of an
/// unset `XDG_RUNTIME_DIR`.
#[cfg(target_os = "linux")]
#[must_use]
pub fn system_runtime_dir() -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    let uid = crate::user::current_uid();
    let dir = PathBuf::from(format!("/run/user/{uid}"));
    let m = std::fs::symlink_metadata(&dir).ok()?;
    runtime_dir_usable(m.is_dir(), m.uid(), m.mode(), uid).then_some(dir)
}

/// Only Linux has `/run/user/<uid>`.
#[cfg(not(target_os = "linux"))]
#[must_use]
pub const fn system_runtime_dir() -> Option<PathBuf> {
    None
}

/// `XDG_RUNTIME_DIR` of this process, else [`system_runtime_dir`].
#[must_use]
pub fn runtime_base() -> Option<PathBuf> {
    std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(system_runtime_dir)
}

/// Resolves from an environment lookup (injectable for tests); `None` without a home directory
/// or the variables that replace it.
pub fn standard_dirs_from(get: impl Fn(&str) -> Option<String>) -> Option<StandardDirs> {
    standard_dirs_with(get, system_runtime_dir())
}

/// [`standard_dirs_from`] with the directory that replaces an unset `XDG_RUNTIME_DIR`
/// (`None`: none; Windows ignores it).
#[cfg_attr(windows, allow(clippy::needless_pass_by_value, reason = "used on Unix"))]
pub fn standard_dirs_with(
    get: impl Fn(&str) -> Option<String>,
    system_runtime: Option<PathBuf>,
) -> Option<StandardDirs> {
    let abs = |k: &str| get(k).filter(|v| Path::new(v).is_absolute()).map(PathBuf::from);
    #[cfg(not(windows))]
    {
        let home = abs("HOME");
        let under_home = |rel: &str| home.as_ref().map(|h| h.join(rel));
        let config = abs("XDG_CONFIG_HOME").or_else(|| under_home(".config"))?;
        let state = abs("XDG_STATE_HOME").or_else(|| under_home(".local/state"))?;
        let state_dir = state.join("sesa");
        // Without a runtime directory the sockets live in the (user-private) state directory.
        let runtime_dir = abs("XDG_RUNTIME_DIR")
            .or(system_runtime)
            .map_or_else(|| state_dir.join("run"), |r| r.join("sesa"));
        Some(StandardDirs {
            config_dir: config.join("sesa"),
            temp_dir: runtime_dir.clone(),
            state_dir,
            runtime_dir,
        })
    }
    #[cfg(windows)]
    {
        let _ = system_runtime;
        let profile = abs("USERPROFILE");
        let under_profile = |rel: &str| profile.as_ref().map(|h| h.join("AppData").join(rel));
        let config = abs("APPDATA").or_else(|| under_profile("Roaming"))?;
        let local = abs("LOCALAPPDATA").or_else(|| under_profile("Local"))?;
        let state_dir = local.join("sesa");
        Some(StandardDirs {
            config_dir: config.join("sesa"),
            runtime_dir: state_dir.join("run"),
            temp_dir: state_dir.join("tmp"),
            state_dir,
        })
    }
}

/// [`standard_dirs_from`] with the process environment.
#[must_use]
pub fn standard_dirs() -> Option<StandardDirs> {
    standard_dirs_from(|k| std::env::var(k).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        let pairs = pairs.to_vec();
        move |k: &str| pairs.iter().find(|(n, _)| *n == k).map(|(_, v)| (*v).to_owned())
    }

    #[test]
    fn socket_path_length_limit() {
        let fits = format!("/{}", "a".repeat(102));
        assert_eq!(socket_path_error(Path::new(&fits), 104), None);
        let long = format!("{fits}a");
        let msg = socket_path_error(Path::new(&long), 104).unwrap();
        assert!(msg.contains("104 bytes") && msg.contains("at most 103"), "{msg}");
        assert_eq!(socket_path_error(Path::new(&long), 108), None);
    }

    /// The default runtime directory of a Mac (no `XDG_RUNTIME_DIR`) leaves room for the
    /// longest socket names even with a long account name.
    #[cfg(unix)]
    #[test]
    fn macos_default_sockets_fit() {
        let home = format!("/Users/{}", "u".repeat(32));
        let d = standard_dirs_with(|k| (k == "HOME").then(|| home.clone()), None).unwrap();
        for name in ["sesad.sock", "approver.sock", "ssh-agent.sock", "f-123456789012.sock"] {
            assert_eq!(socket_path_error(&d.runtime_dir.join(name), 104), None, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn xdg() {
        let d = standard_dirs_from(env(&[("HOME", "/h"), ("XDG_RUNTIME_DIR", "/r")])).unwrap();
        assert_eq!(d.config_dir, Path::new("/h/.config/sesa"));
        assert_eq!(d.state_dir, Path::new("/h/.local/state/sesa"));
        assert_eq!(d.runtime_dir, Path::new("/r/sesa"));
        assert_eq!(d.temp_dir, d.runtime_dir);
        assert!(standard_dirs_from(env(&[("XDG_STATE_HOME", "/s")])).is_none());
    }

    #[test]
    fn runtime_dir_decision() {
        assert!(runtime_dir_usable(true, 7, 0o40700, 7));
        assert!(runtime_dir_usable(true, 7, 0o40755, 7));
        assert!(!runtime_dir_usable(false, 7, 0o100_600, 7), "not a directory");
        assert!(!runtime_dir_usable(true, 0, 0o40700, 7), "owned by somebody else");
        assert!(!runtime_dir_usable(true, 7, 0o40720, 7), "group writable");
        assert!(!runtime_dir_usable(true, 7, 0o40702, 7), "world writable");
    }

    /// Without `XDG_RUNTIME_DIR` the system directory is used if there is one, else the state
    /// directory; the variable always wins.
    #[cfg(unix)]
    #[test]
    fn runtime_dir_without_the_variable() {
        let home = env(&[("HOME", "/h")]);
        let d = standard_dirs_with(&home, Some("/run/user/7".into())).unwrap();
        assert_eq!(d.runtime_dir, Path::new("/run/user/7/sesa"));
        let d = standard_dirs_with(&home, None).unwrap();
        assert_eq!(d.runtime_dir, Path::new("/h/.local/state/sesa/run"));
        let set = env(&[("HOME", "/h"), ("XDG_RUNTIME_DIR", "/r")]);
        let d = standard_dirs_with(set, Some("/run/user/7".into())).unwrap();
        assert_eq!(d.runtime_dir, Path::new("/r/sesa"));
        let relative = env(&[("HOME", "/h"), ("XDG_RUNTIME_DIR", "r")]);
        let d = standard_dirs_with(relative, Some("/run/user/7".into())).unwrap();
        assert_eq!(d.runtime_dir, Path::new("/run/user/7/sesa"));
    }

    #[cfg(windows)]
    #[test]
    fn appdata() {
        let d = standard_dirs_from(env(&[
            ("APPDATA", r"C:\u\Roaming"),
            ("LOCALAPPDATA", r"C:\u\Local"),
        ]))
        .unwrap();
        assert_eq!(d.config_dir, Path::new(r"C:\u\Roaming\sesa"));
        assert_eq!(d.state_dir, Path::new(r"C:\u\Local\sesa"));
        assert_eq!(d.runtime_dir, Path::new(r"C:\u\Local\sesa\run"));
        assert_eq!(d.temp_dir, Path::new(r"C:\u\Local\sesa\tmp"));
        let d = standard_dirs_from(env(&[("USERPROFILE", r"C:\u")])).unwrap();
        assert_eq!(d.state_dir, Path::new(r"C:\u\AppData\Local\sesa"));
        assert!(standard_dirs_from(env(&[("APPDATA", "relative")])).is_none());
    }
}
