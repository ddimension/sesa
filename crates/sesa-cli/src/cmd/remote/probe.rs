//! Remote probe, install and upgrade primitives (scripts for `sh -s`, parsing of their output).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::transport::{Transport, safe_remote_path};

/// What the probe learned about the remote host.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Probe {
    /// Remote user name.
    pub user: String,
    /// Remote home directory.
    pub home: String,
    /// `uname -s`.
    pub os: String,
    /// `uname -m`.
    pub arch: String,
    /// Remote sesa config directory.
    pub config_dir: String,
    /// Absolute bin dir (variables expanded on the remote host).
    pub bin_dir: String,
    /// `sesa --version` output, if installed.
    pub sesa_version: Option<String>,
    /// `sesad --version` output, if installed.
    pub sesad_version: Option<String>,
    /// SHA-256 of the installed `sesa`, hex.
    pub sesa_sha: Option<String>,
    /// SHA-256 of the installed `sesad`, hex.
    pub sesad_sha: Option<String>,
    /// `sesa` found in the remote PATH outside the bin dir.
    pub sesa_in_path: Option<String>,
    /// A config.toml exists.
    pub has_config: bool,
    /// `sshd -T` values when readable by the remote user (best effort).
    pub sshd_streamlocalbindunlink: Option<String>,
    /// Effective sshd `AllowStreamLocalForwarding`, if readable.
    pub sshd_allowstreamlocalforwarding: Option<String>,
}

/// Bin dir as written by the user: `~/x` becomes `$HOME/x`; only a safe character set is accepted
/// because the value is expanded by the remote shell.
pub fn normalize_bin_dir(s: &str) -> Result<String, String> {
    let s = s.trim();
    let s = match s.strip_prefix("~/") {
        Some(r) => format!("$HOME/{r}"),
        None => s.to_owned(),
    };
    let ok = !s.is_empty()
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '/' | '-' | '$' | '{' | '}')
        });
    if !ok {
        return Err(format!(
            "unsupported bin dir {s:?} (allowed: letters, digits, _ . / - and $HOME)"
        ));
    }
    if !(s.starts_with('/') || s.starts_with("$HOME") || s.starts_with("${HOME}")) {
        return Err(format!("the bin dir must be absolute or start with $HOME: {s:?}"));
    }
    Ok(s)
}

/// Shell function printing the SHA-256 of a file, `none` without a tool.
const SHA_FN: &str = "sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum \"$1\" | cut -d' ' -f1; elif command -v shasum >/dev/null 2>&1; then shasum -a 256 \"$1\" | cut -d' ' -f1; else echo none; fi; }\n";

/// Shell script whose `key=value` output `parse_probe` reads.
pub fn probe_script(bin_dir: &str) -> String {
    format!(
        r#"{SHA_FN}BIN="{bin_dir}"
echo "user=$(id -un)"
echo "home=$HOME"
echo "os=$(uname -s)"
echo "arch=$(uname -m)"
CFG="${{XDG_CONFIG_HOME:-$HOME/.config}}/sesa"
echo "config_dir=$CFG"
echo "bin_dir=$BIN"
for n in sesa sesad; do
  if [ -x "$BIN/$n" ]; then
    echo "${{n}}_version=$("$BIN/$n" --version 2>/dev/null | head -n 1)"
    echo "${{n}}_sha=$(sha "$BIN/$n")"
  fi
done
p=$(command -v sesa 2>/dev/null) && echo "sesa_path=$p"
[ -f "$CFG/config.toml" ] && echo "has_config=1"
for s in "$(command -v sshd 2>/dev/null)" /usr/sbin/sshd /usr/local/sbin/sshd; do
  [ -n "$s" ] && [ -x "$s" ] || continue
  o=$("$s" -T 2>/dev/null | grep -Ei '^(streamlocalbindunlink|allowstreamlocalforwarding) ') || continue
  echo "$o" | tr 'A-Z' 'a-z' | sed 's/^\([a-z]*\) \(.*\)$/sshd_\1=\2/'
  break
done
true
"#
    )
}

/// Parses the probe script output.
pub fn parse_probe(out: &str) -> Probe {
    let mut p = Probe::default();
    for l in out.lines() {
        let Some((k, v)) = l.split_once('=') else {
            continue;
        };
        let v = v.trim().to_owned();
        let some = |v: &str| (!v.is_empty()).then(|| v.to_owned());
        match k {
            "user" => p.user = v,
            "home" => p.home = v,
            "os" => p.os = v,
            "arch" => p.arch = v,
            "config_dir" => p.config_dir = v,
            "bin_dir" => p.bin_dir = v,
            "sesa_version" => p.sesa_version = some(&v),
            "sesad_version" => p.sesad_version = some(&v),
            "sesa_sha" => p.sesa_sha = some(&v),
            "sesad_sha" => p.sesad_sha = some(&v),
            "sesa_path" => p.sesa_in_path = some(&v),
            "has_config" => p.has_config = v == "1",
            "sshd_streamlocalbindunlink" => p.sshd_streamlocalbindunlink = some(&v),
            "sshd_allowstreamlocalforwarding" => p.sshd_allowstreamlocalforwarding = some(&v),
            _ => {}
        }
    }
    p
}

/// Runs the probe on the remote.
pub fn probe(t: &dyn Transport, bin_dir: &str) -> Result<Probe, String> {
    let o = t.script(&probe_script(bin_dir))?;
    if !o.ok() {
        return Err(if o.code == 255 {
            format!("ssh could not connect: {}", o.stderr)
        } else {
            format!("the probe failed (exit {}): {}", o.code, o.stderr)
        });
    }
    let p = parse_probe(&o.stdout);
    if p.user.is_empty() || p.bin_dir.is_empty() {
        return Err(format!("unexpected probe output: {:?}", o.stdout));
    }
    Ok(p)
}

/// The static binaries to install.
#[derive(Debug)]
pub struct Source {
    /// Directory of the local static binaries.
    pub dir: PathBuf,
    /// Build version of the binaries (`sesad --version`, else the release folder name).
    pub version: String,
    /// `(name, content, SHA-256)` of each binary.
    pub files: Vec<(&'static str, Vec<u8>, String)>,
}

/// Hex SHA-256.
fn sha_hex(data: &[u8]) -> String {
    Sha256::digest(data).iter().fold(String::new(), |mut hex, b| {
        let _ = write!(hex, "{b:02x}");
        hex
    })
}

/// Directory of the static Linux binaries that come with this program. The Linux arm64 builds carry
/// aarch64 binaries; every other build carries x86_64 ones (both Windows installers ship those).
pub const BUNDLE_DIR: &str = if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
    "linux-aarch64-musl"
} else {
    "linux-x86_64-musl"
};

/// True if the binaries of [`BUNDLE_DIR`] run on a host that reports `arch` in `uname -m`.
pub fn bundle_runs_on(arch: &str) -> bool {
    if BUNDLE_DIR == "linux-aarch64-musl" {
        matches!(arch, "aarch64" | "arm64")
    } else {
        matches!(arch, "x86_64" | "amd64")
    }
}

/// Where the installer of this system puts the Linux binaries, relative to the directory of the
/// program: `remote/` next to it (Windows MSI, macOS tarball) and, on macOS, `Resources/remote/`
/// of the app bundle.
#[cfg(any(windows, target_os = "macos", test))]
fn shipped_dirs_of(exe_dir: &Path) -> Vec<PathBuf> {
    let mut v = vec![exe_dir.join("remote").join(BUNDLE_DIR)];
    // sesa.app/Contents/MacOS/sesa -> sesa.app/Contents/Resources/remote
    let contents = exe_dir.parent().filter(|_| exe_dir.ends_with("MacOS"));
    if let Some(contents) = contents.filter(|c| c.ends_with("Contents")) {
        v.push(contents.join("Resources/remote").join(BUNDLE_DIR));
    }
    v
}

/// [`shipped_dirs_of`] the running program.
#[cfg(any(windows, target_os = "macos"))]
fn shipped_dirs() -> Vec<PathBuf> {
    let Ok(exe) = std::env::current_exe() else {
        return Vec::new();
    };
    // macOS reports the path that was started, which can be a symlink in `PATH` to the program
    // inside the app bundle.
    #[cfg(target_os = "macos")]
    let exe = exe.canonicalize().unwrap_or(exe);
    exe.parent().map_or_else(Vec::new, shipped_dirs_of)
}

/// The Linux packages have fixed places ([`source_candidates`]).
#[cfg(not(any(windows, target_os = "macos")))]
const fn shipped_dirs() -> Vec<PathBuf> {
    Vec::new()
}

/// Candidate directories, first match wins. The Unix system paths are never used on Windows:
/// `\vol\...` and `\usr\...` there are directories any local user can create.
pub fn source_candidates(explicit: Option<&Path>) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(e) = explicit {
        v.push(e.to_path_buf());
        return v;
    }
    if let Some(d) = std::env::var_os("SESA_REMOTE_BIN_DIR") {
        v.push(PathBuf::from(d));
    }
    // Windows and macOS: shipped with the installed programs (which do not run these binaries).
    v.extend(shipped_dirs());
    let root = std::env::var_os("SESA_RELEASE_ROOT").map(PathBuf::from);
    #[cfg(unix)]
    let root = root.or_else(|| Some(PathBuf::from("/vol/release/sesa")));
    if let Some(root) = root {
        v.push(root.join("latest").join(BUNDLE_DIR));
    }
    if let Some(d) = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| crate::ctx::home_dir().map(|h| h.join(".local/share")))
    {
        v.push(d.join("sesa/remote").join(BUNDLE_DIR));
    }
    // Shipped by the Debian package `sesa` (symlinks to /usr/bin/sesa and /usr/bin/sesad).
    #[cfg(unix)]
    v.push(Path::new("/usr/lib/sesa/remote").join(BUNDLE_DIR));
    v
}

/// Files a source directory provides for the remote host.
const PAYLOAD: [&str; 3] = ["sesa", "sesad", "SHA256SUMS"];

/// Why the binaries of `dir` cannot be taken: they end up on the remote hosts of the user, so
/// nobody else may be able to replace them (the sums beside them prove nothing then).
#[cfg(unix)]
pub fn check_source_dir(dir: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let dir_abs = dir.canonicalize().map_err(|e| format!("{}: {e}", dir.display()))?;
    // The directory and everything above it (a sticky directory keeps others from renaming).
    for (i, d) in dir_abs.ancestors().enumerate() {
        let m = std::fs::metadata(d).map_err(|e| format!("{}: {e}", d.display()))?;
        if m.mode() & 0o002 != 0 && (i == 0 || m.mode() & 0o1000 == 0) {
            return Err(format!("{} is writable by others", d.display()));
        }
    }
    for f in PAYLOAD.map(|n| dir.join(n)) {
        // follows the symlinks of the Debian package
        if std::fs::metadata(&f).is_ok_and(|m| m.mode() & 0o002 != 0) {
            return Err(format!("{} is writable by others", f.display()));
        }
    }
    Ok(())
}

/// Windows: the directory and the files belong to the current user, the Administrators or the
/// system, and nobody else may write them.
#[cfg(windows)]
pub fn check_source_dir(dir: &Path) -> Result<(), String> {
    use sesa_platform::windows::check_not_writable_by_others;
    let files = PAYLOAD.map(|n| dir.join(n));
    for p in std::iter::once(dir).chain(files.iter().map(PathBuf::as_path)) {
        if p.exists() {
            check_not_writable_by_others(p).map_err(|e| format!("{}: {e}", p.display()))?;
        }
    }
    Ok(())
}

/// First candidate directory that holds both binaries and that others cannot write. A directory
/// the user names with `--source` is taken as it is.
pub fn find_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    source_candidates(explicit)
        .into_iter()
        .filter(|d| d.join("sesa").is_file() && d.join("sesad").is_file())
        .find(|d| explicit.is_some() || check_source_dir(d).is_ok())
}

/// Build version of the binaries in `dir` (`sesad --version`, else the release folder name).
pub fn dir_version(dir: &Path) -> Option<String> {
    run_version(dir)
        .or_else(|| bundled_version(dir))
        .or_else(|| dir.canonicalize().ok()?.parent()?.file_name()?.to_str().map(str::to_owned))
}

/// `sesad --version` of the directory (the binaries are Linux binaries: only runnable on Unix).
#[cfg(unix)]
fn run_version(dir: &Path) -> Option<String> {
    std::process::Command::new(dir.join("sesad"))
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.split_whitespace().last().map(str::to_owned))
}

/// The Linux binaries cannot be run here, so their version is not asked.
#[cfg(not(unix))]
const fn run_version(_dir: &Path) -> Option<String> {
    None
}

/// The Linux payload shipped with this program ([`shipped_dirs`]) is built from the same release,
/// so it carries this program's version.
fn bundled_version(dir: &Path) -> Option<String> {
    let dir = dir.canonicalize().ok()?;
    shipped_dirs()
        .iter()
        .any(|b| b.canonicalize().is_ok_and(|b| b == dir))
        .then(|| env!("CARGO_PKG_VERSION").to_owned())
}

/// Loads `sesa` and `sesad` from the first candidate directory that has both, and checks them
/// against `SHA256SUMS` there.
pub fn load_source(explicit: Option<&Path>) -> Result<Source, String> {
    let Some(dir) = find_dir(explicit) else {
        let candidates = source_candidates(explicit);
        #[expect(clippy::format_collect, reason = "error path over a handful of directories")]
        let refused: String = candidates
            .iter()
            .filter(|d| d.join("sesa").is_file() && d.join("sesad").is_file())
            .filter_map(|d| check_source_dir(d).err())
            .map(|e| format!("; refused: {e}"))
            .collect();
        return Err(format!(
            "no static sesa/sesad found (looked in: {}{refused}); build them with scripts/build.sh or scripts/build-static.sh, or pass --source DIR",
            candidates.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(", ")
        ));
    };
    let sums = std::fs::read_to_string(dir.join("SHA256SUMS"))
        .map_err(|e| format!("{}: SHA256SUMS missing or unreadable: {e}", dir.display()))?;
    let mut files = Vec::new();
    for name in ["sesa", "sesad"] {
        let data = std::fs::read(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
        let sha = sha_hex(&data);
        let listed = sums
            .lines()
            .find_map(|l| {
                let (h, f) = l.split_once(char::is_whitespace)?;
                (f.trim().trim_start_matches('*') == name).then(|| h.to_owned())
            })
            .ok_or_else(|| format!("{name} is not listed in {}/SHA256SUMS", dir.display()))?;
        if listed != sha {
            return Err(format!(
                "{}: {name} does not match SHA256SUMS (corrupt or modified)",
                dir.display()
            ));
        }
        files.push((name, data, sha));
    }
    let version = dir_version(&dir).ok_or("cannot determine the version of the binaries")?;
    Ok(Source { dir, version, files })
}

/// Copies the binaries atomically: upload to a temp name, verify sha256 remotely, chmod 0755, rename.
pub fn install(t: &dyn Transport, bin_dir: &str, src: &Source) -> Result<(), String> {
    safe_remote_path(bin_dir)?;
    let o = t.script(&format!("mkdir -p '{bin_dir}'"))?;
    if !o.ok() {
        return Err(format!("cannot create {bin_dir}: {}", o.stderr));
    }
    for (name, data, sha) in &src.files {
        let tmp = format!("{bin_dir}/.{name}.sesa-new");
        t.upload(&tmp, data)?;
        let script = format!(
            "{SHA_FN}got=$(sha '{tmp}')\nif [ \"$got\" != '{sha}' ]; then rm -f '{tmp}'; echo \"sha256 mismatch for {name}: $got\" >&2; exit 3; fi\nchmod 755 '{tmp}' && mv -f '{tmp}' '{bin_dir}/{name}'\n"
        );
        let o = t.script(&script)?;
        if !o.ok() {
            return Err(format!("installing {name} failed: {}", o.stderr));
        }
    }
    Ok(())
}

/// Stops the relay of the remote user so that the next `sesa` call starts the new binary.
pub const RESTART_RELAY: &str = "pkill -u \"$(id -u)\" -x sesad >/dev/null 2>&1 || true\n";

#[cfg(test)]
mod tests {
    #[test]
    fn shipped_binaries_are_beside_the_program_or_in_the_app_bundle() {
        let app = Path::new("/Applications/sesa.app/Contents");
        assert_eq!(
            shipped_dirs_of(&app.join("MacOS")),
            [
                app.join("MacOS/remote").join(BUNDLE_DIR),
                app.join("Resources/remote").join(BUNDLE_DIR),
            ]
        );
        let plain = Path::new("/opt/sesa");
        assert_eq!(shipped_dirs_of(plain), [plain.join("remote").join(BUNDLE_DIR)]);
    }

    use super::*;

    #[cfg(unix)]
    #[test]
    fn candidates_end_with_the_deb_directory() {
        assert_eq!(
            source_candidates(None).last().unwrap(),
            &Path::new("/usr/lib/sesa/remote").join(BUNDLE_DIR)
        );
        // An explicit directory is the only candidate.
        assert_eq!(source_candidates(Some(Path::new("/x"))), vec![PathBuf::from("/x")]);
    }

    #[cfg(windows)]
    #[test]
    fn windows_has_no_unix_candidates() {
        let c = source_candidates(None);
        // (a release root set in the environment is the user's choice)
        let env_root = std::env::var_os("SESA_RELEASE_ROOT").is_some();
        for p in &c {
            let s = p.to_string_lossy().replace('\\', "/");
            assert!(!s.starts_with("/usr/"), "{s}");
            assert!(env_root || !s.starts_with("/vol/"), "{s}");
        }
        assert!(c.iter().any(|p| p.ends_with("remote/linux-x86_64-musl")));
    }

    #[cfg(unix)]
    #[test]
    fn a_source_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let src = d.path().join("src");
        std::fs::create_dir(&src).unwrap();
        for n in PAYLOAD {
            std::fs::write(src.join(n), b"x").unwrap();
        }
        let mode = |p: &Path, m| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(&src, 0o775);
        for n in PAYLOAD {
            mode(&src.join(n), 0o664);
        }
        check_source_dir(&src).unwrap();
        mode(&src.join("sesad"), 0o666);
        assert!(check_source_dir(&src).unwrap_err().contains("sesad"));
        mode(&src.join("sesad"), 0o644);
        mode(&src, 0o777);
        assert!(check_source_dir(&src).is_err());
        mode(&src, 0o755);
        // a world-writable parent without the sticky bit lets others swap the directory
        mode(d.path(), 0o777);
        assert!(check_source_dir(&src).is_err());
        mode(d.path(), 0o1777);
        check_source_dir(&src).unwrap();
    }

    #[test]
    fn bin_dir_rules() {
        assert_eq!(normalize_bin_dir("~/.local/bin").unwrap(), "$HOME/.local/bin");
        assert_eq!(normalize_bin_dir("/opt/sesa/bin").unwrap(), "/opt/sesa/bin");
        assert!(normalize_bin_dir("bin").is_err());
        assert!(normalize_bin_dir("/a;rm -rf /").is_err());
        assert!(normalize_bin_dir("/a b").is_err());
        assert!(normalize_bin_dir("$(id)").is_err());
    }

    #[test]
    fn parses_probe_output() {
        let out = "user=alice\nhome=/home/alice\nos=Linux\narch=x86_64\nconfig_dir=/home/alice/.config/sesa\nbin_dir=/home/alice/.local/bin\nsesad_version=sesad 0.0.1+abc\nsesad_sha=aa\nhas_config=1\nsshd_streamlocalbindunlink=yes\n";
        let p = parse_probe(out);
        assert_eq!(p.user, "alice");
        assert_eq!(p.sesad_version.as_deref(), Some("sesad 0.0.1+abc"));
        assert!(p.sesa_version.is_none());
        assert!(p.has_config);
        assert_eq!(p.sshd_streamlocalbindunlink.as_deref(), Some("yes"));
    }

    #[test]
    fn probe_script_is_posix_and_quotes_the_bin_dir() {
        let s = probe_script("$HOME/.local/bin");
        assert!(s.contains("BIN=\"$HOME/.local/bin\""));
        assert!(!s.contains("[["));
    }

    #[test]
    fn source_checks_the_sums() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("sesa"), b"a").unwrap();
        std::fs::write(d.path().join("sesad"), b"b").unwrap();
        let sums = format!("{}  sesa\n{}  sesad\n", sha_hex(b"a"), sha_hex(b"b"));
        std::fs::write(d.path().join("SHA256SUMS"), &sums).unwrap();
        let s = load_source(Some(d.path())).unwrap();
        assert_eq!(s.files.len(), 2);
        std::fs::write(d.path().join("sesad"), b"tampered").unwrap();
        assert!(load_source(Some(d.path())).unwrap_err().contains("does not match"));
        assert!(load_source(Some(Path::new("/nonexistent-sesa"))).is_err());
    }
}
