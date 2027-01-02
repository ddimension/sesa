//! Remote probe, install and upgrade primitives (scripts for `sh -s`, parsing of their output).

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::transport::{Transport, safe_remote_path};
use super::ver::{self, Relation, Version};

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
    /// `--version` of the `sesad` that is actually used there: the one of an active or enabled
    /// user unit, else the packaged one, else the one in the PATH, else that of the bin dir.
    pub used_sesad_version: Option<String>,
    /// Directory of the `sesa` that belongs to that `sesad`.
    pub used_dir: Option<String>,
    /// A copy of sesa in the bin dir (or `~/.local/bin`) is not the installation in use.
    pub bin_copy: bool,
    /// Signs that somebody else looks after sesa there: the keys [`MANAGED_KEYS`] the probe
    /// reported.
    pub managed_by: Vec<String>,
    /// A config.toml exists.
    pub has_config: bool,
    /// `sshd -T` values when readable by the remote user (best effort).
    pub sshd_streamlocalbindunlink: Option<String>,
    /// Effective sshd `AllowStreamLocalForwarding`, if readable.
    pub sshd_allowstreamlocalforwarding: Option<String>,
}

/// `key=1` lines of the probe that make a host [`Probe::managed`]: a `sesa` in the PATH that is
/// not the same file as the one of the bin dir, a packaged `/usr/bin/sesad`, the systemd user
/// unit `sesad` active or enabled (unless it runs the `sesad` of the bin dir).
const MANAGED_KEYS: [&str; 4] = ["sesa_elsewhere", "packaged_sesad", "unit_active", "unit_enabled"];

impl Probe {
    /// sesa on this host is looked after by somebody else (package manager or systemd): copying
    /// binaries next to it would only add a second, shadowed or conflicting installation.
    pub const fn managed(&self) -> bool {
        !self.managed_by.is_empty()
    }

    /// Version of the sesa that is in use on the host, which is not the copy in the bin dir on a
    /// managed host.
    pub fn host_version(&self) -> Option<&str> {
        self.used_sesad_version.as_deref().or(self.sesad_version.as_deref())
    }

    /// A managed host that also has a leftover copy of the binaries, which shadows or confuses.
    pub const fn stale_bin_copy(&self) -> bool {
        self.managed() && self.bin_copy
    }
}

/// What to tell the user about a [`Probe::managed`] host.
pub fn managed_message(host: &str) -> String {
    format!(
        "sesa on {host} is installed by its package manager / runs as a systemd service; update it there, e.g. `sudo apt install --only-upgrade sesa`"
    )
}

/// What to tell the user about a [`Probe::stale_bin_copy`].
pub fn stale_copy_message(host: &str) -> String {
    format!(
        "{host} also has a copy of sesa in a bin dir (e.g. ~/.local/bin) next to the installation in use; remove it there to avoid mixing versions"
    )
}

/// Whether binaries of a source may be copied to a host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gate {
    /// Nothing speaks against it.
    Allow,
    /// Allowed because the user named the source; tell them.
    Warn(String),
    /// Must not be copied.
    Refuse(String),
}

/// Never downgrade: `source` must not be older than the `sesad` of the host (`host`), and not
/// older than this program (`own`) unless the user named the source (`explicit`).
pub fn source_gate(source: &str, explicit: bool, host: Option<&str>, own: &str) -> Gate {
    if ver::relation(host, source) == Relation::Newer {
        return Gate::Refuse(format!(
            "the host has {}, which is newer than the binaries here ({source}): not downgrading",
            host.unwrap_or_default()
        ));
    }
    if Version::parse(source).is_some() && ver::relation(Some(source), own) == Relation::Older {
        let m = format!("the binaries to copy ({source}) are older than this sesa ({own})");
        return if explicit {
            Gate::Warn(m)
        } else {
            Gate::Refuse(format!("{m}; remove the stale copy or name the directory with --source"))
        };
    }
    Gate::Allow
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
elsewhere=
if p=$(command -v sesa 2>/dev/null); then
  echo "sesa_path=$p"
  [ "$p" -ef "$BIN/sesa" ] || {{ elsewhere=1; echo "sesa_elsewhere=1"; }}
fi
PKG="${{SESA_PKG_SESAD:-/usr/bin/sesad}}"
[ -x "$PKG" ] && echo "packaged_sesad=1"
used=
if command -v systemctl >/dev/null 2>&1; then
  export XDG_RUNTIME_DIR="${{XDG_RUNTIME_DIR:-/run/user/$(id -u)}}"
  active=
  enabled=
  [ "$(systemctl --user is-active sesad 2>/dev/null)" = active ] && active=1
  systemctl --user is-enabled sesad >/dev/null 2>&1 && enabled=1
  if [ -n "$active$enabled" ]; then
    u=$(systemctl --user show -p ExecStart --value sesad 2>/dev/null | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -n 1)
    [ -n "$u" ] && [ -x "$u" ] && used=$u
    # a unit installed by hand that runs the sesad of the bin dir is ours
    if [ -z "$u" ] || {{ [ "$u" != "$BIN/sesad" ] && ! [ "$u" -ef "$BIN/sesad" ]; }}; then
      [ -n "$active" ] && echo "unit_active=1"
      [ -n "$enabled" ] && echo "unit_enabled=1"
    fi
  fi
fi
[ -z "$used" ] && [ -x "$PKG" ] && used=$PKG
if [ -z "$used" ] && {{ [ -n "$elsewhere" ] || [ ! -x "$BIN/sesad" ]; }}; then
  used=$(command -v sesad 2>/dev/null)
fi
[ -n "$used" ] || used="$BIN/sesad"
if [ -x "$used" ]; then
  echo "used_sesad_version=$("$used" --version 2>/dev/null | head -n 1)"
  d=${{used%/*}}
  [ -x "$d/sesa" ] || {{ p=$(command -v sesa 2>/dev/null) && d=${{p%/*}}; }}
  [ -x "$d/sesa" ] && echo "used_dir=$d"
  for c in "$BIN" "$HOME/.local/bin"; do
    if [ -x "$c/sesad" ] && ! [ "$c/sesad" -ef "$used" ]; then echo "bin_copy=1"; break; fi
  done
fi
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
            "used_sesad_version" => p.used_sesad_version = some(&v),
            "used_dir" => {
                let usable = v.starts_with('/') && safe_remote_path(&v).is_ok();
                p.used_dir = usable.then_some(v);
            }
            "bin_copy" => p.bin_copy = v == "1",
            "has_config" => p.has_config = v == "1",
            "sshd_streamlocalbindunlink" => p.sshd_streamlocalbindunlink = some(&v),
            "sshd_allowstreamlocalforwarding" => p.sshd_allowstreamlocalforwarding = some(&v),
            k if v == "1" && MANAGED_KEYS.contains(&k) => p.managed_by.push(k.to_owned()),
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
    /// The user named the directory (`--source` or `SESA_REMOTE_BIN_DIR`).
    pub explicit: bool,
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

/// Candidate directories; without an explicit one the newest wins ([`find_dir`]). The Unix system paths are never used on Windows:
/// `\vol\...` and `\usr\...` there are directories any local user can create.
pub fn source_candidates(explicit: Option<&Path>) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(e) = explicit {
        v.push(e.to_path_buf());
        return v;
    }
    v.extend(env_dir());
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

/// The directory to take the binaries from, with its version. A directory the user names with
/// `--source` is taken as it is; `SESA_REMOTE_BIN_DIR` wins when it is usable. Otherwise the
/// newest usable candidate: a stale per-user copy must not shadow the packaged one.
pub fn find_dir(explicit: Option<&Path>) -> Option<(PathBuf, Option<String>)> {
    let has_both = |d: &Path| d.join("sesa").is_file() && d.join("sesad").is_file();
    if let Some(e) = explicit {
        return has_both(e).then(|| (e.to_path_buf(), dir_version(e)));
    }
    let usable = |d: &Path| has_both(d) && check_source_dir(d).is_ok();
    if let Some(d) = env_dir().filter(|d| usable(d)) {
        let v = dir_version(&d);
        return Some((d, v));
    }
    newest(
        source_candidates(None)
            .into_iter()
            .filter(|d| usable(d))
            .map(|d| {
                let v = dir_version(&d);
                (d, v)
            })
            .collect(),
    )
}

/// `SESA_REMOTE_BIN_DIR`.
fn env_dir() -> Option<PathBuf> {
    std::env::var_os("SESA_REMOTE_BIN_DIR").map(PathBuf::from)
}

/// The entry with the newest version; the earlier one of equals, unknown versions last.
fn newest<T>(found: Vec<(T, Option<String>)>) -> Option<(T, Option<String>)> {
    found.into_iter().reduce(|best, next| {
        let key = |v: &Option<String>| v.as_deref().and_then(Version::parse);
        let better = match (key(&next.1), key(&best.1)) {
            (Some(n), Some(b)) => n.newer_than(&b),
            (Some(_), None) => true,
            (None, _) => false,
        };
        if better { next } else { best }
    })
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
    let Some((dir, version)) = find_dir(explicit) else {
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
    let version = version.ok_or("cannot determine the version of the binaries")?;
    let explicit = explicit.is_some() || env_dir().is_some_and(|d| d == dir);
    Ok(Source { dir, version, explicit, files })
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

/// What [`restart_relay_script`] does with a relay under the systemd unit [`RELAY_UNIT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayAction {
    /// After an upgrade: the unit is restarted (a signalled one would stay down).
    Restart,
    /// Before the binaries are removed: the unit is stopped and disabled.
    Stop,
}

/// The documented systemd user unit of a relay (docs/integration/remote-ssh.md).
const RELAY_UNIT: &str = "sesad-relay";

/// Stops the relay that runs from `bin_dir`, so that the next `sesa` call starts the new binary.
/// Other `sesad` processes of the user (e.g. `/usr/bin/sesad` under systemd) are left alone.
///
/// * An active [`RELAY_UNIT`] whose `ExecStart` is that `sesad` is restarted (or stopped and disabled) through
///   systemd; nothing is signalled then. A failed restart exits with 1.
/// * Else the relay named by its PID file (`$XDG_RUNTIME_DIR/sesa/relay.pid`, else
///   `<state dir>/run/relay.pid`) is signalled.
/// * For relays of older versions, which write no PID file: `sesad` is not dumpable, so its
///   `/proc/<pid>/exe` can usually not be read even by its owner; the program path it was started
///   with (`argv[0]`) decides then. Without a readable `/proc` entry (macOS, BSD, `hidepid`) the
///   command line `ps` reports decides.
///
/// `SESA_PROC` replaces `/proc` in the tests.
pub fn restart_relay_script(bin_dir: &str, action: RelayAction) -> Result<String, String> {
    safe_remote_path(bin_dir)?;
    let systemctl = match action {
        RelayAction::Restart => format!(
            "systemctl --user restart {RELAY_UNIT} || {{ echo 'restarting {RELAY_UNIT} failed' >&2; exit 1; }}"
        ),
        RelayAction::Stop => format!("systemctl --user disable --now {RELAY_UNIT} || unit="),
    };
    Ok(format!(
        r#"BIN='{bin_dir}'
REAL=$(cd "$BIN" 2>/dev/null && pwd -P) || REAL=$BIN
PROC="${{SESA_PROC:-/proc}}"
RT="${{XDG_RUNTIME_DIR:-/run/user/$(id -u)}}"
ours() {{ [ "$1" = "$BIN/sesad" ] || [ "$1" = "$REAL/sesad" ] || [ "$1" -ef "$BIN/sesad" ]; }}
unit=
other_unit=
if command -v systemctl >/dev/null 2>&1 &&
  [ "$(XDG_RUNTIME_DIR="$RT" systemctl --user is-active {RELAY_UNIT} 2>/dev/null)" = active ]; then
  u=$(XDG_RUNTIME_DIR="$RT" systemctl --user show -p ExecStart --value {RELAY_UNIT} 2>/dev/null | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -n 1)
  if [ -n "$u" ] && ours "$u"; then
    unit=1
    XDG_RUNTIME_DIR="$RT" {systemctl}
  else
    other_unit=1
  fi
fi
if [ -z "$unit" ]; then
  for f in "$RT/sesa/relay.pid" "${{XDG_STATE_HOME:-$HOME/.local/state}}/sesa/run/relay.pid"; do
    [ -f "$f" ] || continue
    pid=$(sed -n 's/^pid=//p' "$f" | head -n 1)
    exe=$(sed -n 's/^exe=//p' "$f" | head -n 1)
    case "$pid" in '' | 0* | *[!0-9]*) continue ;; esac
    start=$(sed -n 's/^start=//p' "$f" | head -n 1)
    kill -0 "$pid" 2>/dev/null && ours "${{exe% (deleted)}}" || continue
    # the pid of a relay that crashed may belong to another program by now: the start time
    # must match, or (no start time, no /proc) the live command line must be the bin dir's sesad
    live=$(sed 's/.*) //' "$PROC/$pid/stat" 2>/dev/null | cut -d' ' -f20)
    if [ -n "$start" ] && [ -n "$live" ]; then
      [ "$start" = "$live" ] || continue
    else
      args=$(ps -ww -p "$pid" -o args= 2>/dev/null)
      case "$args " in "$BIN/sesad "* | "$REAL/sesad "*) ;; *) continue ;; esac
    fi
    comm=$(cat "$PROC/$pid/comm" 2>/dev/null) || comm=$(ps -p "$pid" -o comm= 2>/dev/null)
    case "$comm" in sesad | */sesad) kill "$pid" 2>/dev/null ;; esac
  done
  for pid in $(pgrep -u "$(id -u)" -x sesad 2>/dev/null); do
    if exe=$(readlink "$PROC/$pid/exe" 2>/dev/null); then
      exe=${{exe% (deleted)}}
    else
      exe=$(tr '\0' '\n' 2>/dev/null < "$PROC/$pid/cmdline" | head -n 1)
    fi
    if [ "$exe" = "$BIN/sesad" ] || [ "$exe" = "$REAL/sesad" ]; then kill "$pid" 2>/dev/null; fi
  done
  ps -ww -o pid=,args= -u "$(id -u)" 2>/dev/null | while read -r pid args; do
    [ -r "$PROC/$pid/cmdline" ] && continue
    case "$args " in
      "$BIN/sesad "* | "$REAL/sesad "*) kill "$pid" 2>/dev/null ;;
    esac
  done
  if [ -n "$other_unit" ]; then
    echo "warning: {RELAY_UNIT} is active but runs ${{u:-another program}}, not $BIN/sesad; a relay it runs from here is not brought back by systemd (restart the unit yourself)" >&2
  fi
fi
true
"#
    ))
}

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
    fn the_newest_source_wins() {
        let v = |s: &str| Some(s.to_owned());
        let pick = |l: Vec<(u8, Option<String>)>| newest(l).map(|x| x.0);
        // the stale per-user bundle comes first, the packaged one is newer
        assert_eq!(pick(vec![(1, v("0.2.7+a")), (2, v("0.4.7+b"))]), Some(2));
        assert_eq!(pick(vec![(1, v("0.4.7+a")), (2, v("0.2.7+b"))]), Some(1));
        assert_eq!(pick(vec![(1, v("0.4.7+a")), (2, v("0.4.7+b"))]), Some(1));
        assert_eq!(pick(vec![(1, v("remote")), (2, v("0.0.1"))]), Some(2));
        assert_eq!(pick(vec![(1, v("0.0.1")), (2, None)]), Some(1));
        assert_eq!(pick(Vec::new()), None);
    }

    #[test]
    fn a_source_is_never_a_downgrade() {
        let g = |src, explicit, host| source_gate(src, explicit, host, "0.4.7+own");
        assert_eq!(g("0.4.7+a", false, Some("sesad 0.4.6+b")), Gate::Allow);
        assert_eq!(g("0.4.7+a", false, None), Gate::Allow);
        assert!(matches!(g("0.4.7", true, Some("sesad 0.5.0")), Gate::Refuse(_)));
        assert!(matches!(g("0.2.7", false, Some("sesad 0.4.7")), Gate::Refuse(_)));
        assert!(matches!(g("0.2.7", false, Some("sesad 0.2.0")), Gate::Refuse(_)));
        assert!(matches!(g("0.2.7", true, Some("sesad 0.2.0")), Gate::Warn(_)));
    }

    #[test]
    fn probe_tells_a_managed_host() {
        assert!(!parse_probe("user=a\nsesa_path=/home/a/.local/bin/sesa\n").managed());
        for l in ["packaged_sesad=1", "sesa_elsewhere=1", "unit_active=1", "unit_enabled=1"] {
            assert!(parse_probe(l).managed(), "{l}");
        }
        assert!(managed_message("varus").contains("apt install --only-upgrade sesa"));
        let s = probe_script("/b");
        assert!(s.contains("is-enabled sesad") && s.contains("/usr/bin/sesad"));
        let p = parse_probe(
            "sesad_version=sesad 0.1.0\nused_sesad_version=sesad 0.2.0\nused_dir=/usr/bin\nbin_copy=1\n",
        );
        assert_eq!(p.host_version(), Some("sesad 0.2.0"));
        assert!(!p.stale_bin_copy(), "not managed: the copy is the installation");
        assert!(parse_probe("bin_copy=1\npackaged_sesad=1").stale_bin_copy());
        assert!(parse_probe("used_dir=/a'b").used_dir.is_none());
    }

    /// Runs the probe script with a fake home, unit and packaged `sesad`.
    #[cfg(target_os = "linux")]
    #[test]
    fn probe_script_ignores_own_units_and_links_and_reports_the_used_sesad() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Command;
        let d = tempfile::tempdir().unwrap();
        let exe = |path: &str, body: &str| {
            let p = d.path().join(path);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
            p.display().to_string()
        };
        // only the tools the script needs: no sesa of this machine
        let tools = d.path().join("tools");
        std::fs::create_dir(&tools).unwrap();
        for t in ["sh", "id", "uname", "sed", "head", "cut", "grep", "tr", "sha256sum"] {
            let real =
                ["/usr/bin", "/bin"].iter().map(|x| Path::new(x).join(t)).find(|p| p.exists());
            std::os::unix::fs::symlink(real.unwrap(), tools.join(t)).unwrap();
        }
        exe("bin/sesa", "echo sesa 0.1.0");
        let own = exe("bin/sesad", "echo sesad 0.1.0");
        exe("pkg/sesa", "echo sesa 0.2.0");
        let pkg = exe("pkg/sesad", "echo sesad 0.2.0");
        exe(
            "tools/systemctl",
            "case \"$2\" in is-active) echo active ;; show) echo \"{ path=$UNIT ; argv[]=$UNIT ; }\" ;; esac",
        );
        // the same file under another name in the PATH is not a second installation
        std::fs::create_dir(d.path().join("link")).unwrap();
        std::os::unix::fs::symlink(d.path().join("bin/sesa"), d.path().join("link/sesa")).unwrap();
        let run = |unit: &str, pkg: &str| {
            let bin = d.path().join("bin").display().to_string();
            let o = Command::new("/bin/sh")
                .args(["-c", &probe_script(&bin)])
                .env_clear()
                .env("HOME", d.path())
                .env("PATH", format!("{0}/link:{0}/tools", d.path().display()))
                .env("UNIT", unit)
                .env("SESA_PKG_SESAD", pkg)
                .output()
                .unwrap();
            parse_probe(&String::from_utf8(o.stdout).unwrap())
        };
        // a hand-installed unit that runs the bin dir's sesad
        let p = run(&own, "/nonexistent");
        assert!(!p.managed(), "{:?}", p.managed_by);
        assert_eq!(p.host_version(), Some("sesad 0.1.0"));
        // a packaged installation next to a stale copy
        let p = run(&pkg, &pkg);
        assert!(p.managed() && p.stale_bin_copy());
        assert_eq!(p.host_version(), Some("sesad 0.2.0"));
        assert_eq!(p.sesad_version.as_deref(), Some("sesad 0.1.0"));
        assert_eq!(p.used_dir.as_deref(), Some(d.path().join("pkg").to_str().unwrap()));
    }

    #[test]
    fn restart_script_only_names_the_bin_dir() {
        let s = restart_relay_script("/home/a/.local/bin", RelayAction::Restart).unwrap();
        assert!(s.contains("BIN='/home/a/.local/bin'") && s.contains("(deleted)"));
        assert!(!s.contains("pkill"));
        assert!(restart_relay_script("/a'b", RelayAction::Stop).is_err());
    }

    /// Runs the script against two processes called `sesad` that live in this test only.
    #[cfg(target_os = "linux")]
    #[test]
    fn restart_script_signals_only_the_relay_of_the_bin_dir() {
        restart_signals_only_the_own_relay(None);
    }

    /// Without `/proc` (macOS, BSD, `hidepid`) `ps` tells which process is the relay.
    #[cfg(target_os = "linux")]
    #[test]
    fn restart_script_falls_back_to_ps_without_proc() {
        restart_signals_only_the_own_relay(Some("/nonexistent-proc"));
    }

    #[cfg(target_os = "linux")]
    fn restart_signals_only_the_own_relay(proc_dir: Option<&str>) {
        use std::process::{Command, Stdio};
        let d = tempfile::tempdir().unwrap();
        let start = |dir: &str| {
            let bin = d.path().join(dir);
            std::fs::create_dir(&bin).unwrap();
            let exe = bin.join("sesad");
            std::fs::copy("/bin/sleep", &exe).unwrap();
            // a freshly written program can be "busy" while another test thread forks
            let child = loop {
                match Command::new(&exe).arg("30").stdout(Stdio::null()).spawn() {
                    Ok(c) => break c,
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
                }
            };
            (bin, child)
        };
        let (a, mut mine) = start("a");
        let (_, mut other) = start("b");
        // what an upgrade does: the binary is replaced before the restart
        std::fs::write(a.join("new"), b"x").unwrap();
        std::fs::rename(a.join("new"), a.join("sesad")).unwrap();
        let script = restart_relay_script(a.to_str().unwrap(), RelayAction::Restart).unwrap();
        let mut sh = Command::new("sh");
        sh.args(["-c", &script]).env("HOME", d.path()).env("XDG_RUNTIME_DIR", d.path());
        if let Some(p) = proc_dir {
            sh.env("SESA_PROC", p);
        }
        assert!(sh.status().unwrap().success());
        let ended = mine.wait().unwrap();
        assert!(!ended.success());
        assert!(other.try_wait().unwrap().is_none(), "another sesad was signalled");
        other.kill().unwrap();
        other.wait().unwrap();
    }

    /// A relay started as bare `sesad` is only known by its PID file, in the runtime directory or
    /// in the state directory.
    #[cfg(target_os = "linux")]
    #[test]
    fn restart_script_signals_the_relay_of_the_pid_file() {
        for state in [false, true] {
            let r = RelayRun::new();
            let mut child = r.bare_relay();
            let dir = r.d.path().join(if state { "home/.local/state/sesa/run" } else { "rt/sesa" });
            std::fs::create_dir_all(&dir).unwrap();
            let pid_file = dir.join("relay.pid");
            let pid = child.id();
            let write = |exe: &Path, start: &str| {
                let s = format!("pid={pid}\nexe={}\nstart={start}\n", exe.display());
                std::fs::write(&pid_file, s).unwrap();
            };
            let start = start_time_of(pid);
            r.expose_stat(pid);
            // the file of a relay from another directory
            write(Path::new("/usr/bin/sesad"), &start);
            assert!(r.run(RelayAction::Restart, "").success());
            assert!(child.try_wait().unwrap().is_none(), "foreign relay signalled");
            // a stale file: the pid now belongs to a process started at another time
            write(&r.bin.join("sesad"), "1");
            assert!(r.run(RelayAction::Restart, "").success());
            assert!(child.try_wait().unwrap().is_none(), "reused pid signalled");
            write(&r.bin.join("sesad"), &start);
            assert!(r.run(RelayAction::Restart, "").success());
            assert!(!child.wait().unwrap().success());
        }
    }

    /// Field 22 of `/proc/<pid>/stat`, as sesad writes it into its PID file.
    #[cfg(target_os = "linux")]
    fn start_time_of(pid: u32) -> String {
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let rest = &stat[stat.rfind(')').unwrap() + 1..];
        rest.split_whitespace().nth(19).unwrap().to_owned()
    }

    /// A relay under `sesad-relay` is restarted or stopped through systemd and not signalled.
    #[cfg(target_os = "linux")]
    #[test]
    fn restart_script_leaves_the_unit_to_systemd() {
        let r = RelayRun::new();
        let mut child = r.bare_relay();
        r.expose_stat(child.id());
        std::fs::create_dir_all(r.d.path().join("rt/sesa")).unwrap();
        std::fs::write(
            r.d.path().join("rt/sesa/relay.pid"),
            format!(
                "pid={}\nexe={}\nstart={}\n",
                child.id(),
                r.bin.join("sesad").display(),
                start_time_of(child.id())
            ),
        )
        .unwrap();
        let exe = r.bin.join("sesad").display().to_string();
        let show = |p: &str| format!("{{ path={p} ; argv[]={p} --relay ; ignore_errors=no ; }}");
        for (action, verb) in
            [(RelayAction::Restart, "restart"), (RelayAction::Stop, "disable --now")]
        {
            assert!(r.run(action, &show(&exe)).success());
            assert_eq!(r.calls(), format!("--user {verb} sesad-relay\n"));
            assert!(child.try_wait().unwrap().is_none(), "signalled as well");
        }
        // a failed restart is reported
        std::fs::write(r.d.path().join("fail"), "").unwrap();
        assert!(!r.run(RelayAction::Restart, &show(&exe)).success());
        assert!(child.try_wait().unwrap().is_none());
        std::fs::remove_file(r.d.path().join("fail")).unwrap();
        let _ = r.calls();
        // a unit that runs another sesad is not touched; ours is signalled
        assert!(r.run(RelayAction::Restart, &show("/usr/bin/sesad")).success());
        assert_eq!(r.calls(), "");
        assert!(!child.wait().unwrap().success());
    }

    /// A fake home, runtime directory, `systemctl` and a `sesad` in `bin`.
    #[cfg(target_os = "linux")]
    struct RelayRun {
        d: tempfile::TempDir,
        bin: PathBuf,
    }

    #[cfg(target_os = "linux")]
    impl RelayRun {
        fn new() -> Self {
            use std::os::unix::fs::PermissionsExt;
            let d = tempfile::tempdir().unwrap();
            let bin = d.path().canonicalize().unwrap().join("bin");
            std::fs::create_dir(&bin).unwrap();
            std::fs::copy("/bin/sleep", bin.join("sesad")).unwrap();
            let tools = d.path().join("tools");
            std::fs::create_dir(&tools).unwrap();
            // `UNIT` is what `show` prints; without it the unit is not active
            let fake = "#!/bin/sh\ncase \"$2\" in\nis-active) [ -n \"$UNIT\" ] && echo active ;;\nshow) echo \"$UNIT\" ;;\n*) echo \"$*\" >> \"$HOME/../calls\"; [ ! -e \"$HOME/../fail\" ] ;;\nesac\n";
            std::fs::write(tools.join("systemctl"), fake).unwrap();
            std::fs::set_permissions(
                tools.join("systemctl"),
                std::fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            std::fs::create_dir(d.path().join("home")).unwrap();
            Self { d, bin }
        }

        /// Process named `sesad` whose `argv[0]` is just that.
        fn bare_relay(&self) -> std::process::Child {
            use std::os::unix::process::CommandExt;
            loop {
                let c = std::process::Command::new(self.bin.join("sesad"))
                    .arg0("sesad")
                    .arg("30")
                    .spawn();
                match c {
                    Ok(c) => {
                        // like the real, non-dumpable `sesad`: no readable `exe` link
                        let p = self.d.path().join("proc").join(c.id().to_string());
                        std::fs::create_dir_all(&p).unwrap();
                        std::fs::write(p.join("comm"), "sesad\n").unwrap();
                        std::fs::write(p.join("cmdline"), "sesad\x0030\0").unwrap();
                        break c;
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
                }
            }
        }

        fn run(&self, action: RelayAction, unit: &str) -> std::process::ExitStatus {
            let script = restart_relay_script(self.bin.to_str().unwrap(), action).unwrap();
            let path = format!("{}:/usr/bin:/bin", self.d.path().join("tools").display());
            std::process::Command::new("/bin/sh")
                .args(["-c", &script])
                .env_clear()
                .env("PATH", path)
                .env("HOME", self.d.path().join("home"))
                .env("XDG_RUNTIME_DIR", self.d.path().join("rt"))
                .env("UNIT", unit)
                .env("SESA_PROC", self.d.path().join("proc"))
                .status()
                .unwrap()
        }

        /// Puts the real `/proc/<pid>/stat` into the fake `/proc` (the start time the script
        /// compares with the PID file).
        fn expose_stat(&self, pid: u32) {
            let dir = self.d.path().join("proc").join(pid.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::copy(format!("/proc/{pid}/stat"), dir.join("stat")).unwrap();
        }

        /// The `systemctl` verbs called since the last look.
        fn calls(&self) -> String {
            let f = self.d.path().join("calls");
            let s = std::fs::read_to_string(&f).unwrap_or_default();
            let _ = std::fs::remove_file(f);
            s
        }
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
