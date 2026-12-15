//! Remote probe, install and upgrade primitives (scripts for `sh -s`, parsing of their output).

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use super::transport::{Transport, safe_remote_path};

/// What the probe learned about the remote host.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Probe {
    pub user: String,
    pub home: String,
    pub os: String,
    pub arch: String,
    pub config_dir: String,
    /// Absolute bin dir (variables expanded on the remote host).
    pub bin_dir: String,
    pub sesa_version: Option<String>,
    pub sesad_version: Option<String>,
    pub sesa_sha: Option<String>,
    pub sesad_sha: Option<String>,
    /// `sesa` found in the remote PATH outside the bin dir.
    pub sesa_in_path: Option<String>,
    pub has_config: bool,
    /// `sshd -T` values when readable by the remote user (best effort).
    pub sshd_streamlocalbindunlink: Option<String>,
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
        return Err(format!(
            "the bin dir must be absolute or start with $HOME: {s:?}"
        ));
    }
    Ok(s)
}

const SHA_FN: &str = "sha() { if command -v sha256sum >/dev/null 2>&1; then sha256sum \"$1\" | cut -d' ' -f1; elif command -v shasum >/dev/null 2>&1; then shasum -a 256 \"$1\" | cut -d' ' -f1; else echo none; fi; }\n";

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
    pub dir: PathBuf,
    /// Build version of the binaries (`sesad --version`, else the release folder name).
    pub version: String,
    pub files: Vec<(&'static str, Vec<u8>, String)>,
}

fn sha_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Candidate directories, first match wins.
pub fn source_candidates(explicit: Option<&Path>) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if let Some(e) = explicit {
        v.push(e.to_path_buf());
        return v;
    }
    if let Some(d) = std::env::var_os("SESA_REMOTE_BIN_DIR") {
        v.push(PathBuf::from(d));
    }
    let root = std::env::var_os("SESA_RELEASE_ROOT")
        .map_or_else(|| PathBuf::from("/vol/release/sesa"), PathBuf::from);
    v.push(root.join("latest/linux-x86_64-musl"));
    if let Some(d) = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
    {
        v.push(d.join("sesa/remote/linux-x86_64-musl"));
    }
    // Shipped by the Debian package `sesa` (symlinks to /usr/bin/sesa and /usr/bin/sesad).
    v.push(PathBuf::from("/usr/lib/sesa/remote/linux-x86_64-musl"));
    v
}

/// First candidate directory that holds both binaries.
pub fn find_dir(explicit: Option<&Path>) -> Option<PathBuf> {
    source_candidates(explicit)
        .into_iter()
        .find(|d| d.join("sesa").is_file() && d.join("sesad").is_file())
}

/// Build version of the binaries in `dir` (`sesad --version`, else the release folder name).
pub fn dir_version(dir: &Path) -> Option<String> {
    std::process::Command::new(dir.join("sesad"))
        .arg("--version")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.split_whitespace().last().map(str::to_owned))
        .or_else(|| {
            dir.canonicalize()
                .ok()?
                .parent()?
                .file_name()?
                .to_str()
                .map(str::to_owned)
        })
}

/// Loads `sesa` and `sesad` from the first candidate directory that has both, and checks them
/// against `SHA256SUMS` there.
pub fn load_source(explicit: Option<&Path>) -> Result<Source, String> {
    let Some(dir) = find_dir(explicit) else {
        return Err(format!(
            "no static sesa/sesad found (looked in: {}); build them with scripts/build.sh or scripts/build-static.sh, or pass --source DIR",
            source_candidates(explicit)
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ")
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
    Ok(Source {
        dir,
        version,
        files,
    })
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
    use super::*;

    #[test]
    fn candidates_end_with_the_deb_directory() {
        assert_eq!(
            source_candidates(None).last().unwrap(),
            Path::new("/usr/lib/sesa/remote/linux-x86_64-musl")
        );
        // An explicit directory is the only candidate.
        assert_eq!(
            source_candidates(Some(Path::new("/x"))),
            vec![PathBuf::from("/x")]
        );
    }

    #[test]
    fn bin_dir_rules() {
        assert_eq!(
            normalize_bin_dir("~/.local/bin").unwrap(),
            "$HOME/.local/bin"
        );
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
        assert!(
            load_source(Some(d.path()))
                .unwrap_err()
                .contains("does not match")
        );
        assert!(load_source(Some(Path::new("/nonexistent-sesa"))).is_err());
    }
}
