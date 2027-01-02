//! Per-project self-pairing (`sesa mcp --agent auto`): project root detection, agent type and
//! name derivation, the project file `<root>/.sesa/agent.toml` and the `.gitignore` entry.
//!
//! Nothing in here is secret: the private key lives in `<config dir>/sesa/agents/<name>.key`
//! (outside the project); `.sesa/agent.toml` only names the pairing and lists which items
//! (display names, mappings) were used.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sesa_core::ids::{AgentId, GrantId};
use sesa_ipc::peer::{AnchorRule, anchor_label, find_anchor, process_chain};
use sha2::{Digest, Sha256};

use crate::agent_key::{AgentKey, key_path};

/// Directory inside the project that holds the project file.
pub const PROJECT_DIR: &str = ".sesa";
/// Project file name inside [`PROJECT_DIR`].
pub const PROJECT_FILE: &str = "agent.toml";
/// Selects the project explicitly (like `--project`).
pub const ENV_PROJECT: &str = "SESA_PROJECT";
/// Agent selector value that turns on project self-pairing.
pub const AUTO: &str = "auto";

/// Where the project root came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootSource {
    /// `--project` / `SESA_PROJECT`.
    Explicit,
    /// Announced by the MCP client.
    McpRoots,
    /// Working directory of the agent process.
    AnchorCwd,
    /// Working directory of this process.
    OwnCwd,
}

/// Candidate directories, in precedence order.
#[derive(Debug, Clone, Default)]
pub struct RootInputs {
    /// `--project` / `SESA_PROJECT`.
    pub explicit: Option<PathBuf>,
    /// First `file://` root announced by the MCP client.
    pub mcp_root: Option<PathBuf>,
    /// Working directory of the anchor agent process.
    pub anchor_cwd: Option<PathBuf>,
    /// Working directory of this process.
    pub own_cwd: Option<PathBuf>,
    /// `$HOME` (refused as project root).
    pub home: Option<PathBuf>,
}

/// A detected project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    /// The project: pairing, name, grants and `.sesa/` belong to it.
    pub root: PathBuf,
    /// Where the agent works: the git root of the candidate, a linked worktree inside `root`
    /// when the agent runs in one, else `root`. Commands run here.
    pub workdir: PathBuf,
    /// Which candidate won.
    pub source: RootSource,
}

/// Why no project root was found.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RootError {
    /// The candidate is `/` or `$HOME`.
    #[error(
        "`{0}` is not usable as a project root ({1}); start the agent inside a project directory or pass --project DIR"
    )]
    Refused(PathBuf, &'static str),
    /// No candidate directory.
    #[error(
        "cannot determine the project directory; start the agent inside a project directory or pass --project DIR"
    )]
    Unknown,
}

/// First candidate wins: explicit, MCP roots, anchor cwd, own cwd; then normalized.
///
/// # Errors
///
/// Fails without a candidate or if it is not usable as a root.
pub fn detect_root(inp: &RootInputs) -> Result<Detected, RootError> {
    let cands = [
        (RootSource::Explicit, &inp.explicit),
        (RootSource::McpRoots, &inp.mcp_root),
        (RootSource::AnchorCwd, &inp.anchor_cwd),
        (RootSource::OwnCwd, &inp.own_cwd),
    ];
    let (source, dir) = cands
        .into_iter()
        .find_map(|(s, d)| d.as_ref().map(|d| (s, d)))
        .ok_or(RootError::Unknown)?;
    let (root, workdir) = normalize_root_and_workdir(dir, inp.home.as_deref())?;
    Ok(Detected { root, workdir, source })
}

/// Canonicalizes `dir`, climbs to the git root (walk up for `.git`), lifts a linked worktree
/// inside its main working tree to that tree and refuses `/` and `$HOME`.
///
/// # Errors
///
/// Fails if the directory cannot be resolved or is refused.
pub fn normalize_root(dir: &Path, home: Option<&Path>) -> Result<PathBuf, RootError> {
    normalize_root_and_workdir(dir, home).map(|(root, _)| root)
}

/// [`normalize_root`] plus the working directory (the git root before the worktree lift).
fn normalize_root_and_workdir(
    dir: &Path,
    home: Option<&Path>,
) -> Result<(PathBuf, PathBuf), RootError> {
    let canon = sesa_platform::fs::canonicalize(dir)
        .map_err(|_| RootError::Refused(dir.to_path_buf(), "directory does not exist"))?;
    let home = home.and_then(|h| sesa_platform::fs::canonicalize(h).ok());
    let refuse = |p: &Path| {
        // Windows: every drive root (and share root) has no parent
        if p == Path::new("/") || (cfg!(windows) && p.parent().is_none()) {
            Some("the file system root")
        } else if home.as_deref() == Some(p) {
            Some("the home directory")
        } else {
            None
        }
    };
    if let Some(why) = refuse(&canon) {
        return Err(RootError::Refused(canon, why));
    }
    let workdir = git_root(&canon).unwrap_or(canon);
    // a linked worktree inside the repository (Claude Code `.claude/worktrees/<name>`) is the
    // same project as its main working tree: same pairing, name, grants and `.sesa/`
    // a lifted main tree that is refused ($HOME, `/`) falls back to the worktree itself
    let root =
        main_worktree(&workdir).filter(|m| refuse(m).is_none()).unwrap_or_else(|| workdir.clone());
    if let Some(why) = refuse(&root) {
        return Err(RootError::Refused(root, why));
    }
    Ok((root, workdir))
}

/// Nearest ancestor (including `dir`) that contains `.git` (directory or file).
pub fn git_root(dir: &Path) -> Option<PathBuf> {
    dir.ancestors().find(|d| d.join(".git").exists()).map(Path::to_path_buf)
}

/// The main working tree of the linked worktree `root` when `root` lies inside it: its `.git`
/// is a file `gitdir: <common>/worktrees/<name>` whose directory has a `commondir` file, and the
/// common directory is the `.git` directory of a non-bare repository. `None` for a main working
/// tree, a worktree outside the main working tree (grants bound to the project directory would
/// not match its paths), a submodule (its git dir has no `commondir`), a bare repository or
/// anything unreadable. Reads the files only; git is not run.
#[must_use]
pub fn main_worktree(root: &Path) -> Option<PathBuf> {
    let dot_git = root.join(".git");
    if !dot_git.is_file() {
        return None;
    }
    let text = std::fs::read_to_string(&dot_git).ok()?;
    let gitdir = text.lines().find_map(|l| l.strip_prefix("gitdir:"))?.trim();
    let gitdir = sesa_platform::fs::canonicalize(root.join(gitdir)).ok()?;
    let common = std::fs::read_to_string(gitdir.join("commondir")).ok()?;
    let common = sesa_platform::fs::canonicalize(gitdir.join(common.trim())).ok()?;
    if common.file_name()? != ".git" || !common.is_dir() {
        return None;
    }
    // hardening against a spoofed `.git` file: the git dir must be `<common>/worktrees/<name>`
    // and its `gitdir` file must point back at `<root>/.git`
    let wt_parent = gitdir.parent()?;
    if wt_parent.file_name()? != "worktrees" || wt_parent.parent()? != common {
        return None;
    }
    let back = std::fs::read_to_string(gitdir.join("gitdir")).ok()?;
    // the back-pointer may be relative (to the git dir), never to our working directory
    let back = sesa_platform::fs::canonicalize(gitdir.join(back.trim())).ok()?;
    if back != sesa_platform::fs::canonicalize(&dot_git).ok()? {
        return None;
    }
    let main = common.parent()?.to_path_buf();
    // the main working tree must point back at the same git dir (not a bare repo named `.git`)
    (main.join(".git") == common && main != root && root.starts_with(&main)).then_some(main)
}

/// `file:///a/b%20c` to `/a/b c` (local paths only). Windows: `file:///C:/a/b` (also
/// `file:///c%3A/a/b`) to `C:\a\b`; a URL with a host (`file://server/share`, a network share)
/// is never a project root.
#[must_use]
pub fn file_url_to_path(url: &str) -> Option<PathBuf> {
    let path = file_url_decode(url)?;
    #[cfg(windows)]
    return windows_drive_path(&path).map(PathBuf::from);
    #[cfg(not(windows))]
    Some(PathBuf::from(path))
}

/// The decoded path of a `file://` URL with an absolute `/...` path (no host).
fn file_url_decode(url: &str) -> Option<String> {
    let rest = url.strip_prefix("file://")?;
    let rest = rest.strip_prefix("localhost").unwrap_or(rest);
    if !rest.starts_with('/') {
        return None;
    }
    let b = rest.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Some(v) = std::str::from_utf8(&b[i + 1..i + 3])
                .ok()
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// `/C:/a/b` (the path of a Windows `file:` URL) to `C:\a\b`; `None` unless it starts with a
/// drive letter and a colon.
#[cfg_attr(
    not(any(windows, test)),
    expect(
        dead_code,
        reason = "only Windows turns `file:` URLs into drive paths outside the tests"
    )
)]
fn windows_drive_path(path: &str) -> Option<String> {
    let rest = path.strip_prefix('/')?;
    let b = rest.as_bytes();
    if b.len() < 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
        return None;
    }
    if b.len() > 2 && b[2] != b'/' {
        return None;
    }
    let mut out = rest.replace('/', "\\");
    if out.len() == 2 {
        out.push('\\');
    }
    Some(out)
}

/// Agent type and cwd of the anchor process of this process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AnchorInfo {
    /// Agent label of the anchor process.
    pub label: Option<String>,
    /// Its working directory.
    pub cwd: Option<PathBuf>,
}

/// Walks the parents of `pid` and applies the anchor rules.
#[must_use]
pub fn anchor_of(pid: u32) -> AnchorInfo {
    let chain = process_chain(pid);
    let rules = AnchorRule::defaults();
    match find_anchor(&chain, &rules).and_then(|i| chain.get(i)) {
        Some(p) => {
            let label = anchor_label(p, &rules);
            let cwd = agent_cwd(label.as_deref(), &p.cmdline, p.cwd.clone());
            AnchorInfo { label, cwd }
        }
        None => AnchorInfo::default(),
    }
}

/// The anchor's working directory as a project candidate. opencode v2 runs its MCP servers
/// from a server process (`opencode serve`, often one background service for all projects):
/// its directory says nothing about the project, while the MCP server's own does.
fn agent_cwd(label: Option<&str>, cmdline: &[String], cwd: Option<PathBuf>) -> Option<PathBuf> {
    let server = label == Some("opencode") && cmdline.get(1).is_some_and(|a| a == "serve");
    cwd.filter(|_| !server)
}

/// `claude` to `claude-code`, `codex`, `opencode`, `gemini`, anything else to `agent`.
#[must_use]
pub fn agent_type_for_label(label: Option<&str>) -> &'static str {
    match label {
        Some("claude") => "claude-code",
        Some("codex") => "codex",
        Some("opencode") => "opencode",
        Some("gemini") => "gemini",
        _ => "agent",
    }
}

/// Directory name as `[a-z0-9-]`, at most 32 characters.
#[must_use]
pub fn slug(root: &Path) -> String {
    sesa_core::grant_field::normalize_name(
        &root.file_name().map_or_else(|| "project".into(), |n| n.to_string_lossy().into_owned()),
    )
}

/// First four hex characters of the SHA-256 of the project path.
#[must_use]
pub fn path_hash4(root: &Path) -> String {
    let d = Sha256::digest(root.as_os_str().as_encoded_bytes());
    format!("{:02x}{:02x}", d[0], d[1])
}

/// `<type>@<slug>`; when a key file of that name exists for a different project root, the
/// name gets a `-<4 hex of sha256(path)>` suffix.
#[must_use]
pub fn derive_name(agent_type: &str, root: &Path, config_dir: &Path) -> String {
    let base = format!("{agent_type}@{}", slug(root));
    let taken_by_other = |name: &str| {
        key_path(config_dir, name).ok().filter(|p| p.exists()).is_some_and(|p| {
            AgentKey::load(&p).ok().and_then(|k| k.project().map(Path::to_path_buf)).as_deref()
                != Some(root)
        })
    };
    if taken_by_other(&base) { format!("{base}-{}", path_hash4(root)) } else { base }
}

/// One used access, recorded in the project file (no values). The grant id is a reusable
/// handle, not a secret: only the paired agent can use it (`run_with_secrets { grant }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessEntry {
    /// Grant handle (absent in files written by older versions).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<GrantId>,
    /// Item display name.
    pub item: String,
    /// Account holding the item.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Server of the account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<String>,
    /// `TARGET=selector` entries.
    pub mapping: Vec<String>,
    /// Target (environment variable) names.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<String>,
    /// Command pattern of the grant, if bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_pattern: Option<String>,
    /// When the access was last used.
    pub last_used: DateTime<Utc>,
}

/// `<root>/.sesa/agent.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectFile {
    /// Agent name.
    pub name: String,
    /// Id from pairing.
    pub agent_id: AgentId,
    /// Kind of agent.
    pub agent_type: String,
    /// Project the agent was paired for.
    pub project_root: PathBuf,
    /// Pairing time.
    pub paired_at: DateTime<Utc>,
    /// Version that wrote the pairing.
    pub sesa_version: String,
    /// Accesses used so far.
    #[serde(default, rename = "access", skip_serializing_if = "Vec::is_empty")]
    pub access: Vec<AccessEntry>,
}

impl ProjectFile {
    /// Location of the file below `root`.
    #[must_use]
    pub fn path(root: &Path) -> PathBuf {
        root.join(PROJECT_DIR).join(PROJECT_FILE)
    }

    /// `None` if missing or unparsable.
    #[must_use]
    pub fn load(root: &Path) -> Option<Self> {
        Self::load_str(&std::fs::read_to_string(Self::path(root)).ok()?)
    }

    /// Parses the file content.
    #[must_use]
    pub fn load_str(text: &str) -> Option<Self> {
        toml::from_str(text).ok()
    }

    /// Writes the file (mode 0644; creates `.sesa/`).
    ///
    /// # Errors
    ///
    /// Fails if the directory or file cannot be written.
    pub fn save(&self, root: &Path) -> std::io::Result<()> {
        let p = Self::path(root);
        std::fs::create_dir_all(p.parent().unwrap_or(root))?;
        let text = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        let tmp = p.with_extension(format!("tmp.{}", std::process::id()));
        std::fs::write(
            &tmp,
            format!("# sesa project pairing (no secrets); do not commit\n{text}"),
        )?;
        #[cfg(unix)]
        std::fs::set_permissions(
            &tmp,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o644),
        )?;
        std::fs::rename(tmp, p)
    }

    /// Records a use; entries are deduplicated by item and mapping.
    pub fn record_access(&mut self, item: &str, mapping: &[String], now: DateTime<Utc>) {
        let mut m: Vec<String> = mapping.to_vec();
        m.sort();
        if let Some(e) = self.access.iter_mut().find(|e| {
            let mut x = e.mapping.clone();
            x.sort();
            e.item == item && x == m
        }) {
            e.last_used = now;
        } else {
            self.access.push(AccessEntry {
                grant_id: None,
                item: item.to_owned(),
                account: None,
                instance: None,
                mapping: mapping.to_vec(),
                targets: vec![],
                command_pattern: None,
                last_used: now,
            });
        }
    }

    /// Records a used grant: entries are keyed by grant id, so every grant of the project
    /// keeps its own entry (item name, targets, command pattern) for later sessions.
    pub fn record_grant(
        &mut self,
        grant_id: GrantId,
        item: &str,
        mapping: &[String],
        command_pattern: Option<&str>,
        now: DateTime<Utc>,
    ) {
        let targets: Vec<String> = mapping
            .iter()
            .map(|m| m.split_once('=').map_or(m.as_str(), |(t, _)| t).trim().to_owned())
            .collect();
        let entry = AccessEntry {
            grant_id: Some(grant_id),
            item: item.to_owned(),
            account: None,
            instance: None,
            mapping: mapping.to_vec(),
            targets,
            command_pattern: command_pattern.map(str::to_owned),
            last_used: now,
        };
        match self.access.iter_mut().find(|e| e.grant_id == Some(grant_id)) {
            Some(e) => {
                let (account, instance) = (e.account.take(), e.instance.take());
                *e = AccessEntry { account, instance, ..entry };
            }
            None => self.access.push(entry),
        }
    }
}

/// Splits `A=password,B=field:x` into entries.
pub fn split_mapping(mapping: &str) -> Vec<String> {
    mapping.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect()
}

/// Fallback check without git.
fn gitignore_has_entry(root: &Path) -> bool {
    std::fs::read_to_string(root.join(".gitignore")).is_ok_and(|t| {
        t.lines().map(str::trim).any(|l| {
            matches!(l, ".sesa" | ".sesa/" | "/.sesa" | "/.sesa/" | ".sesa/*" | "/.sesa/*")
        })
    })
}

/// True if git says `.sesa` is ignored (falls back to parsing `.gitignore` without git).
fn is_ignored(root: &Path) -> bool {
    match Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["check-ignore", "-q", PROJECT_DIR])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(s) => match s.code() {
            Some(0) => true,
            Some(1) => false,
            _ => gitignore_has_entry(root),
        },
        Err(_) => gitignore_has_entry(root),
    }
}

/// Makes sure `.sesa/` is git-ignored when `root` is a git repository. Returns true if the
/// `.gitignore` was changed. Idempotent; keeps a trailing newline.
///
/// # Errors
///
/// Fails if `.sesa/` or `.gitignore` cannot be written.
pub fn ensure_gitignore(root: &Path) -> std::io::Result<bool> {
    if !root.join(".git").exists() {
        return Ok(false);
    }
    std::fs::create_dir_all(root.join(PROJECT_DIR))?;
    if is_ignored(root) {
        return Ok(false);
    }
    let path = root.join(".gitignore");
    let mut text = std::fs::read_to_string(&path).unwrap_or_default();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push_str(".sesa/\n");
    std::fs::write(&path, text)?;
    Ok(true)
}

/// Result of looking for an existing pairing of a project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pairing {
    /// A usable pairing exists.
    Paired {
        /// Agent name.
        name: String,
        /// Id from pairing.
        agent_id: AgentId,
        /// Private key of the agent.
        key_file: PathBuf,
    },
    /// Pairing is needed.
    Unpaired {
        /// Name a new pairing would use.
        name: String,
        /// Why re-pairing is needed (project file without key), if so.
        note: Option<String>,
    },
}

/// `.sesa/agent.toml` plus the matching key file; a project file without its key means the
/// project must be paired again.
#[must_use]
pub fn lookup(config_dir: &Path, root: &Path, agent_type: &str) -> Pairing {
    if let Some(pf) = ProjectFile::load(root) {
        let key = key_path(config_dir, &pf.name).ok();
        let ok = key
            .as_ref()
            .and_then(|p| AgentKey::load(p).ok())
            .is_some_and(|k| k.agent_id() == Some(pf.agent_id));
        if let (true, Some(key_file)) = (ok, key) {
            return Pairing::Paired { name: pf.name, agent_id: pf.agent_id, key_file };
        }
        return Pairing::Unpaired {
            name: derive_name(agent_type, root, config_dir),
            note: Some(format!(
                "{} exists but its key file is missing or does not match; the project must be paired again",
                ProjectFile::path(root).display()
            )),
        };
    }
    Pairing::Unpaired { name: derive_name(agent_type, root, config_dir), note: None }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cwd_of_an_opencode_server_is_not_the_project() {
        let cmd = |a: &[&str]| a.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let cwd = Some(PathBuf::from("/somewhere"));
        let service = cmd(&["/home/u/.opencode/bin/opencode", "serve", "--service"]);
        assert_eq!(agent_cwd(Some("opencode"), &service, cwd.clone()), None);
        assert_eq!(agent_cwd(Some("opencode"), &cmd(&["opencode"]), cwd.clone()), cwd);
        assert_eq!(agent_cwd(Some("claude"), &cmd(&["claude", "serve"]), cwd.clone()), cwd);
    }

    fn dirs() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    fn inputs(
        explicit: Option<&Path>,
        roots: Option<&Path>,
        anchor: Option<&Path>,
        own: Option<&Path>,
    ) -> RootInputs {
        RootInputs {
            explicit: explicit.map(Into::into),
            mcp_root: roots.map(Into::into),
            anchor_cwd: anchor.map(Into::into),
            own_cwd: own.map(Into::into),
            home: None,
        }
    }

    #[expect(clippy::many_single_char_names, reason = "short names for test fixtures")]
    #[test]
    fn precedence_and_git_root() {
        let t = dirs();
        let mk = |n: &str| {
            let p = t.path().join(n);
            std::fs::create_dir_all(&p).unwrap();
            sesa_platform::fs::canonicalize(p).unwrap()
        };
        let (a, b, c, d) = (mk("a"), mk("b"), mk("c"), mk("d"));
        let r = |i| detect_root(&i).unwrap();
        assert_eq!(r(inputs(Some(&a), Some(&b), Some(&c), Some(&d))).source, RootSource::Explicit);
        let x = r(inputs(None, Some(&b), Some(&c), Some(&d)));
        assert_eq!((x.root.clone(), x.source), (b.clone(), RootSource::McpRoots));
        let x = r(inputs(None, None, Some(&c), Some(&d)));
        assert_eq!((x.root, x.source), (c.clone(), RootSource::AnchorCwd));
        let x = r(inputs(None, None, None, Some(&d)));
        assert_eq!((x.root, x.source), (d.clone(), RootSource::OwnCwd));
        assert_eq!(detect_root(&inputs(None, None, None, None)), Err(RootError::Unknown));
        // git root walk: a subdirectory of a repo resolves to the repo
        std::fs::create_dir(a.join(".git")).unwrap();
        std::fs::create_dir_all(a.join("src/deep")).unwrap();
        assert_eq!(normalize_root(&a.join("src/deep"), None).unwrap(), a);
        // symlinks are canonicalized (creating one needs a privilege on Windows)
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&a, t.path().join("link")).unwrap();
            assert_eq!(normalize_root(&t.path().join("link"), None).unwrap(), a);
        }
    }

    #[test]
    fn linked_worktrees_resolve_to_the_main_working_tree() {
        let t = dirs();
        let main = t.path().join("repo");
        std::fs::create_dir_all(main.join(".git/worktrees/bold-oak/")).unwrap();
        std::fs::create_dir_all(main.join(".git/modules/sub")).unwrap();
        let main = sesa_platform::fs::canonicalize(&main).unwrap();
        // a Claude Code worktree inside the repo, with a subdirectory
        let wt = main.join(".claude/worktrees/bold-oak");
        std::fs::create_dir_all(wt.join("src")).unwrap();
        std::fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", main.join(".git/worktrees/bold-oak").display()),
        )
        .unwrap();
        std::fs::write(main.join(".git/worktrees/bold-oak/commondir"), "../..\n").unwrap();
        std::fs::write(
            main.join(".git/worktrees/bold-oak/gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        assert_eq!(normalize_root(&wt.join("src"), None).unwrap(), main);
        assert_eq!(normalize_root(&wt, None).unwrap(), main);
        let d = detect_root(&RootInputs { own_cwd: Some(wt.join("src")), ..Default::default() })
            .unwrap();
        assert_eq!((d.root, d.workdir), (main.clone(), wt.clone()));
        // a worktree outside the repository stays its own project (relative gitdir)
        let other = sesa_platform::fs::canonicalize(t.path()).unwrap().join("elsewhere");
        std::fs::create_dir_all(main.join(".git/worktrees/w2")).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(main.join(".git/worktrees/w2/commondir"), "../..").unwrap();
        std::fs::write(
            main.join(".git/worktrees/w2/gitdir"),
            format!("{}\n", other.join(".git").display()),
        )
        .unwrap();
        std::fs::write(other.join(".git"), "gitdir: ../repo/.git/worktrees/w2\n").unwrap();
        assert_eq!(main_worktree(&other), None);
        assert_eq!(normalize_root(&other, None).unwrap(), other);
        // a submodule stays its own project (no commondir)
        let sub = main.join("sub");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::write(sub.join(".git"), "gitdir: ../.git/modules/sub\n").unwrap();
        assert_eq!(normalize_root(&sub, None).unwrap(), sub);
        // a worktree of a bare repository stays where it is
        let bare = sesa_platform::fs::canonicalize(t.path()).unwrap().join("bare.git");
        std::fs::create_dir_all(bare.join("worktrees/w")).unwrap();
        std::fs::write(bare.join("worktrees/w/commondir"), "../..").unwrap();
        let bw = sesa_platform::fs::canonicalize(t.path()).unwrap().join("bw");
        std::fs::create_dir_all(&bw).unwrap();
        std::fs::write(bw.join(".git"), format!("gitdir: {}/worktrees/w", bare.display())).unwrap();
        assert_eq!(normalize_root(&bw, None).unwrap(), bw);
        // a broken pointer: unchanged
        std::fs::write(bw.join(".git"), "gitdir: /nonexistent/x").unwrap();
        assert_eq!(normalize_root(&bw, None).unwrap(), bw);
    }

    #[test]
    fn spoofed_gitdir_is_not_a_linked_worktree() {
        let t = dirs();
        let base = sesa_platform::fs::canonicalize(t.path()).unwrap();
        let main = base.join("repo");
        std::fs::create_dir_all(main.join(".git/worktrees/real")).unwrap();
        let wt = main.join("wt");
        std::fs::create_dir_all(wt.join("fake")).unwrap();
        // `.git` points at a directory inside the worktree whose commondir names the ancestor's .git
        std::fs::write(wt.join(".git"), "gitdir: ./fake\n").unwrap();
        std::fs::write(wt.join("fake/commondir"), "../../.git").unwrap();
        assert_eq!(main_worktree(&wt), None);
        // a real-looking `<common>/worktrees/<name>` that does not point back at this root
        std::fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", main.join(".git/worktrees/real").display()),
        )
        .unwrap();
        std::fs::write(main.join(".git/worktrees/real/commondir"), "../..").unwrap();
        std::fs::write(
            main.join(".git/worktrees/real/gitdir"),
            format!("{}\n", base.join("other/.git").display()),
        )
        .unwrap();
        assert_eq!(main_worktree(&wt), None);
        // pointing back correctly makes it valid
        std::fs::write(
            main.join(".git/worktrees/real/gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        assert_eq!(main_worktree(&wt), Some(main));
    }

    /// A relative `gitdir` back-pointer is relative to the git dir, not to the working directory.
    #[test]
    fn relative_back_pointer_is_resolved_against_the_git_dir() {
        let t = dirs();
        let main = sesa_platform::fs::canonicalize(t.path()).unwrap().join("repo");
        std::fs::create_dir_all(main.join(".git/worktrees/w")).unwrap();
        let wt = main.join(".claude/worktrees/w");
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", main.join(".git/worktrees/w").display()),
        )
        .unwrap();
        std::fs::write(main.join(".git/worktrees/w/commondir"), "../..\n").unwrap();
        std::fs::write(main.join(".git/worktrees/w/gitdir"), "../../../.claude/worktrees/w/.git\n")
            .unwrap();
        assert_eq!(main_worktree(&wt), Some(main));
    }

    #[test]
    fn refused_main_tree_falls_back_to_the_worktree() {
        let t = dirs();
        let home = sesa_platform::fs::canonicalize(t.path()).unwrap();
        std::fs::create_dir_all(home.join(".git/worktrees/w")).unwrap();
        let wt = home.join("proj");
        std::fs::create_dir_all(&wt).unwrap();
        std::fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", home.join(".git/worktrees/w").display()),
        )
        .unwrap();
        std::fs::write(home.join(".git/worktrees/w/commondir"), "../..").unwrap();
        std::fs::write(
            home.join(".git/worktrees/w/gitdir"),
            format!("{}\n", wt.join(".git").display()),
        )
        .unwrap();
        // the main tree is $HOME: refused, so the worktree is the project
        assert_eq!(normalize_root(&wt, Some(&home)).unwrap(), wt);
    }

    #[test]
    fn refuses_root_and_home() {
        let t = dirs();
        let home = sesa_platform::fs::canonicalize(t.path()).unwrap();
        assert!(matches!(normalize_root(Path::new("/"), None), Err(RootError::Refused(..))));
        assert!(matches!(
            normalize_root(&home, Some(&home)),
            Err(RootError::Refused(_, "the home directory"))
        ));
        // a repo at $HOME (dotfiles) is refused as well
        std::fs::create_dir(home.join(".git")).unwrap();
        std::fs::create_dir(home.join("sub")).unwrap();
        assert!(normalize_root(&home.join("sub"), Some(&home)).is_err());
        assert!(normalize_root(&home.join("sub"), None).is_ok());
        assert!(normalize_root(&home.join("missing"), None).is_err());
    }

    #[test]
    #[cfg(not(windows))]
    fn file_urls() {
        assert_eq!(
            file_url_to_path("file:///home/u/my%20proj"),
            Some(PathBuf::from("/home/u/my proj"))
        );
        assert_eq!(file_url_to_path("https://x/y"), None);
        assert_eq!(file_url_to_path("file://host/x"), None);
    }

    #[test]
    fn windows_file_url_paths() {
        let p = |u: &str| file_url_decode(u).and_then(|d| windows_drive_path(&d));
        assert_eq!(p("file:///C:/Users/me/my%20proj").as_deref(), Some("C:\\Users\\me\\my proj"));
        assert_eq!(p("file:///c%3A/work").as_deref(), Some("c:\\work"));
        assert_eq!(p("file:///D:").as_deref(), Some("D:\\"));
        assert_eq!(p("file:///home/u"), None);
        assert_eq!(p("file:///C:x"), None);
        assert_eq!(p("file://server/share/x"), None);
        #[cfg(windows)]
        assert_eq!(file_url_to_path("file:///C:/Users/me"), Some(PathBuf::from("C:\\Users\\me")));
    }

    #[test]
    fn types_slugs_and_names() {
        assert_eq!(agent_type_for_label(Some("claude")), "claude-code");
        assert_eq!(agent_type_for_label(Some("codex")), "codex");
        assert_eq!(agent_type_for_label(Some("aider")), "agent");
        assert_eq!(agent_type_for_label(None), "agent");
        assert_eq!(slug(Path::new("/x/My Project_X")), "my-project-x");
        let long = format!("/x/{}", "a".repeat(80));
        assert_eq!(slug(Path::new(&long)).len(), 32);

        let cfg = dirs();
        let r1 = Path::new("/p/one/web");
        let r2 = Path::new("/p/two/web");
        assert_eq!(derive_name("codex", r1, cfg.path()), "codex@web");
        AgentKey::generate()
            .with_agent_id(AgentId::new())
            .with_project(r1.into())
            .save(&key_path(cfg.path(), "codex@web").unwrap())
            .unwrap();
        // same project keeps the name, another project with the same dir name gets a suffix
        assert_eq!(derive_name("codex", r1, cfg.path()), "codex@web");
        let n = derive_name("codex", r2, cfg.path());
        assert_eq!(n, format!("codex@web-{}", path_hash4(r2)));
        assert_eq!(n.len(), "codex@web-".len() + 4);
        assert_ne!(path_hash4(r1), path_hash4(r2));
    }

    // Unix only: needs `git`.
    #[cfg(unix)]
    fn git_repo() -> tempfile::TempDir {
        let t = dirs();
        let ok = Command::new("git").args(["init", "-q"]).arg(t.path()).status().unwrap().success();
        assert!(ok);
        t
    }

    // Unix only: needs `git`.
    #[cfg(unix)]
    #[test]
    fn gitignore_append_is_idempotent() {
        // no trailing newline
        let t = git_repo();
        std::fs::write(t.path().join(".gitignore"), "target").unwrap();
        assert!(ensure_gitignore(t.path()).unwrap());
        let s = std::fs::read_to_string(t.path().join(".gitignore")).unwrap();
        assert_eq!(s, "target\n.sesa/\n");
        assert!(!ensure_gitignore(t.path()).unwrap());
        assert_eq!(std::fs::read_to_string(t.path().join(".gitignore")).unwrap(), s);
        // with trailing newline
        let t = git_repo();
        std::fs::write(t.path().join(".gitignore"), "a\n").unwrap();
        ensure_gitignore(t.path()).unwrap();
        assert_eq!(std::fs::read_to_string(t.path().join(".gitignore")).unwrap(), "a\n.sesa/\n");
        // missing file is created
        let t = git_repo();
        assert!(ensure_gitignore(t.path()).unwrap());
        assert_eq!(std::fs::read_to_string(t.path().join(".gitignore")).unwrap(), ".sesa/\n");
        // already ignored through a different pattern: untouched
        let t = git_repo();
        std::fs::write(t.path().join(".gitignore"), ".sesa*\n").unwrap();
        assert!(!ensure_gitignore(t.path()).unwrap());
        assert_eq!(std::fs::read_to_string(t.path().join(".gitignore")).unwrap(), ".sesa*\n");
        // not a git repository: nothing happens
        let t = dirs();
        assert!(!ensure_gitignore(t.path()).unwrap());
        assert!(!t.path().join(".gitignore").exists());
    }

    #[test]
    fn project_file_roundtrip_and_dedupe() {
        let t = dirs();
        let now = Utc::now();
        let mut pf = ProjectFile {
            name: "codex@web".into(),
            agent_id: AgentId::new(),
            agent_type: "codex".into(),
            project_root: t.path().into(),
            paired_at: now,
            sesa_version: "0.0.1".into(),
            access: vec![],
        };
        let m = split_mapping("DB_USER=username, DB_PASS=password");
        pf.record_access("db prod", &m, now);
        let later = now + chrono::Duration::seconds(5);
        let rev: Vec<String> = m.iter().rev().cloned().collect();
        pf.record_access("db prod", &rev, later);
        pf.record_access("db prod", &["X=notes".to_owned()], later);
        pf.record_access("other", &m, later);
        assert_eq!(pf.access.len(), 3);
        assert_eq!(pf.access[0].last_used, later);
        pf.save(t.path()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p = ProjectFile::path(t.path());
            assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o644);
        }
        assert_eq!(ProjectFile::load(t.path()).unwrap(), pf);
    }

    #[test]
    fn grant_entries_are_keyed_by_grant_id() {
        let t = dirs();
        let now = Utc::now();
        let mut pf = ProjectFile {
            name: "codex@web".into(),
            agent_id: AgentId::new(),
            agent_type: "codex".into(),
            project_root: t.path().into(),
            paired_at: now,
            sesa_version: "0.0.1".into(),
            access: vec![],
        };
        let (g1, g2) = (GrantId::new(), GrantId::new());
        let m = split_mapping("DB_USER=username, DB_PASS=password");
        pf.record_grant(g1, "db prod", &m, Some("psql *"), now);
        // same item and mapping, different command pattern: another grant, another entry
        pf.record_grant(g2, "db prod", &m, Some("npm *"), now);
        let later = now + chrono::Duration::seconds(5);
        pf.record_grant(g1, "db prod", &m, Some("psql *"), later);
        assert_eq!(pf.access.len(), 2);
        assert_eq!(pf.access[0].grant_id, Some(g1));
        assert_eq!(pf.access[0].last_used, later);
        assert_eq!(pf.access[0].targets, ["DB_USER", "DB_PASS"]);
        assert_eq!(pf.access[1].command_pattern.as_deref(), Some("npm *"));
        pf.save(t.path()).unwrap();
        let text = std::fs::read_to_string(ProjectFile::path(t.path())).unwrap();
        assert!(text.contains(&format!("grant_id = \"{g1}\"")), "{text}");
        assert_eq!(ProjectFile::load(t.path()).unwrap(), pf);
        // files written before grant ids existed still load
        let old = text.replace(&format!("grant_id = \"{g1}\"\n"), "");
        assert!(ProjectFile::load_str(&old).is_some());
    }

    #[test]
    fn lookup_needs_file_and_key() {
        let root = dirs();
        let cfg = dirs();
        let r = root.path();
        assert!(matches!(lookup(cfg.path(), r, "codex"), Pairing::Unpaired { note: None, .. }));
        let id = AgentId::new();
        let pf = ProjectFile {
            name: "codex@x".into(),
            agent_id: id,
            agent_type: "codex".into(),
            project_root: r.into(),
            paired_at: Utc::now(),
            sesa_version: "0".into(),
            access: vec![],
        };
        pf.save(r).unwrap();
        // project file without key: re-pair
        assert!(matches!(lookup(cfg.path(), r, "codex"), Pairing::Unpaired { note: Some(_), .. }));
        AgentKey::generate()
            .with_agent_id(id)
            .with_project(r.into())
            .save(&key_path(cfg.path(), "codex@x").unwrap())
            .unwrap();
        assert!(matches!(lookup(cfg.path(), r, "codex"), Pairing::Paired { .. }));
        // key of another agent id does not match
        AgentKey::generate()
            .with_agent_id(AgentId::new())
            .save(&key_path(cfg.path(), "codex@x").unwrap())
            .unwrap();
        assert!(matches!(lookup(cfg.path(), r, "codex"), Pairing::Unpaired { .. }));
    }
}
