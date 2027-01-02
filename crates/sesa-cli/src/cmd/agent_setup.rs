//! `sesa integrate claude-code` and `sesa integrate agents-md` (ADR 0038, X5): install the
//! `PreToolUse` hook into the Claude Code settings and a managed instruction snippet into
//! CLAUDE.md / AGENTS.md. Every change is idempotent, shown with `--dry-run`, and undone
//! exactly by `--remove`.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::cli::{AgentsMdArgs, ClaudeCodeArgs};
use crate::ctx::{CliError, EXIT_OK, Res};

/// Command line of the Claude Code `PreToolUse` hook, without the binary path.
const HOOK_ARGS: &str = "hook claude-code-pretooluse";
/// Start marker of the managed instruction block.
pub const SNIPPET_BEGIN: &str =
    "<!-- BEGIN sesa-ssh (managed by `sesa integrate`; do not edit) -->";
/// End marker of the managed instruction block.
pub const SNIPPET_END: &str = "<!-- END sesa-ssh -->";

/// The managed instruction text (between the markers).
pub fn snippet_body() -> String {
    "\
## Remote hosts via sesa

- Use sesa's `ssh_exec`, `ssh_copy` and `list_hosts` for EVERY ssh, scp, sftp and rsync to a remote host. Never run `ssh`, `scp`, `sftp`, `rsync` or `sshpass` in your own shell (CLI equivalents: `sesa ssh <host> -- <command>`, `sesa scp SRC DST`, `sesa hosts`).
- Never handle keys or passwords: sesa picks the login from the vault and the user approves each command.
- Keep the section \"Credentials via sesa\" up to date with item names and environment variable names (never values or keys)."
        .to_owned()
}

/// The instruction text wrapped in its markers.
fn snippet_block() -> String {
    format!("{SNIPPET_BEGIN}\n{}\n{SNIPPET_END}\n", snippet_body())
}

// ---------------------------------------------------------------- hook JSON

/// True for a hook that is ours: `<sesa> hook claude-code-pretooluse`, as a command string or
/// (Windows) in the exec form with `args`.
fn is_ours(hook: &Value) -> bool {
    let Some(command) = hook.get("command").and_then(|c| c.as_str()) else {
        return false;
    };
    if command.trim_end().ends_with(HOOK_ARGS) {
        return true;
    }
    let args = hook.get("args").and_then(|a| a.as_array());
    let file = command.rsplit(['/', '\\']).next().unwrap_or(command);
    matches!(file, "sesa" | "sesa.exe")
        && args.is_some_and(|a| a.iter().filter_map(Value::as_str).eq(HOOK_ARGS.split(' ')))
}

/// The hook entry for `bin`. Windows uses the exec form (`args`): Claude Code then starts
/// `sesa.exe` itself, whether it has Git Bash or only PowerShell, and no quoting applies.
pub fn hook_entry(bin: &Path, windows: bool) -> Value {
    if windows {
        json!({"type": "command", "command": bin.to_string_lossy(), "args": HOOK_ARGS.split(' ').collect::<Vec<_>>()})
    } else {
        json!({"type": "command", "command": hook_command(bin)})
    }
}

/// The tools the hook watches (Windows: Claude Code also has a PowerShell tool).
const fn hook_matcher() -> &'static str {
    if cfg!(windows) { "Bash|PowerShell" } else { "Bash" }
}

/// The command string of the hook: the absolute path of the binary (single-quoted if needed).
pub fn hook_command(bin: &Path) -> String {
    let p = bin.to_string_lossy();
    if p.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+@:,".contains(c)) {
        format!("{p} {HOOK_ARGS}")
    } else {
        format!("'{}' {HOOK_ARGS}", p.replace('\'', "'\\''"))
    }
}

/// Shorthand for a plain CLI error.
pub(super) fn bad(msg: &str) -> CliError {
    CliError::err(msg.to_owned())
}

/// Adds (or updates the path of) our `PreToolUse` hook. Everything else stays. Returns whether
/// the document changed.
pub fn add_hook(doc: &mut Value, want: &Value) -> Result<bool, CliError> {
    let root = doc.as_object_mut().ok_or_else(|| bad("the settings file is not a JSON object"))?;
    let hooks = root
        .entry("hooks")
        .or_insert_with(|| Value::Object(Map::new()))
        .as_object_mut()
        .ok_or_else(|| bad("\"hooks\" in the settings file is not an object"))?;
    let pre = hooks
        .entry("PreToolUse")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| bad("\"hooks.PreToolUse\" in the settings file is not an array"))?;
    let mut found = false;
    let mut changed = false;
    for group in pre.iter_mut() {
        let Some(list) = group.get_mut("hooks").and_then(|h| h.as_array_mut()) else {
            continue;
        };
        for h in list.iter_mut() {
            if !is_ours(h) {
                continue;
            }
            if found {
                continue;
            }
            found = true;
            if h != want {
                *h = want.clone();
                changed = true;
            }
        }
    }
    if !found {
        pre.push(json!({"matcher": hook_matcher(), "hooks": [want]}));
        changed = true;
    }
    Ok(changed)
}

/// Removes our hook entries, and the groups, `PreToolUse` array and `hooks` object that this
/// leaves empty. Returns whether the document changed.
pub fn remove_hook(doc: &mut Value) -> Result<bool, CliError> {
    let Some(root) = doc.as_object_mut() else {
        return Err(bad("the settings file is not a JSON object"));
    };
    let Some(hooks) = root.get_mut("hooks") else {
        return Ok(false);
    };
    let hooks = hooks
        .as_object_mut()
        .ok_or_else(|| bad("\"hooks\" in the settings file is not an object"))?;
    let Some(pre) = hooks.get_mut("PreToolUse") else {
        return Ok(false);
    };
    let pre = pre
        .as_array_mut()
        .ok_or_else(|| bad("\"hooks.PreToolUse\" in the settings file is not an array"))?;
    let mut changed = false;
    for group in pre.iter_mut() {
        if let Some(list) = group.get_mut("hooks").and_then(|h| h.as_array_mut()) {
            let before = list.len();
            list.retain(|h| !is_ours(h));
            if list.len() != before {
                changed = true;
                if list.is_empty() {
                    // an emptied group is ours: mark it for removal
                    *group = Value::Null;
                }
            }
        }
    }
    pre.retain(|g| !g.is_null());
    if changed && pre.is_empty() {
        hooks.remove("PreToolUse");
        if hooks.is_empty() {
            root.remove("hooks");
        }
    }
    Ok(changed)
}

/// Parses a settings file: empty = `{}`; anything that is not a JSON object is refused.
pub fn parse_settings(text: &str) -> Result<Value, CliError> {
    if text.trim().is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    let v: Value = serde_json::from_str(text).map_err(|e| {
        CliError::err(format!("the settings file is not valid JSON ({e})"))
            .hint("fix or move the file; sesa does not touch a file it cannot parse")
    })?;
    if !v.is_object() {
        return Err(bad("the settings file is not a JSON object"));
    }
    Ok(v)
}

/// Pretty JSON with a trailing newline.
fn render_settings(v: &Value) -> String {
    let mut s = serde_json::to_string_pretty(v).unwrap_or_default();
    s.push('\n');
    s
}

// ---------------------------------------------------------------- snippet

/// Adds or replaces the managed block in `text`.
pub fn update_snippet(text: &str) -> Result<String, CliError> {
    let block = snippet_block();
    if let Some((a, b)) = find_block(text)? {
        Ok(format!("{}{}{}", &text[..a], block, &text[b..]))
    } else {
        let mut s = text.to_owned();
        if !s.is_empty() {
            if !s.ends_with('\n') {
                s.push('\n');
            }
            s.push('\n');
        }
        s.push_str(&block);
        Ok(s)
    }
}

/// Removes the managed block (and the blank line that separated it).
pub fn remove_snippet(text: &str) -> Result<String, CliError> {
    let Some((a, b)) = find_block(text)? else {
        return Ok(text.to_owned());
    };
    let head = text[..a].trim_end_matches('\n');
    let tail = &text[b..];
    Ok(if head.is_empty() {
        tail.trim_start_matches('\n').to_owned()
    } else if tail.trim().is_empty() {
        format!("{head}\n")
    } else {
        format!("{head}\n\n{}", tail.trim_start_matches('\n'))
    })
}

/// Byte range of the block including its markers and the newline after the end marker.
fn find_block(text: &str) -> Result<Option<(usize, usize)>, CliError> {
    let begin = text.find(SNIPPET_BEGIN);
    let end = text.find(SNIPPET_END);
    match (begin, end) {
        (None, None) => Ok(None),
        (Some(a), Some(e)) if e > a => {
            let mut b = e + SNIPPET_END.len();
            if text[b..].starts_with('\n') {
                b += 1;
            }
            Ok(Some((a, b)))
        }
        _ => Err(bad("the sesa markers in the instruction file are incomplete; fix them by hand")),
    }
}

// ---------------------------------------------------------------- files

/// A planned change of one file, shown before it is written.
pub(super) struct Plan {
    /// File to write.
    pub(super) path: PathBuf,
    /// Directories a symlink at `path` may lead into (the project root, `~/.claude`, ...).
    pub(super) roots: Vec<PathBuf>,
    /// Current content, `None` if the file does not exist.
    pub(super) old: Option<String>,
    /// Content after the change.
    pub(super) new: String,
}

impl Plan {
    /// Whether writing would change the file.
    pub(super) fn changed(&self) -> bool {
        self.old.as_deref().unwrap_or("") != self.new
    }
}

/// Reads a file, `None` if it does not exist.
pub(super) fn read_opt(path: &Path) -> Res<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CliError::err(format!("cannot read {}: {e}", path.display()))),
    }
}

/// Plans adding or removing the hook in a settings file.
pub(super) fn plan_hook(path: PathBuf, roots: Vec<PathBuf>, bin: &Path, remove: bool) -> Res<Plan> {
    let old = read_opt(&path)?;
    let mut doc = parse_settings(old.as_deref().unwrap_or(""))
        .map_err(|e| CliError::err(format!("{}: {}", path.display(), e.msg)))?;
    let changed = if remove {
        remove_hook(&mut doc)?
    } else {
        add_hook(&mut doc, &hook_entry(bin, cfg!(windows)))?
    };
    let new = if changed { render_settings(&doc) } else { old.clone().unwrap_or_default() };
    // removing from a file that does not exist changes nothing and must not create it
    let old = if old.is_none() && !changed { None } else { old };
    Ok(Plan { path, roots, old, new })
}

/// Plans adding or removing the managed block in an instruction file.
pub(super) fn plan_snippet(path: PathBuf, roots: Vec<PathBuf>, remove: bool) -> Res<Plan> {
    let old = read_opt(&path)?;
    let text = old.as_deref().unwrap_or("");
    let new = if remove { remove_snippet(text) } else { update_snippet(text) }
        .map_err(|e| CliError::err(format!("{}: {}", path.display(), e.msg)))?;
    Ok(Plan { path, roots, old, new })
}

/// Keeps the previous content next to `path`: `<name>.bak` holds the very first version and is
/// never overwritten (`create_new` does not follow a symlink there); `<name>.bak.latest` holds
/// the version before the latest change and is replaced through a temporary file and a rename
/// (which replaces a symlink at that name instead of writing through it). Both get the mode of
/// the source file (created 0600 first). Returns the path of the backup of this run.
fn write_backup(path: &Path, old: &str) -> std::io::Result<PathBuf> {
    use std::io::Write;
    #[cfg(unix)]
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let name = path.file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    #[cfg(unix)]
    let mode = std::fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o7777);
    // Windows: the backup gets an owner-only DACL
    #[cfg(windows)]
    let write_new = |target: &Path| -> std::io::Result<()> {
        sesa_platform::fs::create_private_file(target)?.write_all(old.as_bytes())
    };
    #[cfg(unix)]
    let write_new = |target: &Path| -> std::io::Result<()> {
        let mut f =
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(target)?;
        f.write_all(old.as_bytes())?;
        if let Some(m) = mode {
            f.set_permissions(std::fs::Permissions::from_mode(m))?;
        }
        Ok(())
    };
    let first = path.with_file_name(format!("{name}.bak"));
    match write_new(&first) {
        Ok(()) => return Ok(first),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let latest = path.with_file_name(format!("{name}.bak.latest"));
    let tmp = path.with_file_name(format!(".{name}.bak.tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let res = write_new(&tmp).and_then(|()| std::fs::rename(&tmp, &latest));
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res.map(|()| latest)
}

/// Writes a plan atomically and returns the backup path, if one was made.
pub(super) fn apply(plan: &Plan, backup: bool) -> Res<Option<PathBuf>> {
    let mut bak = None;
    // refuse a symlink that leaves the allowed directories before anything is written
    let roots: Vec<&Path> = plan.roots.iter().map(PathBuf::as_path).collect();
    sesa_client::fsutil::resolve_link_within(&plan.path, &roots)?;
    if backup && let Some(old) = &plan.old {
        bak = Some(write_backup(&plan.path, old)?);
    }
    // non-secret files: 0644 (umask) when new; a symlink (CLAUDE.md -> AGENTS.md) is kept
    let roots: Vec<&Path> = plan.roots.iter().map(PathBuf::as_path).collect();
    sesa_client::fsutil::write_shared_within(&plan.path, plan.new.as_bytes(), &roots)?;
    Ok(bak)
}

/// Prints what each plan did or would do.
pub(super) fn report(
    plans: &[Plan],
    dry_run: bool,
    remove: bool,
    backup: &[bool],
    takes_effect: &str,
) -> Res<u8> {
    let mut any = false;
    for (p, bak) in plans.iter().zip(backup) {
        if !p.changed() {
            println!("{}: up to date", p.path.display());
            continue;
        }
        any = true;
        println!("{}{}:", p.path.display(), if dry_run { " (dry run)" } else { "" });
        print!("{}", super::integrate::diff(p.old.as_deref().unwrap_or(""), &p.new));
        if !dry_run && let Some(b) = apply(p, *bak)? {
            println!("  backup: {}", b.display());
        }
    }
    if any && !dry_run {
        println!("{}", if remove { "removed" } else { takes_effect });
    }
    Ok(EXIT_OK)
}

/// `$HOME`, which must be an absolute path.
pub(super) fn home() -> Res<PathBuf> {
    crate::ctx::home_dir().filter(|p| p.is_absolute()).ok_or_else(|| {
        CliError::err(if cfg!(windows) { "USERPROFILE is not set" } else { "HOME is not set" })
    })
}

/// The `PATH` directory whose `sesa` is this very binary (same file after resolving links), if
/// any. Another `sesa` earlier or later on `PATH` does not count: the hook would run it.
fn sesa_on_path(exe: &Path) -> Option<PathBuf> {
    let me = sesa_platform::fs::canonicalize(exe).ok()?;
    let path = std::env::var_os("PATH")?;
    for d in std::env::split_paths(&path) {
        let cand = d.join(if cfg!(windows) { "sesa.exe" } else { "sesa" });
        if std::fs::metadata(&cand).is_ok_and(|m| is_runnable(&m)) {
            // the first `sesa` on PATH is the one that runs
            return (sesa_platform::fs::canonicalize(&cand).ok()? == me).then_some(d);
        }
    }
    None
}

/// Whether the file can be run (Unix: any execute bit; Windows: any file).
fn is_runnable(m: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        m.is_file() && m.permissions().mode() & 0o111 != 0
    }
    #[cfg(windows)]
    {
        m.is_file()
    }
}

/// The binary named in the hook. A project-level `.claude/settings.json` is usually committed,
/// so it must not carry this user's absolute path: use plain `sesa` when the `sesa` on `PATH` is
/// this binary (otherwise keep the absolute path and warn). The user-level file always gets the
/// absolute path.
pub(super) fn hook_binary(user_level: bool, remove: bool) -> Res<PathBuf> {
    let exe = || {
        sesa_platform::process::self_exe()
            .map_err(|e| CliError::err(format!("cannot find the sesa binary: {e}")))
    };
    let dir = if user_level { None } else { exe().ok().and_then(|e| sesa_on_path(&e)) };
    pick_hook_binary(user_level, remove, dir.as_deref(), exe)
}

/// Chooses the binary path written into the hook command.
fn pick_hook_binary(
    user_level: bool,
    remove: bool,
    on_path: Option<&Path>,
    exe: impl FnOnce() -> Res<PathBuf>,
) -> Res<PathBuf> {
    if !user_level && let Some(dir) = on_path {
        if !remove {
            eprintln!(
                "note: the agent runs `sesa` from PATH ({}); the PATH of the agent must contain that directory",
                dir.display()
            );
        }
        return Ok(PathBuf::from("sesa"));
    }
    let bin = exe()?;
    if !user_level && !remove {
        eprintln!(
            "warning: the `sesa` on PATH is not this binary (or there is none), so the project-level configuration contains the absolute path {}; \
             this file is usually committed and the path is specific to your machine",
            bin.display()
        );
    }
    Ok(bin)
}

/// `sesa integrate claude-code`: installs or removes hook and instructions.
pub fn claude_code(a: &ClaudeCodeArgs) -> Res<u8> {
    // without --hook and --instructions both are meant
    let (hook, instr) =
        if a.hook || a.instructions { (a.hook, a.instructions) } else { (true, true) };
    // symlinks of the written files may only lead into this tree (the project, or ~/.claude)
    let (base, instr_file, root) = if a.user {
        let c = home()?.join(".claude");
        (c.clone(), c.join("CLAUDE.md"), c)
    } else {
        let d = a.project.clone().unwrap_or_else(|| PathBuf::from("."));
        if !d.is_dir() {
            return Err(CliError::err(format!("{} is not a directory", d.display())));
        }
        (d.join(".claude"), d.join("CLAUDE.md"), d)
    };
    let mut plans = Vec::new();
    let mut backup = Vec::new();
    if hook {
        let bin = hook_binary(a.user, a.remove)?;
        plans.push(plan_hook(base.join("settings.json"), vec![root.clone()], &bin, a.remove)?);
        backup.push(true);
    }
    if instr {
        plans.push(plan_snippet(instr_file, vec![root.clone()], a.remove)?);
        backup.push(false);
    }
    report(
        &plans,
        a.dry_run,
        a.remove,
        &backup,
        "written (the hook takes effect in new Claude Code sessions)",
    )
}

/// `sesa integrate agents-md`: maintains the managed block in `AGENTS.md`.
pub fn agents_md(a: &AgentsMdArgs) -> Res<u8> {
    let d = a.project.clone().unwrap_or_else(|| PathBuf::from("."));
    if !d.is_dir() {
        return Err(CliError::err(format!("{} is not a directory", d.display())));
    }
    let plans = vec![plan_snippet(d.join("AGENTS.md"), vec![d.clone()], a.remove)?];
    report(&plans, a.dry_run, a.remove, &[false], "written")
}

#[cfg(test)]
mod tests {
    use super::*;

    const CMD: &str = "/usr/bin/sesa hook claude-code-pretooluse";

    fn want(command: &str) -> Value {
        json!({"type": "command", "command": command})
    }

    #[test]
    fn windows_hooks_use_the_exec_form_and_are_recognized() {
        let e = hook_entry(Path::new(r"C:\Program Files\sesa\sesa.exe"), true);
        assert_eq!(e["args"], json!(["hook", "claude-code-pretooluse"]));
        assert!(is_ours(&e));
        assert!(!is_ours(
            &json!({"command": "other.exe", "args": ["hook", "claude-code-pretooluse"]})
        ));
        let mut d = json!({});
        assert!(add_hook(&mut d, &e).unwrap());
        assert!(!add_hook(&mut d, &e).unwrap());
        assert!(remove_hook(&mut d).unwrap());
        assert_eq!(d, json!({}));
    }

    #[test]
    fn project_hook_prefers_path_relative_command() {
        let exe = || Ok(PathBuf::from("/home/u/bin/sesa"));
        let dir = Path::new("/home/u/bin");
        assert_eq!(pick_hook_binary(false, false, Some(dir), exe).unwrap(), PathBuf::from("sesa"));
        assert_eq!(
            pick_hook_binary(false, false, None, exe).unwrap(),
            PathBuf::from("/home/u/bin/sesa")
        );
        assert_eq!(
            pick_hook_binary(true, false, Some(dir), exe).unwrap(),
            PathBuf::from("/home/u/bin/sesa")
        );
        assert_eq!(hook_command(Path::new("sesa")), "sesa hook claude-code-pretooluse");
        assert!(is_ours(&want("sesa hook claude-code-pretooluse")));
    }

    #[cfg(unix)]
    #[test]
    fn backups_keep_the_first_and_replace_the_latest_without_following_links() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        let f = t.path().join("settings.json");
        std::fs::write(&f, "v1").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o640)).unwrap();
        let b1 = write_backup(&f, "v1").unwrap();
        assert_eq!(b1, t.path().join("settings.json.bak"));
        assert_eq!(std::fs::metadata(&b1).unwrap().permissions().mode() & 0o777, 0o640);
        let b2 = write_backup(&f, "v2").unwrap();
        assert_eq!(b2, t.path().join("settings.json.bak.latest"));
        let b3 = write_backup(&f, "v3").unwrap();
        assert_eq!(b3, b2);
        assert_eq!(std::fs::read_to_string(&b1).unwrap(), "v1", "first stays");
        assert_eq!(std::fs::read_to_string(&b2).unwrap(), "v3", "latest replaced");
        // symlinks at both backup names are not written through
        let victim = t.path().join("victim");
        std::fs::write(&victim, "keep").unwrap();
        let g = t.path().join("other.json");
        std::fs::write(&g, "o").unwrap();
        std::os::unix::fs::symlink(&victim, t.path().join("other.json.bak")).unwrap();
        std::os::unix::fs::symlink(&victim, t.path().join("other.json.bak.latest")).unwrap();
        let b = write_backup(&g, "x").unwrap();
        assert_eq!(b, t.path().join("other.json.bak.latest"));
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "x");
    }

    #[cfg(unix)]
    #[test]
    #[expect(
        unsafe_code,
        reason = "set_var is unsafe and std has no safe way; only this test reads PATH here"
    )]
    fn sesa_on_path_requires_the_same_file() {
        let t = tempfile::tempdir().unwrap();
        let exe = t.path().join("real/sesa");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, "#!/bin/sh\n").unwrap();
        let other = t.path().join("other");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("sesa"), "#!/bin/sh\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            for p in [&exe, &other.join("sesa")] {
                std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        let linkdir = t.path().join("links");
        std::fs::create_dir_all(&linkdir).unwrap();
        std::os::unix::fs::symlink(&exe, linkdir.join("sesa")).unwrap();
        let with = |dirs: &[&Path]| {
            let joined = std::env::join_paths(dirs).unwrap();
            // SAFETY: tests of this module run in one process but only this one reads PATH here
            // through `sesa_on_path`; the previous value is restored.
            let old = std::env::var_os("PATH");
            unsafe { std::env::set_var("PATH", &joined) };
            let r = sesa_on_path(&exe);
            if let Some(o) = old {
                unsafe { std::env::set_var("PATH", o) };
            }
            r
        };
        assert_eq!(with(&[&linkdir]), Some(linkdir.clone()), "a link to this binary");
        assert_eq!(with(&[&other, &linkdir]), None, "another sesa comes first");
        assert_eq!(with(&[&other]), None);
    }

    #[cfg(unix)]
    #[test]
    fn apply_refuses_a_symlink_that_leaves_the_project() {
        let t = tempfile::tempdir().unwrap();
        let proj = t.path().join("p");
        std::fs::create_dir_all(&proj).unwrap();
        let victim = t.path().join("victim.md");
        std::fs::write(&victim, "keep\n").unwrap();
        let link = proj.join("AGENTS.md");
        std::os::unix::fs::symlink(&victim, &link).unwrap();
        let plan = plan_snippet(link, vec![proj], false).unwrap();
        let e = apply(&plan, true).err().unwrap();
        assert!(e.msg.contains("victim.md"), "{}", e.msg);
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "keep\n");
        assert!(!t.path().join("p/AGENTS.md.bak").exists());
    }

    #[cfg(unix)]
    #[test]
    fn apply_keeps_a_symlinked_instruction_file() {
        let t = tempfile::tempdir().unwrap();
        let real = t.path().join("AGENTS.md");
        let link = t.path().join("CLAUDE.md");
        std::fs::write(&real, "# notes\n").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let plan = plan_snippet(link.clone(), vec![t.path().to_path_buf()], false).unwrap();
        apply(&plan, false).unwrap();
        assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
        assert!(std::fs::read_to_string(&real).unwrap().contains(SNIPPET_BEGIN));
    }

    fn doc(s: &str) -> Value {
        parse_settings(s).unwrap()
    }

    #[test]
    fn add_to_empty_file_and_idempotent() {
        let mut d = doc("");
        assert!(add_hook(&mut d, &want(CMD)).unwrap());
        assert_eq!(
            d,
            json!({"hooks": {"PreToolUse": [{"matcher": hook_matcher(), "hooks": [{"type": "command", "command": CMD}]}]}})
        );
        let once = d.clone();
        assert!(!add_hook(&mut d, &want(CMD)).unwrap());
        assert_eq!(d, once);
    }

    #[test]
    fn keeps_unknown_keys_and_other_hooks() {
        let mut d = doc(r#"{
          "model": "x", "permissions": {"allow": ["Bash(ls)"]},
          "hooks": {
            "PostToolUse": [{"matcher": "Edit", "hooks": [{"type": "command", "command": "fmt"}]}],
            "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "other-check"}]}]
          }}"#);
        let before = d.clone();
        assert!(add_hook(&mut d, &want(CMD)).unwrap());
        assert_eq!(d["model"], "x");
        assert_eq!(d["permissions"], before["permissions"]);
        assert_eq!(d["hooks"]["PostToolUse"], before["hooks"]["PostToolUse"]);
        assert_eq!(d["hooks"]["PreToolUse"][0], before["hooks"]["PreToolUse"][0]);
        assert_eq!(d["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);
        // removal restores the original exactly
        assert!(remove_hook(&mut d).unwrap());
        assert_eq!(d, before);
    }

    #[test]
    fn updates_the_binary_path() {
        let mut d = doc("");
        add_hook(&mut d, &want("/old/sesa hook claude-code-pretooluse")).unwrap();
        assert!(add_hook(&mut d, &want(CMD)).unwrap());
        let list = d["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["hooks"][0]["command"], CMD);
    }

    #[test]
    fn remove_cleans_up_only_what_it_added() {
        let mut d = doc("");
        add_hook(&mut d, &want(CMD)).unwrap();
        assert!(remove_hook(&mut d).unwrap());
        assert_eq!(d, json!({}));
        assert!(!remove_hook(&mut d).unwrap());
        let mut keep = doc(r#"{"hooks":{"PreToolUse":[]},"a":1}"#);
        assert!(!remove_hook(&mut keep).unwrap());
        assert_eq!(keep, json!({"hooks":{"PreToolUse":[]},"a":1}));
    }

    #[test]
    fn shared_group_keeps_the_other_hook() {
        let mut d = doc(&format!(
            r#"{{"hooks":{{"PreToolUse":[{{"matcher":"Bash","hooks":[{{"type":"command","command":"x"}},{{"type":"command","command":"{CMD}"}}]}}]}}}}"#
        ));
        assert!(remove_hook(&mut d).unwrap());
        assert_eq!(
            d,
            json!({"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"x"}]}]}})
        );
    }

    #[test]
    fn invalid_json_and_wrong_shapes_are_refused() {
        assert!(parse_settings("{ not json").is_err());
        assert!(parse_settings("[1,2]").is_err());
        let mut d = doc(r#"{"hooks": []}"#);
        assert!(add_hook(&mut d, &want(CMD)).is_err());
        let mut d = doc(r#"{"hooks": {"PreToolUse": {}}}"#);
        assert!(add_hook(&mut d, &want(CMD)).is_err());
    }

    #[test]
    fn hook_command_quotes_odd_paths() {
        assert_eq!(hook_command(Path::new("/usr/bin/sesa")), CMD);
        assert_eq!(
            hook_command(Path::new("/home/a b/sesa")),
            "'/home/a b/sesa' hook claude-code-pretooluse"
        );
        assert!(is_ours(&want("'/home/a b/sesa' hook claude-code-pretooluse")));
        assert!(!is_ours(&want("other hook")));
    }

    #[test]
    fn snippet_add_update_remove() {
        let base = "# Project\n\nSome text.\n";
        let a = update_snippet(base).unwrap();
        assert!(
            a.starts_with(base)
                && a.contains(SNIPPET_BEGIN)
                && a.ends_with(&format!("{SNIPPET_END}\n"))
        );
        assert_eq!(update_snippet(&a).unwrap(), a, "idempotent");
        // text after the block survives an update; a changed block is replaced
        let edited = a.replace("EVERY", "EACH") + "\n## After\nmore\n";
        let b = update_snippet(&edited).unwrap();
        assert!(b.contains("EVERY") && !b.contains("EACH") && b.ends_with("## After\nmore\n"));
        assert_eq!(remove_snippet(&a).unwrap(), base);
        assert_eq!(remove_snippet(base).unwrap(), base);
        assert_eq!(remove_snippet(&update_snippet("").unwrap()).unwrap(), "");
        assert!(remove_snippet(&b).unwrap().contains("## After"));
    }

    #[test]
    fn broken_markers_are_refused() {
        assert!(update_snippet(&format!("{SNIPPET_BEGIN}\nx\n")).is_err());
        assert!(remove_snippet(&format!("{SNIPPET_END}\n{SNIPPET_BEGIN}\n")).is_err());
    }

    #[test]
    fn files_are_written_with_backup_and_removed_again() {
        let tmp = tempfile::tempdir().unwrap();
        // no roots are given, so the path must have no link (macOS: `/var` is one)
        let dir = sesa_platform::fs::canonicalize(tmp.path()).unwrap();
        let sp = dir.join(".claude/settings.json");
        let bin = Path::new("/usr/bin/sesa");
        // new file: no backup
        let p = plan_hook(sp.clone(), vec![], bin, false).unwrap();
        assert!(p.changed());
        apply(&p, true).unwrap();
        assert!(!dir.join(".claude/settings.json.bak").exists());
        // existing file with other content: backup of the old one
        let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&sp).unwrap()).unwrap();
        v["model"] = json!("x");
        std::fs::write(&sp, serde_json::to_string(&v).unwrap()).unwrap();
        let bin2 = Path::new("/opt/sesa");
        let p = plan_hook(sp.clone(), vec![], bin2, false).unwrap();
        apply(&p, true).unwrap();
        let bak = std::fs::read_to_string(dir.join(".claude/settings.json.bak")).unwrap();
        assert!(bak.contains("/usr/bin/sesa"));
        assert!(!plan_hook(sp.clone(), vec![], bin2, false).unwrap().changed());
        // invalid JSON is refused and untouched
        std::fs::write(&sp, "{oops").unwrap();
        assert!(plan_hook(sp.clone(), vec![], bin, false).is_err());
        assert_eq!(std::fs::read_to_string(&sp).unwrap(), "{oops");
        // removing from a missing file creates nothing
        let missing = dir.join("none/settings.json");
        assert!(!plan_hook(missing.clone(), vec![], bin, true).unwrap().changed());
        assert!(!missing.exists());
    }
}
