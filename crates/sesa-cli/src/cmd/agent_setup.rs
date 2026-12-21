//! `sesa integrate claude-code` and `sesa integrate agents-md` (ADR 0038, X5): install the
//! PreToolUse hook into the Claude Code settings and a managed instruction snippet into
//! CLAUDE.md / AGENTS.md. Every change is idempotent, shown with `--dry-run`, and undone
//! exactly by `--remove`.

use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};

use crate::cli::{AgentsMdArgs, ClaudeCodeArgs};
use crate::ctx::{CliError, EXIT_OK, Res};

const HOOK_ARGS: &str = "hook claude-code-pretooluse";
pub const SNIPPET_BEGIN: &str =
    "<!-- BEGIN sesa-ssh (managed by `sesa integrate`; do not edit) -->";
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

fn snippet_block() -> String {
    format!("{SNIPPET_BEGIN}\n{}\n{SNIPPET_END}\n", snippet_body())
}

// ---------------------------------------------------------------- hook JSON

/// True for a hook command that is ours (`<sesa> hook claude-code-pretooluse`).
fn is_ours(command: &str) -> bool {
    command.trim_end().ends_with(HOOK_ARGS)
}

/// The command string of the hook: the absolute path of the binary (single-quoted if needed).
pub fn hook_command(bin: &Path) -> String {
    let p = bin.to_string_lossy();
    if p.chars()
        .all(|c| c.is_ascii_alphanumeric() || "/._-+@:,".contains(c))
    {
        format!("{p} {HOOK_ARGS}")
    } else {
        format!("'{}' {HOOK_ARGS}", p.replace('\'', "'\\''"))
    }
}

fn bad(msg: &str) -> CliError {
    CliError::err(msg.to_owned())
}

/// Adds (or updates the path of) our PreToolUse hook. Everything else stays. Returns whether
/// the document changed.
pub fn add_hook(doc: &mut Value, command: &str) -> Result<bool, CliError> {
    let root = doc
        .as_object_mut()
        .ok_or_else(|| bad("the settings file is not a JSON object"))?;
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
    let want = json!({"type": "command", "command": command});
    let mut found = false;
    let mut changed = false;
    for group in pre.iter_mut() {
        let Some(list) = group.get_mut("hooks").and_then(|h| h.as_array_mut()) else {
            continue;
        };
        for h in list.iter_mut() {
            let ours = h
                .get("command")
                .and_then(|c| c.as_str())
                .is_some_and(is_ours);
            if !ours {
                continue;
            }
            if found {
                continue;
            }
            found = true;
            if *h != want {
                *h = want.clone();
                changed = true;
            }
        }
    }
    if !found {
        pre.push(json!({"matcher": "Bash", "hooks": [want]}));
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
            list.retain(|h| {
                !h.get("command")
                    .and_then(|c| c.as_str())
                    .is_some_and(is_ours)
            });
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

fn render_settings(v: &Value) -> String {
    let mut s = serde_json::to_string_pretty(v).unwrap_or_default();
    s.push('\n');
    s
}

// ---------------------------------------------------------------- snippet

/// Adds or replaces the managed block in `text`.
pub fn update_snippet(text: &str) -> Result<String, CliError> {
    let block = snippet_block();
    match find_block(text)? {
        Some((a, b)) => Ok(format!("{}{}{}", &text[..a], block, &text[b..])),
        None => {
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
        _ => Err(bad(
            "the sesa markers in the instruction file are incomplete; fix them by hand",
        )),
    }
}

// ---------------------------------------------------------------- files

struct Plan {
    path: PathBuf,
    old: Option<String>,
    new: String,
}

impl Plan {
    fn changed(&self) -> bool {
        self.old.as_deref().unwrap_or("") != self.new
    }
}

fn read_opt(path: &Path) -> Res<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(CliError::err(format!(
            "cannot read {}: {e}",
            path.display()
        ))),
    }
}

fn plan_hook(path: PathBuf, bin: &Path, remove: bool) -> Res<Plan> {
    let old = read_opt(&path)?;
    let mut doc = parse_settings(old.as_deref().unwrap_or(""))
        .map_err(|e| CliError::err(format!("{}: {}", path.display(), e.msg)))?;
    let changed = if remove {
        remove_hook(&mut doc)?
    } else {
        add_hook(&mut doc, &hook_command(bin))?
    };
    let new = if changed {
        render_settings(&doc)
    } else {
        old.clone().unwrap_or_default()
    };
    // removing from a file that does not exist changes nothing and must not create it
    let old = if old.is_none() && !changed { None } else { old };
    Ok(Plan { path, old, new })
}

fn plan_snippet(path: PathBuf, remove: bool) -> Res<Plan> {
    let old = read_opt(&path)?;
    let text = old.as_deref().unwrap_or("");
    let new = if remove {
        remove_snippet(text)
    } else {
        update_snippet(text)
    }
    .map_err(|e| CliError::err(format!("{}: {}", path.display(), e.msg)))?;
    Ok(Plan { path, old, new })
}

fn apply(plan: &Plan, backup: bool) -> Res<()> {
    if let Some(dir) = plan.path.parent().filter(|d| !d.exists()) {
        std::fs::create_dir_all(dir)?;
    }
    if backup && plan.old.is_some() {
        let name = plan
            .path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let bak = plan.path.with_file_name(format!("{name}.bak"));
        std::fs::copy(&plan.path, &bak)?;
    }
    sesa_client::fsutil::write_keep_mode(&plan.path, plan.new.as_bytes())?;
    Ok(())
}

fn report(plans: &[Plan], dry_run: bool, remove: bool, backup: &[bool]) -> Res<u8> {
    let mut any = false;
    for (p, bak) in plans.iter().zip(backup) {
        if !p.changed() {
            println!("{}: up to date", p.path.display());
            continue;
        }
        any = true;
        println!(
            "{}{}:",
            p.path.display(),
            if dry_run { " (dry run)" } else { "" }
        );
        print!(
            "{}",
            super::integrate::diff(p.old.as_deref().unwrap_or(""), &p.new)
        );
        if !dry_run {
            apply(p, *bak)?;
            if *bak && p.old.is_some() {
                println!("  backup: {}.bak", p.path.display());
            }
        }
    }
    if any && !dry_run {
        println!(
            "{}",
            if remove {
                "removed"
            } else {
                "written (the hook takes effect in new Claude Code sessions)"
            }
        );
    }
    Ok(EXIT_OK)
}

fn home() -> Res<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| CliError::err("HOME is not set"))
}

pub fn claude_code(a: &ClaudeCodeArgs) -> Res<u8> {
    // without --hook and --instructions both are meant
    let (hook, instr) = if a.hook || a.instructions {
        (a.hook, a.instructions)
    } else {
        (true, true)
    };
    let (base, instr_file) = if a.user {
        let c = home()?.join(".claude");
        (c.clone(), c.join("CLAUDE.md"))
    } else {
        let d = a.project.clone().unwrap_or_else(|| PathBuf::from("."));
        if !d.is_dir() {
            return Err(CliError::err(format!("{} is not a directory", d.display())));
        }
        (d.join(".claude"), d.join("CLAUDE.md"))
    };
    let mut plans = Vec::new();
    let mut backup = Vec::new();
    if hook {
        let bin = std::env::current_exe()
            .map_err(|e| CliError::err(format!("cannot find the sesa binary: {e}")))?;
        plans.push(plan_hook(base.join("settings.json"), &bin, a.remove)?);
        backup.push(true);
    }
    if instr {
        plans.push(plan_snippet(instr_file, a.remove)?);
        backup.push(false);
    }
    report(&plans, a.dry_run, a.remove, &backup)
}

pub fn agents_md(a: &AgentsMdArgs) -> Res<u8> {
    let d = a.project.clone().unwrap_or_else(|| PathBuf::from("."));
    if !d.is_dir() {
        return Err(CliError::err(format!("{} is not a directory", d.display())));
    }
    let plans = vec![plan_snippet(d.join("AGENTS.md"), a.remove)?];
    report(&plans, a.dry_run, a.remove, &[false])
}

#[cfg(test)]
mod tests {
    use super::*;

    const CMD: &str = "/usr/bin/sesa hook claude-code-pretooluse";

    fn doc(s: &str) -> Value {
        parse_settings(s).unwrap()
    }

    #[test]
    fn add_to_empty_file_and_idempotent() {
        let mut d = doc("");
        assert!(add_hook(&mut d, CMD).unwrap());
        assert_eq!(
            d,
            json!({"hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": CMD}]}]}})
        );
        let once = d.clone();
        assert!(!add_hook(&mut d, CMD).unwrap());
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
        assert!(add_hook(&mut d, CMD).unwrap());
        assert_eq!(d["model"], "x");
        assert_eq!(d["permissions"], before["permissions"]);
        assert_eq!(d["hooks"]["PostToolUse"], before["hooks"]["PostToolUse"]);
        assert_eq!(
            d["hooks"]["PreToolUse"][0],
            before["hooks"]["PreToolUse"][0]
        );
        assert_eq!(d["hooks"]["PreToolUse"].as_array().unwrap().len(), 2);
        // removal restores the original exactly
        assert!(remove_hook(&mut d).unwrap());
        assert_eq!(d, before);
    }

    #[test]
    fn updates_the_binary_path() {
        let mut d = doc("");
        add_hook(&mut d, "/old/sesa hook claude-code-pretooluse").unwrap();
        assert!(add_hook(&mut d, CMD).unwrap());
        let list = d["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0]["hooks"][0]["command"], CMD);
    }

    #[test]
    fn remove_cleans_up_only_what_it_added() {
        let mut d = doc("");
        add_hook(&mut d, CMD).unwrap();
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
        assert!(add_hook(&mut d, CMD).is_err());
        let mut d = doc(r#"{"hooks": {"PreToolUse": {}}}"#);
        assert!(add_hook(&mut d, CMD).is_err());
    }

    #[test]
    fn hook_command_quotes_odd_paths() {
        assert_eq!(hook_command(Path::new("/usr/bin/sesa")), CMD);
        assert_eq!(
            hook_command(Path::new("/home/a b/sesa")),
            "'/home/a b/sesa' hook claude-code-pretooluse"
        );
        assert!(is_ours("'/home/a b/sesa' hook claude-code-pretooluse"));
        assert!(!is_ours("other hook"));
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
        let dir = tempfile::tempdir().unwrap();
        let sp = dir.path().join(".claude/settings.json");
        let bin = Path::new("/usr/bin/sesa");
        // new file: no backup
        let p = plan_hook(sp.clone(), bin, false).unwrap();
        assert!(p.changed());
        apply(&p, true).unwrap();
        assert!(!dir.path().join(".claude/settings.json.bak").exists());
        // existing file with other content: backup of the old one
        let mut v: Value = serde_json::from_str(&std::fs::read_to_string(&sp).unwrap()).unwrap();
        v["model"] = json!("x");
        std::fs::write(&sp, serde_json::to_string(&v).unwrap()).unwrap();
        let bin2 = Path::new("/opt/sesa");
        let p = plan_hook(sp.clone(), bin2, false).unwrap();
        apply(&p, true).unwrap();
        let bak = std::fs::read_to_string(dir.path().join(".claude/settings.json.bak")).unwrap();
        assert!(bak.contains("/usr/bin/sesa"));
        assert!(!plan_hook(sp.clone(), bin2, false).unwrap().changed());
        // invalid JSON is refused and untouched
        std::fs::write(&sp, "{oops").unwrap();
        assert!(plan_hook(sp.clone(), bin, false).is_err());
        assert_eq!(std::fs::read_to_string(&sp).unwrap(), "{oops");
        // removing from a missing file creates nothing
        let missing = dir.path().join("none/settings.json");
        assert!(!plan_hook(missing.clone(), bin, true).unwrap().changed());
        assert!(!missing.exists());
    }
}
