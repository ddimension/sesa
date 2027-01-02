//! `sesa integrate opencode` (ADR 0050): set up opencode v2 to use sesa. It writes
//!
//! - the MCP server entry `mcp.servers.sesa` and (user level) a `shell` = `ask` default into
//!   the opencode configuration (JSON or JSONC; comments and everything else stay),
//! - the plugin `plugins/sesa.ts`, which asks `sesa hook opencode` about every shell command,
//! - the managed sesa snippet into the instruction file opencode reads.
//!
//! The plugin header records what was added (to the configuration and to which instruction
//! file), so that `--remove` undoes exactly that. An instruction block that was there before
//! (written by `claude-code` or `agents-md`) is not this integration's and stays.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use jsonc_parser::ParseOptions;
use jsonc_parser::cst::{CstInputValue, CstNode, CstObject, CstRootNode};
use serde_json::{Value, json};

use super::agent_setup::{
    Plan, SNIPPET_BEGIN, bad, home, hook_binary, plan_hook, plan_snippet, read_opt, report,
};
use crate::cli::OpencodeArgs;
use crate::ctx::{CliError, Res};

/// First line of the plugin file; a file without it is not touched.
const PLUGIN_MARK: &str =
    "// Managed by `sesa integrate opencode` (do not edit; re-run to update).";
/// Header line recording what was added.
const ADDED: &str = "// sesa-added: ";
/// Smallest MCP `timeout.execution` (ms) that is left as the user set it.
const MIN_EXECUTION_MS: u64 = 900_000;
/// `timeout.execution` written for sesa: the longest command `[mcp] max_exec_timeout` allows.
const EXECUTION_MS: u64 = 86_400_000;

/// Things sesa added: to the configuration file and to instruction files.
type Added = BTreeSet<String>;

/// The plugin text for `bin`.
fn plugin(bin: &Path, added: &Added) -> String {
    let bin = Value::from(bin.to_string_lossy().into_owned()).to_string();
    let added = added.iter().cloned().collect::<Vec<_>>().join(",");
    include_str!("opencode_plugin.ts")
        .replace("__MARK__", PLUGIN_MARK)
        .replace("__ADDED__", &format!("{ADDED}{added}"))
        .replace("__SESA__", &bin)
}

/// What an existing plugin file says was added.
fn recorded(plugin: &str) -> Added {
    plugin
        .lines()
        .find_map(|l| l.strip_prefix(ADDED.trim_end()))
        .into_iter()
        .flat_map(|l| l.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// A JSON value as CST input.
fn input(v: &Value) -> CstInputValue {
    match v {
        Value::Null => CstInputValue::Null,
        Value::Bool(b) => CstInputValue::Bool(*b),
        Value::Number(n) => CstInputValue::Number(n.to_string()),
        Value::String(s) => CstInputValue::String(s.clone()),
        Value::Array(a) => CstInputValue::Array(a.iter().map(input).collect()),
        Value::Object(o) => {
            CstInputValue::Object(o.iter().map(|(k, v)| (k.clone(), input(v))).collect())
        }
    }
}

/// The JSON value of a property.
fn value_of(o: &CstObject, name: &str) -> Option<Value> {
    o.get(name)?.value()?.to_serde_value()
}

/// Sets a property, keeping its position.
fn set(o: &CstObject, name: &str, v: &Value) {
    match o.get(name) {
        Some(p) if p.value().and_then(|n| n.to_serde_value()).as_ref() == Some(v) => {}
        Some(p) => p.set_value(input(v)),
        None => {
            o.append(name, input(v));
        }
    }
}

/// An MCP server entry that runs `sesa mcp`.
fn is_ours(entry: &Value) -> bool {
    let command = entry.get("command").and_then(Value::as_array);
    let word = |i: usize| command.and_then(|c| c.get(i)).and_then(Value::as_str);
    word(0).is_some_and(|p| matches!(p.rsplit(['/', '\\']).next(), Some("sesa" | "sesa.exe")))
        && word(1) == Some("mcp")
}

/// A rule that already decides about every shell command.
fn covers_shell(rule: &Value) -> bool {
    let s = |k: &str| rule.get(k).and_then(Value::as_str);
    matches!(s("action"), Some("shell" | "bash" | "*")) && matches!(s("resource"), Some("*") | None)
}

/// The shell default sesa adds.
fn ask_rule() -> Value {
    json!({"action": "shell", "resource": "*", "effect": "ask"})
}

/// Parses a configuration file.
fn parse(text: &str) -> Result<(CstRootNode, CstObject), CliError> {
    let root = CstRootNode::parse(text, &ParseOptions::default()).map_err(|e| {
        CliError::err(format!("the configuration is not valid JSON or JSONC ({e})"))
            .hint("fix or move the file; sesa does not touch a file it cannot parse")
    })?;
    let object = root
        .object_value_or_create()
        .ok_or_else(|| bad("the configuration is not a JSON object"))?;
    Ok((root, object))
}

/// The child object `name`, created (and recorded as `key`) if missing.
fn child(o: &CstObject, name: &str, key: &str, added: &mut Added) -> Result<CstObject, CliError> {
    if o.get(name).is_none() {
        added.insert(key.to_owned());
    }
    o.object_value_or_create(name)
        .ok_or_else(|| CliError::err(format!("\"{key}\" in the configuration is not an object")))
}

/// Adds the MCP entry and, with `rule`, the shell default. Returns the new text and notes.
fn add_config(
    old: Option<&str>,
    bin: &Path,
    rule: bool,
    added: &mut Added,
) -> Result<(String, Vec<String>), CliError> {
    let mut notes = Vec::new();
    let empty = old.is_none_or(|t| t.trim().is_empty());
    let text = if empty {
        added.insert("file".to_owned());
        "{\n  \"$schema\": \"https://opencode.ai/config.json\"\n}\n"
    } else {
        old.unwrap_or_default()
    };
    let (root, object) = parse(text)?;
    let mcp = child(&object, "mcp", "mcp", added)?;
    // the V1 form `mcp.sesa` (what earlier sesa docs told users to write)
    if let Some(p) = mcp.get("sesa") {
        if !p.value().and_then(|v| v.to_serde_value()).is_some_and(|v| is_ours(&v)) {
            return Err(bad("\"mcp.sesa\" exists and does not run `sesa mcp`; remove it first"));
        }
        p.remove();
    }
    let servers = child(&mcp, "servers", "mcp.servers", added)?;
    let command = json!([bin.to_string_lossy(), "mcp", "--agent", "auto"]);
    match value_of(&servers, "sesa") {
        None => {
            let entry = [
                ("type", json!("local")),
                ("command", command),
                ("codemode", json!(false)),
                ("timeout", json!({"execution": EXECUTION_MS})),
            ];
            let entry = CstInputValue::Object(
                entry.iter().map(|(k, v)| ((*k).to_owned(), input(v))).collect(),
            );
            servers.append("sesa", entry);
        }
        Some(entry) if is_ours(&entry) => {
            let o = servers.object_value("sesa").ok_or_else(|| bad("broken sesa entry"))?;
            set(&o, "type", &json!("local"));
            set(&o, "command", &command);
            set(&o, "codemode", &json!(false));
            let timeout = o
                .object_value_or_create("timeout")
                .ok_or_else(|| bad("\"mcp.servers.sesa.timeout\" is not an object"))?;
            let long = value_of(&timeout, "execution")
                .and_then(|v| v.as_u64())
                .is_some_and(|ms| ms >= MIN_EXECUTION_MS);
            if !long {
                set(&timeout, "execution", &json!(EXECUTION_MS));
            }
        }
        Some(_) => {
            return Err(bad(
                "\"mcp.servers.sesa\" exists and does not run `sesa mcp`; remove or rename it first",
            ));
        }
    }
    if rule {
        if object.get("permission").is_some() {
            notes.push(
                "the configuration has a V1 \"permission\" section: no shell rule is added (it would replace that section)".to_owned(),
            );
        } else {
            let had = object.get("permissions").is_some();
            let list = object
                .array_value_or_create("permissions")
                .ok_or_else(|| bad("\"permissions\" in the configuration is not an array"))?;
            let covered = list
                .elements()
                .iter()
                .any(|e| e.to_serde_value().is_some_and(|v| covers_shell(&v)));
            if !covered {
                // first, so that every rule of the user still wins (last match)
                list.insert(0, input(&ask_rule()));
                added.insert("permission".to_owned());
                if !had {
                    added.insert("permissions".to_owned());
                }
            }
        }
    }
    let new = root.to_string();
    let new = if new.ends_with('\n') { new } else { format!("{new}\n") };
    Ok((new, notes))
}

/// Undoes [`add_config`]. `None`: the file was created by sesa and nothing else is left.
fn remove_config(text: &str, added: &Added) -> Result<Option<String>, CliError> {
    let (root, object) = parse(text)?;
    let mut changed = false;
    if let Some(mcp) = object.object_value("mcp") {
        if let Some(p) = mcp.get("sesa")
            && p.value().and_then(|v| v.to_serde_value()).is_some_and(|v| is_ours(&v))
        {
            p.remove();
            changed = true;
        }
        if let Some(servers) = mcp.object_value("servers") {
            if value_of(&servers, "sesa").is_some_and(|v| is_ours(&v))
                && let Some(p) = servers.get("sesa")
            {
                p.remove();
                changed = true;
            }
            if added.contains("mcp.servers")
                && servers.properties().is_empty()
                && let Some(p) = mcp.get("servers")
            {
                p.remove();
                changed = true;
            }
        }
        if added.contains("mcp")
            && mcp.properties().is_empty()
            && let Some(p) = object.get("mcp")
        {
            p.remove();
            changed = true;
        }
    }
    if added.contains("permission")
        && let Some(list) = object.array_value("permissions")
    {
        if let Some(rule) =
            list.elements().into_iter().find(|e| e.to_serde_value() == Some(ask_rule()))
        {
            CstNode::remove(rule);
            changed = true;
        }
        if added.contains("permissions")
            && list.elements().is_empty()
            && let Some(p) = object.get("permissions")
        {
            p.remove();
            changed = true;
        }
    }
    if added.contains("file")
        && object
            .properties()
            .iter()
            .all(|p| p.name().and_then(|n| n.decoded_value().ok()).as_deref() == Some("$schema"))
    {
        return Ok(None);
    }
    Ok(Some(if changed { root.to_string() } else { text.to_owned() }))
}

/// The directory of opencode's user configuration (the same rule on every platform).
fn user_dir() -> Res<PathBuf> {
    let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
    if let Some(d) = env("OPENCODE_CONFIG_DIR") {
        return Ok(d);
    }
    Ok(match env("XDG_CONFIG_HOME") {
        Some(d) => d,
        None => home()?.join(".config"),
    }
    .join("opencode"))
}

/// The configuration file to edit: the existing one (the one opencode prefers), else a new one.
fn config_file(base: &Path, project: Option<&Path>) -> PathBuf {
    let mut dirs = vec![base.to_path_buf()];
    dirs.extend(project.map(Path::to_path_buf));
    dirs.iter()
        .flat_map(|d| [d.join("opencode.jsonc"), d.join("opencode.json")])
        .find(|p| p.exists())
        .unwrap_or_else(|| base.join("opencode.jsonc"))
}

/// The instruction file opencode reads at this level: `AGENTS.md`, or the `CLAUDE.md` fallback
/// that a new `AGENTS.md` would replace.
fn instruction_file(agents: PathBuf, claude: PathBuf) -> PathBuf {
    if !agents.exists() && claude.exists() { claude } else { agents }
}

/// One of the two instruction files and the header entries for it: `block` (this integration
/// added the sesa block) and `file` (it also created the file).
struct Instruction {
    /// The instruction file.
    path: PathBuf,
    /// Header entry: the block was added by this integration.
    block: &'static str,
    /// Header entry: the file was created by this integration.
    file: &'static str,
}

impl Instruction {
    /// `AGENTS.md` and `CLAUDE.md`.
    const fn pair(agents: PathBuf, claude: PathBuf) -> [Self; 2] {
        [
            Self { path: agents, block: "snippet-agents", file: "created-agents" },
            Self { path: claude, block: "snippet-claude", file: "created-claude" },
        ]
    }
}

/// Whether the file holds the managed block.
fn holds_snippet(p: &Path) -> bool {
    std::fs::read_to_string(p).is_ok_and(|t| t.contains(SNIPPET_BEGIN))
}

/// Adds or updates the block in the file opencode reads and records whether it is ours.
fn install_snippet(files: &[Instruction; 2], roots: Vec<PathBuf>, added: &mut Added) -> Res<Plan> {
    let target = instruction_file(files[0].path.clone(), files[1].path.clone());
    let plan = plan_snippet(target, roots, false)?;
    if !plan.old.as_deref().is_some_and(|t| t.contains(SNIPPET_BEGIN))
        && let Some(f) = files.iter().find(|f| f.path == plan.path)
    {
        added.insert(f.block.to_owned());
        if plan.old.is_none() {
            added.insert(f.file.to_owned());
        }
    }
    Ok(plan)
}

/// Plans removing the block from the files this integration wrote it into. Returns the plans,
/// the files to delete (created by this integration, nothing else left) and notes about blocks
/// that stay. `claude_code`: the Claude Code hook is installed, so `CLAUDE.md` is in its use.
fn remove_snippets(
    files: &[Instruction; 2],
    roots: &[PathBuf],
    added: &Added,
    claude_code: bool,
) -> Res<(Vec<Plan>, Vec<PathBuf>, Vec<String>)> {
    let (mut plans, mut delete, mut notes) = (Vec::new(), Vec::new(), Vec::new());
    let mut kept = Vec::new();
    for f in files {
        let claude_uses_it = claude_code && f.block == "snippet-claude";
        if !added.contains(f.block) || claude_uses_it {
            kept.push(&f.path);
            continue;
        }
        let plan = plan_snippet(f.path.clone(), roots.to_vec(), true)?;
        // an empty `AGENTS.md` would still replace the `CLAUDE.md` fallback: delete ours
        if added.contains(f.file)
            && plan.changed()
            && plan.new.trim().is_empty()
            && !std::fs::symlink_metadata(&plan.path).is_ok_and(|m| m.is_symlink())
        {
            delete.push(plan.path);
        } else {
            plans.push(plan);
        }
    }
    // a link to a file that is cleaned anyway is no block of its own
    let cleaned: Vec<PathBuf> = plans
        .iter()
        .map(|p| &p.path)
        .chain(&delete)
        .filter_map(|p| std::fs::canonicalize(p).ok())
        .collect();
    for p in kept {
        if holds_snippet(p) && !std::fs::canonicalize(p).is_ok_and(|c| cleaned.contains(&c)) {
            notes.push(format!(
                "{}: the sesa instructions stay (not written by `sesa integrate opencode`, or used by another integration)",
                p.display()
            ));
        }
    }
    Ok((plans, delete, notes))
}

/// `sesa integrate opencode`.
pub fn integrate(a: &OpencodeArgs) -> Res<u8> {
    let project = a.project.as_deref();
    let (base, claude_dir, instructions, roots) = if let Some(d) = project {
        if !d.is_dir() {
            return Err(CliError::err(format!("{} is not a directory", d.display())));
        }
        let md = Instruction::pair(d.join("AGENTS.md"), d.join("CLAUDE.md"));
        (d.join(".opencode"), d.join(".claude"), md, vec![d.to_path_buf()])
    } else {
        let dir = user_dir()?;
        let claude = home()?.join(".claude");
        let md = Instruction::pair(dir.join("AGENTS.md"), claude.join("CLAUDE.md"));
        (dir.clone(), claude.clone(), md, vec![dir, claude])
    };
    let plugin_path = base.join("plugins").join("sesa.ts");
    let old_plugin = read_opt(&plugin_path)?;
    if old_plugin.as_deref().is_some_and(|t| !t.starts_with(PLUGIN_MARK)) {
        return Err(CliError::err(format!(
            "{} exists and is not managed by sesa; move it away or remove it",
            plugin_path.display()
        )));
    }
    let mut added = old_plugin.as_deref().map_or_else(Added::new, recorded);
    let config = config_file(&base, project);
    let old = read_opt(&config)?;
    let at = |e: CliError| CliError::err(format!("{}: {}", config.display(), e.msg));
    let bin = hook_binary(project.is_none(), a.remove)?;

    let mut delete = Vec::new();
    let mut plans = Vec::new();
    let mut backup = Vec::new();
    let mut notes = Vec::new();
    let new = if a.remove {
        match &old {
            Some(t) => {
                let new = remove_config(t, &added).map_err(at)?;
                if new.is_none() {
                    delete.push(config.clone());
                }
                new
            }
            None => None,
        }
    } else {
        let (new, n) =
            add_config(old.as_deref(), &bin, project.is_none(), &mut added).map_err(at)?;
        notes = n;
        Some(new)
    };
    if let Some(new) = new {
        plans.push(Plan { path: config.clone(), roots: roots.clone(), old, new });
        backup.push(true);
    }
    let mut snippets = Vec::new();
    if a.remove {
        // an unreadable settings file is no proof of a hook
        let claude_code = plan_hook(claude_dir.join("settings.json"), roots.clone(), &bin, true)
            .is_ok_and(|p| p.changed());
        let (p, d, n) = remove_snippets(&instructions, &roots, &added, claude_code)?;
        snippets = p;
        delete.extend(d);
        notes.extend(n);
    } else {
        snippets.push(install_snippet(&instructions, roots.clone(), &mut added)?);
    }
    if a.remove {
        if old_plugin.is_some() {
            delete.push(plugin_path.clone());
        }
    } else {
        let new = plugin(&bin, &added);
        plans.push(Plan { path: plugin_path, roots: roots.clone(), old: old_plugin, new });
        backup.push(false);
    }
    for snippet in snippets {
        plans.push(snippet);
        backup.push(false);
    }
    let code = report(
        &plans,
        a.dry_run,
        a.remove,
        &backup,
        "written (run `opencode reload` or restart the opencode service)",
    )?;
    for p in delete {
        println!("{}: {}", p.display(), if a.dry_run { "would be deleted" } else { "deleted" });
        if !a.dry_run {
            std::fs::remove_file(&p)?;
        }
    }
    for n in notes {
        println!("note: {n}");
    }
    if project.is_some() && !a.remove {
        println!(
            "note: the `ask` default for shell commands is only set by the user-level `sesa integrate opencode`"
        );
    }
    Ok(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BIN: &str = "/usr/bin/sesa";

    fn add(old: Option<&str>, rule: bool) -> (String, Added) {
        let mut added = Added::new();
        let (new, _) = add_config(old, Path::new(BIN), rule, &mut added).unwrap();
        (new, added)
    }

    fn json_of(text: &str) -> Value {
        parse(text).unwrap().1.get("mcp").map_or(Value::Null, |_| {
            CstRootNode::parse(text, &ParseOptions::default()).unwrap().to_serde_value().unwrap()
        })
    }

    #[test]
    fn new_file_is_complete_idempotent_and_removed() {
        let (new, added) = add(None, true);
        let v = json_of(&new);
        let s = &v["mcp"]["servers"]["sesa"];
        assert_eq!(s["command"], json!([BIN, "mcp", "--agent", "auto"]));
        assert_eq!(s["codemode"], false);
        assert_eq!(s["timeout"]["execution"], EXECUTION_MS);
        assert_eq!(v["permissions"], json!([ask_rule()]));
        let mut again = added.clone();
        let (same, _) = add_config(Some(&new), Path::new(BIN), true, &mut again).unwrap();
        assert_eq!((same, &again), (new.clone(), &added), "idempotent");
        assert_eq!(remove_config(&new, &added).unwrap(), None);
    }

    #[test]
    fn jsonc_comments_and_user_content_survive() {
        let old = r#"{
  // my model
  "model": "x/y",
  "mcp": {"servers": {"other": {"type": "local", "command": ["o"]}}},
  "permissions": [
    {"action": "edit", "resource": "*", "effect": "deny"}, // keep
  ],
}
"#;
        let (new, added) = add(Some(old), true);
        assert!(new.contains("// my model") && new.contains("// keep"), "{new}");
        let v = json_of(&new);
        assert_eq!(v["permissions"][0], ask_rule(), "first, so user rules win");
        assert_eq!(v["permissions"][1]["action"], "edit");
        assert!(v["mcp"]["servers"]["other"].is_object());
        let back = remove_config(&new, &added).unwrap().unwrap();
        assert_eq!(json_of(&back), json_of(old), "{back}");
        assert!(back.contains("// my model") && back.contains("// keep"));
    }

    #[test]
    fn user_shell_rules_and_v1_permissions_are_not_overridden() {
        for old in [
            r#"{"permissions":[{"action":"shell","resource":"*","effect":"allow"}]}"#,
            r#"{"permissions":[{"action":"*","resource":"*","effect":"allow"}]}"#,
            r#"{"permission":{"bash":"allow"}}"#,
        ] {
            let (new, added) = add(Some(old), true);
            assert!(!new.contains("\"ask\""), "{new}");
            assert!(!added.contains("permission"));
        }
        // a narrow user rule is no default: ours goes in front of it
        let (new, _) = add(
            Some(r#"{"permissions":[{"action":"shell","resource":"ls *","effect":"allow"}]}"#),
            true,
        );
        assert_eq!(json_of(&new)["permissions"][0], ask_rule());
        assert!(!add(Some("{}"), false).0.contains("permissions"));
    }

    #[test]
    fn our_entry_is_updated_and_foreign_ones_are_refused() {
        let old = r#"{"mcp":{"servers":{"sesa":{"type":"local","command":["/old/sesa","mcp"],
            "environment":{"A":"b"},"codemode":true,"timeout":{"execution":1000}}}}}"#;
        let v = json_of(&add(Some(old), false).0);
        let s = &v["mcp"]["servers"]["sesa"];
        assert_eq!(s["command"][0], BIN);
        assert_eq!(s["environment"]["A"], "b");
        assert_eq!(s["codemode"], false);
        assert_eq!(s["timeout"]["execution"], EXECUTION_MS);
        let v1 = r#"{"mcp":{"sesa":{"type":"local","command":["sesa","mcp"],"enabled":true}}}"#;
        let v = json_of(&add(Some(v1), false).0);
        assert!(v["mcp"].get("sesa").is_none() && v["mcp"]["servers"]["sesa"].is_object());
        for foreign in [
            r#"{"mcp":{"servers":{"sesa":{"type":"local","command":["other"]}}}}"#,
            r#"{"mcp":{"sesa":{"type":"remote","url":"https://x.invalid"}}}"#,
            r#"{"mcp":[]}"#,
            "[1]",
            "{oops",
        ] {
            let mut added = Added::new();
            assert!(
                add_config(Some(foreign), Path::new(BIN), true, &mut added).is_err(),
                "{foreign}"
            );
        }
        // --remove leaves a foreign entry alone
        let f = r#"{"mcp":{"servers":{"sesa":{"type":"local","command":["other"]}}}}"#;
        assert_eq!(remove_config(f, &Added::new()).unwrap().unwrap(), f);
    }

    #[test]
    fn plugin_records_what_was_added() {
        let added: Added = ["file".to_owned(), "permission".to_owned()].into();
        let p = plugin(Path::new(r"C:\Program Files\sesa\sesa.exe"), &added);
        assert!(p.starts_with(PLUGIN_MARK));
        assert!(p.contains(r#"const SESA = "C:\\Program Files\\sesa\\sesa.exe""#), "{p}");
        assert_eq!(recorded(&p), added);
        assert!(recorded(&plugin(Path::new(BIN), &Added::new())).is_empty());
        assert!(!p.contains("__"));
    }

    #[test]
    fn instruction_file_keeps_the_claude_fallback() {
        let t = tempfile::tempdir().unwrap();
        let (a, c) = (t.path().join("AGENTS.md"), t.path().join("CLAUDE.md"));
        assert_eq!(instruction_file(a.clone(), c.clone()), a);
        std::fs::write(&c, "x").unwrap();
        assert_eq!(instruction_file(a.clone(), c.clone()), c);
        std::fs::write(&a, "y").unwrap();
        assert_eq!(instruction_file(a.clone(), c), a);
    }
}
