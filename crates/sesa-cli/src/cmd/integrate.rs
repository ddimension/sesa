//! `sesa integrate terraform|docker|git|--list` (ADR 0026): set up tools to use sesa.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use crate::cli::{DockerCmd, GitCmd, IntegrateCmd, TerraformArgs};
use crate::ctx::{CliError, Ctx, EXIT_OK, Res};

/// Name of the Terraform provider snippet file.
pub const SNIPPET_FILE: &str = "sesa_vault.tf";
/// First line that marks a file as managed by sesa.
const MARK: &str = "# Managed by `sesa integrate terraform`";
/// Entries `.gitignore` should contain.
const IGNORE: [&str; 2] = [".sesa/", "*.vault-token"];

/// `sesa integrate`.
pub async fn run(ctx: &Ctx, list: bool, cmd: Option<IntegrateCmd>) -> Res<u8> {
    match (list, cmd) {
        (true, _) | (false, None) => {
            list_integrations();
            Ok(EXIT_OK)
        }
        (false, Some(IntegrateCmd::Terraform(a))) => terraform(ctx, &a),
        (false, Some(IntegrateCmd::Docker(a))) => {
            super::docker_cmd::run(ctx, DockerCmd::Setup(a)).await
        }
        (false, Some(IntegrateCmd::Git(a))) => super::git_cmd::run(ctx, GitCmd::Setup(a)),
        (false, Some(IntegrateCmd::GitlabRunner(a))) => super::gitlab_runner::run(ctx, &a).await,
        (false, Some(IntegrateCmd::Devcontainer(a))) => {
            super::container_integrate::devcontainer(ctx, &a)
        }
        (false, Some(IntegrateCmd::Compose(a))) => super::container_integrate::compose(ctx, &a),
        (false, Some(IntegrateCmd::ClaudeCode(a))) => super::agent_setup::claude_code(&a),
        (false, Some(IntegrateCmd::AgentsMd(a))) => super::agent_setup::agents_md(&a),
        (false, Some(IntegrateCmd::Opencode(a))) => super::opencode::integrate(&a),
    }
}

/// Prints the available integrations.
fn list_integrations() {
    println!(
        "terraform   Vault API provider snippet; values via `sesa run --vault -- terraform ...`"
    );
    println!("docker      registry logins through docker-credential-sesa (= `sesa docker setup`)");
    println!("git         git credential helper (= `sesa git setup`)");
    println!(
        "devcontainer   snippet for .devcontainer/devcontainer.json: socket, static sesa binary, SESA_SOCKET (printed, never written)"
    );
    println!(
        "compose        docker compose override snippet for a service (printed, never written)"
    );
    println!(
        "claude-code    PreToolUse hook (denies ssh/scp/sftp/rsync in the Bash tool) in .claude/settings.json and the sesa snippet in CLAUDE.md"
    );
    println!("agents-md      the sesa snippet (use ssh_exec/ssh_copy/list_hosts) in AGENTS.md");
    println!(
        "opencode       opencode v2: sesa MCP server, plugin that denies ssh/scp/sftp/rsync in the shell tool, AGENTS.md snippet"
    );
    println!(
        "gitlab-runner  runner host (docker executor): jobs socket and sesa binary in the job containers, .gitlab-ci.yml snippets"
    );
}

/// The managed Terraform/OpenTofu file. It has no `address`: the provider takes `VAULT_ADDR`
/// (set by `sesa run --vault-tcp`). The provider cannot use `unix://` (verified with
/// `OpenTofu` 1.13.11 and hashicorp/vault 4.8, 5.0, 5.14).
pub fn snippet() -> String {
    format!(
        r#"{MARK} (re-run it to update; do not put secrets here).
# sesa serves a read-only Vault-compatible API on a Unix socket. The vault provider cannot use
# it (`unix://` fails with "non-transport transport"), so run
#   sesa run --vault-tcp -- tofu plan      (or terraform)
# `sesa run` then opens a loopback bridge (127.0.0.1, random port) that lives only while the
# command runs, and sets VAULT_ADDR and VAULT_TOKEN for that command only.
terraform {{
  required_providers {{
    vault = {{
      source  = "hashicorp/vault"
      version = "~> 5.14"
    }}
  }}
}}

provider "vault" {{
  skip_child_token = true # sesa does not create child tokens
}}

# Recommended: an ephemeral resource keeps the value out of the plan and the state
# (OpenTofu >= 1.11 or Terraform >= 1.10). The path is
# sesa/data/<instance>/<account>/<scope>/<item name>. Use the value only where ephemeral
# values are allowed (provider configuration, write-only arguments, provisioner environment).
#
# ephemeral "vault_kv_secret_v2" "example" {{
#   mount = "sesa"
#   name  = "home/alice/personal/my-item"
# }}
#
# Data sources work too, but then the value is stored in the state:
#
# data "vault_kv_secret_v2" "example" {{
#   mount = "sesa"
#   name  = "home/alice/personal/my-item"
# }}
"#
    )
}

/// Lines of `new` that differ from `old`, as a small diff (no external tool).
pub(super) fn diff(old: &str, new: &str) -> String {
    let o: Vec<&str> = old.lines().collect();
    let n: Vec<&str> = new.lines().collect();
    let mut out = String::new();
    for l in &o {
        if !n.contains(l) {
            let _ = writeln!(out, "- {l}");
        }
    }
    for l in &n {
        if !o.contains(l) {
            let _ = writeln!(out, "+ {l}");
        }
    }
    out
}

/// Missing ignore patterns for a `.gitignore` content.
pub fn missing_ignores(content: &str) -> Vec<&'static str> {
    IGNORE.iter().copied().filter(|p| !content.lines().any(|l| l.trim() == *p)).collect()
}

/// Whether `dir` or an ancestor has a `.git`.
fn in_git_repo(dir: &Path) -> bool {
    dir.ancestors().any(|d| d.join(".git").exists())
}

/// `sesa integrate terraform`: writes the provider snippet.
fn terraform(ctx: &Ctx, a: &TerraformArgs) -> Res<u8> {
    let (enabled, sock, relay) = super::vault_cmd::endpoint(ctx)?;
    let want = snippet();
    if a.print {
        print!("{want}");
        return Ok(EXIT_OK);
    }
    if !enabled {
        eprintln!(
            "sesa: warning: the Vault API is not enabled ({}); the snippet is written anyway",
            if relay {
                "relay host: `vault_api = true` in [relay]"
            } else {
                "`enabled = true` in [vault_api]"
            }
        );
    }
    let dir: PathBuf = a.dir.clone();
    if !dir.is_dir() {
        return Err(CliError::err(format!("{} is not a directory", dir.display())));
    }
    let tf = dir.join(SNIPPET_FILE);
    let old = std::fs::read_to_string(&tf).ok();
    if let Some(o) = &old
        && !o.starts_with(MARK)
    {
        return Err(CliError::err(format!(
            "{} exists and is not managed by sesa; move it away or remove it",
            tf.display()
        )));
    }
    let gi = dir.join(".gitignore");
    let gi_old = std::fs::read_to_string(&gi).unwrap_or_default();
    let miss = if in_git_repo(&dir) { missing_ignores(&gi_old) } else { Vec::new() };
    if old.as_deref() == Some(want.as_str()) && miss.is_empty() {
        println!("{} is up to date", tf.display());
        usage(&sock);
        return Ok(EXIT_OK);
    }
    if old.as_deref() != Some(want.as_str()) {
        println!("{}:", tf.display());
        print!("{}", diff(old.as_deref().unwrap_or(""), &want));
    }
    for m in &miss {
        println!("{}: + {m}", gi.display());
    }
    if !a.yes {
        if !ctx.interactive() {
            return Err(CliError::err("not applied (no terminal)")
                .hint("re-run with --yes to apply, or --print to only show the snippet"));
        }
        let ok = dialoguer::Confirm::new()
            .with_prompt("Apply these changes?")
            .default(true)
            .interact()?;
        if !ok {
            println!("nothing changed");
            return Ok(EXIT_OK);
        }
    }
    if old.as_deref() != Some(want.as_str()) {
        std::fs::write(&tf, &want)?;
    }
    if !miss.is_empty() {
        let mut s = gi_old;
        if !s.is_empty() && !s.ends_with('\n') {
            s.push('\n');
        }
        for m in &miss {
            s.push_str(m);
            s.push('\n');
        }
        std::fs::write(&gi, s)?;
    }
    println!("written");
    usage(&sock);
    Ok(EXIT_OK)
}

/// Prints how to use the snippet.
fn usage(sock: &Path) {
    println!(
        "use:   sesa run --vault-tcp -- terraform plan   (or tofu; ephemeral loopback bridge)"
    );
    println!(
        "note:  data sources store the values in the Terraform state; prefer ephemeral resources"
    );
    println!(
        "note:  the vault provider cannot use unix://{}; the bridge forwards 127.0.0.1 to it",
        sock.display()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snippet_has_no_address_and_no_token() {
        let s = snippet();
        assert!(s.starts_with(MARK));
        assert!(!s.contains("address"));
        assert!(s.contains(r#"version = "~> 5.14""#));
        assert!(s.contains("skip_child_token = true"));
        assert!(!s.contains("\n  token"));
    }

    #[test]
    fn ignores_and_diff() {
        assert_eq!(missing_ignores(""), IGNORE.to_vec());
        assert_eq!(missing_ignores(".sesa/\n*.vault-token\n").len(), 0);
        assert_eq!(missing_ignores(".sesa/"), vec!["*.vault-token"]);
        assert_eq!(diff("a\nb\n", "a\nc\n"), "- b\n+ c\n");
        assert_eq!(diff("a\n", "a\n"), "");
    }
}
