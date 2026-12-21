//! `sesa hook claude-code-pretooluse` (ADR 0038, X5): a Claude Code PreToolUse hook that denies
//! `ssh`, `scp`, `sftp`, `sshpass` and `rsync` over ssh in the Bash tool and points the agent
//! at `ssh_exec` / `ssh_copy` / `list_hosts`.
//!
//! No daemon connection, no network, no configuration: it reads the hook JSON from stdin and
//! writes a decision to stdout. It never blocks on its own problems: unreadable input or an
//! unknown tool is allowed (with a short note on stderr). The hook is opt-in; removing it from
//! the Claude Code settings (`sesa integrate claude-code --remove`) disables it. It is defense
//! in depth: an agent can still reach a host by other means (a script it writes and runs, another
//! tool), which the hook does not see.

use std::io::Read;

use sesa_client::exec::ExecCommand;
use sesa_client::ssh_exec::refused_program;

use crate::ctx::{EXIT_OK, Res};

/// What the hook decides for one tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny(String),
}

/// Largest hook input that is read (a tool input is far smaller).
const MAX_INPUT: u64 = 4 * 1024 * 1024;

pub fn run() -> Res<u8> {
    let mut input = String::new();
    if let Err(e) = std::io::stdin().take(MAX_INPUT).read_to_string(&mut input) {
        eprintln!("sesa hook: cannot read the hook input ({e}); allowing");
        return Ok(EXIT_OK);
    }
    match decide(&input) {
        Ok(Decision::Allow) => {}
        Ok(Decision::Deny(reason)) => println!("{}", output(&reason)),
        Err(note) => eprintln!("sesa hook: {note}; allowing"),
    }
    Ok(EXIT_OK)
}

/// The documented PreToolUse output for a denial.
pub fn output(reason: &str) -> String {
    serde_json::json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    })
    .to_string()
}

/// Decides on the hook JSON. `Err` is a note for stderr: the input could not be understood and
/// the call is allowed.
pub fn decide(input: &str) -> Result<Decision, String> {
    let v: serde_json::Value =
        serde_json::from_str(input).map_err(|_| "the hook input is not JSON".to_owned())?;
    if v.get("tool_name").and_then(|t| t.as_str()) != Some("Bash") {
        return Ok(Decision::Allow);
    }
    let Some(command) = v
        .get("tool_input")
        .and_then(|t| t.get("command"))
        .and_then(|c| c.as_str())
    else {
        return Err("the Bash tool call has no command".to_owned());
    };
    Ok(check_command(command))
}

/// The decision for one Bash command line.
pub fn check_command(command: &str) -> Decision {
    if is_sesa_ssh(command) {
        return Decision::Allow;
    }
    match refused_program(&ExecCommand::Shell(command.to_owned())) {
        Some(p) => Decision::Deny(reason(p)),
        None => Decision::Allow,
    }
}

fn reason(program: &str) -> String {
    let what = if program == "rsync" {
        "`rsync` to or from a remote host".to_owned()
    } else {
        format!("`{program}`")
    };
    format!(
        "{what} must not be run in the Bash tool. Use sesa instead: the ssh_exec tool for remote commands, \
the ssh_copy tool for file transfers and list_hosts to see the known hosts (CLI equivalents: `sesa ssh [options] <host> -- <command>`, \
`sesa scp SRC DST`, `sesa hosts`). sesa picks the login from the vault, the user approves the command and you never handle keys or passwords."
    )
}

/// True for a command that runs sesa's own ssh tools (`sesa ssh|scp|hosts ...`, optionally
/// after environment assignments) and has nothing else in it: no unquoted `;`, `&`, `|`,
/// newline, backtick or `$(`. Those commands are the sanctioned path and may mention `ssh` in
/// quoted arguments.
fn is_sesa_ssh(command: &str) -> bool {
    let mut words = command.split_whitespace().skip_while(|w| {
        w.split_once('=').is_some_and(|(n, _)| {
            !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
    });
    let (Some(bin), Some(sub)) = (words.next(), words.next()) else {
        return false;
    };
    let bin = bin.rsplit('/').next().unwrap_or(bin);
    bin == "sesa" && matches!(sub, "ssh" | "scp" | "hosts") && !has_unquoted_control(command)
}

fn has_unquoted_control(s: &str) -> bool {
    let mut quote: Option<char> = None;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if q == '"' && c == '\\' {
                    chars.next();
                } else if q == '"' && (c == '`' || (c == '$' && chars.peek() == Some(&'('))) {
                    return true;
                }
            }
            None => match c {
                '\'' | '"' => quote = Some(c),
                '\\' => {
                    chars.next();
                }
                ';' | '&' | '|' | '\n' | '`' | '<' | '>' => return true,
                '$' if chars.peek() == Some(&'(') => return true,
                _ => {}
            },
        }
    }
    quote.is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bash(c: &str) -> String {
        serde_json::json!({"tool_name": "Bash", "tool_input": {"command": c}, "cwd": "/x"})
            .to_string()
    }

    fn denied(c: &str) -> bool {
        matches!(decide(&bash(c)), Ok(Decision::Deny(_)))
    }

    #[test]
    fn denies_ssh_family() {
        for c in [
            "ssh web1 uptime",
            "scp a web1:/tmp/",
            "sftp web1",
            "sshpass -e ssh web1 ls",
            "rsync -a ./x web1:/srv/",
            "rsync -e ssh a b",
            "cd /tmp && ssh web1 id",
            "echo hi | ssh web1 cat",
            "FOO=1 /usr/bin/ssh web1",
            "sh -c 'ssh web1 id'",
            "sudo ssh web1",
            "timeout 5 ssh web1 id",
        ] {
            assert!(denied(c), "{c}");
        }
    }

    #[test]
    fn allows_the_rest() {
        for c in [
            "ls -la",
            "git status",
            "rsync -a src/ dst/",
            "grep ssh README.md",
            "cat ~/.ssh/config",
            "echo ssh",
            "ssh-keygen -l -f key.pub",
        ] {
            assert!(!denied(c), "{c}");
        }
    }

    #[test]
    fn sesa_own_tools_are_the_sanctioned_path() {
        for c in [
            "sesa ssh web1 -- uptime",
            "sesa ssh web1 -- 'ssh-keygen -l; ls'",
            "/home/u/bin/sesa scp ./a web1:/tmp/a",
            "sesa hosts list",
            "SESA_AGENT=x sesa ssh web1 -- id",
        ] {
            assert!(!denied(c), "{c}");
        }
        // anything chained after a sesa call is still looked at
        assert!(denied("sesa ssh web1 -- id; ssh web2 id"));
        assert!(denied("sesa hosts && scp a web1:/"));
        assert!(denied("sesa ssh web1 -- id | ssh web2 cat"));
    }

    #[test]
    fn other_tools_and_odd_input_are_allowed() {
        assert_eq!(
            decide(r#"{"tool_name":"Read","tool_input":{"file_path":"/x"}}"#),
            Ok(Decision::Allow)
        );
        assert_eq!(decide(r#"{"tool_input":{}}"#), Ok(Decision::Allow));
        assert!(decide("not json").is_err());
        assert!(decide(r#"{"tool_name":"Bash","tool_input":{}}"#).is_err());
        assert!(decide("").is_err());
    }

    #[test]
    fn output_is_the_documented_shape() {
        let Ok(Decision::Deny(r)) = decide(&bash("ssh web1 id")) else {
            panic!()
        };
        let v: serde_json::Value = serde_json::from_str(&output(&r)).unwrap();
        let h = &v["hookSpecificOutput"];
        assert_eq!(h["hookEventName"], "PreToolUse");
        assert_eq!(h["permissionDecision"], "deny");
        let reason = h["permissionDecisionReason"].as_str().unwrap();
        assert!(
            reason.contains("ssh_exec")
                && reason.contains("ssh_copy")
                && reason.contains("list_hosts")
        );
    }
}
