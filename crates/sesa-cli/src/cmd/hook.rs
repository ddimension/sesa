//! `sesa hook claude-code-pretooluse` (ADR 0038, X5): a Claude Code `PreToolUse` hook that denies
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
    /// Let the tool call run.
    Allow,
    /// Block it with this reason.
    Deny(String),
}

/// `sesa hook opencode` (ADR 0050): the decision for one shell permission request of opencode
/// v2, asked by the sesa plugin. Input: `{"command": "<command line>", "resources": ["<segment>",
/// ...]}` (either may be missing). Output, always exactly one line:
/// `{"decision":"allow"}` or `{"decision":"deny","reason":"..."}`. **Fails closed**: input that
/// cannot be understood is denied.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the other command handlers")]
pub fn run_opencode() -> Res<u8> {
    let mut input = String::new();
    let decision = match std::io::stdin().take(MAX_INPUT).read_to_string(&mut input) {
        Ok(_) => decide_opencode(&input),
        Err(e) => Decision::Deny(format!("sesa hook cannot read its input ({e})")),
    };
    println!("{}", output_opencode(&decision));
    Ok(EXIT_OK)
}

/// Decides on the input of `sesa hook opencode`: the whole command line and every segment
/// opencode split it into are checked (either alone can hide a program from the other).
pub fn decide_opencode(input: &str) -> Decision {
    let unreadable = || {
        Decision::Deny("sesa cannot check this shell command (unreadable hook input)".to_owned())
    };
    let Ok(v) = serde_json::from_str::<serde_json::Value>(input) else { return unreadable() };
    let command = v.get("command").and_then(|c| c.as_str());
    let resources = v.get("resources").and_then(|r| r.as_array()).into_iter().flatten();
    let parts: Vec<&str> =
        command.into_iter().chain(resources.filter_map(serde_json::Value::as_str)).collect();
    if parts.is_empty() {
        return unreadable();
    }
    parts
        .into_iter()
        .find_map(|c| {
            refused_program(&ExecCommand::Shell(c.to_owned()))
                .map(|p| Decision::Deny(reason(p, "shell")))
        })
        .unwrap_or(Decision::Allow)
}

/// The output line of `sesa hook opencode`.
pub fn output_opencode(d: &Decision) -> String {
    match d {
        Decision::Allow => serde_json::json!({"decision": "allow"}),
        Decision::Deny(r) => serde_json::json!({"decision": "deny", "reason": r}),
    }
    .to_string()
}

/// Largest hook input that is read (a tool input is far smaller).
const MAX_INPUT: u64 = 4 * 1024 * 1024;

/// `sesa hook`: fails open, so a broken hook never blocks the agent.
#[expect(clippy::unnecessary_wraps, reason = "same signature as the other command handlers")]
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

/// The documented `PreToolUse` output for a denial.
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
    let tool = v.get("tool_name").and_then(|t| t.as_str());
    // Claude Code on Windows also has a PowerShell tool
    if tool != Some("Bash") && !(cfg!(windows) && tool == Some("PowerShell")) {
        return Ok(Decision::Allow);
    }
    let Some(command) = v.get("tool_input").and_then(|t| t.get("command")).and_then(|c| c.as_str())
    else {
        return Err("the Bash tool call has no command".to_owned());
    };
    Ok(check_command(command))
}

/// The decision for one Bash command line.
///
/// Everything is looked at, also commands that start with sesa's own tools: shell comments,
/// `$'...'` strings and quoted separators can hide a second command from a simple parser, so
/// there is no allow shortcut (`sesa ssh web1 -- uptime` has no refused program in any command
/// position and passes anyway).
pub fn check_command(command: &str) -> Decision {
    match refused_program(&ExecCommand::Shell(command.to_owned())) {
        Some(p) => Decision::Deny(reason(p, "Bash")),
        None => Decision::Allow,
    }
}

/// Denial text that points the agent to the sesa tool for `program`; `tool` is the name of the
/// agent's shell tool.
fn reason(program: &str, tool: &str) -> String {
    if program == sesa_client::ssh_exec::ENCODED_COMMAND {
        return format!(
            "`powershell -EncodedCommand` (`-e`, `-enc`) must not be run in the {tool} tool: the command cannot be checked. Pass it as plain text."
        );
    }
    if program == "ssh-su" {
        return format!(
            "`ssh` with a remote `su` or `sudo` must not be run in the {tool} tool, and a command that must run as another user must not be built by hand. \
Use the ssh_su_exec tool (CLI: `sesa ssh --su <user> <host> -- <command>`): the user approves the su user and the command, the su password comes from the vault and you never handle it. sudo is not supported."
        );
    }
    let what = if program == "rsync" {
        "`rsync` to or from a remote host".to_owned()
    } else {
        format!("`{program}`")
    };
    format!(
        "{what} must not be run in the {tool} tool. Use sesa instead: the ssh_exec tool for remote commands, \
the ssh_copy tool for file transfers and list_hosts to see the known hosts (CLI equivalents: `sesa ssh [options] <host> -- <command>`, \
`sesa scp SRC DST`, `sesa hosts`). sesa picks the login from the vault, the user approves the command and you never handle keys or passwords."
    )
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
    fn hand_built_su_over_ssh_is_denied_with_a_pointer_to_ssh_su_exec() {
        let why = |c: &str| match decide(&bash(c)) {
            Ok(Decision::Deny(r)) => r,
            other => panic!("{c}: {other:?}"),
        };
        for c in
            ["ssh web1 'sudo systemctl restart x'", "ssh web1 su - postgres", "ssh -t web1 sudo -i"]
        {
            let r = why(c);
            assert!(r.contains("ssh_su_exec") && r.contains("sudo is not supported"), "{c}: {r}");
        }
        // a plain ssh (also one that mentions su) points at ssh_exec
        for c in ["ssh web1 'grep su /etc/passwd'", "ssh web1 uptime"] {
            let r = why(c);
            assert!(r.contains("ssh_exec") && !r.contains("ssh_su_exec"), "{c}: {r}");
        }
        // local sudo / su are none of the hook's business
        assert!(!denied("sudo systemctl restart nginx"));
        assert!(!denied("su -c id root"));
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
            "for h in a b; do ssh $h id; done",
            "if true; then ssh web1 id; fi",
            "sudo -u root ssh web1",
            "env -u X ssh web1",
            "nice -n 5 ssh web1",
            "echo web1 | xargs ssh",
            "xargs -n 1 ssh",
            "eval ssh web1 id",
            "watch ssh web1 id",
            "while true; do scp a web1:/; done",
        ] {
            assert!(denied(c), "{c}");
        }
    }

    /// The hook sees the whole Bash command line: every program of the ssh family behind the
    /// usual wrappers, shells, separators and spellings is denied with a pointer to the right
    /// sesa tool. (The full matrix lives next to `refused_program` in sesa-client.)
    #[test]
    fn deny_matrix() {
        let forms = [
            "{p} web1",
            "/usr/bin/{p} web1",
            "\\{p} web1",
            "'{p}' web1",
            "$'{p}' web1",
            "cd /tmp && {p} web1",
            "true; {p} web1",
            "true\n{p} web1",
            "echo x | {p} web1",
            "echo $({p} web1)",
            "echo `{p} web1`",
            "( {p} web1 )",
            "{ {p} web1; }",
            "env -i PATH=/bin {p} web1",
            "timeout -k 5 30 {p} web1",
            "nice -n 5 nohup setsid {p} web1",
            "stdbuf -oL {p} web1",
            "xargs -n1 {p}",
            "sudo -u root {p} web1",
            "sh -c '{p} web1'",
            "bash -lc \"{p} web1\"",
            "bash -ec '{p} web1'",
            "ionice -c 3 sh -c '{p} web1'",
            "script -qec '{p} web1' /dev/null",
            "flock /tmp/l -c '{p} web1'",
            "chroot / {p} web1",
            "unbuffer {p} web1",
            "expect -c 'set timeout 5; spawn {p} web1'",
            "eval '{p} web1'",
            "find . -name x -exec {p} {} web1: \\;",
            "for h in a b; do {p} $h; done",
            "sh <<EOF\n{p} web1\nEOF",
            "sesa hosts; {p} web1",
        ];
        let mut wrong = Vec::new();
        for (p, tool) in [
            ("ssh", "ssh_exec"),
            ("scp", "ssh_copy"),
            ("sftp", "ssh_copy"),
            ("sshpass", "ssh_exec"),
        ] {
            for f in forms {
                let c = f.replace("{p}", p);
                match decide(&bash(&c)) {
                    Ok(Decision::Deny(r)) if r.contains(tool) && r.contains(&format!("`{p}`")) => {}
                    other => wrong.push(format!("{c} => {other:?}")),
                }
            }
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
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
        // comments and dollar-quote strings must not hide a second command (H1)
        assert!(denied("sesa hosts # '\nssh web2 id #'"));
        assert!(denied("sesa ssh web1 -- $'\\''; ssh web2 id #'"));
        assert!(denied("sesa hosts # \"\nscp a web2:/ #\""));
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
    fn opencode_checks_command_and_segments() {
        let d = |v: serde_json::Value| decide_opencode(&v.to_string());
        for c in [
            "ssh web1 uptime",
            "env ssh web1",
            "bash -c \"ssh web1 id\"",
            "/usr/bin/ssh web1",
            "true && scp a web1:/",
            "sftp web1",
            "sshpass -e ssh web1",
            "rsync -a x web1:/",
        ] {
            let r = d(serde_json::json!({"command": c, "resources": ["true"]}));
            assert!(matches!(&r, Decision::Deny(w) if w.contains("the shell tool")), "{c}: {r:?}");
        }
        // a segment alone is enough (opencode splits compound commands)
        assert!(matches!(
            d(serde_json::json!({"command": "true", "resources": ["ssh web1 id"]})),
            Decision::Deny(_)
        ));
        assert!(matches!(d(serde_json::json!({"resources": ["ssh web1"]})), Decision::Deny(_)));
        assert_eq!(
            d(serde_json::json!({"command": "git status", "resources": ["git status"]})),
            Decision::Allow
        );
        // fails closed
        for bad in ["", "not json", "{}", r#"{"command":1}"#] {
            assert!(matches!(decide_opencode(bad), Decision::Deny(_)), "{bad}");
        }
        assert_eq!(output_opencode(&Decision::Allow), r#"{"decision":"allow"}"#);
        let v: serde_json::Value =
            serde_json::from_str(&output_opencode(&Decision::Deny("x".into()))).unwrap();
        assert_eq!((v["decision"].as_str(), v["reason"].as_str()), (Some("deny"), Some("x")));
    }

    #[test]
    fn output_is_the_documented_shape() {
        let Ok(Decision::Deny(r)) = decide(&bash("ssh web1 id")) else { panic!() };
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
