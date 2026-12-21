//! `ssh_exec` / `sesa ssh` (ADR 0038, package X1): remote commands through the system `ssh`.
//!
//! The command is approved as the string `ssh <host> <command>` (with `-p PORT` / `user@` in
//! front of the host only when given), reusing the access machinery of [`crate::exec`]: grants,
//! output modes, masking and durations behave as for `run_with_secrets`. This module builds the
//! `ssh` argv (the agent can pass no ssh option), resolves the destination with `ssh -G`,
//! announces the key to the daemon (a vault key is offered through a one-shot ssh-agent socket
//! served by `sesad`, the private key never leaves it) and delivers granted secret values to the
//! remote command over ssh's stdin (never in argv or environment on either side).
//!
//! Remote requirements for secrets: a POSIX `sh` and `base64 -d` (coreutils or busybox).

use std::path::{Path, PathBuf};
use std::time::Instant;

use base64::Engine as _;
use zeroize::Zeroizing;

use crate::exec::{ExecCommand, ExecError, ExecResult, ExecSpec, run_with_secrets, shell_quote};
use crate::{CaptureApproval, Client};

/// Longest accepted remote command (the daemon accepts the whole approved string up to 8 KiB).
pub const MAX_COMMAND: usize = 7000;

/// Where to connect and with which key.
#[derive(Debug, Clone, Default)]
pub struct SshTarget {
    pub host: String,
    pub user: Option<String>,
    pub port: Option<u16>,
    /// SSH-key item of the vault; `None`: the caller's own ssh-agent (`[ssh_exec] local_agent`).
    pub key: Option<String>,
}

/// Destination as `ssh -G` resolves it (display and audit only).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Destination {
    pub hostname: Option<String>,
    pub port: Option<u16>,
    pub user: Option<String>,
}

/// How `ssh` authenticates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// A vault key through the one-shot agent socket; `public_key_file` holds its public key so
    /// that ssh offers exactly that key from the agent.
    Vault {
        socket: PathBuf,
        public_key_file: PathBuf,
    },
    /// The caller's own ssh-agent (`SSH_AUTH_SOCK`).
    LocalAgent,
}

/// What runs locally: the ssh argv up to and including the destination, plus the agent's
/// remote command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshPlan {
    pub prefix: Vec<String>,
    pub command: String,
}

fn bad_word(s: &str) -> bool {
    s.is_empty() || s.starts_with('-') || s.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Splits `user@host` and validates host and user: no leading `-`, no whitespace or control
/// characters, no further `@`.
pub fn normalize_target(t: &SshTarget) -> Result<SshTarget, String> {
    let mut out = t.clone();
    out.host = t.host.trim().to_owned();
    if let Some((u, h)) = out.host.clone().rsplit_once('@') {
        if out.user.is_some() {
            return Err("give the user either as `user@host` or as `user`, not both".into());
        }
        out.user = Some(u.to_owned());
        out.host = h.to_owned();
    }
    if bad_word(&out.host) || out.host.contains('@') {
        return Err(
            "invalid host: it must not be empty, start with `-` or contain whitespace or control characters"
                .into(),
        );
    }
    if let Some(u) = &out.user
        && (bad_word(u) || u.contains('@'))
    {
        return Err(
            "invalid user: it must not be empty, start with `-` or contain whitespace or control characters"
                .into(),
        );
    }
    if out.port == Some(0) {
        return Err("invalid port".into());
    }
    out.key = out
        .key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty())
        .map(str::to_owned);
    Ok(out)
}

/// The command string that is approved and bound by grants: `ssh [-p PORT] [user@]host command`.
pub fn approved_command(t: &SshTarget, command: &str) -> String {
    let mut s = String::from("ssh ");
    if let Some(p) = t.port {
        s.push_str(&format!("-p {p} "));
    }
    if let Some(u) = &t.user {
        s.push_str(u);
        s.push('@');
    }
    s.push_str(&t.host);
    s.push(' ');
    s.push_str(command);
    s
}

/// Checks the remote command.
pub fn validate_command(command: &str) -> Result<(), String> {
    if command.trim().is_empty() {
        return Err("the command must not be empty".into());
    }
    if command.contains('\0') {
        return Err("the command must not contain NUL".into());
    }
    if command.len() > MAX_COMMAND {
        return Err(format!("the command is longer than {MAX_COMMAND} bytes"));
    }
    Ok(())
}

/// The ssh argv up to the destination. Pure: no option comes from the agent.
pub fn build_prefix(t: &SshTarget, identity: &Identity) -> Result<Vec<String>, String> {
    let t = normalize_target(t)?;
    let mut a: Vec<String> = vec!["ssh".into(), "-T".into()];
    for o in [
        "BatchMode=yes",
        "ControlMaster=no",
        "ControlPath=none",
        "ForwardAgent=no",
        "ForwardX11=no",
        "ClearAllForwardings=yes",
        "PermitLocalCommand=no",
        "StrictHostKeyChecking=yes",
    ] {
        a.push("-o".into());
        a.push(o.into());
    }
    if let Some(p) = t.port {
        a.push("-p".into());
        a.push(p.to_string());
    }
    if let Some(u) = &t.user {
        a.push("-l".into());
        a.push(u.clone());
    }
    if let Identity::Vault {
        socket,
        public_key_file,
    } = identity
    {
        for o in [
            "IdentitiesOnly=yes".to_owned(),
            format!("IdentityAgent={}", socket.display()),
            format!("IdentityFile={}", public_key_file.display()),
        ] {
            if o.contains(char::is_whitespace) {
                return Err("the one-shot agent path contains whitespace".into());
            }
            a.push("-o".into());
            a.push(o);
        }
    }
    a.push("--".into());
    a.push(t.host);
    Ok(a)
}

/// True for a valid environment variable name (`[A-Z_][A-Z0-9_]*`).
pub fn valid_env_name(n: &str) -> bool {
    let mut c = n.chars();
    c.next().is_some_and(|f| f.is_ascii_uppercase() || f == '_')
        && c.all(|x| x.is_ascii_uppercase() || x.is_ascii_digit() || x == '_')
}

/// Remote bootstrap: reads `NAME=<base64>` lines from stdin until a line `.`, exports them and
/// runs `$1` with `sh -c` and stdin from /dev/null. POSIX sh; needs `base64 -d`. Values are
/// decoded with a sentinel so that trailing newlines survive.
const BOOTSTRAP: &str = r#"while IFS= read -r l; do
[ "$l" = . ] && break
n=${l%%=*}
b=${l#*=}
case $n in ""|[0-9]*|*[!A-Za-z0-9_]*) echo "sesa: invalid variable name" >&2; exit 125;; esac
v=$(printf %s "$b" | base64 -d && printf x) || exit 125
v=${v%x}
eval "$n=\$v; export $n"
done
exec sh -c "$1" sesa-ssh </dev/null"#;

/// Stdin payload of the remote bootstrap (zeroized on drop).
pub type Payload = Zeroizing<Vec<u8>>;

/// The remote command line and the stdin payload for `env` values. Without values the agent's
/// command is passed as it is (the remote login shell runs it).
pub fn remote_command(
    command: &str,
    env: &[(String, String)],
) -> Result<(String, Option<Payload>), String> {
    if env.is_empty() {
        return Ok((command.to_owned(), None));
    }
    let mut payload = Zeroizing::new(Vec::new());
    for (n, v) in env {
        if !valid_env_name(n) {
            return Err(format!("`{n}` is not a valid environment variable name"));
        }
        payload.extend_from_slice(n.as_bytes());
        payload.push(b'=');
        payload.extend_from_slice(
            base64::engine::general_purpose::STANDARD
                .encode(v.as_bytes())
                .as_bytes(),
        );
        payload.push(b'\n');
    }
    payload.extend_from_slice(b".\n");
    Ok((
        format!(
            "sh -c {} sesa-ssh {}",
            shell_quote(BOOTSTRAP),
            shell_quote(command)
        ),
        Some(payload),
    ))
}

impl SshPlan {
    /// Full argv and stdin payload for the granted values.
    pub fn build(
        &self,
        env: &[(String, String)],
    ) -> Result<(Vec<String>, Option<Payload>), String> {
        let (remote, payload) = remote_command(&self.command, env)?;
        let mut argv = self.prefix.clone();
        argv.push(remote);
        Ok((argv, payload))
    }
}

/// Parses the output of `ssh -G`.
pub fn parse_ssh_g(out: &str) -> Destination {
    let mut d = Destination::default();
    for l in out.lines() {
        let Some((k, v)) = l.split_once(' ') else {
            continue;
        };
        let v = v.trim();
        match k {
            "hostname" if d.hostname.is_none() => d.hostname = Some(v.to_owned()),
            "port" if d.port.is_none() => d.port = v.parse().ok(),
            "user" if d.user.is_none() => d.user = Some(v.to_owned()),
            _ => {}
        }
    }
    d
}

/// Resolves the destination with `ssh -G` (nothing is connected).
pub async fn resolve_destination(t: &SshTarget) -> Result<Destination, String> {
    let mut c = tokio::process::Command::new("ssh");
    c.arg("-G");
    if let Some(p) = t.port {
        c.arg("-p").arg(p.to_string());
    }
    if let Some(u) = &t.user {
        c.arg("-l").arg(u);
    }
    c.arg("--").arg(&t.host);
    c.stdin(std::process::Stdio::null());
    let out = c
        .output()
        .await
        .map_err(|e| format!("cannot run `ssh -G` (is OpenSSH installed?): {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "ssh cannot resolve `{}`: {}",
            t.host,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(parse_ssh_g(&String::from_utf8_lossy(&out.stdout)))
}

// ---------------------------------------------------------------- enforcement

/// Programs `run_with_secrets` refuses while `[ssh_exec] refuse_in_run` is on. `sshpass` (and
/// the `ssh` it starts) stays allowed until password logins arrive in `ssh_exec` (X3): it is the
/// only way to log in with a vault password today (`sshpass -e`; `-p` is refused separately).
const REFUSED: &[&str] = &["ssh", "scp", "sftp"];

/// The refused program (`ssh`, `scp`, `sftp`) a command runs, looking at the first
/// word of every command segment (after environment assignments and the prefixes `exec`,
/// `command`, `nohup`, `timeout N`, `env`, `sudo`) and into `sh -c '...'` strings.
pub fn refused_program(command: &ExecCommand) -> Option<&'static str> {
    match command {
        ExecCommand::Argv(a) => scan_words(a, 0).or_else(|| {
            a.iter()
                .filter(|w| w.contains(char::is_whitespace))
                .find_map(|w| scan_string(w, 0))
        }),
        ExecCommand::Shell(s) => scan_string(s, 0),
    }
}

fn scan_string(s: &str, depth: u8) -> Option<&'static str> {
    if depth > 3 {
        return None;
    }
    for seg in s.split(|c: char| ";|&()\n`".contains(c)) {
        let words: Vec<String> = seg
            .split_whitespace()
            .map(|w| w.trim_matches(['\'', '"', '{', '}']).to_owned())
            .filter(|w| !w.is_empty())
            .collect();
        if let Some(p) = scan_words(&words, depth) {
            return Some(p);
        }
        // `sh -c '...'` and friends: look into words that hold a whole command line.
        if let Some(i) = words
            .iter()
            .position(|w| matches!(w.as_str(), "-c" | "-lc" | "-ic"))
            && i > 0
        {
            let rest = seg
                .split_once(words[i].as_str())
                .map_or("", |(_, r)| r)
                .trim()
                .trim_matches(['\'', '"']);
            if let Some(p) = scan_string(rest, depth + 1) {
                return Some(p);
            }
        }
    }
    None
}

fn scan_words(words: &[String], _depth: u8) -> Option<&'static str> {
    let mut i = 0;
    while let Some(w) = words.get(i) {
        let base = w.rsplit('/').next().unwrap_or(w);
        let is_assign = w.split_once('=').is_some_and(|(n, _)| {
            !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        });
        if is_assign {
            i += 1;
            continue;
        }
        match base {
            "exec" | "command" | "nohup" | "env" | "sudo" | "nice" | "time" | "stdbuf" => {
                i += 1;
                // options of the wrapper
                while words.get(i).is_some_and(|x| x.starts_with('-')) {
                    i += 1;
                }
                continue;
            }
            "timeout" => {
                i += 1;
                while let Some(o) = words.get(i).filter(|x| x.starts_with('-')) {
                    i += if matches!(o.as_str(), "-s" | "-k" | "--signal" | "--kill-after") {
                        2
                    } else {
                        1
                    };
                }
                // the duration
                i += 1;
                continue;
            }
            // password logins: allowed until X3 (see REFUSED)
            "sshpass" => return None,
            _ => {}
        }
        return REFUSED.iter().copied().find(|p| *p == base);
    }
    None
}

/// Message of the refusal in `run_with_secrets` / `sesa run`.
pub fn refusal_message(program: &str) -> String {
    format!(
        "`{program}` is not run through run_with_secrets: use the ssh_exec tool (CLI: `sesa ssh [options] <host> -- <command>`); \
it approves the remote command as `ssh <host> <command>`, picks the key (vault or local ssh-agent), keeps ssh options out of the agent's hands and passes secrets for the remote command safely. \
(The user can allow it again with [ssh_exec] refuse_in_run = false.)"
    )
}

// ---------------------------------------------------------------- run

/// Temporary directory (0700) removed on drop.
struct PrivDir(PathBuf);

impl PrivDir {
    fn create() -> std::io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let base = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_dir())
            .unwrap_or_else(std::env::temp_dir);
        let name = format!("sesa-ssh-{}", uuid::Uuid::new_v4().simple());
        let p = base.join(name);
        std::fs::DirBuilder::new().mode(0o700).create(&p)?;
        Ok(Self(p))
    }
}

impl Drop for PrivDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn has_secret_inputs(spec: &ExecSpec) -> bool {
    spec.item.is_some()
        || spec.grant.is_some()
        || !spec.parts.is_empty()
        || !spec.mapping.trim().is_empty()
        || spec.hint.is_some()
}

/// Runs `command` on `target` through `ssh`. `spec` carries the secret inputs (`item` +
/// `mapping`, `grant`, `parts`, item-less targets), the reason, the timeout, the output
/// handling (`capture`, `mask`, `max_output`) and `wait`; its `command` is replaced.
pub async fn ssh_exec(
    client: &Client,
    mut spec: ExecSpec,
    target: SshTarget,
    command: String,
) -> Result<ExecResult, ExecError> {
    let usage = |m: String| ExecError::Usage(m);
    let target = normalize_target(&target).map_err(usage)?;
    validate_command(&command).map_err(usage)?;
    if !spec.render.is_empty() || !spec.file_targets.is_empty() {
        return Err(usage(
            "ssh_exec does not support files or templates yet".into(),
        ));
    }
    if !spec.capture_secrets.is_empty() || spec.pty {
        return Err(usage("ssh_exec does not support capture or --pty".into()));
    }
    let settings = client.ssh_exec_settings();
    if target.key.is_none() && !settings.local_agent {
        return Err(usage(
            "no vault key was given (`key`) and the local ssh-agent is not allowed ([ssh_exec] local_agent = false)"
                .into(),
        ));
    }
    let dest = resolve_destination(&target).await.map_err(usage)?;
    let approved = approved_command(&target, &command);
    let started = Instant::now();
    // Announce the key BEFORE the approval so that the approver sees it.
    let agent = client
        .ssh_exec_open(
            target.key.clone(),
            approved.clone(),
            dest.hostname.clone(),
            dest.port,
            dest.user.clone(),
        )
        .await
        .map_err(|e| match e {
            crate::Error::Server {
                code:
                    sesa_ipc::proto::ErrorCode::Unsupported
                    | sesa_ipc::proto::ErrorCode::NotFound
                    | sesa_ipc::proto::ErrorCode::Ambiguous,
                message,
            } => ExecError::Usage(message),
            e => ExecError::Client(e),
        })?;
    // with a vault key the daemon binds the key into the approved string
    let approved = agent.command.clone().unwrap_or(approved);
    let result = run_announced(client, &mut spec, &target, &command, &approved, &agent).await;
    let key_label = agent
        .fingerprint
        .clone()
        .unwrap_or_else(|| "local-agent".to_owned());
    let _ = client.ssh_exec_close(agent.id.clone()).await;
    if let Ok(ExecResult::Ran(o)) = &result {
        let _ = client
            .ssh_exec_done(
                approved,
                dest.hostname,
                dest.port,
                dest.user,
                key_label,
                o.exit_code,
                u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            )
            .await;
    }
    result
}

async fn run_announced(
    client: &Client,
    spec: &mut ExecSpec,
    target: &SshTarget,
    command: &str,
    approved: &str,
    agent: &crate::SshExecAgent,
) -> Result<ExecResult, ExecError> {
    let dir = PrivDir::create()?;
    let identity = match (&agent.socket, &agent.public_key) {
        (Some(sock), Some(pk)) => {
            let f: &Path = &dir.0;
            let file = f.join("key.pub");
            std::fs::write(&file, format!("{}\n", pk.trim()))?;
            Identity::Vault {
                socket: sock.clone(),
                public_key_file: file,
            }
        }
        _ => Identity::LocalAgent,
    };
    let prefix = build_prefix(target, &identity).map_err(ExecError::Usage)?;
    spec.command = ExecCommand::Shell(approved.to_owned());
    spec.ssh = Some(SshPlan {
        prefix,
        command: command.to_owned(),
    });
    if has_secret_inputs(spec) {
        return run_with_secrets(client, spec.clone()).await;
    }
    // No secret: the user still approves the command itself.
    let cwd = match &spec.cwd {
        Some(c) => Some(c.clone()),
        None => std::env::current_dir().ok(),
    };
    let approval = if spec.wait {
        client
            .capture_command_blocking(approved.to_owned(), cwd, Vec::new(), spec.reason.clone())
            .await?
    } else {
        client
            .capture_command(
                approved.to_owned(),
                cwd,
                Vec::new(),
                spec.reason.clone(),
                false,
            )
            .await?
    };
    match approval {
        CaptureApproval::Pending { request_id } => Ok(ExecResult::Pending { request_id }),
        CaptureApproval::Denied { reason } => Ok(ExecResult::Denied { reason }),
        CaptureApproval::Approved => crate::exec::run_approved(spec.clone()).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(host: &str) -> SshTarget {
        SshTarget {
            host: host.into(),
            ..Default::default()
        }
    }

    #[test]
    fn validation_rejects_option_like_and_odd_values() {
        for bad in [
            "",
            "-oProxyCommand=x",
            "a b",
            "a\tb",
            "a\nb",
            "x\u{7}y",
            "a@b@c",
        ] {
            assert!(normalize_target(&t(bad)).is_err(), "{bad:?}");
        }
        let mut u = t("web1");
        u.user = Some("-l".into());
        assert!(normalize_target(&u).is_err());
        u.user = Some("a b".into());
        assert!(normalize_target(&u).is_err());
        let mut both = t("root@web1");
        both.user = Some("x".into());
        assert!(normalize_target(&both).is_err());
        let mut p = t("web1");
        p.port = Some(0);
        assert!(normalize_target(&p).is_err());
        let n = normalize_target(&t("root@web1.example.org")).unwrap();
        assert_eq!(
            (n.host.as_str(), n.user.as_deref()),
            ("web1.example.org", Some("root"))
        );
        assert!(normalize_target(&t("[::1]")).is_ok());
    }

    #[test]
    fn command_validation() {
        assert!(validate_command("uptime").is_ok());
        assert!(validate_command("  ").is_err());
        assert!(validate_command("a\0b").is_err());
        assert!(validate_command(&"x".repeat(MAX_COMMAND + 1)).is_err());
    }

    #[test]
    fn approved_command_binding() {
        let mut x = t("web1");
        assert_eq!(
            approved_command(&x, "systemctl status nginx"),
            "ssh web1 systemctl status nginx"
        );
        x.user = Some("root".into());
        x.port = Some(2222);
        assert_eq!(
            approved_command(&x, "uptime"),
            "ssh -p 2222 root@web1 uptime"
        );
    }

    #[test]
    fn prefix_for_the_local_agent() {
        let mut x = t("web1");
        x.user = Some("deploy".into());
        x.port = Some(2200);
        let a = build_prefix(&x, &Identity::LocalAgent).unwrap();
        assert_eq!(a[0], "ssh");
        assert!(a.contains(&"-T".to_owned()));
        for o in [
            "BatchMode=yes",
            "ControlMaster=no",
            "ControlPath=none",
            "ForwardAgent=no",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "StrictHostKeyChecking=yes",
        ] {
            let i = a
                .iter()
                .position(|w| w == o)
                .unwrap_or_else(|| panic!("{o}"));
            assert_eq!(a[i - 1], "-o");
        }
        assert!(!a.iter().any(|w| w.starts_with("IdentityAgent")));
        let i = a.iter().position(|w| w == "-p").unwrap();
        assert_eq!(a[i + 1], "2200");
        let i = a.iter().position(|w| w == "-l").unwrap();
        assert_eq!(a[i + 1], "deploy");
        // `--` directly before the destination, which is last
        assert_eq!(&a[a.len() - 2..], ["--", "web1"]);
    }

    #[test]
    fn prefix_for_a_vault_key() {
        let a = build_prefix(
            &t("web1"),
            &Identity::Vault {
                socket: "/run/user/1/sesa/x-1.sock".into(),
                public_key_file: "/run/user/1/sesa-ssh-1/key.pub".into(),
            },
        )
        .unwrap();
        for o in [
            "IdentitiesOnly=yes",
            "IdentityAgent=/run/user/1/sesa/x-1.sock",
            "IdentityFile=/run/user/1/sesa-ssh-1/key.pub",
        ] {
            assert!(a.iter().any(|w| w == o), "{o}");
        }
        assert_eq!(&a[a.len() - 2..], ["--", "web1"]);
        // the destination can never be taken for an option
        assert!(build_prefix(&t("-oProxyCommand=x"), &Identity::LocalAgent).is_err());
    }

    #[test]
    fn env_names() {
        for ok in ["A", "_X", "DB_PASS1"] {
            assert!(valid_env_name(ok), "{ok}");
        }
        for bad in ["", "1A", "a", "A-B", "A B", "A=B", "A\n"] {
            assert!(!valid_env_name(bad), "{bad:?}");
        }
        assert!(remote_command("x", &[("bad name".into(), "v".into())]).is_err());
    }

    #[test]
    fn no_values_pass_the_command_through() {
        let (c, p) = remote_command("systemctl status nginx", &[]).unwrap();
        assert_eq!(c, "systemctl status nginx");
        assert!(p.is_none());
    }

    #[test]
    fn values_only_in_the_payload() {
        let (c, p) = remote_command("echo hi", &[("TOKEN".into(), "s3cr3t-value".into())]).unwrap();
        assert!(!c.contains("s3cr3t-value"));
        assert!(c.starts_with("sh -c "));
        let p = p.unwrap();
        let text = String::from_utf8(p.to_vec()).unwrap();
        assert!(text.starts_with("TOKEN="));
        assert!(!text.contains("s3cr3t-value"));
        assert!(text.ends_with("\n.\n"));
    }

    /// Runs the remote command locally with `sh` (stands in for ssh + the remote shell).
    fn simulate(command: &str, env: &[(&str, &str)]) -> (String, i32) {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let env: Vec<(String, String)> = env
            .iter()
            .map(|(a, b)| ((*a).into(), (*b).into()))
            .collect();
        let (remote, payload) = remote_command(command, &env).unwrap();
        let mut ch = Command::new("sh")
            .arg("-c")
            .arg(&remote)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        {
            let mut si = ch.stdin.take().unwrap();
            if let Some(p) = payload {
                let _ = si.write_all(&p);
            }
        }
        let o = ch.wait_with_output().unwrap();
        (
            String::from_utf8_lossy(&o.stdout).into_owned(),
            o.status.code().unwrap_or(-1),
        )
    }

    #[test]
    fn bootstrap_delivers_awkward_values() {
        let values = [
            ("PLAIN", "abc123"),
            ("QUOTES", "it's \"quoted\" `x` $(id)"),
            ("DOLLAR", "$HOME ${PATH} $$"),
            ("BACKSL", "a\\nb\\\\c\\"),
            ("NEWLINES", "line1\nline2\n\n"),
            ("TRAIL", "ends with newline\n"),
            ("EMPTY", ""),
            ("GLOB", "* ?[a]"),
            ("UNICODE", "pässwörd-日本"),
            ("_US", "x=y=z"),
        ];
        for (n, v) in values {
            let (out, code) = simulate(&format!("printf %s \"${n}\""), &[(n, v)]);
            assert_eq!(code, 0, "{n}");
            assert_eq!(out, v, "{n}");
        }
        // several values at once, and the command gets /dev/null as stdin
        let (out, code) = simulate(
            "printf '%s|%s|' \"$A\" \"$B\"; cat | wc -c",
            &[("A", "one"), ("B", "two words")],
        );
        assert_eq!(code, 0);
        assert!(out.starts_with("one|two words|"), "{out}");
        assert_eq!(out.rsplit('|').next().unwrap().trim(), "0");
        // the exit code of the command is the exit code of the bootstrap
        assert_eq!(simulate("exit 7", &[("A", "x")]).1, 7);
    }

    #[test]
    fn ssh_g_parsing() {
        let d = parse_ssh_g(
            "host web1\nuser deploy\nhostname web1.example.org\nport 2200\nidentityfile ~/.ssh/id\n",
        );
        assert_eq!(d.hostname.as_deref(), Some("web1.example.org"));
        assert_eq!(d.port, Some(2200));
        assert_eq!(d.user.as_deref(), Some("deploy"));
    }

    fn refused(s: &str) -> Option<&'static str> {
        refused_program(&ExecCommand::Shell(s.to_owned()))
    }

    #[test]
    fn enforcement_detection() {
        for (c, p) in [
            ("ssh web1 uptime", "ssh"),
            ("/usr/bin/ssh web1", "ssh"),
            ("scp a b:c", "scp"),
            ("sftp host", "sftp"),
            ("FOO=1 BAR=2 ssh host", "ssh"),
            ("exec ssh host", "ssh"),
            ("nohup ssh host &", "ssh"),
            ("timeout 5 ssh host", "ssh"),
            ("timeout -s KILL 5 ssh host", "ssh"),
            ("env A=b ssh host", "ssh"),
            ("command ssh host", "ssh"),
            ("echo hi; ssh host", "ssh"),
            ("cd /x && scp a b:", "scp"),
            ("bash -c 'ssh host id'", "ssh"),
            ("sshpass -e ssh h; scp a b:", "scp"),
        ] {
            assert_eq!(refused(c), Some(p), "{c}");
        }
        for c in [
            "git push",
            "echo ssh",
            "cat ssh.txt",
            "make sshd-config",
            "git -c core.sshCommand=ssh fetch",
            "docker run alpine true",
            "ssh-keygen -l -f x",
            "ls | grep ssh",
            // password logins stay possible until X3
            "sshpass -e ssh host uptime",
            "sh -c \"sshpass -e ssh h\"",
            "SSHPASS_X=1 sshpass -e scp a h:b",
        ] {
            assert_eq!(refused(c), None, "{c}");
        }
        assert_eq!(
            refused_program(&ExecCommand::Argv(vec!["ssh".into(), "h".into()])),
            Some("ssh")
        );
        assert_eq!(
            refused_program(&ExecCommand::Argv(vec![
                "sh".into(),
                "-c".into(),
                "scp a b:c".into()
            ])),
            Some("scp")
        );
        assert!(refusal_message("ssh").contains("ssh_exec"));
    }
}
