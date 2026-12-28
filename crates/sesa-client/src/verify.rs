//! Candidates of `verify_secret` / `sesa verify` (ADR 0019): reading a project file, running an
//! approved command, and extracting one value from structured text. The candidate goes straight
//! to the daemon; errors never contain it.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use sesa_ipc::proto::{SecretValue, VerifySource};
use tokio::io::AsyncReadExt;

use crate::exec::ExecCommand;
use crate::valuefile::{FileBytes, read_project_bytes};
use crate::{CaptureApproval, Client};

/// Largest accepted text candidate (the daemon enforces the same limit).
pub const MAX_CANDIDATE_BYTES: usize = 16 * 1024;
/// Largest file a value is extracted from (`env:`, `json:`, `yaml:`, `regex:`).
pub const MAX_EXTRACT_SOURCE_BYTES: u64 = 256 * 1024;
/// Largest stdout of a candidate command.
pub const MAX_COMMAND_OUTPUT: usize = 256 * 1024;
/// Time a candidate command may run.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(60);

/// How the candidate is taken from the file or command output.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Extract {
    /// The whole text; one trailing newline (`\n` or `\r\n`) is removed.
    #[default]
    Whole,
    /// `KEY=value` line of a dotenv file (`export KEY=...`, single and double quotes).
    Env(String),
    /// JSON pointer (RFC 6901, `/a/b/0`) to a string, number or boolean.
    Json(String),
    /// Dotted path (`a.b.0.c`) into a YAML document; scalars only.
    Yaml(String),
    /// Regular expression with exactly one capture group.
    Regex(String),
}

impl Extract {
    /// Parses `whole`, `env:KEY`, `json:<pointer>`, `yaml:<path>`, `regex:<pattern>`.
    ///
    /// # Errors
    ///
    /// Returns a message for an unknown kind or a missing argument.
    pub fn parse(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.is_empty() || s == "whole" {
            return Ok(Self::Whole);
        }
        let (kind, rest) = s.split_once(':').ok_or_else(bad_extract)?;
        if rest.is_empty() {
            return Err(format!("`{kind}:` needs an argument"));
        }
        match kind {
            "env" => Ok(Self::Env(rest.to_owned())),
            "json" => Ok(Self::Json(rest.to_owned())),
            "yaml" => Ok(Self::Yaml(rest.to_owned())),
            "regex" => Ok(Self::Regex(rest.to_owned())),
            _ => Err(bad_extract()),
        }
    }

    /// No part is extracted.
    #[must_use]
    pub fn is_whole(&self) -> bool {
        *self == Self::Whole
    }

    /// Applies the extraction. The error text never contains the input.
    ///
    /// # Errors
    ///
    /// Returns a message if the part cannot be found.
    pub fn apply(&self, text: &str) -> Result<String, String> {
        let v = match self {
            Self::Whole => trim_newline(text).to_owned(),
            Self::Env(key) => env_value(text, key)?,
            Self::Json(ptr) => {
                let doc: serde_json::Value =
                    serde_json::from_str(text).map_err(|_| "the input is not valid JSON")?;
                scalar(doc.pointer(ptr), "the JSON pointer")?
            }
            Self::Yaml(path) => {
                let doc: serde_json::Value =
                    serde_yaml_ng::from_str(text).map_err(|_| "the input is not valid YAML")?;
                let mut cur = Some(&doc);
                for seg in path.split('.') {
                    cur = cur.and_then(|c| match c {
                        serde_json::Value::Object(m) => m.get(seg),
                        serde_json::Value::Array(a) => {
                            seg.parse::<usize>().ok().and_then(|i| a.get(i))
                        }
                        _ => None,
                    });
                }
                scalar(cur, "the YAML path")?
            }
            Self::Regex(p) => {
                let re = regex::RegexBuilder::new(p)
                    .size_limit(256 * 1024)
                    .nest_limit(32)
                    .build()
                    .map_err(|_| "invalid regular expression")?;
                if re.captures_len() != 2 {
                    return Err("the regular expression needs exactly one capture group".into());
                }
                re.captures(text)
                    .and_then(|c| c.get(1))
                    .map(|m| m.as_str().to_owned())
                    .ok_or("the regular expression does not match")?
            }
        };
        if v.is_empty() {
            return Err("the extracted value is empty".into());
        }
        if v.len() > MAX_CANDIDATE_BYTES {
            return Err(format!("the candidate is too large (limit {MAX_CANDIDATE_BYTES} bytes)"));
        }
        Ok(v)
    }
}

/// Lists the accepted forms.
fn bad_extract() -> String {
    "`extract` must be whole, env:KEY, json:<pointer>, yaml:<path> or regex:<pattern>".into()
}

/// Strips one trailing newline.
fn trim_newline(s: &str) -> &str {
    s.strip_suffix("\r\n").or_else(|| s.strip_suffix('\n')).unwrap_or(s)
}

/// Only scalars can be compared.
fn scalar(v: Option<&serde_json::Value>, what: &str) -> Result<String, String> {
    use serde_json::Value;
    match v {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(Value::Number(n)) => Ok(n.to_string()),
        Some(Value::Bool(b)) => Ok(b.to_string()),
        Some(_) => Err(format!("{what} does not point to a string, number or boolean")),
        None => Err(format!("{what} does not exist")),
    }
}

/// Value of `key` in dotenv text: `KEY=value`, optional `export `, comments and blank lines
/// ignored, `"..."` (escapes `\n`, `\t`, `\"`, `\\`) and `'...'` (literal) quoting; an
/// unquoted value ends at ` #`. The last assignment wins.
fn env_value(text: &str, key: &str) -> Result<String, String> {
    let mut found: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() != key {
            continue;
        }
        found = Some(env_unquote(v.trim()));
    }
    found.ok_or_else(|| "the key does not exist in the file".into())
}

/// Decodes a quoted or unquoted dotenv value.
fn env_unquote(v: &str) -> String {
    if let Some(rest) = v.strip_prefix('"') {
        let mut out = String::new();
        let mut esc = false;
        for c in rest.chars() {
            if esc {
                out.push(match c {
                    'n' => '\n',
                    't' => '\t',
                    'r' => '\r',
                    other => other,
                });
                esc = false;
            } else if c == '\\' {
                esc = true;
            } else if c == '"' {
                return out;
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if let Some(rest) = v.strip_prefix('\'') {
        return rest.split('\'').next().unwrap_or_default().to_owned();
    }
    v.split(" #").next().unwrap_or_default().trim_end().to_owned()
}

/// A candidate ready to send.
pub struct Candidate {
    /// The value to compare.
    pub value: SecretValue,
    /// `value` is the standard base64 of bytes (attachments).
    pub binary: bool,
    /// Where it came from.
    pub source: VerifySource,
}

impl std::fmt::Debug for Candidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Candidate")
            .field("binary", &self.binary)
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}

/// Base64 wire form of file bytes.
fn wire(b: &FileBytes) -> SecretValue {
    b.to_wire_value()
}

/// Text candidate from file contents.
fn text_from(bytes: &[u8], extract: &Extract) -> Result<SecretValue, String> {
    let text = std::str::from_utf8(bytes).map_err(|_| "the input is not valid UTF-8 text")?;
    extract.apply(text).map(SecretValue::new)
}

/// Attachments are compared as a whole.
fn check_attachment_extract(extract: &Extract) -> Result<(), String> {
    if extract.is_whole() {
        Ok(())
    } else {
        Err("`extract` cannot be used with an attachment (the whole file is compared)".into())
    }
}

/// Candidate from a file below the project `root` (same confinement as `value_file`).
/// `attachment`: compare bytes (no extraction).
///
/// # Errors
///
/// Returns a message if the file is unusable or extraction fails.
pub fn from_project_file(
    root: &Path,
    rel: &str,
    extract: &Extract,
    attachment: bool,
) -> Result<Candidate, String> {
    let max = if attachment {
        sesa_core::config::MAX_ATTACHMENT_BYTES_CAP
    } else if extract.is_whole() {
        MAX_CANDIDATE_BYTES as u64 + 2
    } else {
        MAX_EXTRACT_SOURCE_BYTES
    };
    let f = read_project_bytes(root, rel, max)?;
    finish_file(f, extract, attachment)
}

/// Applies the extraction to the bytes read.
#[expect(clippy::needless_pass_by_value, reason = "the bytes can be a secret and are dropped here")]
fn finish_file(f: FileBytes, extract: &Extract, attachment: bool) -> Result<Candidate, String> {
    let source = VerifySource::File { path: f.display_path.clone() };
    if attachment {
        check_attachment_extract(extract)?;
        return Ok(Candidate { value: wire(&f), binary: true, source });
    }
    Ok(Candidate { value: text_from(&f.bytes, extract)?, binary: false, source })
}

/// Candidate from literal text (`literal`, stdin): `whole` trims one trailing newline.
///
/// # Errors
///
/// Returns a message if extraction fails.
pub fn from_text(text: &str, extract: &Extract, source: VerifySource) -> Result<Candidate, String> {
    Ok(Candidate { value: SecretValue::new(extract.apply(text)?), binary: false, source })
}

/// Outcome of preparing a command candidate.
pub enum CommandCandidate {
    /// The candidate can be compared.
    Ready(Candidate),
    /// The command awaits approval.
    Pending {
        /// Request to wait on.
        request_id: sesa_core::ids::RequestId,
    },
    /// The command was refused.
    Denied {
        /// Why it was refused.
        reason: String,
    },
}

impl std::fmt::Debug for CommandCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ready(c) => f.debug_tuple("Ready").field(c).finish(),
            Self::Pending { request_id } => {
                f.debug_struct("Pending").field("request_id", request_id).finish()
            }
            Self::Denied { .. } => f.debug_struct("Denied").finish_non_exhaustive(),
        }
    }
}

/// Runs `command` like a capture-only run (ADR 0009 / P2.7c): the daemon asks the user to
/// approve the command itself (or an `exec` grant covers it), then stdout is the candidate.
/// Nothing is injected into the command and stderr is dropped.
///
/// # Errors
///
/// Returns a message if the command is refused, fails or extraction fails.
#[allow(clippy::too_many_arguments)]
pub async fn from_command(
    client: &Client,
    command: &ExecCommand,
    cwd: Option<PathBuf>,
    reason: &str,
    extract: &Extract,
    attachment: bool,
    wait: bool,
) -> Result<CommandCandidate, String> {
    if attachment {
        check_attachment_extract(extract)?;
    }
    let display = command.display();
    let cwd = cwd.or_else(|| std::env::current_dir().ok());
    let names = vec!["compare candidate (not stored)".to_owned()];
    let approval = if wait {
        client
            .capture_command_blocking(display.clone(), cwd.clone(), names, reason.to_owned())
            .await
    } else {
        client.capture_command(display.clone(), cwd.clone(), names, reason.to_owned(), false).await
    }
    .map_err(|e| e.to_string())?;
    match approval {
        CaptureApproval::Pending { request_id } => {
            return Ok(CommandCandidate::Pending { request_id });
        }
        CaptureApproval::Denied { reason } => return Ok(CommandCandidate::Denied { reason }),
        CaptureApproval::Approved => {}
    }
    let mut cmd = match command {
        ExecCommand::Argv(a) if !a.is_empty() => {
            let mut c = tokio::process::Command::new(&a[0]);
            c.args(&a[1..]);
            c
        }
        ExecCommand::Argv(_) => return Err("empty command".into()),
        ExecCommand::Shell(s) => crate::shell::from_daemon(client).await?.command(s),
    };
    if let Some(d) = &cwd {
        cmd.current_dir(d);
    }
    cmd.env(crate::exec::ENV_RUN_DEPTH, "1")
        .env_remove(crate::ENV_TOKEN)
        .env_remove(crate::ENV_TOKEN_FILE)
        .env_remove(crate::ENV_AGENT)
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let (mut child, _group) = crate::sys::spawn(&mut cmd, true)
        .map_err(|e| format!("cannot start the command: {}", e.kind()))?;
    let mut out = child.stdout.take().ok_or("no stdout")?;
    let read = async {
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; 16 * 1024];
        loop {
            let n = out.read(&mut chunk).await.unwrap_or(0);
            if n == 0 {
                break;
            }
            if buf.len() + n > MAX_COMMAND_OUTPUT {
                return Err("the command output is too large".to_owned());
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let status =
            child.wait().await.map_err(|e| format!("cannot wait for the command: {}", e.kind()))?;
        Ok((buf, status))
    };
    let (buf, status) = tokio::time::timeout(COMMAND_TIMEOUT, read)
        .await
        .map_err(|_| "the command timed out".to_owned())??;
    let buf = zeroize::Zeroizing::new(buf);
    if !status.success() {
        return Err(format!("the command failed (exit code {})", status.code().unwrap_or(-1)));
    }
    let source = VerifySource::Command { command: display };
    if attachment {
        use base64::Engine as _;
        if buf.is_empty() {
            return Err("the command produced no output".into());
        }
        return Ok(CommandCandidate::Ready(Candidate {
            value: SecretValue::new(base64::engine::general_purpose::STANDARD.encode(&*buf)),
            binary: true,
            source,
        }));
    }
    Ok(CommandCandidate::Ready(Candidate {
        value: text_from(&buf, extract)?,
        binary: false,
        source,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(e: &str, text: &str) -> Result<String, String> {
        Extract::parse(e)?.apply(text)
    }

    #[test]
    fn whole_trims_one_newline() {
        assert_eq!(ex("whole", "abc\n").unwrap(), "abc");
        assert_eq!(ex("", "abc\r\n").unwrap(), "abc");
        assert_eq!(ex("whole", "abc\n\n").unwrap(), "abc\n");
        assert_eq!(ex("whole", "abc").unwrap(), "abc");
        assert!(ex("whole", "\n").is_err());
    }

    #[test]
    fn env_modes() {
        let t = "# c\nA=1\nexport B=\"two words\\n\"\nC='lit #x'\nD=plain # comment\nA=3\n";
        assert_eq!(ex("env:A", t).unwrap(), "3");
        assert_eq!(ex("env:B", t).unwrap(), "two words\n");
        assert_eq!(ex("env:C", t).unwrap(), "lit #x");
        assert_eq!(ex("env:D", t).unwrap(), "plain");
        assert!(ex("env:MISSING", t).is_err());
        assert!(ex("env:E", "E=\n").is_err());
    }

    #[test]
    fn json_and_yaml() {
        let j = r#"{"a":{"b":["x",42,true,null]},"s":"v"}"#;
        assert_eq!(ex("json:/s", j).unwrap(), "v");
        assert_eq!(ex("json:/a/b/0", j).unwrap(), "x");
        assert_eq!(ex("json:/a/b/1", j).unwrap(), "42");
        assert_eq!(ex("json:/a/b/2", j).unwrap(), "true");
        assert!(ex("json:/a/b/3", j).is_err());
        assert!(ex("json:/a", j).is_err());
        assert!(ex("json:/zz", j).is_err());
        assert!(ex("json:/s", "not json").is_err());
        let y = "db:\n  user: u\n  pass: \"p w\"\n  ports: [5432, 6432]\n";
        assert_eq!(ex("yaml:db.pass", y).unwrap(), "p w");
        assert_eq!(ex("yaml:db.ports.1", y).unwrap(), "6432");
        assert!(ex("yaml:db", y).is_err());
        assert!(ex("yaml:db.nope", y).is_err());
    }

    #[test]
    fn regex_needs_one_group() {
        assert_eq!(ex("regex:token=(\\w+)", "x token=abc123 y").unwrap(), "abc123");
        assert!(ex("regex:token=\\w+", "token=abc").is_err());
        assert!(ex("regex:(a)(b)", "ab").is_err());
        assert!(ex("regex:(zzz)", "abc").is_err());
        assert!(ex("regex:(", "abc").is_err());
    }

    #[test]
    fn parse_rejects_unknown() {
        assert!(Extract::parse("toml:x").is_err());
        assert!(Extract::parse("env:").is_err());
        assert!(Extract::parse("nonsense").is_err());
    }

    #[test]
    fn errors_never_contain_the_input() {
        let secret = "hunter2-very-secret";
        for e in ["json:/x", "yaml:x", "env:X", "regex:(zzz)", "json:/s"] {
            let err = ex(e, &format!("not matching {secret}")).unwrap_err();
            assert!(!err.contains(secret), "{e}: {err}");
        }
    }

    #[test]
    fn size_limit() {
        let big = "x".repeat(MAX_CANDIDATE_BYTES + 1);
        assert!(ex("whole", &big).is_err());
        assert!(ex("whole", &"x".repeat(MAX_CANDIDATE_BYTES)).is_ok());
    }
}
