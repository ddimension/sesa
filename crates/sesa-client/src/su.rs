//! `ssh_su_exec` / `sesa ssh --su` (ADR 0038, package S1): the su half of an ssh run.
//!
//! The remote command is `su - USER -c '...'`. `su` reads the password from its controlling
//! terminal, so the ssh client runs with `-tt` (a remote pseudo terminal even though its own
//! stdin is a pipe). sesa watches the merged output for su's password prompt, writes the su
//! user's vault password to ssh's stdin exactly once and hides the prompt from the result:
//!
//! - **marker.** The command inside su first prints a one-line marker (`SESA-SU-READY-<nonce>`);
//!   a password prompt is only answered BEFORE that line, so output of the command itself (which
//!   could print `Password:`) never receives the password. The marker line is removed.
//! - **once.** One answer per run. A second prompt before the marker means su rejected the
//!   password: the run is stopped with a clear error instead of waiting at a prompt.
//! - **no password item.** A prompt without a vault password stops the run with a clear
//!   message (su from root or `pam_wheel trust` never prompts and works without an item).
//! - **masking.** The password is part of the masker (the remote tty does not echo it, but
//!   nothing relies on that); `\r\n` of the pseudo terminal becomes `\n`.
//!
//! - **chains.** `--su root --su postgres` nests the su calls ([`remote_command_chain`]). The
//!   shell of every step but the last prints its own marker line ([`step_marker`]) before it
//!   starts the next `su`, so sesa knows whose prompt it sees: a prompt is answered with the
//!   password of the step it belongs to, in chain order, at most once per step; a second
//!   prompt of the same step stops the run. All marker lines are removed.
//!
//! The password never appears in argv, environment, files or logs. This module is pure apart
//! from [`drive`], which moves bytes between ssh's pipes.

use sesa_ipc::proto::SuStepResult;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

use crate::exec::shell_quote;

/// Prefix of the line that ends the password phase.
pub const MARKER_PREFIX: &str = "SESA-SU-READY-";

/// Words that mark a prompt as a password prompt (lower case), a small set of locales of `su`
/// (English, German, French, Spanish, Portuguese, Dutch, Swedish, Polish, Russian, Chinese,
/// Japanese). The prompt line must also END with `:` (or the full-width `：`).
const PROMPT_WORDS: &[&str] = &[
    "password",
    "passwort",
    "mot de passe",
    "contraseña",
    "senha",
    "wachtwoord",
    "lösenord",
    "hasło",
    "пароль",
    "密码",
    "パスワード",
];

/// A fresh random marker line.
#[must_use]
pub fn new_marker() -> String {
    format!("{MARKER_PREFIX}{}", uuid::Uuid::new_v4().simple())
}

/// A user name usable after `--su` (the same rules as an ssh user, plus: no quote or shell
/// metacharacters, because it also becomes an argument of `su` on the remote host).
///
/// # Errors
///
/// Returns a message for a name with other characters.
pub fn validate_su_user(u: &str) -> Result<(), String> {
    let ok = !u.is_empty()
        && u.len() <= 64
        && !u.starts_with('-')
        && u.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '+'));
    if ok {
        Ok(())
    } else {
        Err("invalid su_user: use letters, digits, `.`, `_`, `-` and `+`, not starting with `-`"
            .into())
    }
}

/// The line the shell of step `step` (0 = the first su user) prints before it starts the next
/// `su` of a chain; `marker` is the line of the last step.
#[must_use]
pub fn step_marker(marker: &str, step: usize) -> String {
    format!("{marker}-STEP-{step}")
}

/// Absolute paths tried for `su` on the remote host (never a `PATH` lookup, so a function,
/// alias or wrapper `su` of the ssh account is not run).
pub const SU_PATHS: &[&str] = &["/bin/su", "/usr/bin/su"];

/// The remote command line: `/bin/sh -c '<find su>' sesa-su USER 'sh -c ...'`. The remote login
/// shell of the ssh user parses only this (POSIX quoting, as for `ssh_exec`); `/bin/sh` runs
/// the first existing `/bin/su` or `/usr/bin/su` through `/usr/bin/env -i PATH=/usr/bin:/bin`
/// (when `env` exists) and su's target shell only runs `sh -c`.
#[must_use]
pub fn remote_command(su_user: &str, command: &str, marker: &str) -> String {
    remote_command_with(SU_PATHS, su_user, command, marker)
}

/// [`remote_command`] with other `su` candidates (tests).
#[must_use]
pub fn remote_command_with(
    su_paths: &[&str],
    su_user: &str,
    command: &str,
    marker: &str,
) -> String {
    remote_command_chain_with(su_paths, &[su_user], command, marker)
}

/// The remote command line of a chain of su steps (`users` in order, the command runs as the
/// last one): every step is the launcher of [`remote_command`], nested. The shell of step `k`
/// prints [`step_marker`]`(marker, k)` and then starts the launcher of step `k + 1`; the last
/// one prints `marker` and runs the command. One user gives exactly [`remote_command`].
///
/// Quoting a launcher inside a launcher would multiply every quote by 16 per step (a four
/// step chain would not fit into a command line), so in a chain the next thing a shell runs
/// (the command, or the launcher of the next step) travels as the format string of `printf`
/// with octal escapes ([`printf_encode`]): it has no quote characters, and every step adds
/// only a few bytes per special character. The marker of a chain is printed with `echo`, so
/// it must be a plain word (as [`new_marker`] makes it).
#[must_use]
pub fn remote_command_chain(users: &[&str], command: &str, marker: &str) -> String {
    remote_command_chain_with(SU_PATHS, users, command, marker)
}

/// [`remote_command_chain`] with other `su` candidates (tests).
#[must_use]
pub fn remote_command_chain_with(
    su_paths: &[&str],
    users: &[&str],
    command: &str,
    marker: &str,
) -> String {
    if let [user] = users {
        // a single su: marker, then the command
        let inner =
            format!("printf '%s\\n' {}; exec sh -c {}", shell_quote(marker), shell_quote(command));
        return launcher(su_paths, user, &inner);
    }
    // A chain, built from the last step outwards. What the shell of every user runs is its
    // marker line and then the next thing, carried as a printf format: this text has no
    // single quote, so the two layers of quoting around it add nothing.
    let mut next = format!("sh -c {}", shell_quote(command));
    for (k, user) in users.iter().enumerate().rev() {
        let line = if k + 1 == users.len() { marker.to_owned() } else { step_marker(marker, k) };
        let inner = format!(
            "echo {line}; eval \"$(printf \"{}\")\"",
            printf_encode(&format!("exec {next}"))
        );
        next = launcher(su_paths, user, &inner);
    }
    next
}

/// Longest remote command line of an su run in bytes: one argument of a process holds at most
/// 128 KiB on Linux, and the line is one argument of the remote login shell.
pub const MAX_REMOTE_COMMAND: usize = 96 * 1024;

/// `text` as a `printf` format string inside double quotes: letters, digits, spaces and a few
/// plain punctuation characters stay, every other byte becomes a three-digit octal escape. The
/// result has no quote, `$`, backquote or `%`, and its only backslashes start an escape.
fn printf_encode(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(text.len() * 2);
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b' ' | b'/' | b'_' | b'.' | b'-' | b'=' | b':')
        {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "\\{b:03o}");
        }
    }
    out
}

/// `/bin/sh -c '<find su>' sesa-su USER 'sh -c <inner>'`: one su step.
fn launcher(su_paths: &[&str], su_user: &str, inner: &str) -> String {
    let arg = format!("sh -c {}", shell_quote(inner));
    let script = format!(
        "for s in {}; do [ -x \"$s\" ] || continue; \
if [ -x /usr/bin/env ]; then exec /usr/bin/env -i PATH=/usr/bin:/bin \"$s\" - \"$1\" -c \"$2\"; fi; \
exec \"$s\" - \"$1\" -c \"$2\"; done; echo 'sesa: su was not found in /bin or /usr/bin' >&2; exit 127",
        su_paths.join(" ")
    );
    format!(
        "/bin/sh -c {} sesa-su {} {}",
        shell_quote(&script),
        shell_quote(su_user),
        shell_quote(&arg)
    )
}

/// True when the unfinished last line of the output (`tail`) is a password prompt of su.
#[must_use]
pub fn is_password_prompt(tail: &[u8]) -> bool {
    if tail.is_empty() || tail.len() > 160 || tail.contains(&b'\n') {
        return false;
    }
    let text = String::from_utf8_lossy(tail);
    let t = text.trim_end_matches([' ', '\u{a0}', '\t']);
    if !(t.ends_with(':') || t.ends_with('：')) {
        return false;
    }
    let lower = t.to_lowercase();
    PROMPT_WORDS.iter().any(|w| lower.contains(w))
}

/// Why a run was stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// su asked for a password and the vault has none for the su user.
    NoPassword,
    /// su asked again after the password was typed: it was not accepted.
    Rejected,
}

impl Failure {
    /// Text for the user.
    #[must_use]
    pub fn message(self, su_user: &str) -> String {
        match self {
            Self::NoPassword => format!(
                "su asked for a password, but sesa has no login item for the user `{su_user}` on this host (a login item with the URI `ssh://<host>` and the user name `{su_user}`). Add one, or run as a user that does not need a password for su."
            ),
            Self::Rejected => format!(
                "su did not accept the password of the login item for `{su_user}` (it asked again). Check the item's password; sesa tries once and stops."
            ),
        }
    }
}

/// What one chunk of output does.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Step {
    /// Output to pass on (before masking).
    pub emit: Vec<u8>,
    /// Write the password and a newline to ssh's stdin now.
    pub send_password: bool,
    /// The su step (0 = the first) that `send_password` or `fail` is about.
    pub step: usize,
    /// Stop the run.
    pub fail: Option<Failure>,
}

/// The output filter (pure state machine, see the module documentation).
#[derive(Debug)]
pub struct Filter {
    /// Line that ends the password phase.
    marker: Vec<u8>,
    /// The line that ends the password phase of every step before the last, in order
    /// ([`step_marker`]); empty for a single su.
    steps: Vec<Vec<u8>>,
    /// Whether a password is available for each step after the first.
    tail_answers: Vec<bool>,
    /// The su step whose prompt can come now (0 = the first).
    cur: usize,
    /// The marker was seen.
    ready: bool,
    /// The password is typed only once.
    password_sent: bool,
    /// The last byte of the previous chunk was `\r` (maybe half of `\r\n`).
    cr: bool,
    /// The unfinished line before the marker.
    line: Vec<u8>,
}

impl Filter {
    /// Filter waiting for `marker`.
    #[must_use]
    pub fn new(marker: &str) -> Self {
        Self::chain(marker, &[])
    }

    /// Filter for a chain of su steps: `tail_answers` says for every step after the first
    /// whether a password is available for it (the first step's answer comes with
    /// [`Filter::feed`]).
    #[must_use]
    pub fn chain(marker: &str, tail_answers: &[bool]) -> Self {
        Self {
            marker: marker.as_bytes().to_vec(),
            steps: (0..tail_answers.len()).map(|k| step_marker(marker, k).into_bytes()).collect(),
            tail_answers: tail_answers.to_vec(),
            cur: 0,
            ready: false,
            password_sent: false,
            cr: false,
            line: Vec::new(),
        }
    }

    /// True once the marker line was seen (the command runs; no password is answered any more).
    #[must_use]
    pub const fn ready(&self) -> bool {
        self.ready
    }

    /// Turns `\r\n` from the pty into `\n`, also across chunks.
    fn normalize(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &b in data {
            if self.cr {
                self.cr = false;
                if b != b'\n' {
                    out.push(b'\r');
                }
            }
            if b == b'\r' {
                self.cr = true;
            } else {
                out.push(b);
            }
        }
        out
    }

    /// Takes the next chunk of the merged remote output. `can_answer`: a password is available
    /// for the first su step.
    pub fn feed(&mut self, data: &[u8], can_answer: bool) -> Step {
        let norm = self.normalize(data);
        let mut step = Step::default();
        if self.ready {
            step.emit = norm;
            return step;
        }
        self.line.extend_from_slice(&norm);
        while let Some(i) = self.line.iter().position(|b| *b == b'\n') {
            let l: Vec<u8> = self.line.drain(..=i).collect();
            let text = &l[..l.len() - 1];
            // the marker may follow leftovers of the terminal on its line (a control sequence, a
            // remainder of the prompt): everything from the marker on is removed
            if text.ends_with(self.marker.as_slice()) {
                self.ready = true;
                let before = &text[..text.len() - self.marker.len()];
                if !before.iter().all(u8::is_ascii_whitespace) {
                    step.emit.extend_from_slice(before);
                    step.emit.push(b'\n');
                }
                step.emit.append(&mut self.line);
                return step;
            }
            // a chain: the shell of this step is up and starts the next su
            if let Some(m) = self.steps.get(self.cur)
                && text.ends_with(m.as_slice())
            {
                let before = &text[..text.len() - m.len()];
                if !before.iter().all(u8::is_ascii_whitespace) {
                    step.emit.extend_from_slice(before);
                    step.emit.push(b'\n');
                }
                self.cur += 1;
                self.password_sent = false;
                continue;
            }
            // the empty line su leaves after a hidden password is not output
            if self.password_sent && text.is_empty() {
                continue;
            }
            step.emit.extend_from_slice(&l);
        }
        if is_password_prompt(&self.line) {
            self.line.clear();
            step.step = self.cur;
            let can_answer = match self.cur {
                0 => can_answer,
                k => self.tail_answers.get(k - 1).copied().unwrap_or(false),
            };
            if self.password_sent {
                step.fail = Some(Failure::Rejected);
            } else if can_answer {
                self.password_sent = true;
                step.send_password = true;
            } else {
                step.fail = Some(Failure::NoPassword);
            }
        } else if self.line.len() > 512 {
            // a long unfinished line is not a prompt: do not hold it back
            step.emit.append(&mut self.line);
        }
        step
    }

    /// How many su steps went on past their prompt: to the next `su`, or to the command.
    #[must_use]
    pub const fn passed(&self) -> usize {
        if self.ready { self.steps.len() + 1 } else { self.cur }
    }

    /// End of the output: whatever is held back.
    pub fn finish(&mut self) -> Vec<u8> {
        let mut out = std::mem::take(&mut self.line);
        if self.cr {
            self.cr = false;
            out.push(b'\r');
        }
        out
    }
}

/// What [`drive`] reports.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Driven {
    /// Why the run was stopped.
    pub failure: Option<Failure>,
    /// A password was written (each at most once).
    pub password_sent: bool,
    /// The su step (0 = the first) that `failure` is about.
    pub step: usize,
    /// The steps whose password was typed.
    pub typed: Vec<usize>,
    /// How many steps went on past their prompt ([`Filter::passed`]).
    pub passed: usize,
}

impl Driven {
    /// What happened at each of `steps` su steps. `su_exit`: ssh ran to its end and reports a
    /// failing status of the remote side (not a connection error, timeout or signal).
    #[must_use]
    pub fn step_results(&self, steps: usize, su_exit: bool) -> Vec<SuStepResult> {
        (0..steps)
            .map(|k| {
                if !self.typed.contains(&k) {
                    SuStepResult::Unused
                } else if self.passed > k {
                    SuStepResult::Accepted
                } else if (self.failure == Some(Failure::Rejected) && self.step == k)
                    || (self.failure.is_none() && su_exit)
                {
                    SuStepResult::Rejected
                } else {
                    SuStepResult::Unused
                }
            })
            .collect()
    }
}

/// Moves the merged output of ssh through the [`Filter`] into `sink`, answers the password
/// prompt on `stdin`, sends one ^D after the marker (the command gets no input) and calls `stop` when the run has to end early. `stdin` stays open until
/// the output ends (closing it earlier would send EOF to the remote terminal). Ends with the
/// output; `sink` is shut down.
///
/// # Errors
///
/// Fails if reading the output or writing to the sink fails.
pub async fn drive<R, W, I>(
    out: R,
    stdin: I,
    sink: W,
    marker: &str,
    password: Option<&str>,
    stop: impl Fn(),
) -> std::io::Result<Driven>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    I: AsyncWrite + Unpin,
{
    drive_chain(out, stdin, sink, marker, &[password], stop).await
}

/// [`drive`] for a chain of su steps: `passwords` has one entry per step, in chain order
/// (`None`: that step must not ask). Each password is typed only into the prompt of its own
/// step, at most once.
///
/// # Errors
///
/// Fails if reading the output or writing to the sink fails.
#[expect(clippy::similar_names, reason = "names follow the domain terms")]
pub async fn drive_chain<R, W, I>(
    mut out: R,
    mut stdin: I,
    mut sink: W,
    marker: &str,
    passwords: &[Option<&str>],
    stop: impl Fn(),
) -> std::io::Result<Driven>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    I: AsyncWrite + Unpin,
{
    let tail: Vec<bool> = passwords.iter().skip(1).map(Option::is_some).collect();
    let first = passwords.first().copied().flatten();
    let mut filter = Filter::chain(marker, &tail);
    let mut buf = vec![0u8; 16 * 1024];
    let mut driven = Driven::default();
    let mut eot_sent = false;
    loop {
        let n = out.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        let step = filter.feed(&buf[..n], first.is_some());
        if filter.ready() && !eot_sent {
            // The pty is the command's stdin and nothing is ever typed into it: one ^D (EOT)
            // gives a command that reads stdin an end of file instead of a hang.
            eot_sent = true;
            let _ = stdin.write_all(&[0x04]).await;
            let _ = stdin.flush().await;
        }
        if !step.emit.is_empty() {
            sink.write_all(&step.emit).await?;
        }
        if step.send_password
            && let Some(pw) = passwords.get(step.step).copied().flatten()
        {
            let mut line = Zeroizing::new(Vec::with_capacity(pw.len() + 1));
            line.extend_from_slice(pw.as_bytes());
            line.push(b'\n');
            driven.password_sent = true;
            driven.typed.push(step.step);
            // a broken pipe (ssh ended) is reported by the exit code
            let _ = stdin.write_all(&line).await;
            let _ = stdin.flush().await;
        }
        if let Some(f) = step.fail {
            driven.failure = Some(f);
            driven.step = step.step;
            stop();
            break;
        }
    }
    driven.passed = filter.passed();
    if driven.failure.is_none() {
        let rest = filter.finish();
        if !rest.is_empty() {
            sink.write_all(&rest).await?;
        }
    }
    sink.shutdown().await?;
    // keep draining after an early stop so the child is never blocked on a full pipe
    if driven.failure.is_some() {
        while out.read(&mut buf).await? != 0 {}
    }
    drop(stdin);
    Ok(driven)
}

#[cfg(test)]
mod tests {
    use super::*;

    const M: &str = "SESA-SU-READY-0123";

    fn run(chunks: &[&[u8]], can_answer: bool) -> (Vec<u8>, usize, Option<Failure>, Filter) {
        let mut f = Filter::new(M);
        let mut out = Vec::new();
        let mut sent = 0;
        let mut fail = None;
        for c in chunks {
            let s = f.feed(c, can_answer);
            out.extend(s.emit);
            if s.send_password {
                sent += 1;
            }
            fail = fail.or(s.fail);
        }
        (out, sent, fail, f)
    }

    #[test]
    fn step_results_tell_accepted_rejected_and_unused_apart() {
        use SuStepResult::{Accepted, Rejected, Unused};
        let d = |typed: &[usize], passed, failure, step| Driven {
            password_sent: !typed.is_empty(),
            typed: typed.to_vec(),
            passed,
            failure,
            step,
        };
        // step 0 went on, step 1 was asked again
        let r = d(&[0, 1], 1, Some(Failure::Rejected), 1).step_results(2, false);
        assert_eq!(r, [Accepted, Rejected]);
        // su ended on its own with a failure before the command
        assert_eq!(d(&[0], 0, None, 0).step_results(1, true), [Rejected]);
        // connection error or timeout: no verdict; never typed: nothing to say
        assert_eq!(d(&[0], 0, None, 0).step_results(1, false), [Unused]);
        assert_eq!(d(&[], 1, None, 0).step_results(1, true), [Unused]);
        assert_eq!(d(&[], 0, Some(Failure::NoPassword), 0).step_results(1, false), [Unused]);
    }

    #[test]
    fn prompts_in_several_locales_are_recognised() {
        for p in [
            "Password:",
            "Password: ",
            "password:",
            "Passwort:",
            "Mot de passe :",
            "Contraseña:",
            "Senha:",
            "Wachtwoord:",
            "Lösenord:",
            "Hasło:",
            "Пароль:",
            "密码：",
            "パスワード:",
            "Password for root: ",
        ] {
            assert!(is_password_prompt(p.as_bytes()), "{p}");
        }
        for p in [
            "",
            "Password",
            "Welcome back",
            "user: ",
            "Your password has expired.",
            "Enter code:",
            "line one\nPassword:",
        ] {
            assert!(!is_password_prompt(p.as_bytes()), "{p:?}");
        }
        assert!(!is_password_prompt(&[b'a'; 200]));
    }

    #[test]
    fn the_password_is_answered_once_and_the_prompt_is_hidden() {
        let (out, sent, fail, f) =
            run(&[b"banner\r\nPass", b"word: ", b"\r\nSESA-SU-READY-0123\r\nhello\r\nworld"], true);
        assert_eq!(sent, 1);
        assert_eq!(fail, None);
        assert!(f.ready());
        // banner line kept, prompt and marker gone, the blank line after the hidden password
        // dropped, CRLF normalised
        assert_eq!(String::from_utf8(out).unwrap(), "banner\nhello\nworld");
    }

    #[test]
    fn the_command_cannot_get_the_password_by_printing_a_prompt() {
        // no prompt before the marker (su from root): output after the marker is never answered
        let (out, sent, fail, _) = run(&[b"SESA-SU-READY-0123\nPassword: "], true);
        assert_eq!((sent, fail), (0, None));
        assert_eq!(out, b"Password: ");
        // same when the marker and the prompt are split over chunks
        let (_, sent, fail, _) = run(&[b"SESA-SU-RE", b"ADY-0123\n", b"Password: "], true);
        assert_eq!((sent, fail), (0, None));
        // a second prompt after the marker is plain output as well
        let (_, sent, _, _) = run(&[b"Password: ", b"SESA-SU-READY-0123\n", b"Password: "], true);
        assert_eq!(sent, 1);
    }

    #[test]
    fn no_password_item_fails_clearly_and_a_second_prompt_means_rejected() {
        let (_, sent, fail, _) = run(&[b"Password: "], false);
        assert_eq!((sent, fail), (0, Some(Failure::NoPassword)));
        let (_, sent, fail, _) = run(&[b"Password: ", b"\r\nPassword: "], true);
        assert_eq!((sent, fail), (1, Some(Failure::Rejected)));
        assert!(Failure::NoPassword.message("root").contains("`root`"));
        assert!(Failure::Rejected.message("root").contains("asked again"));
    }

    #[test]
    fn a_non_prompt_partial_line_is_kept_until_the_end() {
        let (out, _, _, mut f) = run(&[b"su: warning"], true);
        assert_eq!(out, [] as [u8; 0]);
        assert_eq!(f.finish(), b"su: warning");
        // a pending CR is flushed
        let mut f = Filter::new(M);
        let s = f.feed(b"x\r", true);
        assert_eq!(s.emit, [] as [u8; 0]);
        assert_eq!(f.finish(), b"x\r");
    }

    #[test]
    fn a_failed_su_keeps_its_error_lines() {
        let (out, sent, fail, _) =
            run(&[b"Password: ", b"\r\nsu: Authentication failure\r\n"], true);
        assert_eq!((sent, fail), (1, None));
        assert_eq!(String::from_utf8(out).unwrap(), "su: Authentication failure\n");
    }

    // Unix only: runs the command through a real `sh` and a fake `su`.
    #[cfg(unix)]
    #[test]
    fn the_remote_command_quotes_every_layer() {
        let dir = std::env::temp_dir().join(format!("sesa-su-quote-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let fake = dir.join("su").display().to_string();
        let c = remote_command_with(
            &["/nonexistent/su", &fake],
            "root",
            "echo 'a b'; echo \"$((1+2))\" 'x y'",
            "SESA-SU-READY-x",
        );
        let real = remote_command("root", "id", "M");
        assert!(real.contains("/bin/su /usr/bin/su"));
        assert!(c.starts_with("/bin/sh -c "), "{c}");
        assert!(!c.starts_with("su ") && !c.contains(" su - "), "no PATH lookup of su: {c}");
        // run through a real sh with a fake `su` that evaluates its -c argument
        let su = dir.join("su");
        std::fs::write(&su, "#!/bin/sh\nshift 3\nexec sh -c \"$1\"\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&su, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(&c)
            .env("PATH", format!("{}:/usr/bin:/bin", dir.display()))
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(String::from_utf8_lossy(&out.stdout), "SESA-SU-READY-x\na b\n3 x y\n");
        assert!(out.status.success());
    }

    /// A chain through a real `sh` with a fake `su` that records its target user and
    /// evaluates its `-c` argument: every layer of quoting survives, the step markers come in
    /// chain order and the command runs last.
    #[cfg(unix)]
    #[test]
    fn a_chain_nests_the_su_calls_and_quotes_every_layer() {
        let dir = std::env::temp_dir().join(format!("sesa-su-chain-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let su = dir.join("su");
        std::fs::write(&su, "#!/bin/sh\necho \"su:$2\"\nshift 3\nexec sh -c \"$1\"\n").unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&su, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let fake = su.display().to_string();
        let command = "echo 'a b'; echo \"it's $((1+2))\" 'x  y' \\$HOME \"\\\"q\\\"\" 'ü %s'";
        let run = |users: &[&str]| {
            let c = remote_command_chain_with(&[&fake], users, command, "SESA-SU-READY-x");
            assert!(c.starts_with("/bin/sh -c "), "{c}");
            let out = std::process::Command::new("sh").arg("-c").arg(&c).output().unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let tail = "SESA-SU-READY-x\na b\nit's 3 x  y $HOME \"q\" ü %s\n";
        assert_eq!(run(&["root"]), format!("su:root\n{tail}"));
        assert_eq!(
            run(&["root", "postgres"]),
            format!("su:root\nSESA-SU-READY-x-STEP-0\nsu:postgres\n{tail}")
        );
        assert_eq!(
            run(&["a", "b", "c", "d"]),
            format!(
                "su:a\nSESA-SU-READY-x-STEP-0\nsu:b\nSESA-SU-READY-x-STEP-1\nsu:c\nSESA-SU-READY-x-STEP-2\nsu:d\n{tail}"
            )
        );
        // the line grows by a small factor per step, not by 16 per quote
        let one = remote_command_chain_with(&[&fake], &["a"], command, "M").len();
        let four = remote_command_chain_with(&[&fake], &["a", "b", "c", "d"], command, "M").len();
        assert!(four < one * 40 && four < 64 * 1024, "{one} -> {four}");
        let long = "x'y ".repeat(1000);
        let four = remote_command_chain(&["a", "b", "c", "d"], &long, "M").len();
        assert!(four < MAX_REMOTE_COMMAND, "{four}");
        // the encoding leaves nothing a shell or printf would interpret
        let e = printf_encode("a'b\"c$d`e%f\\g\nh ü/_.-=:");
        assert_eq!(e, "a\\047b\\042c\\044d\\140e\\045f\\134g\\012h \\303\\274/_.-=:");
        let _ = std::fs::remove_dir_all(&dir);
        // one user is exactly the single form
        assert_eq!(remote_command_chain(&["root"], "id", "M"), remote_command("root", "id", "M"));
    }

    /// Feeds `chunks` to a chain filter; returns the output, the steps whose password was
    /// asked for (in order) and the failure with its step.
    fn chain(
        chunks: &[&[u8]],
        first: bool,
        tail: &[bool],
    ) -> (String, Vec<usize>, Option<(Failure, usize)>) {
        let mut f = Filter::chain(M, tail);
        let (mut out, mut sent, mut fail) = (Vec::new(), Vec::new(), None);
        for c in chunks {
            let s = f.feed(c, first);
            out.extend(s.emit);
            if s.send_password {
                sent.push(s.step);
            }
            if let Some(x) = s.fail {
                fail = fail.or(Some((x, s.step)));
                break;
            }
        }
        out.extend(f.finish());
        (String::from_utf8_lossy(&out).into_owned(), sent, fail)
    }

    #[test]
    fn a_chain_answers_each_prompt_with_the_password_of_its_own_step() {
        let s0: &[u8] = b"SESA-SU-READY-0123-STEP-0\r\n";
        let ready: &[u8] = b"SESA-SU-READY-0123\r\nout\r\n";
        // root needs a password, postgres (from root) none
        let (out, sent, fail) = chain(&[b"Password: ", b"\r\n", s0, ready], true, &[false]);
        assert_eq!((out.as_str(), sent, fail), ("out\n", vec![0], None));
        // both steps ask: each is answered once, in order
        let (out, sent, fail) =
            chain(&[b"Password: ", b"\r\n", s0, b"Password: ", b"\r\n", ready], true, &[true]);
        assert_eq!((out.as_str(), sent, fail), ("out\n", vec![0, 1], None));
        // only the second step asks (the first user needs none)
        let (_, sent, fail) = chain(&[s0, b"Password: ", b"\r\n", ready], false, &[true]);
        assert_eq!((sent, fail), (vec![1], None));
        // the marker and the next prompt in one chunk
        let (_, sent, fail) = chain(
            &[b"Password: ", b"\r\nSESA-SU-READY-0123-STEP-0\r\nPassword: ", b"\r\n", ready],
            true,
            &[true],
        );
        assert_eq!((sent, fail), (vec![0, 1], None));
    }

    #[test]
    fn a_chain_stops_at_an_unexpected_prompt() {
        let s0: &[u8] = b"SESA-SU-READY-0123-STEP-0\r\n";
        // a second prompt of the first step: its password was wrong; the password of the
        // second step is never typed into it
        let (_, sent, fail) = chain(&[b"Password: ", b"\r\nPassword: "], true, &[true]);
        assert_eq!((sent, fail), (vec![0], Some((Failure::Rejected, 0))));
        // the second step asks and has no password
        let (_, sent, fail) = chain(&[b"Password: ", b"\r\n", s0, b"Password: "], true, &[false]);
        assert_eq!((sent, fail), (vec![0], Some((Failure::NoPassword, 1))));
        // the second step rejects its password
        let (_, sent, fail) = chain(&[s0, b"Password: ", b"\r\nPassword: "], false, &[true]);
        assert_eq!((sent, fail), (vec![1], Some((Failure::Rejected, 1))));
        // a step marker out of order is output, not a step: the password of step 2 is not
        // typed while step 1 has not started
        let (out, sent, fail) =
            chain(&[b"SESA-SU-READY-0123-STEP-1\r\n", b"Password: "], false, &[false, true]);
        assert!(out.contains("STEP-1"), "{out}");
        assert_eq!((sent, fail), (vec![], Some((Failure::NoPassword, 0))));
        // after the last marker nothing is answered
        let (out, sent, fail) =
            chain(&[s0, b"SESA-SU-READY-0123\r\n", b"Password: "], true, &[true]);
        assert_eq!((out.as_str(), sent, fail), ("Password: ", vec![], None));
    }

    #[tokio::test]
    async fn drive_chain_types_each_password_into_its_own_prompt() {
        let (mut ssh_out_w, ssh_out_r) = tokio::io::duplex(1024);
        let (stdin_w, mut stdin_r) = tokio::io::duplex(1024);
        let (sink_w, mut sink_r) = tokio::io::duplex(1024);
        let h = tokio::spawn(async move {
            drive_chain(
                ssh_out_r,
                stdin_w,
                sink_w,
                M,
                &[Some("dummy-root-pw"), None, Some("dummy-db-pw")],
                || {},
            )
            .await
        });
        ssh_out_w.write_all(b"Password: ").await.unwrap();
        let mut got = vec![0u8; 14];
        stdin_r.read_exact(&mut got).await.unwrap();
        assert_eq!(got, b"dummy-root-pw\n");
        ssh_out_w
            .write_all(b"\r\nSESA-SU-READY-0123-STEP-0\r\nSESA-SU-READY-0123-STEP-1\r\nPasswort: ")
            .await
            .unwrap();
        let mut got = vec![0u8; 12];
        stdin_r.read_exact(&mut got).await.unwrap();
        assert_eq!(got, b"dummy-db-pw\n");
        ssh_out_w.write_all(b"\r\nSESA-SU-READY-0123\r\nok\r\n").await.unwrap();
        drop(ssh_out_w);
        let d = h.await.unwrap().unwrap();
        assert_eq!(
            d,
            Driven { password_sent: true, typed: vec![0, 2], passed: 3, ..Driven::default() }
        );
        let mut out = String::new();
        sink_r.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "ok\n");
    }

    #[test]
    fn su_user_validation() {
        for ok in ["root", "www-data", "a.b_c", "svc+x"] {
            assert!(validate_su_user(ok).is_ok(), "{ok}");
        }
        for bad in ["", "-x", "a b", "a;b", "a'b", "a@b", "$(x)", "a\nb", &"a".repeat(65)] {
            assert!(validate_su_user(bad).is_err(), "{bad:?}");
        }
        // the name ends up in `su - <name> -c ...` on a remote shell: every character with a
        // meaning for a shell, for su's option parser or for a terminal, at every position
        let mut accepted = Vec::new();
        for c in " \t\n\r\0;|&$`'\"\\<>(){}[]*?!#~=%:,/@^\u{7}\u{1b}\u{a0}\u{e4}\u{2028}".chars() {
            for name in [format!("{c}root"), format!("ro{c}ot"), format!("root{c}")] {
                if validate_su_user(&name).is_ok() {
                    accepted.push(name);
                }
            }
        }
        assert!(accepted.is_empty(), "accepted: {accepted:?}");
        for option in ["-", "--", "-c", "-l", "--login", "-s/bin/sh", "--shell=/bin/sh", "-root"] {
            assert!(validate_su_user(option).is_err(), "{option}");
        }
    }

    #[tokio::test]
    async fn drive_answers_once_and_masks_nothing_itself() {
        let (mut ssh_out_w, ssh_out_r) = tokio::io::duplex(1024);
        let (stdin_w, mut stdin_r) = tokio::io::duplex(1024);
        let (sink_w, mut sink_r) = tokio::io::duplex(1024);
        let h = tokio::spawn(drive(ssh_out_r, stdin_w, sink_w, M, Some("dummy-su-pw"), || {}));
        ssh_out_w.write_all(b"Password: ").await.unwrap();
        // the answer arrives on stdin
        let mut got = vec![0u8; 12];
        stdin_r.read_exact(&mut got).await.unwrap();
        assert_eq!(got, b"dummy-su-pw\n");
        ssh_out_w.write_all(b"\r\nSESA-SU-READY-0123\r\nok\r\n").await.unwrap();
        drop(ssh_out_w);
        let d = h.await.unwrap().unwrap();
        assert_eq!(
            d,
            Driven { password_sent: true, typed: vec![0], passed: 1, ..Driven::default() }
        );
        let mut out = String::new();
        sink_r.read_to_string(&mut out).await.unwrap();
        assert_eq!(out, "ok\n");
    }

    #[test]
    fn the_marker_is_accepted_as_a_line_suffix() {
        let (out, sent, _, f) =
            run(&[b"Password: ", b"\r\n\x1b[0mSESA-SU-READY-0123\r\nhi\r\n"], true);
        assert!(f.ready());
        assert_eq!(sent, 1);
        assert_eq!(String::from_utf8(out).unwrap(), "\x1b[0m\nhi\n");
        // whitespace before the marker is dropped silently
        let (out, _, _, f) = run(&[b"  SESA-SU-READY-0123\nhi"], true);
        assert!(f.ready());
        assert_eq!(out, b"hi");
    }

    #[tokio::test]
    async fn drive_sends_one_eot_after_the_marker() {
        let (mut ssh_out_w, ssh_out_r) = tokio::io::duplex(1024);
        let (stdin_w, mut stdin_r) = tokio::io::duplex(1024);
        let (sink_w, _sink_r) = tokio::io::duplex(1024);
        let h = tokio::spawn(drive(ssh_out_r, stdin_w, sink_w, M, None, || {}));
        ssh_out_w.write_all(b"SESA-SU-READY-0123\nout1\n").await.unwrap();
        ssh_out_w.write_all(b"more\n").await.unwrap();
        drop(ssh_out_w);
        h.await.unwrap().unwrap();
        let mut rest = Vec::new();
        stdin_r.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, [0x04]);
    }

    #[tokio::test]
    async fn drive_stops_the_run_without_a_password() {
        let (mut ssh_out_w, ssh_out_r) = tokio::io::duplex(1024);
        let (stdin_w, mut stdin_r) = tokio::io::duplex(1024);
        let (sink_w, _sink_r) = tokio::io::duplex(1024);
        let stopped = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s2 = stopped.clone();
        let h = tokio::spawn(drive(ssh_out_r, stdin_w, sink_w, M, None, move || {
            s2.store(true, std::sync::atomic::Ordering::SeqCst);
        }));
        ssh_out_w.write_all(b"Password: ").await.unwrap();
        drop(ssh_out_w);
        let d = h.await.unwrap().unwrap();
        assert_eq!(d.failure, Some(Failure::NoPassword));
        assert!(!d.password_sent);
        assert!(stopped.load(std::sync::atomic::Ordering::SeqCst));
        // nothing was ever written to stdin
        let mut rest = Vec::new();
        stdin_r.read_to_end(&mut rest).await.unwrap();
        assert_eq!(rest, [] as [u8; 0]);
    }
}
