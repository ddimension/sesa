//! Expect engine of `ssh_session` (ADR 0045): drives the interactive CLI of a router, switch
//! or firewall on a remote pty with a [`Profile`].
//!
//! The engine only ever acts when the output has been quiet for a moment ([`QUIET`]) and the
//! last, unfinished output line matches a pattern of the profile. It types:
//!
//! - the enable command, once, at the first prompt;
//! - the enable password, at most once, only while it waits for the answer to the enable
//!   command and only into a line that matches the password prompt of the profile (a second
//!   password prompt ends the session, nothing is retried);
//! - the setup commands, the commands of the caller and the exit commands, one per prompt;
//! - a space into a pager line.
//!
//! Nothing else is ever sent. The transcript starts after the setup commands.

use std::time::Duration;

use regex::Regex;
use sesa_core::device::{Profile, compile};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

/// Output must be quiet this long before the last line counts as a prompt.
pub const QUIET: Duration = Duration::from_millis(150);
/// After the last exit command the session is closed when the device stays quiet this long.
pub const EXIT_GRACE: Duration = Duration::from_secs(3);
/// Most bytes of earlier output kept for the search of failure texts.
const SEEN_MAX: usize = 8 * 1024;
/// Longest unfinished line kept (a device that never ends a line).
const LINE_MAX: usize = 16 * 1024;

/// Exit status of a session that reached the end of its commands.
pub const EXIT_OK: i32 = 0;
/// Exit status of a failed enable step.
pub const EXIT_FAILED: i32 = 2;
/// Exit status of a session that ran into the timeout.
pub const EXIT_TIMEOUT: i32 = 124;

/// How a session ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// Every command returned to the prompt.
    Done,
    /// The enable step failed (failure text, wrong or missing password).
    Failed(String),
    /// The connection ended (or the run was stopped) while the engine waited for this.
    Open(String),
}

/// What the engine wants after a quiet moment.
#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Nothing: wait for more output.
    Wait,
    /// Type these bytes.
    Send(Zeroizing<Vec<u8>>),
    /// End the session.
    Stop(End),
}

/// Where a session stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Waiting for the first prompt.
    Login,
    /// The enable command was sent.
    Enable,
    /// `n` setup commands were sent.
    Setup(usize),
    /// `n` commands were sent.
    Run(usize),
    /// `n` exit commands were sent.
    Exit(usize),
}

/// Position in a terminal escape sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seq {
    /// Not in a sequence.
    None,
    /// After ESC.
    Start,
    /// In a CSI sequence (`ESC [ ... final`).
    Csi,
    /// In an OSC sequence (`ESC ] ... BEL` or `ESC \`).
    Osc,
    /// After ESC in an OSC sequence.
    OscEnd,
    /// One more byte belongs to the sequence (`ESC ( B`).
    One,
}

/// The state of one session.
pub struct Engine {
    /// The prompt of the CLI.
    prompt: Regex,
    /// The privileged prompt.
    enable_prompt: Option<Regex>,
    /// The enable password prompt.
    password_prompt: Option<Regex>,
    /// The pager line.
    pager: Option<Regex>,
    /// The profile the patterns come from.
    profile: Profile,
    /// The commands of the caller.
    commands: Vec<String>,
    /// The enable password until it is typed.
    password: Option<Zeroizing<String>>,
    /// Where the session stands.
    stage: Stage,
    /// The enable password was typed.
    asked: bool,
    /// The unfinished last line, without escape sequences.
    line: Vec<u8>,
    /// Finished lines since the enable command (failure texts).
    seen: String,
    /// Output bytes since the engine typed something.
    fresh: usize,
    /// Position in a terminal escape sequence.
    esc: Seq,
    /// A carriage return was the last byte.
    pending_cr: bool,
    /// The transcript has started.
    emit: bool,
    /// Transcript not yet taken.
    out: Vec<u8>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // never the password or the output
        f.debug_struct("Engine")
            .field("stage", &self.stage)
            .field("password_sent", &self.asked)
            .finish_non_exhaustive()
    }
}

impl Engine {
    /// An engine for `profile` that runs `commands`; `password` is the enable password.
    ///
    /// # Errors
    ///
    /// Returns a message if a pattern of the profile does not compile.
    pub fn new(
        profile: &Profile,
        commands: Vec<String>,
        password: Option<Zeroizing<String>>,
    ) -> Result<Self, String> {
        let re = |what: &str, p: &str| compile(p).map_err(|m| format!("{what} {m}"));
        Ok(Self {
            prompt: re("`prompt`", &profile.prompt)?,
            enable_prompt: match &profile.enable {
                Some(e) => Some(re("`enable.prompt`", &e.prompt)?),
                None => None,
            },
            password_prompt: match &profile.enable {
                Some(e) => Some(re("`enable.password_prompt`", &e.password_prompt)?),
                None => None,
            },
            pager: match &profile.pager {
                Some(p) => Some(re("`pager`", p)?),
                None => None,
            },
            profile: profile.clone(),
            commands,
            password,
            stage: Stage::Login,
            asked: false,
            line: Vec::new(),
            seen: String::new(),
            fresh: 0,
            esc: Seq::None,
            pending_cr: false,
            emit: false,
            out: Vec::new(),
        })
    }

    /// Whether the enable password was typed.
    #[must_use]
    pub const fn password_sent(&self) -> bool {
        self.asked
    }

    /// Whether every command ran and only the end of the session is left.
    #[must_use]
    pub const fn closing(&self) -> bool {
        matches!(self.stage, Stage::Exit(_))
    }

    /// Takes output of the device.
    pub fn feed(&mut self, data: &[u8]) {
        self.fresh = self.fresh.saturating_add(data.len());
        for &b in data {
            if self.escape(b) {
                continue;
            }
            if self.pending_cr {
                if b == b'\r' {
                    continue;
                }
                self.pending_cr = false;
                if b != b'\n' {
                    // a carriage return without a line feed: the device redraws the line
                    self.line.clear();
                }
            }
            match b {
                b'\r' => self.pending_cr = true,
                b'\n' => self.end_line(),
                0x08 => {
                    self.line.pop();
                }
                0x1b => self.esc = Seq::Start,
                0x00 | 0x07 => {}
                _ if self.line.len() < LINE_MAX => self.line.push(b),
                _ => {}
            }
        }
    }

    /// Consumes `b` if it belongs to a terminal escape sequence.
    const fn escape(&mut self, b: u8) -> bool {
        self.esc = match (self.esc, b) {
            (Seq::None, _) => return false,
            (Seq::Start, b'[') => Seq::Csi,
            (Seq::Start, b']') => Seq::Osc,
            (Seq::Start, b'(' | b')' | b'*' | b'+' | b'#') => Seq::One,
            (Seq::Csi, 0x40..=0x7e)
            | (Seq::Osc, 0x07)
            | (Seq::Start | Seq::One | Seq::OscEnd, _) => Seq::None,
            (Seq::Csi, _) => Seq::Csi,
            (Seq::Osc, 0x1b) => Seq::OscEnd,
            (Seq::Osc, _) => Seq::Osc,
        };
        true
    }

    /// A line of output is complete.
    fn end_line(&mut self) {
        let text = String::from_utf8_lossy(&self.line).into_owned();
        if self.stage == Stage::Enable {
            self.seen.push_str(&text);
            self.seen.push('\n');
            if self.seen.len() > SEEN_MAX {
                let cut = self.seen.len() - SEEN_MAX;
                let cut = (cut..self.seen.len()).find(|i| self.seen.is_char_boundary(*i));
                self.seen.drain(..cut.unwrap_or(0));
            }
        }
        if self.emit {
            self.out.extend_from_slice(&self.line);
            self.out.push(b'\n');
        }
        self.line.clear();
    }

    /// The transcript produced since the last call.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.out)
    }

    /// The rest of the transcript at the end of the session.
    pub fn finish(&mut self) -> Vec<u8> {
        if self.emit && !self.line.is_empty() {
            self.out.extend_from_slice(&self.line);
            self.out.push(b'\n');
            self.line.clear();
        }
        self.take_output()
    }

    /// Types `text` as one line.
    fn typed(&mut self, text: &str) -> Action {
        let mut bytes = Zeroizing::new(Vec::with_capacity(text.len() + 2));
        bytes.extend_from_slice(text.as_bytes());
        bytes.extend_from_slice(self.profile.newline.bytes());
        self.fresh = 0;
        Action::Send(bytes)
    }

    /// Whether `line` is the prompt or the privileged prompt.
    fn at_prompt(&self, line: &str) -> bool {
        self.prompt.is_match(line) || self.enable_prompt.as_ref().is_some_and(|r| r.is_match(line))
    }

    /// The output has been quiet: decides what to type, if anything.
    pub fn quiet(&mut self) -> Action {
        if self.fresh == 0 {
            // nothing new since the engine typed: the line on the screen is the old one
            return Action::Wait;
        }
        let line = String::from_utf8_lossy(&self.line).into_owned();
        if self.pager.as_ref().is_some_and(|p| p.is_match(&line)) {
            self.line.clear();
            self.fresh = 0;
            return Action::Send(Zeroizing::new(b" ".to_vec()));
        }
        loop {
            match self.stage {
                Stage::Login => {
                    let Some(enable) = self.profile.enable.clone() else {
                        if !self.prompt.is_match(&line) {
                            return Action::Wait;
                        }
                        self.stage = Stage::Setup(0);
                        continue;
                    };
                    if self.prompt.is_match(&line) {
                        self.stage = Stage::Enable;
                        self.seen.clear();
                        return self.typed(&enable.command);
                    }
                    if !self.at_prompt(&line) {
                        return Action::Wait;
                    }
                    // the login is privileged already
                    self.stage = Stage::Setup(0);
                }
                Stage::Enable => return self.enable_step(&line),
                Stage::Setup(n) => {
                    if !self.at_prompt(&line) {
                        return Action::Wait;
                    }
                    if let Some(c) = self.profile.setup.get(n).cloned() {
                        self.stage = Stage::Setup(n + 1);
                        return self.typed(&c);
                    }
                    self.emit = true;
                    self.stage = Stage::Run(0);
                }
                Stage::Run(n) => {
                    if !self.at_prompt(&line) {
                        return Action::Wait;
                    }
                    if let Some(c) = self.commands.get(n).cloned() {
                        self.stage = Stage::Run(n + 1);
                        return self.typed(&c);
                    }
                    self.stage = Stage::Exit(0);
                }
                Stage::Exit(n) => {
                    let Some(c) = self.profile.exit.get(n).cloned() else {
                        return Action::Wait;
                    };
                    self.stage = Stage::Exit(n + 1);
                    return self.typed(&c);
                }
            }
        }
    }

    /// The answer to the enable command: a failure text, the password prompt (answered once)
    /// or the privileged prompt.
    fn enable_step(&mut self, line: &str) -> Action {
        let failures = self.profile.enable.as_ref().map_or_default(|e| e.failures.clone());
        if let Some(f) =
            failures.iter().find(|f| self.seen.contains(f.as_str()) || line.contains(f.as_str()))
        {
            return Action::Stop(End::Failed(format!(
                "the device refused the enable step (`{}`)",
                f.chars().filter(|c| !c.is_control()).collect::<String>()
            )));
        }
        if self.password_prompt.as_ref().is_some_and(|p| p.is_match(line)) {
            if self.asked {
                return Action::Stop(End::Failed(
                    "the device asked for the enable password a second time: the password of the chosen vault item is wrong. sesa types it once and retries nothing".to_owned(),
                ));
            }
            let Some(pw) = self.password.take() else {
                return Action::Stop(End::Failed(
                    "the device asks for an enable password and the vault has none for this host: store it in the custom field `enable_password` of the device's login item (or in a login item with the URI `ssh://<host>` and the user name `enable`)".to_owned(),
                ));
            };
            self.asked = true;
            self.line.clear();
            return self.typed(&pw);
        }
        if self.enable_prompt.as_ref().is_some_and(|p| p.is_match(line)) {
            self.stage = Stage::Setup(0);
            return self.quiet();
        }
        if self.prompt.is_match(line) {
            return Action::Stop(End::Failed(
                "the enable step did not reach the privileged prompt of the profile".to_owned(),
            ));
        }
        Action::Wait
    }

    /// What the engine waits for (for messages).
    #[must_use]
    pub fn waiting_for(&self) -> String {
        let clean = |s: &str| s.chars().filter(|c| !c.is_control()).take(80).collect::<String>();
        let after = |list: &[String], n: usize, kind: &str| match n.checked_sub(1) {
            Some(i) => format!(
                "the prompt after the {kind} `{}`",
                clean(list.get(i).map_or("", String::as_str))
            ),
            None => "a prompt".to_owned(),
        };
        match self.stage {
            Stage::Login => "the first prompt after the login".to_owned(),
            Stage::Enable => "the answer to the enable command".to_owned(),
            Stage::Setup(n) => after(&self.profile.setup, n, "setup command"),
            Stage::Run(n) => after(&self.commands, n, "command"),
            Stage::Exit(_) => "the end of the session".to_owned(),
        }
    }

    /// How the session ended when the output ended.
    #[must_use]
    pub fn end(&self) -> End {
        if self.closing() { End::Done } else { End::Open(self.waiting_for()) }
    }
}

/// What [`drive`] reports.
#[derive(Debug, PartialEq, Eq)]
pub struct Driven {
    /// How the session ended.
    pub end: End,
    /// The enable password was typed (once).
    pub password_sent: bool,
}

/// Moves the output of ssh through the [`Engine`] into `sink` (the transcript) and types what
/// the engine decides into `stdin`. Calls `stop` when the session has to end (a failure, or the
/// device keeps the connection open after the exit commands). Ends with the output.
///
/// # Errors
///
/// Fails if reading the output or writing to the sink fails.
pub async fn drive<R, W, I>(
    mut out: R,
    mut stdin: I,
    mut sink: W,
    mut engine: Engine,
    stop: impl Fn(),
) -> std::io::Result<Driven>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    I: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; 16 * 1024];
    let mut idle = Duration::ZERO;
    let mut stopped: Option<End> = None;
    loop {
        if let Ok(r) = tokio::time::timeout(QUIET, out.read(&mut buf)).await {
            let n = r?;
            if n == 0 {
                break;
            }
            idle = Duration::ZERO;
            engine.feed(&buf[..n]);
            let o = engine.take_output();
            if !o.is_empty() {
                sink.write_all(&o).await?;
            }
            continue;
        }
        // the output has been quiet
        idle += QUIET;
        match engine.quiet() {
            Action::Send(bytes) => {
                idle = Duration::ZERO;
                // a broken pipe (ssh ended) shows as the end of the output
                let _ = stdin.write_all(&bytes).await;
                let _ = stdin.flush().await;
            }
            Action::Stop(end) => {
                stopped = Some(end);
                stop();
                break;
            }
            Action::Wait if engine.closing() && idle >= EXIT_GRACE => {
                stopped = Some(End::Done);
                stop();
                break;
            }
            Action::Wait => {}
        }
    }
    let rest = engine.finish();
    if !rest.is_empty() {
        sink.write_all(&rest).await?;
    }
    sink.shutdown().await?;
    // keep draining after an early stop so the child is never blocked on a full pipe
    if stopped.is_some() {
        while out.read(&mut buf).await? != 0 {}
    }
    drop(stdin);
    Ok(Driven {
        end: stopped.unwrap_or_else(|| engine.end()),
        password_sent: engine.password_sent(),
    })
}

#[cfg(test)]
mod tests {
    use sesa_core::device::{BUILTIN, builtin};

    use super::*;

    /// Not a real password: the dummy the tests type.
    const PW: &str = "dummy-enable-pw-1";

    /// What a played session did.
    struct Played {
        typed: Vec<String>,
        transcript: String,
        end: End,
        password_sent: bool,
    }

    /// Plays `script` (the output of the device: first the login banner, then the answer to
    /// each typed line) against an engine. The output arrives in chunks of `chunk` bytes.
    fn play(
        profile: &Profile,
        commands: &[&str],
        password: Option<&str>,
        script: &[&str],
        chunk: usize,
    ) -> Played {
        let mut e = Engine::new(
            profile,
            commands.iter().map(ToString::to_string).collect(),
            password.map(|p| Zeroizing::new(p.to_owned())),
        )
        .unwrap();
        let mut typed = Vec::new();
        let mut transcript = Vec::new();
        let mut end = None;
        for out in script {
            for part in out.as_bytes().chunks(chunk.max(1)) {
                e.feed(part);
                transcript.extend(e.take_output());
            }
            match e.quiet() {
                Action::Send(b) => typed.push(String::from_utf8_lossy(&b).into_owned()),
                Action::Wait => break,
                Action::Stop(x) => {
                    end = Some(x);
                    break;
                }
            }
        }
        transcript.extend(e.finish());
        Played {
            typed,
            transcript: String::from_utf8_lossy(&transcript).into_owned(),
            end: end.unwrap_or_else(|| e.end()),
            password_sent: e.password_sent(),
        }
    }

    /// One representative session per built-in profile: the output of the device and what
    /// sesa must type in answer. Written after the documented behavior of each CLI (they are
    /// not captures of real devices).
    struct Transcript {
        profile: &'static str,
        commands: &'static [&'static str],
        /// (typed line, output that follows it); the first typed line is empty (the login).
        steps: &'static [(&'static str, &'static str)],
        /// The transcript the caller gets.
        expect: &'static str,
    }

    const TRANSCRIPTS: &[Transcript] = &[
        Transcript {
            profile: "cisco-ios",
            commands: &["show clock", "show ip interface brief"],
            steps: &[
                ("", "\r\nUser Access Verification\r\n\r\nedge-rtr1>"),
                ("enable\n", "enable\r\nPassword: "),
                ("<password>", "\r\nedge-rtr1#"),
                ("terminal length 0\n", "terminal length 0\r\nedge-rtr1#"),
                ("terminal width 511\n", "terminal width 511\r\nedge-rtr1#"),
                ("show clock\n", "show clock\r\n*10:15:02.123 UTC Mon Dec 28 2026\r\nedge-rtr1#"),
                (
                    "show ip interface brief\n",
                    "show ip interface brief\r\nInterface              IP-Address      OK? Method Status                Protocol\r\nGigabitEthernet0/0     192.0.2.1       YES NVRAM  up                    up\r\nedge-rtr1#",
                ),
                ("end\n", "end\r\nedge-rtr1#"),
                ("exit\n", "exit\r\n"),
            ],
            expect: "edge-rtr1#show clock\n*10:15:02.123 UTC Mon Dec 28 2026\nedge-rtr1#show ip interface brief\nInterface              IP-Address      OK? Method Status                Protocol\nGigabitEthernet0/0     192.0.2.1       YES NVRAM  up                    up\nedge-rtr1#end\nedge-rtr1#exit\n",
        },
        Transcript {
            profile: "cisco-asa",
            commands: &["show version | include Version"],
            steps: &[
                ("", "Type help or '?' for a list of available commands.\r\nfw-asa1> "),
                ("enable\n", "enable\r\nPassword: "),
                ("<password>", "*********\r\nfw-asa1# "),
                ("terminal pager 0\n", "terminal pager 0\r\nfw-asa1# "),
                (
                    "show version | include Version\n",
                    "show version | include Version\r\nCisco Adaptive Security Appliance Software Version 9.16(4)\r\nfw-asa1# ",
                ),
                ("exit\n", "exit\r\n\r\nLogoff\r\n\r\n"),
            ],
            expect: "fw-asa1# show version | include Version\nCisco Adaptive Security Appliance Software Version 9.16(4)\nfw-asa1# exit\n\nLogoff\n\n",
        },
        Transcript {
            profile: "cisco-nxos",
            commands: &["show hostname"],
            steps: &[
                ("", "Cisco Nexus Operating System (NX-OS) Software\r\nnx-core1# "),
                ("terminal length 0\n", "terminal length 0\r\nnx-core1# "),
                ("terminal width 511\n", "terminal width 511\r\nnx-core1# "),
                ("show hostname\n", "show hostname\r\nnx-core1\r\nnx-core1# "),
                ("exit\n", "exit\r\n"),
            ],
            expect: "nx-core1# show hostname\nnx-core1\nnx-core1# exit\n",
        },
        Transcript {
            profile: "aruba-os",
            commands: &["show version"],
            steps: &[
                ("", "\r\n(wlc-1) >"),
                ("enable\n", "enable\r\nPassword:"),
                ("<password>", "******\r\n(wlc-1) #"),
                ("no paging\n", "no paging\r\n(wlc-1) #"),
                ("show version\n", "show version\r\nAruba Operating System Software.\r\n(wlc-1) #"),
                ("exit\n", "exit\r\n(wlc-1) >"),
                ("exit\n", "exit\r\n"),
            ],
            expect: "(wlc-1) #show version\nAruba Operating System Software.\n(wlc-1) #exit\n(wlc-1) >exit\n",
        },
        Transcript {
            profile: "hp-procurve",
            commands: &["show system"],
            steps: &[
                ("", "HP J9773A 2530-24G-PoEP Switch\r\n\r\nPress any key to continue"),
                (" ", "\r\x1b[2K\r\nsw-floor2> "),
                ("enable\n", "enable\r\nPassword: "),
                ("<password>", "\r\nsw-floor2# "),
                ("no page\n", "no page\r\nsw-floor2# "),
                (
                    "show system\n",
                    "show system\r\n\r\n Status and Counters - General System Information\r\n\r\nsw-floor2# ",
                ),
                ("logout\n", "logout\r\nDo you want to log out [y/n]? "),
                ("y\n", "y\r\n"),
            ],
            expect: "sw-floor2# show system\n\n Status and Counters - General System Information\n\nsw-floor2# logout\nDo you want to log out [y/n]? y\n",
        },
        Transcript {
            profile: "huawei-vrp",
            commands: &["display clock"],
            steps: &[
                ("", "\r\nInfo: The max number of VTY users is 5.\r\n<core-sw1>"),
                ("super\n", "super\r\n Password:"),
                ("<password>", "\r\nNow user privilege is 15 level.\r\n<core-sw1>"),
                ("screen-length 0 temporary\n", "screen-length 0 temporary\r\n<core-sw1>"),
                ("display clock\n", "display clock\r\n2026-12-28 10:15:02\r\nMonday\r\n<core-sw1>"),
                ("quit\n", "quit\r\n"),
            ],
            expect: "<core-sw1>display clock\n2026-12-28 10:15:02\nMonday\n<core-sw1>quit\n",
        },
        Transcript {
            profile: "juniper-junos",
            commands: &["show system uptime | match Current"],
            steps: &[
                ("", "--- JUNOS 21.4R3 built 2026-01-01\r\n{master:0}\r\nops@edge-mx1> "),
                (
                    "set cli screen-length 0\n",
                    "set cli screen-length 0 \r\nScreen length set to 0\r\n\r\n{master:0}\r\nops@edge-mx1> ",
                ),
                (
                    "set cli screen-width 0\n",
                    "set cli screen-width 0 \r\nScreen width set to 0\r\n\r\n{master:0}\r\nops@edge-mx1> ",
                ),
                (
                    "show system uptime | match Current\n",
                    "show system uptime | match Current \r\nCurrent time: 2026-12-28 10:15:02 UTC\r\n\r\n{master:0}\r\nops@edge-mx1> ",
                ),
                ("exit\n", "exit \r\n\r\n"),
            ],
            expect: "ops@edge-mx1> show system uptime | match Current \nCurrent time: 2026-12-28 10:15:02 UTC\n\n{master:0}\nops@edge-mx1> exit \n\n",
        },
        Transcript {
            profile: "mikrotik-routeros",
            commands: &["/system identity print"],
            steps: &[
                (
                    "",
                    "\r\n  MikroTik RouterOS 7.16 (c) 1999-2026\r\n\r\n\x1b[9999B[ops@gw-office] > ",
                ),
                (
                    "/system identity print\r",
                    "\r[ops@gw-office] > /system identity print\x1b[K\r\n  name: gw-office\r\n\r\n\x1b[9999B[ops@gw-office] > ",
                ),
                ("/quit\r", "\r[ops@gw-office] > /quit\x1b[K\r\ninterrupted\r\n"),
            ],
            expect: "[ops@gw-office] > /system identity print\n  name: gw-office\n\n[ops@gw-office] > /quit\ninterrupted\n",
        },
        Transcript {
            profile: "fortios",
            commands: &["get system status"],
            steps: &[
                ("", "fw-branch1 # "),
                ("config system console\n", "config system console\r\n\r\nfw-branch1 (console) # "),
                ("set output standard\n", "set output standard\r\n\r\nfw-branch1 (console) # "),
                ("end\n", "end\r\n\r\nfw-branch1 # "),
                (
                    "get system status\n",
                    "get system status\r\nVersion: FortiGate-60F v7.2.8\r\n\r\nfw-branch1 # ",
                ),
                ("exit\n", "exit\r\n"),
            ],
            expect: "fw-branch1 # get system status\nVersion: FortiGate-60F v7.2.8\n\nfw-branch1 # exit\n",
        },
    ];

    #[test]
    fn every_built_in_profile_plays_its_transcript() {
        for name in BUILTIN {
            assert!(TRANSCRIPTS.iter().any(|t| t.profile == name), "no transcript for {name}");
        }
        for t in TRANSCRIPTS {
            let p = builtin(t.profile).unwrap();
            let outputs: Vec<&str> = t.steps.iter().map(|s| s.1).collect();
            let want: Vec<String> = t
                .steps
                .iter()
                .skip(1)
                .map(|s| {
                    if s.0 == "<password>" {
                        format!("{PW}{}", String::from_utf8_lossy(p.newline.bytes()))
                    } else {
                        s.0.to_owned()
                    }
                })
                .collect();
            // whole answers, and the same output in pieces of 1 to 7 bytes
            for chunk in [usize::MAX, 1, 2, 3, 5, 7] {
                let got = play(&p, t.commands, Some(PW), &outputs, chunk);
                assert_eq!(got.typed, want, "{} (chunk {chunk})", t.profile);
                assert_eq!(got.transcript, t.expect, "{} (chunk {chunk})", t.profile);
                assert_eq!(got.end, End::Done, "{} (chunk {chunk})", t.profile);
                assert_eq!(got.password_sent, p.enable.is_some(), "{}", t.profile);
                assert!(!got.transcript.contains(PW), "{}", t.profile);
                let sent = got.typed.iter().filter(|l| l.contains(PW)).count();
                assert_eq!(sent, usize::from(p.enable.is_some()), "{}", t.profile);
            }
        }
    }

    /// The enable password goes into exactly one place: the line that matches the password
    /// prompt, while the engine waits for the answer to the enable command. A password prompt
    /// at the login, in the output of a command or after the enable step gets nothing.
    #[test]
    fn the_enable_password_is_typed_only_into_the_enable_password_prompt() {
        let mut cases = 0;
        for name in BUILTIN {
            let p = builtin(name).unwrap();
            let Some(en) = p.enable.clone() else {
                continue;
            };
            let t = TRANSCRIPTS.iter().find(|t| t.profile == name).unwrap();
            let outputs: Vec<&str> = t.steps.iter().map(|s| s.1).collect();
            let at_password = t.steps.iter().position(|s| s.0 == "<password>").unwrap() - 1;
            for fake in ["Password: ", "Password:", "\r\nPassword: ", "enable\r\nPassword: "] {
                for at in 0..outputs.len() {
                    if at == at_password {
                        continue;
                    }
                    // the device (or the output of a command) shows a password prompt at
                    // another point of the session
                    let mut script: Vec<String> = outputs.iter().map(ToString::to_string).collect();
                    script[at] =
                        format!("{}\r\n{fake}", script[at].trim_end_matches(['>', '#', ' ']));
                    let script: Vec<&str> = script.iter().map(String::as_str).collect();
                    let got = play(&p, t.commands, Some(PW), &script, usize::MAX);
                    let sent = got.typed.iter().filter(|l| l.contains(PW)).count();
                    if at < at_password {
                        assert_eq!(
                            sent, 0,
                            "{name}: typed before the enable command ({at}, {fake:?})"
                        );
                    } else {
                        assert_eq!(sent, 1, "{name}: typed again ({at}, {fake:?})");
                    }
                    cases += 1;
                }
            }
            // a second password prompt (wrong password): the session ends, nothing is retried
            let mut script: Vec<&str> = outputs[..=at_password].to_vec();
            script.push("\r\nPassword: ");
            script.push("\r\nPassword: ");
            let got = play(&p, t.commands, Some(PW), &script, usize::MAX);
            assert_eq!(got.typed.iter().filter(|l| l.contains(PW)).count(), 1, "{name}");
            assert!(
                matches!(&got.end, End::Failed(m) if m.contains("second time")),
                "{name}: {:?}",
                got.end
            );
            // no password in the vault: nothing is typed into the prompt
            let got = play(&p, t.commands, None, &outputs, usize::MAX);
            assert!(matches!(&got.end, End::Failed(m) if m.contains("enable_password")), "{name}");
            assert!(!got.password_sent, "{name}");
            // every failure text of the profile ends the session with the text named
            for f in &en.failures {
                let mut script: Vec<String> =
                    outputs[..=at_password].iter().map(ToString::to_string).collect();
                let prompt =
                    outputs[at_password - 1].rsplit("\r\n").next().unwrap_or_default().to_owned();
                script.push(format!("\r\n{f}\r\n\r\n{prompt}"));
                let script: Vec<&str> = script.iter().map(String::as_str).collect();
                let got = play(&p, t.commands, Some(PW), &script, usize::MAX);
                assert!(
                    matches!(&got.end, End::Failed(m) if m.contains(f.as_str())),
                    "{name} {f}: {:?}",
                    got.end
                );
                assert!(got.transcript.is_empty(), "{name} {f}");
                cases += 1;
            }
        }
        assert!(cases > 100, "{cases}");
    }

    #[test]
    fn a_login_that_is_privileged_already_skips_the_enable_step() {
        let p = builtin("cisco-ios").unwrap();
        let got = play(
            &p,
            &["show clock"],
            Some(PW),
            &[
                "edge-rtr1#",
                "terminal length 0\r\nedge-rtr1#",
                "terminal width 511\r\nedge-rtr1#",
                "show clock\r\n10:15\r\nedge-rtr1#",
                "end\r\nedge-rtr1#",
                "exit\r\n",
            ],
            usize::MAX,
        );
        assert_eq!(got.end, End::Done);
        assert!(!got.password_sent);
        assert!(!got.typed.iter().any(|l| l.contains("enable") || l.contains(PW)));
        assert_eq!(got.transcript, "edge-rtr1#show clock\n10:15\nedge-rtr1#end\nedge-rtr1#exit\n");
    }

    #[test]
    fn a_pager_line_is_answered_with_a_space_and_left_out_of_the_transcript() {
        let p = builtin("cisco-nxos").unwrap();
        let got = play(
            &p,
            &["show running-config"],
            None,
            &[
                "nx1# ",
                "terminal length 0\r\nnx1# ",
                "terminal width 511\r\nnx1# ",
                "show running-config\r\nline 1\r\n --More-- ",
                "\r         \rline 2\r\n --More-- ",
                "\x08\x08\x08\x08\x08\x08\x08\x08\x08\x08line 3\r\nnx1# ",
                "exit\r\n",
            ],
            usize::MAX,
        );
        assert_eq!(
            got.typed,
            [
                "terminal length 0\n",
                "terminal width 511\n",
                "show running-config\n",
                " ",
                " ",
                "exit\n"
            ]
        );
        assert_eq!(got.transcript, "nx1# show running-config\nline 1\nline 2\nline 3\nnx1# exit\n");
        assert_eq!(got.end, End::Done);
    }

    #[test]
    fn output_that_only_looks_like_a_prompt_in_the_middle_is_not_one() {
        // the engine acts on the LAST line after a quiet moment only: prompts inside the
        // output of a command are text
        let p = builtin("cisco-ios").unwrap();
        let mut e = Engine::new(&p, vec!["show log".to_owned()], None).unwrap();
        e.feed(b"r1#");
        assert!(matches!(e.quiet(), Action::Send(_)));
        e.feed(b"terminal length 0\r\nr1#");
        assert!(matches!(e.quiet(), Action::Send(_)));
        e.feed(b"terminal width 511\r\nr1#");
        assert_eq!(e.quiet(), Action::Send(Zeroizing::new(b"show log\n".to_vec())));
        // nothing new yet: the old prompt on the screen is not a new prompt
        assert_eq!(e.quiet(), Action::Wait);
        e.feed(b"show log\r\nr1#\r\nr1>\r\nPassword: \r\nstill running");
        assert_eq!(e.quiet(), Action::Wait);
        assert_eq!(e.end(), End::Open("the prompt after the command `show log`".to_owned()));
        e.feed(b"\r\nr1#");
        assert!(matches!(e.quiet(), Action::Send(b) if *b == b"end\n".to_vec()));
        assert_eq!(e.end(), End::Done);
    }

    #[test]
    fn a_session_that_ends_early_names_what_was_missing() {
        let p = builtin("cisco-ios").unwrap();
        let got = play(&p, &["show clock"], Some(PW), &["Connection closed by remote host\r\n"], 4);
        assert_eq!(got.end, End::Open("the first prompt after the login".to_owned()));
        assert!(got.typed.is_empty() && got.transcript.is_empty());
        let got =
            play(&p, &["show clock"], Some(PW), &["r1>", "enable\r\n% No password set\r\nr1>"], 4);
        assert!(
            matches!(&got.end, End::Failed(m) if m.contains("privileged prompt")),
            "{:?}",
            got.end
        );
        assert!(!got.password_sent);
    }

    #[test]
    fn terminal_sequences_never_reach_the_patterns_or_the_transcript() {
        let p = builtin("juniper-junos").unwrap();
        let got = play(
            &p,
            &["show version"],
            None,
            &[
                "\x1b]0;title\x07\x1b[1mops@mx1>\x1b[0m ",
                "set cli screen-length 0\r\n\x1b(Bops@mx1> ",
                "set cli screen-width 0\r\nops@mx1> ",
                "show version\r\n\x1b[32mJunos: 21.4R3\x1b[0m\0\x07\r\nops@mx1> ",
                "exit\r\n",
            ],
            1,
        );
        assert_eq!(got.end, End::Done);
        assert_eq!(got.transcript, "ops@mx1> show version\nJunos: 21.4R3\nops@mx1> exit\n");
    }

    #[tokio::test]
    async fn drive_types_into_the_session_and_closes_it() {
        // a device that answers each typed line; the engine's writes arrive through a duplex
        let p = builtin("cisco-ios").unwrap();
        let (mut dev_out, out) = tokio::io::duplex(4096);
        let (stdin, mut dev_in) = tokio::io::duplex(4096);
        let (sink, mut transcript) = tokio::io::duplex(64 * 1024);
        let device = tokio::spawn(async move {
            let mut typed = Vec::new();
            dev_out.write_all(b"r1>").await.unwrap();
            let mut buf = [0u8; 256];
            let mut line = Vec::new();
            let mut privileged = false;
            loop {
                let n = dev_in.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                for &b in &buf[..n] {
                    if b != b'\n' {
                        line.push(b);
                        continue;
                    }
                    let l = String::from_utf8_lossy(&line).into_owned();
                    line.clear();
                    typed.push(l.clone());
                    let answer = match l.as_str() {
                        "enable" => "enable\r\nPassword: ".to_owned(),
                        x if x == PW => {
                            privileged = true;
                            "\r\nr1#".to_owned()
                        }
                        "exit" => {
                            dev_out.write_all(b"exit\r\n").await.unwrap();
                            return typed;
                        }
                        x => format!("{x}\r\nok\r\nr1{}", if privileged { "#" } else { ">" }),
                    };
                    dev_out.write_all(answer.as_bytes()).await.unwrap();
                }
            }
            typed
        });
        let engine =
            Engine::new(&p, vec!["show clock".to_owned()], Some(Zeroizing::new(PW.to_owned())))
                .unwrap();
        let reader = tokio::spawn(async move {
            let mut s = String::new();
            transcript.read_to_string(&mut s).await.unwrap();
            s
        });
        let driven = drive(out, stdin, sink, engine, || {}).await.unwrap();
        assert_eq!(driven, Driven { end: End::Done, password_sent: true });
        let typed = device.await.unwrap();
        assert_eq!(
            typed,
            ["enable", PW, "terminal length 0", "terminal width 511", "show clock", "end", "exit"]
        );
        let t = reader.await.unwrap();
        assert_eq!(t, "r1#show clock\nok\nr1#end\nok\nr1#exit\n");
        assert!(!t.contains(PW));
    }
}
