//! Host inventory types of `ssh_exec` (ADR 0038, package X2): what `list_hosts`, `sesa hosts`
//! and the GUI page "Hosts" show. Never contains secrets: host key fingerprints and system
//! facts only.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// A host key as the inventory knows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyInfo {
    /// `ssh-ed25519`, `ecdsa-sha2-nistp256`, `ssh-rsa`, ...
    pub key_type: String,
    /// `SHA256:...` (unpadded base64, like `ssh-keygen -l`).
    pub fingerprint: String,
}

/// When, through which agent and from which machine a host was seen.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSeen {
    /// Time of use.
    pub at: DateTime<Utc>,
    /// Agent that connected.
    pub agent: String,
    /// Machine it connected from.
    pub machine: String,
}

/// The login shell of a host's OpenSSH server: decides how secrets and files reach the remote
/// command (ADR 0038, R1).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemoteShell {
    /// A POSIX shell (`sh -c` wrapper).
    #[default]
    Posix,
    /// Windows `cmd.exe` (PowerShell wrapper, the command runs in `cmd`).
    Cmd,
    /// Windows PowerShell (PowerShell wrapper, the command runs in PowerShell).
    Powershell,
}

impl RemoteShell {
    /// The name used on the wire and in the configuration.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Posix => "posix",
            Self::Cmd => "cmd",
            Self::Powershell => "powershell",
        }
    }

    /// `cmd` or PowerShell: the run needs the PowerShell wrapper and the `--shell` marker.
    #[must_use]
    pub fn is_windows(self) -> bool {
        self != Self::Posix
    }
}

impl std::str::FromStr for RemoteShell {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, String> {
        match s.trim() {
            "posix" => Ok(Self::Posix),
            "cmd" => Ok(Self::Cmd),
            "powershell" => Ok(Self::Powershell),
            _ => Err(format!("invalid shell `{s}`: use `posix`, `cmd` or `powershell`")),
        }
    }
}

/// The first line [`FACTS_COMMAND`] prints in a shell that does not expand `%OS%` (POSIX,
/// PowerShell).
pub const FACTS_MARKER: &str = "%OS%";

/// The login shell as the output of [`FACTS_COMMAND`] (stdout, or the error of a failed probe)
/// shows it; `None` when unsure.
///
/// - `cmd` knows no `;`: its `echo` prints the whole rest of the line, `%OS%` expanded, in any
///   display language;
/// - PowerShell prints [`FACTS_MARKER`] and `---` lines but nothing for `uname`;
/// - a POSIX shell prints the marker and then the `uname` line.
///
/// The "not recognized" messages of `cmd` and PowerShell are recognized too.
pub fn classify_shell(output: &str) -> Option<RemoteShell> {
    let lines: Vec<&str> = output
        .lines()
        .map(str::trim)
        // the error of a failed probe: `ssh exited with N: <last line>`
        .map(|l| {
            l.strip_prefix("ssh exited with ")
                .and_then(|r| r.split_once(": "))
                .map_or(l, |(_, m)| m)
        })
        .filter(|l| !l.is_empty())
        .collect();
    let first = *lines.first()?;
    if first.starts_with("Windows_NT;") {
        return Some(RemoteShell::Cmd);
    }
    // messages: quoted `uname`, in PowerShell always with the word "cmdlet" (also translated)
    let quoted = |l: &str| l.contains("'uname'") || l.contains("\"uname\"");
    if lines.iter().any(|l| quoted(l)) {
        if output.to_ascii_lowercase().contains("cmdlet") {
            return Some(RemoteShell::Powershell);
        }
        // `'uname' is not recognized ...`, German `Der Befehl "uname" ist ...`
        if lines.iter().any(|l| {
            l.starts_with("'uname'") || l.starts_with("\"uname\"") || l.contains("Befehl \"uname\"")
        }) {
            return Some(RemoteShell::Cmd);
        }
        return None;
    }
    let sep = lines.iter().position(|l| *l == "---")?;
    if first == FACTS_MARKER {
        return Some(if sep > 1 { RemoteShell::Posix } else { RemoteShell::Powershell });
    }
    // without the marker (a `uname` line before the first separator)
    (sep > 0).then_some(RemoteShell::Posix)
}

/// True when the error output of a failed POSIX-wrapper run looks like Windows `cmd` or
/// PowerShell ran it.
#[must_use]
pub fn looks_like_windows_shell_error(stderr: &str) -> bool {
    [
        "is not recognized as",
        "is not recognized as the name",
        "syntax error: unexpected end of file",
        "The system cannot find the path specified",
        "ist entweder falsch geschrieben",
        "wurde nicht als Name eines Cmdlet",
    ]
    .iter()
    .any(|m| stderr.contains(m))
}

/// System facts collected by sesa itself (read-only commands, never by the agent).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostFacts {
    /// `uname -srm`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uname: Option<String>,
    /// `ID` of `/etc/os-release`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_id: Option<String>,
    /// `VERSION_ID` of `/etc/os-release`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_version_id: Option<String>,
    /// `PRETTY_NAME` of `/etc/os-release`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os_pretty_name: Option<String>,
    /// `hostname` as the remote system reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    /// Time of the probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub collected_at: Option<DateTime<Utc>>,
    /// The login shell the probe saw (R1); `None`: unknown (treated as POSIX).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<RemoteShell>,
}

/// A login item whose password `su` accepted for one su user of a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostSuItem {
    /// The su target user.
    pub user: String,
    /// Item name.
    pub item: String,
    /// Item reference (approvers only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_ref: Option<String>,
}

/// What the client saw of one su step of a run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuStepResult {
    /// No password was typed, or the outcome cannot be told.
    Unused,
    /// The password was typed and the step went on to the command.
    Accepted,
    /// The password was typed and su did not accept it.
    Rejected,
}

/// One host of the inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostInfo {
    /// The host as the agent or user named it (`web1`, an alias of the ssh config).
    pub name: String,
    /// The resolved `HostName` (what ssh connects to).
    pub hostname: String,
    /// SSH port.
    pub port: u16,
    /// Remote login user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Known host keys.
    pub host_keys: Vec<HostKeyInfo>,
    /// The jump hosts this host is reached through (`-J` list, outermost first), J1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// The remembered key was the caller's own ssh-agent (no vault key).
    #[serde(default)]
    pub local_agent: bool,
    /// Name of the remembered vault key item (never its reference for agents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_item: Option<String>,
    /// Fingerprint of the remembered key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_fingerprint: Option<String>,
    /// Reference of the remembered key item (approvers only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_ref: Option<String>,
    /// Name of the remembered login item whose password worked here (X3); never the
    /// reference for agents, never the password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_item: Option<String>,
    /// Reference of the remembered login item (approvers only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_ref: Option<String>,
    /// Remembered su password items, one per su user.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub su_items: Vec<HostSuItem>,
    /// First and last use (approvers only: they name agents and machines).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen: Option<HostSeen>,
    /// Last use.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<HostSeen>,
    /// The last successful run that forwarded the agent to this host (ADR 0038, F1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_agent_used: Option<DateTime<Utc>>,
    /// System facts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<HostFacts>,
    /// Why collecting the facts failed (the last attempt).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts_error: Option<String>,
    /// Account and item of the inventory entry (approvers only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// Item of the inventory entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
}

/// Answer of a rekey preview: the stored and the currently scanned keys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RekeyPreview {
    /// Stored keys.
    pub old: Vec<HostKeyInfo>,
    /// Scanned keys.
    pub new: Vec<HostKeyInfo>,
}

/// The text of a host key discovery's approved string in place of a remote command (J1): the
/// discovery connects as far as the key exchange and never authenticates, so it is never run.
pub const DISCOVER_COMMAND: &str = sesa_core::model::DISCOVER_COMMAND;

/// The fixed read-only command sesa runs itself to collect the system facts (never agent
/// text): `echo %OS%` (the shell marker, see [`classify_shell`]), `uname -srm`,
/// `/etc/os-release`, `hostname`, separated by `---` lines. No redirection: `cmd` would fail on
/// `/dev/null` before printing anything. A missing `/etc/os-release` gives an empty middle
/// section (the error output of a successful probe is ignored).
pub const FACTS_COMMAND: &str =
    "echo %OS%; uname -srm; echo ---; cat /etc/os-release; echo ---; hostname";

/// Longest probe output the daemon accepts.
pub const MAX_FACTS_OUTPUT: usize = 16 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_probe_output() {
        use RemoteShell::{Cmd, Posix, Powershell};
        for (out, want) in [
            ("%OS%\nLinux 6.1.0-18-amd64 x86_64\n---\nID=debian\n---\nweb1\n", Some(Posix)),
            ("Linux 6.1 x86_64\n---\n---\nweb1\n", Some(Posix)),
            (
                "Windows_NT; uname -srm; echo ---; cat /etc/os-release; echo ---; hostname\r\n",
                Some(Cmd),
            ),
            ("%OS%\r\n---\r\n---\r\nDESKTOP-1\r\n", Some(Powershell)),
            (
                "ssh exited with 1: 'uname' is not recognized as an internal or external command,",
                Some(Cmd),
            ),
            (
                "Der Befehl \"uname\" ist entweder falsch geschrieben oder\nkonnte nicht gefunden werden.",
                Some(Cmd),
            ),
            (
                "uname : The term 'uname' is not recognized as the name of a cmdlet, function, script file, or operable program.",
                Some(Powershell),
            ),
            (
                "uname: The term 'uname' is not recognized as a name of a cmdlet, function, script file.",
                Some(Powershell),
            ),
            ("The system cannot find the path specified.", None),
            ("sh: 1: uname: not found", None),
            ("", None),
            ("---\n---\n", None),
        ] {
            assert_eq!(classify_shell(out), want, "{out:?}");
        }
    }

    #[test]
    fn recognizes_windows_shell_errors() {
        assert!(looks_like_windows_shell_error(
            "'sh' is not recognized as an internal or external command,"
        ));
        assert!(looks_like_windows_shell_error(
            "sesa-ssh: -c: line 1: syntax error: unexpected end of file"
        ));
        assert!(!looks_like_windows_shell_error("sh: 1: foo: not found"));
    }
}
