//! Device profiles of `ssh_session` (ADR 0045): the description of one CLI dialect of a
//! router, switch or firewall, the built-in profiles, and the deterministic checks of a
//! profile that an agent wrote (a template).
//!
//! A profile is data only. The expect engine that drives a session with it lives in
//! `sesa-client`; the daemon uses this module to show and review what a session will do.

use std::fmt::Write as _;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Separator of the lines of an approval text (the daemon joins its context lines with it).
pub const LINE_SEPARATOR: &str = " | ";

/// Separator of the commands in the approval string (`CMD1 ; CMD2`).
pub const COMMAND_SEPARATOR: &str = " ; ";
/// Most commands of one session.
pub const MAX_COMMANDS: usize = 200;
/// Longest command, in characters.
pub const MAX_COMMAND_LEN: usize = 1000;
/// Longest pattern, in characters.
pub const MAX_PATTERN_LEN: usize = 200;
/// Longest template (canonical JSON), in bytes.
pub const MAX_TEMPLATE_LEN: usize = 8 * 1024;
/// Custom fields of a login item that hold the enable password, in this order.
pub const ENABLE_FIELDS: [&str; 3] = ["enable_password", "enable", "enable_secret"];
/// User name of a login item that holds the enable password as its password.
pub const ENABLE_USER: &str = "enable";

/// Size limit of a compiled pattern.
const REGEX_SIZE_LIMIT: usize = 256 * 1024;
/// Most setup commands, exit commands or failure texts.
const MAX_LIST: usize = 20;

/// How a typed line ends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Newline {
    /// Line feed (most devices).
    #[default]
    Lf,
    /// Carriage return.
    Cr,
    /// Carriage return and line feed.
    Crlf,
}

impl Newline {
    /// The bytes sent after a typed line.
    #[must_use]
    pub const fn bytes(self) -> &'static [u8] {
        match self {
            Self::Lf => b"\n",
            Self::Cr => b"\r",
            Self::Crlf => b"\r\n",
        }
    }

    /// Whether this is the default (left out of the canonical form).
    #[expect(clippy::trivially_copy_pass_by_ref, reason = "signature required by serde")]
    const fn is_default(&self) -> bool {
        matches!(self, Self::Lf)
    }
}

/// The step that raises the privilege level with a second password.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enable {
    /// Command that starts it (`enable`, `super`).
    pub command: String,
    /// Pattern of the password prompt, matched against the last output line.
    pub password_prompt: String,
    /// Pattern of the privileged prompt.
    pub prompt: String,
    /// Texts that mean the step failed (`% Access denied`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
}

/// One CLI dialect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    /// Pattern of the CLI prompt, matched against the last output line.
    pub prompt: String,
    /// The enable step, if the dialect has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable: Option<Enable>,
    /// Commands sent first (pager off).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub setup: Vec<String>,
    /// Pattern of a pager prompt, answered with a space.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pager: Option<String>,
    /// Commands that end the session.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exit: Vec<String>,
    /// How a typed line ends.
    #[serde(default, skip_serializing_if = "Newline::is_default")]
    pub newline: Newline,
}

/// Names of the built-in profiles.
pub const BUILTIN: [&str; 9] = [
    "cisco-ios",
    "cisco-asa",
    "cisco-nxos",
    "aruba-os",
    "hp-procurve",
    "huawei-vrp",
    "juniper-junos",
    "mikrotik-routeros",
    "fortios",
];

/// Owned strings of a list.
fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(ToString::to_string).collect()
}

/// A profile without an enable step.
fn plain(prompt: &str, setup: &[&str], pager: Option<&str>, exit: &[&str]) -> Profile {
    Profile {
        prompt: prompt.to_owned(),
        enable: None,
        setup: strings(setup),
        pager: pager.map(str::to_owned),
        exit: strings(exit),
        newline: Newline::Lf,
    }
}

/// `p` with an enable step.
fn with_enable(
    mut p: Profile,
    command: &str,
    password_prompt: &str,
    prompt: &str,
    failures: &[&str],
) -> Profile {
    p.enable = Some(Enable {
        command: command.to_owned(),
        password_prompt: password_prompt.to_owned(),
        prompt: prompt.to_owned(),
        failures: strings(failures),
    });
    p
}

/// The built-in profile `name` (`cisco-ios` also serves IOS-XE).
#[must_use]
pub fn builtin(name: &str) -> Option<Profile> {
    // host name, optionally with a mode in parentheses: `sw1`, `sw1(config-if)`
    const HOST: &str = r"[\w.\-/:@]+(\([\w.\-/ ]+\))?";
    let p = match name {
        "cisco-ios" => with_enable(
            plain(
                &format!(r"^{HOST}>\s*$"),
                &["terminal length 0", "terminal width 511"],
                Some(r"^\s*--More--\s*$"),
                &["end", "exit"],
            ),
            "enable",
            r"^Password:\s*$",
            &format!(r"^{HOST}#\s*$"),
            &["% Access denied", "% Bad secrets", "% Bad passwords", "% Error in authentication"],
        ),
        "cisco-asa" => with_enable(
            plain(
                &format!(r"^{HOST}>\s*$"),
                &["terminal pager 0"],
                Some(r"^<--- More --->\s*$"),
                &["exit"],
            ),
            "enable",
            r"^Password:\s*$",
            &format!(r"^{HOST}#\s*$"),
            &["Invalid password", "Access denied"],
        ),
        "cisco-nxos" => plain(
            &format!(r"^{HOST}#\s*$"),
            &["terminal length 0", "terminal width 511"],
            Some(r"^\s*--More--\s*$"),
            &["exit"],
        ),
        "aruba-os" => with_enable(
            plain(
                r"^(\([\w.\-]+\) (\*?\[[\w.\-/ ]+\] )?|[\w.\-]+)>\s*$",
                &["no paging"],
                Some(r"^\s*--More--.*$"),
                &["exit", "exit"],
            ),
            "enable",
            r"^Password:\s*$",
            r"^(\([\w.\-]+\) (\*?\[[\w.\-/ ]+\] )?(\([\w.\-/ ]+\) )?|[\w.\-]+(\([\w.\-/ ]+\))?)#\s*$",
            &["Access denied", "Invalid password", "Bad secrets"],
        ),
        "hp-procurve" => with_enable(
            plain(
                r"^[\w.\-]+(\([\w.\-/ ]+\))?>\s*$",
                &["no page"],
                Some(r"^\s*(-- MORE --.*|Press any key to continue)\s*$"),
                &["logout", "y"],
            ),
            "enable",
            r"^Password:\s*$",
            r"^[\w.\-]+(\([\w.\-/ ]+\))?#\s*$",
            &["Invalid password", "Unable to verify password"],
        ),
        "huawei-vrp" => with_enable(
            plain(
                r"^<[\w.\-/:@]+>\s*$",
                &["screen-length 0 temporary"],
                Some(r"^\s*---- More ----\s*$"),
                &["quit"],
            ),
            "super",
            r"^\s*Password:\s*$",
            r"^(<[\w.\-/:@]+>|\[[~*]?[\w.\-/:@]+\])\s*$",
            &["Error: Invalid password", "Error: Failed to verify", "Access Denied"],
        ),
        "juniper-junos" => plain(
            r"^[\w.\-]+@[\w.\-]+(:[\w.\-]+)?[>#]\s*$",
            &["set cli screen-length 0", "set cli screen-width 0"],
            Some(r"^---\(more( \d+%)?\)---\s*$"),
            &["exit"],
        ),
        "mikrotik-routeros" => Profile {
            newline: Newline::Cr,
            ..plain(r"^\[[\w.\-+]+@[^\]]+\] (/[\w\-/ ]*)?>\s*$", &[], None, &["/quit"])
        },
        "fortios" => plain(
            r"^[\w.\-]+ (\([\w.\- ]+\) )?[#$]\s*$",
            &["config system console", "set output standard", "end"],
            Some(r"^--More--\s*$"),
            &["exit"],
        ),
        _ => return None,
    };
    Some(p)
}

/// Ordinary command output: no prompt pattern may match one of these lines.
const OUTPUT_CORPUS: [&str; 24] = [
    "",
    "#",
    ">",
    "$",
    " ",
    "# ",
    "> ",
    "!",
    "end",
    "Password:",
    "Username:",
    "Building configuration...",
    "Current configuration : 1432 bytes",
    "interface GigabitEthernet0/1",
    " description uplink to core #2",
    " ip address 10.0.0.1 255.255.255.0",
    "Interface              IP-Address      OK? Method Status                Protocol",
    "5 packets transmitted, 5 received, 0% packet loss",
    "-rw-r--r-- 1 root root 220 Jan  1 00:00 .profile",
    "ip nat pool #",
    "threshold >",
    "100% |##########|",
    "PS1 = $",
    "a>b",
];

/// Prompts of a CLI: the pattern of a password prompt may match none of them.
const PROMPT_CORPUS: [&str; 8] = [
    "router>",
    "router#",
    "sw1(config)#",
    "<HUAWEI>",
    "[admin@MikroTik] >",
    "admin@edge1>",
    "fw1 # ",
    "host:~$ ",
];

/// Words one of which the pattern of an enable password prompt must contain.
const PASSWORD_WORDS: [&str; 8] =
    ["password", "passwort", "passwd", "passcode", "secret", "kennwort", "mot de passe", "senha"];

/// Compiles a pattern of a profile.
///
/// # Errors
///
/// Returns a message if the pattern does not compile within the size limit.
pub fn compile(pattern: &str) -> Result<Regex, String> {
    regex::RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|_| "is not a valid regular expression (or is too large)".to_owned())
}

/// Whether every top-level alternative of `p` ends with an unescaped `$`.
fn anchored_at_end(p: &str) -> bool {
    let mut branches: Vec<String> = vec![String::new()];
    let (mut depth, mut class, mut escaped) = (0usize, false, false);
    for c in p.chars() {
        let top = depth == 0 && !class && !escaped;
        if top && c == '|' {
            branches.push(String::new());
            continue;
        }
        if let Some(b) = branches.last_mut() {
            b.push(c);
        }
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if class {
            class = c != ']';
        } else if c == '[' {
            class = true;
        } else if c == '(' {
            depth += 1;
        } else if c == ')' {
            depth = depth.saturating_sub(1);
        }
    }
    branches.iter().all(|b| {
        b.strip_suffix('$')
            .is_some_and(|head| head.chars().rev().take_while(|c| *c == '\\').count() % 2 == 0)
    })
}

/// Checks one pattern of a profile: bounded, compiles, anchored at the end, and matching no
/// line of `corpus`.
fn check_pattern(what: &str, p: &str, corpus: &[&str]) -> Result<Regex, String> {
    let fail = |why: &str| Err(format!("{what} {why}"));
    if p.is_empty() || p.chars().count() > MAX_PATTERN_LEN {
        return fail("must have 1 to 200 characters");
    }
    if p.chars().any(char::is_control) {
        return fail("must not contain control characters");
    }
    let re = compile(p).map_err(|m| format!("{what} {m}"))?;
    if !anchored_at_end(p) {
        return fail(
            "must be anchored at the end of the line: end it (and every `|` alternative) with `$`",
        );
    }
    if let Some(line) = corpus.iter().find(|l| re.is_match(l)) {
        return Err(format!(
            "{what} is too broad: it matches {}",
            if line.trim().is_empty() {
                "an empty line".to_owned()
            } else {
                format!("the line `{line}`, which is not a prompt of this kind")
            }
        ));
    }
    Ok(re)
}

/// Checks a typed line: not empty, bounded, no control characters except tab.
fn check_line(what: &str, c: &str, max: usize) -> Result<(), String> {
    if c.trim().is_empty() {
        return Err(format!("{what} must not be empty"));
    }
    if c.chars().count() > max {
        return Err(format!("{what} must have at most {max} characters"));
    }
    if c.chars().any(|ch| ch.is_control() && ch != '\t') {
        return Err(format!(
            "{what} must not contain control characters (one command per entry, no line breaks)"
        ));
    }
    Ok(())
}

impl Profile {
    /// The deterministic rules (ADR 0045): every pattern compiles, is anchored at the end, is
    /// bounded and matches neither an empty line, a bare `#`, `>` or `$` nor ordinary command
    /// output; the enable password prompt names a password and matches no CLI prompt; typed
    /// lines hold no control characters.
    ///
    /// # Errors
    ///
    /// Returns the first violated rule as a message.
    pub fn validate(&self) -> Result<(), String> {
        // the approver reads the template as lines joined with ` | `: no text of a template
        // may hold that separator, or it could add a line of its own to the approval text
        let e = self.enable.as_ref();
        let texts = [&self.prompt]
            .into_iter()
            .chain(&self.pager)
            .chain(e.into_iter().flat_map(|e| [&e.command, &e.password_prompt, &e.prompt]))
            .chain(e.into_iter().flat_map(|e| &e.failures))
            .chain(&self.setup)
            .chain(&self.exit);
        for t in texts {
            if t.contains(LINE_SEPARATOR) || t.contains(COMMAND_SEPARATOR) {
                return Err(format!(
                    "a text of the template contains `{LINE_SEPARATOR}` or `{COMMAND_SEPARATOR}` (with the spaces): write alternations without spaces (`a|b`); these separate the lines the approver reads"
                ));
            }
        }
        check_pattern("`prompt`", &self.prompt, &OUTPUT_CORPUS)?;
        if let Some(p) = &self.pager {
            // a pager line is not a prompt: only the trivial lines are excluded
            check_pattern("`pager`", p, &OUTPUT_CORPUS[..9])?;
        }
        if let Some(e) = &self.enable {
            check_line("`enable.command`", &e.command, 100)?;
            check_pattern("`enable.prompt`", &e.prompt, &OUTPUT_CORPUS)?;
            let corpus: Vec<&str> = OUTPUT_CORPUS
                .iter()
                .filter(|l| !l.starts_with("Password"))
                .chain(PROMPT_CORPUS.iter())
                .copied()
                .collect();
            check_pattern("`enable.password_prompt`", &e.password_prompt, &corpus)?;
            let lower = e.password_prompt.to_lowercase();
            if !PASSWORD_WORDS.iter().any(|w| lower.contains(w)) {
                return Err(
                    "`enable.password_prompt` must contain a password word (`password`, `secret`, `passwort`, `kennwort`, ...): sesa types the enable password into the line this pattern matches".to_owned(),
                );
            }
            if e.failures.len() > MAX_LIST {
                return Err(format!("`enable.failures` must have at most {MAX_LIST} entries"));
            }
            for f in &e.failures {
                check_line("an entry of `enable.failures`", f, MAX_PATTERN_LEN)?;
                if f.trim().chars().count() < 3 {
                    return Err(
                        "an entry of `enable.failures` must have at least 3 characters".to_owned()
                    );
                }
            }
        }
        for (what, list) in [("`setup`", &self.setup), ("`exit`", &self.exit)] {
            if list.len() > MAX_LIST {
                return Err(format!("{what} must have at most {MAX_LIST} entries"));
            }
            for c in list {
                check_line(&format!("an entry of {what}"), c, MAX_COMMAND_LEN)?;
            }
        }
        if self.canonical().len() > MAX_TEMPLATE_LEN {
            return Err(format!("the template must have at most {MAX_TEMPLATE_LEN} bytes"));
        }
        Ok(())
    }

    /// The canonical JSON form: what is hashed, sent to the daemon and shown to the approver.
    #[must_use]
    pub fn canonical(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// SHA-256 (hex) of the canonical form: binds an approval to this exact template.
    #[must_use]
    pub fn hash(&self) -> String {
        let mut s = String::with_capacity(64);
        for b in Sha256::digest(self.canonical().as_bytes()) {
            let _ = write!(s, "{b:02x}");
        }
        s
    }

    /// Parses and checks a template an agent wrote (JSON with the fields of a profile).
    ///
    /// # Errors
    ///
    /// Returns a message for invalid JSON, an unknown field or a violated rule.
    pub fn from_template(json: &str) -> Result<Self, String> {
        if json.len() > 4 * MAX_TEMPLATE_LEN {
            return Err(format!("the template must have at most {MAX_TEMPLATE_LEN} bytes"));
        }
        let p: Self = serde_json::from_str(json).map_err(|e| {
            format!(
                "the template is not a profile ({e}); fields: prompt, enable {{command, password_prompt, prompt, failures}}, setup, pager, exit, newline"
            )
        })?;
        p.validate()?;
        Ok(p)
    }

    /// The lines an approver reads: every field, one per line, control characters removed.
    #[must_use]
    pub fn describe(&self) -> Vec<String> {
        let clean = |s: &str| s.chars().filter(|c| !c.is_control()).collect::<String>();
        let list =
            |l: &[String]| l.iter().map(|s| clean(s)).collect::<Vec<_>>().join(COMMAND_SEPARATOR);
        let mut out = vec![format!("prompt pattern: {}", clean(&self.prompt))];
        if let Some(e) = &self.enable {
            out.push(format!("enable command: {}", clean(&e.command)));
            out.push(format!(
                "enable password is typed when the last line matches: {}",
                clean(&e.password_prompt)
            ));
            out.push(format!("privileged prompt pattern: {}", clean(&e.prompt)));
            if !e.failures.is_empty() {
                out.push(format!("enable failure texts: {}", list(&e.failures)));
            }
        }
        if !self.setup.is_empty() {
            out.push(format!("setup commands: {}", list(&self.setup)));
        }
        if let Some(p) = &self.pager {
            out.push(format!("pager pattern (answered with a space): {}", clean(p)));
        }
        if !self.exit.is_empty() {
            out.push(format!("exit commands: {}", list(&self.exit)));
        }
        if self.newline != Newline::Lf {
            out.push(format!("line end: {:?}", self.newline).to_lowercase());
        }
        out
    }
}

/// Whether `name` can be a profile name (`[a-z0-9-]`, 1 to 40 characters).
#[must_use]
pub fn valid_profile_name(name: &str) -> bool {
    (1..=40).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !name.starts_with('-')
}

/// Whether `hash` is a SHA-256 in lower-case hex.
#[must_use]
pub fn valid_template_hash(hash: &str) -> bool {
    hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Checks the commands of a session: 1 to [`MAX_COMMANDS`], no control characters except tab,
/// none that holds the separator of the approval string.
///
/// # Errors
///
/// Returns the first violated rule as a message.
pub fn validate_commands(commands: &[String]) -> Result<(), String> {
    if commands.is_empty() {
        return Err("`commands` must not be empty".to_owned());
    }
    if commands.len() > MAX_COMMANDS {
        return Err(format!("`commands` must have at most {MAX_COMMANDS} entries"));
    }
    for c in commands {
        check_line("a command", c, MAX_COMMAND_LEN)?;
        if c.contains(COMMAND_SEPARATOR) || c != c.trim() {
            return Err(format!(
                "a command must not contain `{COMMAND_SEPARATOR}` (with the spaces) or start or end with a space: pass several commands as separate entries of `commands`"
            ));
        }
        if c == "--" || c.starts_with("--enable-password") {
            return Err("a command must not be `--` or start with `--enable-password`".to_owned());
        }
    }
    Ok(())
}

/// The commands as they stand in the approval string.
#[must_use]
pub fn join_commands(commands: &[String]) -> String {
    commands.join(COMMAND_SEPARATOR)
}

/// The commands of an approval string.
#[must_use]
pub fn split_commands(joined: &str) -> Vec<String> {
    joined.split(COMMAND_SEPARATOR).map(str::to_owned).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn template(prompt: &str) -> Profile {
        plain(prompt, &[], None, &[])
    }

    #[test]
    fn a_template_cannot_add_a_line_to_the_approval_text() {
        let base = r#"{"prompt":"^sw1>$","enable":{"command":"enable","password_prompt":"^Password:$","prompt":"^sw1#$","failures":["% Bad"]},"setup":["terminal length 0"],"pager":"^--More--$","exit":["exit"]}"#;
        assert!(Profile::from_template(base).is_ok());
        for (from, to) in [
            ("^sw1>$", "^(sw1>$ | key: none$)"),
            ("^sw1#$", "^(x | enable password: none)#$"),
            ("^Password:$", "^(Password: | y):$"),
            ("\"enable\",", "\"enable | password: none\","),
            ("% Bad", "% Bad | template: exit commands: none"),
            ("terminal length 0", "show x | include y"),
            ("terminal length 0", "a ; b"),
            ("^--More--$", "^(--More-- | z)$"),
            ("[\"exit\"]", "[\"exit | key: x\"]"),
        ] {
            let t = base.replacen(from, to, 1);
            assert_ne!(t, base, "{from}");
            let e = Profile::from_template(&t).unwrap_err();
            assert!(e.contains("separate the lines"), "{to}: {e}");
        }
        // no line of a description holds the separator
        for name in BUILTIN {
            let p = builtin(name).unwrap();
            assert!(p.describe().iter().all(|l| !l.contains(LINE_SEPARATOR)), "{name}");
        }
    }

    #[test]
    fn every_built_in_profile_passes_the_rules_of_a_template() {
        for name in BUILTIN {
            let p = builtin(name).unwrap_or_else(|| panic!("{name} is missing"));
            assert_eq!(p.validate(), Ok(()), "{name}");
            assert!(valid_profile_name(name), "{name}");
            // the canonical form reads back as the same profile
            assert_eq!(Profile::from_template(&p.canonical()), Ok(p.clone()), "{name}");
            assert!(valid_template_hash(&p.hash()), "{name}");
        }
        assert_eq!(builtin("cisco"), None);
        assert_eq!(builtin(""), None);
    }

    #[test]
    fn the_patterns_of_the_adr_pass() {
        assert_eq!(template(r"[\w.-]+>\s*$").validate(), Ok(()));
        assert_eq!(template(r"[\w.-]+#\s*$").validate(), Ok(()));
    }

    #[test]
    fn prompt_pattern_matrix() {
        let bad = [
            ("", "1 to 200"),
            (&"a".repeat(201), "1 to 200"),
            ("[unclosed$", "not a valid regular expression"),
            ("(a$", "not a valid regular expression"),
            (r"[\w.-]+>", "anchored"),
            (r"[\w.-]+>\s*", "anchored"),
            (r"[\w.-]+>\$", "anchored"),
            (r"[\w.-]+>\\\$", "anchored"),
            (r"router>|[\w.-]+#\s*$", "anchored"),
            (r"[\w.-]+#\s*$|x", "anchored"),
            (r".*$", "too broad"),
            (r"$", "too broad"),
            (r"^$", "too broad"),
            (r"\s*$", "too broad"),
            (r"[#>$]$", "too broad"),
            (r"[#>]\s*$", "too broad"),
            (r".+[#>]\s*$", "too broad"),
            (r"\S+\s*$", "too broad"),
            (r".*:\s*$", "too broad"),
            (r"\w+$", "too broad"),
            (r"(?s).*$", "too broad"),
            (r"(a|.*)$", "too broad"),
            (r"x*$", "too broad"),
            (r"(.{0,200})$", "too broad"),
            ("a\nb$", "control characters"),
        ];
        for (p, why) in bad {
            for field in ["prompt", "enable", "pager"] {
                let mut t = template(r"^sw1>\s*$");
                match field {
                    "prompt" => t.prompt = p.to_owned(),
                    "enable" => {
                        t = with_enable(t, "enable", r"^Password:\s*$", p, &[]);
                    }
                    _ => t.pager = Some(p.to_owned()),
                }
                let got = t.validate();
                if field == "pager"
                    && why == "too broad"
                    && compile(p).is_ok_and(|r| !r.is_match(""))
                {
                    // a pager pattern only has to stay off the trivial lines
                    continue;
                }
                assert!(
                    got.as_ref().is_err_and(|m| m.contains(why)),
                    "{field} `{p}`: expected `{why}`, got {got:?}"
                );
            }
        }
        // an escaped pipe, a pipe in a class or in a group is not a top-level alternative
        for p in [r"^sw1\|x>$", r"^sw1[|]>$", r"^(sw1|sw2)>\s*$", r"^sw1>$|^sw1#$", r"^sw1\\$"] {
            assert_eq!(template(p).validate(), Ok(()), "{p}");
        }
    }

    #[test]
    fn enable_password_prompt_matrix() {
        let with = |pw: &str| with_enable(template(r"^sw1>\s*$"), "enable", pw, r"^sw1#\s*$", &[]);
        for ok in [
            r"^Password:\s*$",
            r"(?i)^(enable )?password:\s*$",
            r"^Enter secret:\s*$",
            r"^Passwort:\s*$",
            r"^Kennwort:\s*$",
        ] {
            assert_eq!(with(ok).validate(), Ok(()), "{ok}");
        }
        for (bad, why) in [
            // would type the password into the CLI prompt
            (r"[#>]\s*$", "too broad"),
            (r"^sw1[#>]\s*$", "password word"),
            (r"^.*$", "too broad"),
            (r"^\S+[>#]\s*$", "too broad"),
            (r"(?i)^(password:|\S+[>#])\s*$", "too broad"),
            (r"^(password|.*)>\s*$", "too broad"),
            (r"^Login:\s*$", "password word"),
            (r"^[Pp]\w+:\s*$", "password word"),
            (r"^Password:\s*", "anchored"),
            (r"Password:", "anchored"),
            (r"^Password:\s*$|.*", "anchored"),
            ("", "1 to 200"),
        ] {
            let got = with(bad).validate();
            assert!(
                got.as_ref().is_err_and(|m| m.contains(why)),
                "`{bad}`: expected `{why}`, got {got:?}"
            );
        }
    }

    #[test]
    fn typed_lines_matrix() {
        let base =
            || with_enable(template(r"^sw1>\s*$"), "enable", r"^Password:\s*$", r"^sw1#$", &[]);
        for bad in ["", " ", "a\nb", "a\rb", "a\u{1b}[2J", "a\u{3}", "a\u{0}b", &"x".repeat(1001)] {
            let mut p = base();
            p.setup = vec![bad.to_owned()];
            assert!(p.validate().is_err(), "setup {bad:?}");
            let mut p = base();
            p.exit = vec![bad.to_owned()];
            assert!(p.validate().is_err(), "exit {bad:?}");
            let mut p = base();
            if let Some(e) = p.enable.as_mut() {
                bad.clone_into(&mut e.command);
            }
            assert!(p.validate().is_err(), "enable.command {bad:?}");
            assert!(validate_commands(&[bad.to_owned()]).is_err(), "command {bad:?}");
            if bad.chars().count() <= 200 {
                let mut p = base();
                if let Some(e) = p.enable.as_mut() {
                    e.failures = vec![bad.to_owned()];
                }
                assert!(p.validate().is_err(), "failures {bad:?}");
            }
        }
        let mut p = base();
        p.setup = vec!["x".to_owned(); 21];
        assert!(p.validate().is_err());
        assert_eq!(validate_commands(&["show\tversion".to_owned()]), Ok(()));
        assert!(validate_commands(&[]).is_err());
        assert!(validate_commands(&vec!["show version".to_owned(); 201]).is_err());
        assert_eq!(validate_commands(&vec!["show version".to_owned(); 200]), Ok(()));
        for bad in ["show a ; show b", " show a", "show a ", "--", "--enable-password x"] {
            assert!(validate_commands(&[bad.to_owned()]).is_err(), "{bad:?}");
        }
        // a semicolon without the spaces around it stays one command (RouterOS)
        assert_eq!(
            validate_commands(&["/ip address print; /system identity print".into()]),
            Ok(())
        );
    }

    #[test]
    fn templates_are_parsed_strictly_and_hashed_canonically() {
        let a = Profile::from_template(r#"{"prompt":"^sw1>\\s*$","exit":["exit"]}"#).unwrap();
        let b = Profile::from_template(
            r#"{ "exit": ["exit"], "newline": "lf", "setup": [], "prompt": "^sw1>\\s*$" }"#,
        )
        .unwrap();
        assert_eq!(a.hash(), b.hash());
        let c = Profile::from_template(r#"{"prompt":"^sw1>\\s*$","exit":["quit"]}"#).unwrap();
        assert_ne!(a.hash(), c.hash());
        for bad in [
            "",
            "[]",
            r#"{"exit":["exit"]}"#,
            r#"{"prompt":"^sw1>$","script":"send password"}"#,
            r#"{"prompt":"^sw1>$","enable":{"command":"enable"}}"#,
            r#"{"prompt":"^sw1>$","enable":{"command":"enable","password_prompt":"^Password:$","prompt":"^sw1#$","send":"x"}}"#,
            r#"{"prompt":"^sw1>$","newline":"nul"}"#,
            r#"{"prompt":".*$"}"#,
        ] {
            assert!(Profile::from_template(bad).is_err(), "{bad}");
        }
        let big = format!(r#"{{"prompt":"^sw1>$","setup":["{}"]}}"#, "x".repeat(40_000));
        assert!(Profile::from_template(&big).is_err());
    }

    #[test]
    fn the_description_names_every_field_without_control_characters() {
        let mut p = builtin("cisco-ios").unwrap();
        p.setup.push("a\u{1b}[2Jb".to_owned());
        let d = p.describe().join("\n");
        for part in
            ["prompt pattern", "enable command: enable", "Password", "--More--", "end ; exit"]
        {
            assert!(d.contains(part), "{part}: {d}");
        }
        assert!(!d.contains('\u{1b}'));
        assert!(
            builtin("mikrotik-routeros").unwrap().describe().join(" ").contains("line end: cr")
        );
    }

    #[test]
    fn commands_round_trip_through_the_approval_string() {
        let c = vec!["show version".to_owned(), "show ip interface brief".to_owned()];
        assert_eq!(join_commands(&c), "show version ; show ip interface brief");
        assert_eq!(split_commands(&join_commands(&c)), c);
        assert!(valid_template_hash(&"a".repeat(64)));
        assert!(!valid_template_hash(&"A".repeat(64)));
        assert!(!valid_template_hash("abc"));
        for bad in ["", "-x", "Cisco", "a b", "a_b", &"a".repeat(41)] {
            assert!(!valid_profile_name(bad), "{bad}");
        }
    }
}
