//! Pure helpers of the Windows backend (command line, environment block, console input). They
//! have no Windows dependency, so their tests run on every platform.

/// Quotes one argument by the MSVCRT / `CommandLineToArgvW` rules and appends it to `out`.
pub fn append_arg(out: &mut String, arg: &str) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\x0b', '"']) {
        out.push_str(arg);
        return;
    }
    append_quoted(out, arg);
}

/// Like [`append_arg`], but always with quotes: the MSYS runtime (Git Bash) expands `*` and `?`
/// of unquoted arguments that a native program passes.
fn append_quoted(out: &mut String, arg: &str) {
    out.push('"');
    let mut backslashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                // 2n+1 backslashes before a quote: n literal ones and an escaped quote.
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    // Backslashes before the closing quote are doubled.
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
}

/// The command line for `CreateProcessW`. The program name follows other rules than the
/// arguments (no escaping), so it cannot contain a quote.
/// `quote_all` puts quotes around every argument.
pub fn command_line(argv: &[String], quote_all: bool) -> Result<String, &'static str> {
    let mut it = argv.iter();
    let program = it.next().ok_or("empty command")?;
    if argv.iter().any(|a| a.contains('\0')) {
        return Err("argument contains a NUL byte");
    }
    if program.contains('"') {
        return Err("program name contains a quote");
    }
    let mut out = if program.is_empty() || program.contains([' ', '\t']) {
        format!("\"{program}\"")
    } else {
        program.clone()
    };
    for a in it {
        out.push(' ');
        if quote_all {
            append_quoted(&mut out, a);
        } else {
            append_arg(&mut out, a);
        }
    }
    Ok(out)
}

/// True if Windows would run `path` through `cmd.exe`.
#[expect(clippy::case_sensitive_file_extension_comparisons, reason = "`p` is lowercased above")]
pub fn is_batch_file(path: &str) -> bool {
    // Windows ignores trailing dots and blanks of a file name.
    let p = path.trim_end_matches([' ', '.']).to_ascii_lowercase();
    p.ends_with(".bat") || p.ends_with(".cmd")
}

/// Command line that runs the batch file `script` with `args` through `cmd.exe`. `cmd.exe` does
/// not follow the MSVCRT rules: every word is quoted (which disarms `&|<>^()`), and what cannot
/// be neutralised inside quotes is refused.
pub fn batch_command_line(script: &str, args: &[String]) -> Result<String, &'static str> {
    let mut out = String::from("cmd.exe /d /v:off /s /c \"");
    for (i, word) in std::iter::once(script).chain(args.iter().map(String::as_str)).enumerate() {
        if word.contains(['"', '%', '\r', '\n', '\0']) {
            return Err("arguments of a batch file cannot contain quotes, `%` or line breaks");
        }
        if i > 0 {
            out.push(' ');
        }
        out.push('"');
        out.push_str(word);
        // a program the script forwards to must not read `\"` as an escaped quote
        let trailing = word.len() - word.trim_end_matches('\\').len();
        out.extend(std::iter::repeat_n('\\', trailing));
        out.push('"');
    }
    out.push('"');
    Ok(out)
}

/// Variable names are case-insensitive on Windows.
fn env_key(name: &str) -> String {
    name.to_uppercase()
}

/// The environment of the child: `base` minus `remove`, overridden by `set`, sorted by name as
/// Windows expects.
pub fn merge_env(
    base: impl IntoIterator<Item = (String, String)>,
    set: &[(String, String)],
    remove: &[String],
) -> Result<Vec<(String, String)>, &'static str> {
    let mut map = std::collections::BTreeMap::new();
    for (k, v) in base {
        map.insert(env_key(&k), (k, v));
    }
    for (k, v) in set {
        if k.is_empty() || k.contains(['=', '\0']) || v.contains('\0') {
            return Err("invalid environment variable");
        }
        map.insert(env_key(k), (k.clone(), v.clone()));
    }
    for k in remove {
        map.remove(&env_key(k));
    }
    Ok(map.into_values().collect())
}

/// Translates console key events (VT input mode) into the UTF-8 bytes of a terminal.
#[derive(Debug, Default)]
pub struct KeyDecoder {
    /// High surrogate waiting for its low half.
    high: Option<u16>,
}

impl KeyDecoder {
    /// Virtual key code of the Alt key.
    const VK_MENU: u16 = 0x12;

    /// `unit` is the UTF-16 code unit of the event (0 for keys without a character).
    pub fn push(&mut self, down: bool, vk: u16, unit: u16, repeat: u16, out: &mut Vec<u8>) {
        // Releasing Alt delivers the character of an Alt+numpad composition.
        if unit == 0 || !(down || vk == Self::VK_MENU) {
            return;
        }
        let units: &[u16] = match (unit, self.high.take()) {
            (0xd800..=0xdbff, _) => {
                self.high = Some(unit);
                return;
            }
            (0xdc00..=0xdfff, Some(h)) => &[h, unit],
            _ => &[unit],
        };
        let s = String::from_utf16_lossy(units);
        for _ in 0..repeat.max(1) {
            out.extend_from_slice(s.as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn quoted(a: &str) -> String {
        let mut s = String::new();
        append_arg(&mut s, a);
        s
    }

    fn argv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn msvcrt_quoting() {
        assert_eq!(quoted("plain"), "plain");
        assert_eq!(quoted(r"C:\dir\file"), r"C:\dir\file");
        assert_eq!(quoted(""), r#""""#);
        assert_eq!(quoted("a b"), r#""a b""#);
        assert_eq!(quoted("a\tb"), "\"a\tb\"");
        assert_eq!(quoted(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quoted(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(quoted(r"a b\"), r#""a b\\""#);
        assert_eq!(quoted(r"a\\ b"), r#""a\\ b""#);
        assert_eq!(quoted(r#"\\""#), r#""\\\\\"""#);
    }

    #[test]
    fn command_lines() {
        assert_eq!(
            command_line(&argv(&[r"C:\Program Files\x.exe", "a b", ""]), false).unwrap(),
            r#""C:\Program Files\x.exe" "a b" """#
        );
        // Git Bash: everything quoted, so that nothing is expanded
        assert_eq!(
            command_line(&argv(&["bash.exe", "-c", "ls *.?", r"a\\"]), true).unwrap(),
            r#"bash.exe "-c" "ls *.?" "a\\\\""#
        );
        assert!(command_line(&[], false).is_err());
        assert!(command_line(&argv(&["a\"b"]), false).is_err());
        assert!(command_line(&argv(&["x", "a\0b"]), false).is_err());
    }

    #[test]
    fn batch_files() {
        assert!(is_batch_file(r"C:\x\npm.CMD"));
        assert!(is_batch_file("a.bat. "));
        assert!(!is_batch_file("a.exe"));
        assert_eq!(
            batch_command_line(r"C:\x y\n.cmd", &argv(&["a&b", r"d\"])).unwrap(),
            r#"cmd.exe /d /v:off /s /c ""C:\x y\n.cmd" "a&b" "d\\"""#
        );
        for bad in ["a\"&calc", "%PATH%", "a\nb"] {
            assert!(batch_command_line("n.cmd", &argv(&[bad])).is_err());
        }
    }

    #[test]
    fn environment_is_case_insensitive_and_sorted() {
        let base =
            [("Path", "p"), ("b", "1"), ("Token", "t")].map(|(k, v)| (k.to_owned(), v.to_owned()));
        let set = [("PATH".to_owned(), "q".to_owned()), ("A".to_owned(), "2".to_owned())];
        let got = merge_env(base, &set, &argv(&["TOKEN"])).unwrap();
        let names: Vec<_> = got.iter().map(|(k, v)| format!("{k}={v}")).collect();
        assert_eq!(names, ["A=2", "b=1", "PATH=q"]);
        assert!(merge_env([], &[("a=b".to_owned(), String::new())], &[]).is_err());
    }

    #[test]
    fn key_events_to_utf8() {
        let mut d = KeyDecoder::default();
        let mut out = Vec::new();
        d.push(true, 0, u16::from(b'a'), 2, &mut out);
        d.push(false, 0x41, u16::from(b'a'), 1, &mut out); // key up
        d.push(true, 0x10, 0, 1, &mut out); // shift
        d.push(true, 0, 0x00e4, 1, &mut out);
        d.push(true, 0, 0xd83d, 1, &mut out);
        d.push(true, 0, 0xde00, 1, &mut out);
        d.push(false, 0x12, u16::from(b'x'), 1, &mut out); // Alt+numpad
        d.push(true, 0x43, 3, 1, &mut out); // Ctrl+C
        assert_eq!(out, "aaä😀x\x03".as_bytes());
    }
}
