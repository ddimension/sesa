//! Output helpers: aligned tables, timestamps, shell quoting.

use chrono::{DateTime, Utc};

/// Prints rows as an aligned table (first row is the header).
pub fn table(rows: &[Vec<String>]) -> String {
    let cols = rows.iter().map(Vec::len).max().unwrap_or(0);
    let mut widths = vec![0; cols];
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            widths[i] = widths[i].max(c.chars().count());
        }
    }
    let mut out = String::new();
    for r in rows {
        let line: Vec<String> = r
            .iter()
            .enumerate()
            .map(|(i, c)| {
                if i + 1 == r.len() {
                    c.clone()
                } else {
                    format!("{c:<w$}", w = widths[i])
                }
            })
            .collect();
        out.push_str(line.join("  ").trim_end());
        out.push('\n');
    }
    out
}

/// Readable host binding of a grant or agent (`*` = any caller).
pub fn host_label(h: &str) -> String {
    if h == sesa_core::model::HOST_ANY {
        "any host (local and remote)".to_owned()
    } else {
        format!("remote: {h}")
    }
}

pub fn ts(t: DateTime<Utc>) -> String {
    t.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

pub fn ts_opt(t: Option<DateTime<Utc>>) -> String {
    t.map_or_else(|| "unlimited".to_owned(), ts)
}

/// POSIX single-quote quoting.
pub fn sh_quote(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "_-./:=,@%+".contains(c))
    {
        return s.to_owned();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Escapes a value for a double-quoted dotenv entry.
pub fn dotenv_quote(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Text for the trust level of a relay pairing (`None` = paired before trust levels existed).
pub fn relay_trust_label(t: Option<sesa_core::model::RelayTrust>) -> String {
    t.map_or_else(|| "personal (legacy)".to_owned(), |t| t.to_string())
}

/// `once` for 0 seconds, else the duration text.
pub fn secs_label(secs: u64) -> String {
    if secs == 0 {
        "once".to_owned()
    } else {
        format!("once or {}", sesa_core::duration::format_secs(secs))
    }
}

/// Replaces control characters (terminal escape injection through daemon- or agent-supplied
/// strings). Same behavior as the helpers in `approve.rs` and `hosts.rs`.
pub fn clean(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(sh_quote("abc"), "abc");
        assert_eq!(sh_quote("a b"), "'a b'");
        assert_eq!(sh_quote("it's"), "'it'\\''s'");
        assert_eq!(sh_quote(""), "''");
        assert_eq!(dotenv_quote("a\"b\\c\nd"), "\"a\\\"b\\\\c\\nd\"");
    }

    #[test]
    fn tables_align() {
        let t = table(&[
            vec!["A".into(), "BBB".into(), "C".into()],
            vec!["long".into(), "x".into(), "y".into()],
        ]);
        assert_eq!(t, "A     BBB  C\nlong  x    y\n");
    }

    #[test]
    fn trust_and_limit_labels() {
        use sesa_core::model::RelayTrust;
        assert_eq!(relay_trust_label(None), "personal (legacy)");
        assert_eq!(relay_trust_label(Some(RelayTrust::Shared)), "shared");
        assert_eq!(secs_label(0), "once");
        assert_eq!(secs_label(900), "once or 15m");
    }
}
